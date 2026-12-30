//! `awxops wp` (WP-CLI passthrough) and `awxops update` (backup + update + cache purge).

pub mod github;

use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::cli::update::UpdateArgs;
use crate::cli::wp::WpArgs;
use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::ops::backup_site;
use crate::os::systemd::reload;
use crate::os::users::{
    ensure_nginx_site_access, ensure_site_tmp_permissions, require_root, run_as_user,
};
use crate::security::baseline;
use crate::site::{harden, purge_site_fastcgi_cache};
use crate::util::output::{OutputContext, PlanStep};

const PRE_UPDATE_LABEL: &str = "-preupdate";

pub fn is_wordpress(site: &SiteRecord) -> bool {
    matches!(site.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain")
}

pub fn require_wordpress(db: &StateDb, domain: &str) -> Result<SiteRecord> {
    let site = db.get_site_required(domain)?;
    if !is_wordpress(&site) {
        return Err(AwxError::InvalidArgs(format!(
            "Site '{domain}' is type '{}', not WordPress",
            site.site_type
        )));
    }
    Ok(site)
}

/// WP-CLI bound to one site: its Linux user, private temp directories and webroot.
pub struct SiteWp<'a> {
    site: &'a SiteRecord,
    user: String,
    tmp_dir: String,
}

impl<'a> SiteWp<'a> {
    pub fn prepare(site: &'a SiteRecord) -> Result<Self> {
        let user = site.linux_user.as_deref().unwrap_or("www-data");
        let site_base = format!("/var/www/{}", site.domain);
        // New files get the site user's group, so make sure Nginx can read that group
        ensure_nginx_site_access(user)?;
        if !Path::new(&site_base).join("tmp/wp").is_dir() {
            ensure_site_tmp_permissions(Path::new(&site_base), user)?;
        }
        Ok(Self {
            site,
            user: user.to_string(),
            tmp_dir: format!("{site_base}/tmp"),
        })
    }

    /// For commands that change files in the webroot. While the site's code is read-only, that
    /// is its code user, with temp folders that the site's PHP can't reach.
    pub fn for_code(site: &'a SiteRecord) -> Result<Self> {
        let wp = Self::prepare(site)?;
        if !harden::is_readonly(site) {
            return Ok(wp);
        }
        Ok(Self {
            user: harden::code_user(&site.slug),
            tmp_dir: harden::code_tmp_dir(&site.slug),
            ..wp
        })
    }

    /// As whoever owns `file` now, which can differ from the settings while they change.
    pub fn as_owner_of(site: &'a SiteRecord, file: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let wp = Self::prepare(site)?;
        let uid = fs::symlink_metadata(file)?.uid();
        let code = harden::code_user(&site.slug);
        let is_code_user = nix::unistd::User::from_name(&code)
            .ok()
            .flatten()
            .is_some_and(|u| u.uid.as_raw() == uid);
        if is_code_user {
            return Ok(Self {
                user: code,
                tmp_dir: harden::code_tmp_dir(&site.slug),
                ..wp
            });
        }
        Ok(wp)
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        let mut env = vec![
            ("HOME", self.tmp_dir.clone()),
            ("WP_CLI_CACHE_DIR", format!("{}/wp-cli", self.tmp_dir)),
        ];
        if self.user == harden::code_user(&self.site.slug) {
            env.push(("TMPDIR", self.tmp_dir.clone()));
            // Read by WP_TEMP_DIR in wp-config.php
            env.push((harden::TMP_MARKER, self.tmp_dir.clone()));
        } else {
            env.push(("TMPDIR", format!("{}/wp", self.tmp_dir)));
        }
        env
    }

    /// Change files with the same user and environment, without WP-CLI.
    fn with_target<T>(&self, work: impl FnOnce(&github::Target) -> T) -> T {
        let env = self.env();
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        work(&github::Target {
            site: self.site,
            user: &self.user,
            env: &env,
        })
    }

    fn path_flag(&self) -> String {
        format!("--path={}", self.site.webroot)
    }

    /// Run WP-CLI and return its stdout.
    pub fn run(&self, args: &[&str]) -> Result<String> {
        let env = self.env();
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let path_flag = self.path_flag();
        let mut full = vec![path_flag.as_str()];
        full.extend_from_slice(args);
        let output = run_as_user(&self.user, &env, "wp", &full)?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Run WP-CLI attached to the caller's terminal and return its exit code.
    fn run_interactive(&self, args: &[String]) -> Result<i32> {
        let status = Command::new("runuser")
            .args(["-u", &self.user, "--", "env"])
            .args(self.env().iter().map(|(k, v)| format!("{k}={v}")))
            .arg("wp")
            .arg(self.path_flag())
            .args(args)
            .status()
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("runuser -u {} -- wp", self.user),
                detail: e.to_string(),
            })?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Load changed files, then drop cached pages. In this order, so pages rendered by the old code
/// are not cached again: OPcache and Nginx's `open_file_cache` recheck files only every 60 s.
pub fn refresh_site_caches(site: &SiteRecord, cfg: &AwxConfig, out: &mut OutputContext) {
    let php_ver = site
        .php_version
        .as_deref()
        .unwrap_or(&cfg.php.default_version);
    if let Err(e) = reload(&format!("php{php_ver}-fpm.service")) {
        out.warn(format!("Could not reload PHP {php_ver}: {e}"));
    }
    if let Err(e) = reload("nginx.service") {
        out.warn(format!("Could not reload Nginx: {e}"));
    }
    if let Err(e) = purge_site_fastcgi_cache(cfg, &site.domain) {
        out.warn(format!(
            "Could not purge the page cache of {}: {e}",
            site.domain
        ));
    }
    purge_site_cloudflare_cache(site, out);
}

/// Ask Awesome Cache on Cloudflare to drop HTML, when that plugin is installed.
/// A missing plugin or an unconfigured zone is not an error: FastCGI purge still succeeded.
pub fn purge_site_cloudflare_cache(site: &SiteRecord, out: &mut OutputContext) {
    if !is_wordpress(site) {
        return;
    }
    let wp = match SiteWp::prepare(site) {
        Ok(wp) => wp,
        Err(e) => {
            out.warn(format!(
                "Could not prepare WP-CLI for Cloudflare purge on {}: {e}",
                site.domain
            ));
            return;
        }
    };
    if wp.run(&["cli", "has-command", "weo purge"]).is_err() {
        return;
    }
    if let Err(e) = wp.run(&["weo", "purge", "--all"]) {
        out.warn(format!(
            "Could not purge the Cloudflare cache of {}: {e}",
            site.domain
        ));
    }
}

/// Whether a WP-CLI command installs, updates, removes or switches plugins, themes or core.
fn changes_site_code(args: &[String]) -> bool {
    if args.iter().any(|a| a == "--help" || a == "--dry-run") {
        return false;
    }
    let mut words = args.iter().filter(|a| !a.starts_with('-'));
    let (Some(group), Some(action)) = (words.next(), words.next()) else {
        return false;
    };
    match group.as_str() {
        "plugin" | "theme" => matches!(
            action.as_str(),
            "install" | "update" | "activate" | "deactivate" | "toggle" | "uninstall" | "delete"
        ),
        "core" => matches!(action.as_str(), "update" | "update-db" | "download"),
        _ => false,
    }
}

/// Whether a WP-CLI command writes to the site's code, so that it must run as the code's owner.
/// Activating a plugin is not one: that runs the plugin, which belongs to the site's user.
fn writes_site_code(args: &[String]) -> bool {
    let mut words = args.iter().filter(|a| !a.starts_with('-'));
    let (Some(group), Some(action)) = (words.next(), words.next()) else {
        return false;
    };
    let third = words.next().map_or("", String::as_str);
    match (group.as_str(), action.as_str()) {
        ("plugin" | "theme", a) => matches!(a, "install" | "update" | "uninstall" | "delete"),
        ("core", a) => matches!(a, "update" | "download"),
        ("config", a) => matches!(a, "create" | "set" | "delete" | "edit" | "shuffle-salts"),
        ("redis", a) => matches!(a, "enable" | "disable" | "update-dropin"),
        ("language", _) => matches!(third, "install" | "update" | "uninstall"),
        ("scaffold", _) => true,
        _ => false,
    }
}

pub fn handle_wp(args: WpArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: format!(
                "wp {} (as the Linux user of {})",
                args.args.join(" "),
                args.domain
            ),
        }]);
        return Ok(());
    }
    require_root()?;
    let cfg = AwxConfig::load_default_path()?;
    let site = require_wordpress(&StateDb::open_default()?, &args.domain)?;
    let writes = writes_site_code(&args.args);
    let run = || -> Result<i32> {
        if !writes {
            return SiteWp::prepare(&site)?.run_interactive(&args.args);
        }
        let _lock = crate::util::lock::site_data(&site.slug)?;
        let code = SiteWp::for_code(&site)?.run_interactive(&args.args)?;
        if harden::is_readonly(&site) {
            // Files that the command made in uploads belong to the site's user
            harden::apply_permissions(&site)?;
        }
        Ok(code)
    };
    let changes_accounts = args.args.iter().any(|a| a == "user" || a == "super-admin");
    let code = if writes || changes_accounts {
        // The administrator runs this, so the audit should not report it
        baseline::accept_changes_of(&site, run)?
    } else {
        run()?
    };

    // Also after a failure: `plugin update --all` can fail for one plugin and update the rest
    if writes || changes_site_code(&args.args) {
        refresh_site_caches(&site, &cfg, out);
    }
    if code != 0 {
        // WP-CLI has already explained the problem; hand its exit code to the caller
        std::process::exit(code);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ItemStatus {
    Available,
    /// Newer than the release that this site was told to use
    Pinned,
    Updated,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
struct UpdateItem {
    kind: &'static str,
    name: String,
    from: String,
    to: String,
    status: ItemStatus,
    /// Installed from GitHub, so WordPress can't update it
    #[serde(skip_serializing_if = "Option::is_none")]
    github: Option<github::Source>,
}

#[derive(Debug, Default, Serialize)]
struct SiteUpdateReport {
    domain: String,
    items: Vec<UpdateItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WpListRow {
    name: String,
    version: String,
    #[serde(default)]
    update_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WpCoreRow {
    version: String,
}

/// Parse WP-CLI `--format=json` output, skipping PHP notices printed before it.
pub fn parse_wp_json<T: serde::de::DeserializeOwned>(stdout: &str) -> Result<Vec<T>> {
    let Some(line) = stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('['))
    else {
        return Err(AwxError::Runtime(format!(
            "Unexpected WP-CLI output: {}",
            stdout.trim()
        )));
    };
    serde_json::from_str(line.trim())
        .map_err(|e| AwxError::Runtime(format!("Unexpected WP-CLI output: {e}")))
}

/// What to update, after applying the "no flags = plugins and themes" default.
struct UpdateScope<'a> {
    kinds: Vec<&'static str>,
    core: bool,
    exclude: &'a [String],
}

impl<'a> UpdateScope<'a> {
    fn from_args(args: &'a UpdateArgs) -> Self {
        let default = !args.plugins && !args.themes && !args.core;
        let mut kinds = Vec::new();
        if args.plugins || default {
            kinds.push("plugin");
        }
        if args.themes || default {
            kinds.push("theme");
        }
        Self {
            kinds,
            core: args.core,
            exclude: &args.exclude,
        }
    }

    fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.core {
            parts.push("core".to_string());
        }
        parts.extend(self.kinds.iter().map(|k| format!("{k}s")));
        parts.join(", ")
    }
}

fn available_updates(wp: &SiteWp, scope: &UpdateScope) -> Result<Vec<UpdateItem>> {
    let mut items = Vec::new();
    if scope.core {
        let stdout = wp.run(&["core", "check-update", "--format=json"])?;
        // Prints a plain "latest version" message instead of JSON when there is nothing to do
        let rows: Vec<WpCoreRow> = parse_wp_json(&stdout).unwrap_or_default();
        if let Some(row) = rows.into_iter().max_by_key(|r| version_key(&r.version)) {
            items.push(UpdateItem {
                kind: "core",
                name: "wordpress".to_string(),
                from: core_version(wp)?,
                to: row.version,
                status: ItemStatus::Available,
                github: None,
            });
        }
    }
    for kind in &scope.kinds {
        let stdout = wp.run(&[
            kind,
            "list",
            "--update=available",
            "--fields=name,version,update_version",
            "--format=json",
        ])?;
        for row in parse_wp_json::<WpListRow>(&stdout)? {
            if scope.exclude.iter().any(|e| e.trim() == row.name) {
                continue;
            }
            items.push(UpdateItem {
                kind,
                name: row.name,
                from: row.version,
                to: row.update_version.unwrap_or_default(),
                status: ItemStatus::Available,
                github: None,
            });
        }
    }
    Ok(items)
}

/// Newer GitHub releases of what a site has installed. They replace what WP-CLI found under the
/// same name: some plugins bring their own updater, and WordPress.org can have another plugin
/// with that name.
fn add_github_updates(
    site: &SiteRecord,
    sources: &github::Sources,
    releases: &mut github::Releases,
    scope: &UpdateScope,
    report: &mut SiteUpdateReport,
) {
    for (key, source) in sources {
        let Some((kind, name)) = key.split_once('/') else {
            continue;
        };
        let Some(kind) = scope.kinds.iter().find(|k| **k == kind) else {
            continue;
        };
        if scope.exclude.iter().any(|e| e.trim() == name) {
            continue;
        }
        report.items.retain(|i| i.kind != *kind || i.name != name);
        let dir = github::item_dir(&site.webroot, kind, name);
        let Some(from) = github::header_version(&dir, kind) else {
            report
                .errors
                .push(format!("{kind} {name}: it does not state its version"));
            continue;
        };
        match releases.newer(source, &from) {
            Ok(Some(to)) => report.items.push(UpdateItem {
                kind,
                name: name.to_string(),
                from,
                to,
                status: if source.pinned {
                    ItemStatus::Pinned
                } else {
                    ItemStatus::Available
                },
                github: Some(source.clone()),
            }),
            Ok(None) => {}
            Err(e) => report.errors.push(format!("{kind} {name}: {}", brief(&e))),
        }
    }
}

fn version_key(v: &str) -> Vec<u64> {
    v.split(['.', '-'])
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

fn core_version(wp: &SiteWp) -> Result<String> {
    let stdout = wp.run(&["core", "version"])?;
    Ok(stdout.lines().last().unwrap_or("").trim().to_string())
}

/// The first lines of a WP-CLI failure, without PHP stack traces.
fn brief(e: &AwxError) -> String {
    let full = e.to_string();
    let text = e.detail().filter(|d| !d.is_empty()).unwrap_or(&full);
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take_while(|l| *l != "Stack trace:")
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Install the updates listed in `report.items` and record what really changed on disk.
fn install_updates(
    db: &StateDb,
    releases: &mut github::Releases,
    wp: &SiteWp,
    report: &mut SiteUpdateReport,
) {
    for kind in ["core", "plugin", "theme"] {
        let (from_github, others): (Vec<UpdateItem>, Vec<UpdateItem>) = report
            .items
            .iter()
            .filter(|i| i.kind == kind && i.status == ItemStatus::Available)
            .cloned()
            .partition(|i| i.github.is_some());
        if from_github.is_empty() && others.is_empty() {
            continue;
        }
        for item in &from_github {
            let Some(ref source) = item.github else {
                continue;
            };
            let res = wp.with_target(|t| {
                t.update(db, releases, (kind, &item.name), source, &item.to, || {
                    wp.run(&["option", "get", "siteurl"]).map(|_| ())
                })
            });
            if let Err(e) = res {
                report
                    .errors
                    .push(format!("{kind} {}: {}", item.name, brief(&e)));
            }
        }
        let names: Vec<String> = others.into_iter().map(|i| i.name).collect();
        let res = if names.is_empty() {
            Ok(())
        } else if kind == "core" {
            update_core(wp)
        } else {
            let mut args = vec![kind, "update"];
            args.extend(names.iter().map(String::as_str));
            wp.run(&args).map(|_| ())
        };
        if let Err(e) = res {
            report.errors.push(format!("{kind} update: {}", brief(&e)));
        }

        // WP-CLI's summary isn't enough: compare versions. This also loads WordPress with the
        // new code, so an update that breaks the site is noticed.
        let versions = match installed_versions(wp, kind) {
            Ok(v) => v,
            Err(e) => {
                let mut msg = format!(
                    "WordPress does not load after the {kind} update: {}",
                    brief(&e)
                );
                if let Some(ref b) = report.backup {
                    msg.push_str(&format!(
                        ". To put the old files back: sudo awxops backup restore {} --file={b}",
                        report.domain
                    ));
                }
                report.errors.push(msg);
                for item in report.items.iter_mut().filter(|i| is_due(i, kind)) {
                    item.status = ItemStatus::Failed;
                }
                // Don't change anything else on a broken site
                return;
            }
        };
        for item in report.items.iter_mut().filter(|i| is_due(i, kind)) {
            match versions.iter().find(|(name, _)| *name == item.name) {
                Some((_, now)) if *now != item.from => {
                    item.to = now.clone();
                    item.status = ItemStatus::Updated;
                }
                _ => item.status = ItemStatus::Failed,
            }
        }
    }
}

fn is_due(item: &UpdateItem, kind: &str) -> bool {
    item.kind == kind && item.status == ItemStatus::Available
}

fn update_core(wp: &SiteWp) -> Result<()> {
    wp.run(&["core", "update"])?;
    let mut args = vec!["core", "update-db"];
    if wp.site.site_type != "wp" {
        args.push("--network");
    }
    wp.run(&args).map(|_| ())
}

fn installed_versions(wp: &SiteWp, kind: &str) -> Result<Vec<(String, String)>> {
    if kind == "core" {
        // `core version` alone doesn't load WordPress
        wp.run(&["option", "get", "siteurl"])?;
        return Ok(vec![("wordpress".to_string(), core_version(wp)?)]);
    }
    let stdout = wp.run(&[
        kind,
        "list",
        "--fields=name,version",
        "--skip-update-check",
        "--format=json",
    ])?;
    Ok(parse_wp_json::<WpListRow>(&stdout)?
        .into_iter()
        .map(|r| (r.name, r.version))
        .collect())
}

/// Delete all but the newest `keep` archives that `awxops update` made for this site.
/// Backups made with `awxops backup create` are never touched.
fn prune_pre_update_backups(db: &StateDb, site: &SiteRecord, keep: usize) -> Result<()> {
    let suffix = format!("{PRE_UPDATE_LABEL}.tar.zst");
    let old = db
        .list_backups(Some(site.id))?
        .into_iter()
        .filter(|b| b.location.ends_with(&suffix))
        .skip(keep);
    for backup in old {
        match fs::remove_file(&backup.location) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => db.delete_backup(backup.id)?,
        }
    }
    Ok(())
}

fn update_site(
    db: &StateDb,
    cfg: &AwxConfig,
    site: &SiteRecord,
    args: &UpdateArgs,
    releases: &mut github::Releases,
    out: &mut OutputContext,
) -> SiteUpdateReport {
    let mut report = SiteUpdateReport {
        domain: site.domain.clone(),
        ..Default::default()
    };
    let scope = UpdateScope::from_args(args);

    let wp = match SiteWp::prepare(site) {
        Ok(wp) => wp,
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
    match available_updates(&wp, &scope) {
        Ok(items) => report.items = items,
        Err(e) => {
            report
                .errors
                .push(format!("checking for updates: {}", brief(&e)));
            return report;
        }
    }
    match github::sources(db, cfg, site) {
        Ok(sources) => add_github_updates(site, &sources, releases, &scope, &mut report),
        Err(e) => report.errors.push(format!("GitHub plugins: {}", brief(&e))),
    }
    let due = report
        .items
        .iter()
        .filter(|i| i.status == ItemStatus::Available)
        .count();
    if args.check || due == 0 {
        return report;
    }

    let _lock = match crate::util::lock::site_data(&site.slug) {
        Ok(lock) => lock,
        Err(e) => {
            report.errors.push(e.to_string());
            return report;
        }
    };
    if !args.no_backup {
        out.info(format!("{}: backing up...", site.domain));
        match backup_site(db, site, "local", PRE_UPDATE_LABEL) {
            Ok(loc) => report.backup = Some(loc),
            Err(e) => {
                report.errors.push(format!(
                    "nothing was updated because the backup failed: {e}"
                ));
                return report;
            }
        }
        if crate::backup::is_enabled(cfg) {
            out.info(format!("{}: backing up off-site...", site.domain));
            if let Err(e) = crate::backup::before_update(site) {
                report.errors.push(format!(
                    "nothing was updated because the {e}. --no-backup skips backups"
                ));
                return report;
            }
        }
        if let Err(e) = prune_pre_update_backups(db, site, args.keep_backups as usize) {
            out.warn(format!(
                "Could not delete old pre-update backups of {}: {e}",
                site.domain
            ));
        }
    }

    out.info(format!("{}: installing {due} update(s)...", site.domain));
    baseline::accept_changes_of(site, || match SiteWp::for_code(site) {
        Ok(wp) => install_updates(db, releases, &wp, &mut report),
        Err(e) => report.errors.push(e.to_string()),
    });
    if harden::is_readonly(site) {
        if let Err(e) = harden::apply_permissions(site) {
            report
                .errors
                .push(format!("file permissions: {}", brief(&e)));
        }
    }
    refresh_site_caches(site, cfg, out);
    report
}

/// Install the updates that a site's settings allow, for the nightly job.
/// Returns what was updated and what went wrong.
pub fn auto_update_site(
    db: &StateDb,
    cfg: &AwxConfig,
    site: &SiteRecord,
    releases: &mut github::Releases,
    out: &mut OutputContext,
) -> (Vec<String>, Vec<String>) {
    let wants = |kind: &str| site.security.auto_update.iter().any(|k| k == kind);
    let args = UpdateArgs {
        domain: Some(site.domain.clone()),
        all_sites: false,
        check: false,
        plugins: wants("plugins"),
        themes: wants("themes"),
        core: wants("core"),
        exclude: site.security.auto_update_exclude.clone(),
        no_backup: false,
        keep_backups: 3,
    };
    let report = update_site(db, cfg, site, &args, releases, out);
    let mut updated = Vec::new();
    let mut problems = report.errors;
    for i in &report.items {
        let text = format!("{} {} {} -> {}", i.kind, i.name, i.from, i.to);
        match i.status {
            ItemStatus::Updated => updated.push(text),
            ItemStatus::Failed => problems.push(format!("{text} failed")),
            ItemStatus::Available | ItemStatus::Pinned => {}
        }
    }
    (updated, problems)
}

fn print_report(report: &SiteUpdateReport, out: &OutputContext) {
    if report.items.is_empty() && report.errors.is_empty() {
        out.info(format!("{}: up to date.", report.domain));
        return;
    }
    out.info(format!("{}:", report.domain));
    for i in &report.items {
        let status = match i.status {
            ItemStatus::Available => "available",
            ItemStatus::Pinned => "pinned",
            ItemStatus::Updated => "updated",
            ItemStatus::Failed => "FAILED",
        };
        out.info(format!(
            "  {status:<9} {} {} {} -> {}{}",
            i.kind,
            i.name,
            i.from,
            i.to,
            match i.github {
                Some(_) if i.status == ItemStatus::Pinned =>
                    " (installed as a fixed release; not updated)",
                Some(_) => " (GitHub)",
                None => "",
            }
        ));
    }
    if let Some(ref b) = report.backup {
        out.info(format!("  backup    {b}"));
    }
}

pub fn handle_update(args: UpdateArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if global.dry_run {
        let target = args.domain.as_deref().unwrap_or("all WordPress sites");
        let scope = UpdateScope::from_args(&args).describe();
        let mut commands = vec![format!("check for updates ({scope}) on {target}")];
        if !args.check {
            if !args.no_backup {
                commands.push(format!(
                    "back up {target} (keep newest {} pre-update backups)",
                    args.keep_backups
                ));
            }
            commands.push(format!("install updates ({scope}) on {target}"));
            commands.push(format!(
                "reload PHP-FPM and Nginx, and purge the page cache of {target}"
            ));
        }
        let steps: Vec<PlanStep> = commands
            .into_iter()
            .map(|command| PlanStep::Run { command })
            .collect();
        out.print_dry_run(&steps);
        return Ok(());
    }

    require_root()?;
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let sites = match args.domain {
        Some(ref d) => vec![require_wordpress(&db, d)?],
        None => db.list_sites()?.into_iter().filter(is_wordpress).collect(),
    };

    let mut reports = Vec::new();
    let mut releases = github::Releases::default();
    for site in &sites {
        let report = update_site(&db, &cfg, site, &args, &mut releases, out);
        if !global.json {
            print_report(&report, out);
        }
        for e in &report.errors {
            out.warn(format!("{}: {e}", report.domain));
        }
        reports.push(report);
    }

    let failed: Vec<&str> = reports
        .iter()
        .filter(|r| !r.errors.is_empty() || r.items.iter().any(|i| i.status == ItemStatus::Failed))
        .map(|r| r.domain.as_str())
        .collect();
    if !failed.is_empty() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "awxops update".to_string(),
            detail: format!("Failed on: {}", failed.join(", ")),
        });
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({ "sites": reports }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn test_changes_site_code() {
        for yes in [
            "plugin update --all",
            "--skip-themes plugin install https://example.com/a.zip --force",
            "theme activate kadence",
            "core update",
        ] {
            assert!(changes_site_code(&args(yes)), "{yes}");
        }
        for no in [
            "plugin list --update=available",
            "plugin update --all --dry-run",
            "option get siteurl",
            "core version",
            "--info",
            "plugin",
        ] {
            assert!(!changes_site_code(&args(no)), "{no}");
        }
    }

    #[test]
    fn test_parse_wp_json_skips_php_notices() {
        let stdout = "PHP Notice: something [x]\n[{\"name\":\"a\",\"version\":\"1.0\",\"update_version\":\"1.1\"}]\n";
        let rows: Vec<WpListRow> = parse_wp_json(stdout).unwrap();
        assert_eq!(rows[0].name, "a");
        assert_eq!(rows[0].update_version.as_deref(), Some("1.1"));
        assert!(parse_wp_json::<WpListRow>("[]").unwrap().is_empty());
        assert!(parse_wp_json::<WpListRow>("Success: latest version.").is_err());
    }

    #[test]
    fn excluded_and_other_kinds_are_not_looked_up() {
        // Without an answer in the cache, a lookup would add an error
        let source = github::Source {
            owner: "a".to_string(),
            repo: "b".to_string(),
            tag: String::new(),
            pinned: false,
        };
        let sources = github::Sources::from([
            ("plugin/b".to_string(), source.clone()),
            ("theme/c".to_string(), source),
        ]);
        let exclude = ["b".to_string()];
        let scope = UpdateScope {
            kinds: vec!["plugin"],
            core: false,
            exclude: &exclude,
        };
        let mut report = SiteUpdateReport::default();
        let mut releases = github::Releases::default();
        add_github_updates(
            &SiteRecord::default(),
            &sources,
            &mut releases,
            &scope,
            &mut report,
        );
        assert!(report.items.is_empty() && report.errors.is_empty());
    }

    #[test]
    fn test_brief_drops_stack_trace() {
        let e = AwxError::ExternalCommandFailed {
            cmd: "wp".to_string(),
            detail: "Error: critical\n\nUncaught Error: x in a.php:1\nStack trace:\n#0 b"
                .to_string(),
        };
        assert_eq!(brief(&e), "Error: critical Uncaught Error: x in a.php:1");
        assert_eq!(brief(&AwxError::Runtime("plain".into())), "plain");
    }

    #[test]
    fn test_version_key_orders_numerically() {
        assert!(version_key("6.10") > version_key("6.9.4"));
    }
}
