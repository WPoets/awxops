//! Read-only WordPress audit behind `secure --wp-audit` and `monitor audit`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::cli::GlobalOpts;
use crate::db::{SiteRecord, StateDb};
use crate::error::{Result, AUDIT_PROBLEMS_EXIT_CODE};
use crate::os::users::{require_root, run_as_user};
use crate::util::output::{OutputContext, PlanStep};
use crate::wp::{is_wordpress, require_wordpress};

/// Paths listed per problem in text output. `--json` always lists them all.
const MAX_LISTED: usize = 20;
const RECENT: Duration = Duration::from_secs(86400);

#[derive(Debug, Default, Serialize)]
pub struct WpAuditSiteResult {
    pub domain: String,
    /// No problems found, and every check could run
    pub ok: bool,
    pub wp_config_mode_ok: bool,
    /// `None` if there is no readable `wp-config.php`
    pub wp_config_mode: Option<String>,
    pub disallow_file_edit: bool,
    /// `None` if the check could not run; see `core_check_error`
    pub core_checksums_ok: Option<bool>,
    /// Core files that were changed, are missing, or don't belong there
    pub core_file_issues: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_check_error: Option<String>,
    pub suspicious_uploads: Vec<String>,
    pub recent_webshell_hits: Vec<String>,
    pub world_writable_paths: Vec<String>,
}

pub fn handle_audit(
    domain: Option<&str>,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: format!(
                "audit {} (read-only)",
                domain.unwrap_or("all WordPress sites")
            ),
        }]);
        return Ok(());
    }
    // Without root, unreadable files would silently pass as clean
    require_root()?;

    let db = StateDb::open_default()?;
    let sites = match domain {
        Some(d) => vec![require_wordpress(&db, d)?],
        None => db.list_sites()?.into_iter().filter(is_wordpress).collect(),
    };
    let results: Vec<WpAuditSiteResult> = sites.iter().map(audit_site).collect();
    let failed = results.iter().filter(|r| !r.ok).count();

    if global.json {
        out.print_json_ok(&results);
    } else if results.is_empty() {
        out.info("No WordPress sites to audit.");
    } else {
        for (site, result) in sites.iter().zip(&results) {
            print_result(site, result, out);
        }
        if failed == 0 {
            out.info(format!("Audited {} site(s): no problems.", results.len()));
        } else {
            out.info(format!(
                "Audited {} site(s): {failed} with problems.",
                results.len()
            ));
        }
    }
    if failed > 0 {
        // The audit itself worked, so this is not an error; the code lets scripts tell the difference
        std::process::exit(AUDIT_PROBLEMS_EXIT_CODE);
    }
    Ok(())
}

fn print_result(site: &SiteRecord, r: &WpAuditSiteResult, out: &OutputContext) {
    out.info(format!(
        "{}: {}",
        r.domain,
        if r.ok { "OK" } else { "PROBLEMS FOUND" }
    ));
    if !r.wp_config_mode_ok {
        out.info(match r.wp_config_mode {
            Some(ref mode) => format!(
                "  wp-config.php has mode {mode}, expected 0600. Fix: sudo awxops secure --fix-perms {}",
                r.domain
            ),
            None => format!("  wp-config.php was not found in {}", site.webroot),
        });
    }
    if let Some(ref e) = r.core_check_error {
        out.info(format!("  WordPress core files could not be checked: {e}"));
    }
    let list = |title: &str, items: &[String]| {
        if items.is_empty() {
            return;
        }
        out.info(format!("  {title} ({}):", items.len()));
        for item in items.iter().take(MAX_LISTED) {
            let short = item
                .strip_prefix(site.webroot.as_str())
                .map_or(item.as_str(), |s| s.trim_start_matches('/'));
            out.info(format!("    {short}"));
        }
        if items.len() > MAX_LISTED {
            out.info(format!(
                "    ... and {} more (use --json to list them all)",
                items.len() - MAX_LISTED
            ));
        }
    };
    list(
        "WordPress core files that don't match the official release",
        &r.core_file_issues,
    );
    list("PHP files in uploads", &r.suspicious_uploads);
    list(
        "Suspicious code in PHP files changed in the last 24 hours",
        &r.recent_webshell_hits,
    );
    list("Writable by every user", &r.world_writable_paths);
    if !r.disallow_file_edit && r.wp_config_mode.is_some() {
        out.info("  Note: the file editor in WP Admin is enabled (DISALLOW_FILE_EDIT is not true)");
    }
}

fn audit_site(site: &SiteRecord) -> WpAuditSiteResult {
    let webroot = Path::new(&site.webroot);
    let wp_config = webroot.join("wp-config.php");
    let mode = fs::metadata(&wp_config)
        .ok()
        .map(|m| m.permissions().mode() & 0o777);
    let core = check_core_files(site);

    let mut r = WpAuditSiteResult {
        domain: site.domain.clone(),
        wp_config_mode_ok: mode == Some(0o600),
        wp_config_mode: mode.map(|m| format!("{m:04o}")),
        disallow_file_edit: fs::read_to_string(&wp_config)
            .is_ok_and(|text| disallows_file_edit(&text)),
        core_checksums_ok: core.ok,
        core_file_issues: core.issues,
        core_check_error: core.error,
        ..Default::default()
    };
    scan_uploads_for_php(&webroot.join("wp-content/uploads"), &mut r.suspicious_uploads);
    // The checksums already cover the core directories, where decoders like gzinflate() are normal
    let skip: &[&str] = if core.ok.is_some() {
        &["wp-admin", "wp-includes"]
    } else {
        &[]
    };
    scan_webroot(webroot, webroot, skip, &mut r);
    r.suspicious_uploads.sort();
    r.recent_webshell_hits.sort();
    r.world_writable_paths.sort();
    r.ok = r.wp_config_mode_ok
        && r.core_checksums_ok == Some(true)
        && r.suspicious_uploads.is_empty()
        && r.recent_webshell_hits.is_empty()
        && r.world_writable_paths.is_empty();
    r
}

#[derive(Debug, Default, PartialEq, Eq)]
struct CoreCheck {
    ok: Option<bool>,
    issues: Vec<String>,
    error: Option<String>,
}

fn check_core_files(site: &SiteRecord) -> CoreCheck {
    let user = site.linux_user.as_deref().unwrap_or("www-data");
    let tmp_dir = format!("/var/www/{}/tmp", site.domain);
    // The site can write to its own temp directory and webroot. A hacked site could plant a
    // checksum cache or WP-CLI config there to pass this check, so WP-CLI must not use them.
    let res = run_as_user(
        user,
        &[
            ("HOME", "/nonexistent"),
            ("TMPDIR", tmp_dir.as_str()),
            ("WP_CLI_CACHE_DIR", "/nonexistent/cache"),
            ("WP_CLI_CONFIG_PATH", "/dev/null"),
            ("WP_CLI_PACKAGES_DIR", "/nonexistent/packages"),
        ],
        "env",
        &[
            // WP-CLI also reads wp-cli.yml from the current directory
            "--chdir=/",
            "wp",
            "core",
            "verify-checksums",
            // Often deleted or edited on purpose, never executed, and Nginx blocks both
            "--exclude=readme.html,license.txt",
            &format!("--path={}", site.webroot),
        ],
    );
    match res {
        Ok(o) => parse_core_check(true, &String::from_utf8_lossy(&o.stderr)),
        Err(e) => {
            let full = e.to_string();
            parse_core_check(false, e.detail().filter(|d| !d.is_empty()).unwrap_or(&full))
        }
    }
}

/// Read the messages of `wp core verify-checksums`. It also fails when it can't download the
/// checksums, which says nothing about the files, and succeeds when it finds extra files.
fn parse_core_check(success: bool, stderr: &str) -> CoreCheck {
    let mut issues = Vec::new();
    for line in stderr.lines().map(str::trim) {
        for (prefix, what) in [
            ("Warning: File doesn't verify against checksum: ", "changed"),
            ("Warning: File doesn't exist: ", "missing"),
            ("Warning: File should not exist: ", "not part of WordPress"),
        ] {
            if let Some(file) = line.strip_prefix(prefix) {
                issues.push(format!("{file} ({what})"));
            }
        }
    }
    let mismatch = !issues.is_empty() || stderr.contains("doesn't verify against checksums");
    if mismatch {
        return CoreCheck {
            ok: Some(false),
            issues,
            error: None,
        };
    }
    if success {
        return CoreCheck {
            ok: Some(true),
            ..Default::default()
        };
    }
    let lines = || stderr.lines().map(str::trim).filter(|l| !l.is_empty());
    let reason = lines()
        .find(|l| l.starts_with("Error:"))
        .or_else(|| lines().next())
        .unwrap_or("WP-CLI failed without a message");
    CoreCheck {
        ok: None,
        issues,
        error: Some(reason.trim_start_matches("Error:").trim().to_string()),
    }
}

fn disallows_file_edit(wp_config: &str) -> bool {
    wp_config.lines().map(str::trim).any(|l| {
        let code: String = l.to_ascii_lowercase().split_whitespace().collect();
        code.starts_with("define('disallow_file_edit',true)")
            || code.starts_with("define(\"disallow_file_edit\",true)")
    })
}

fn is_php_file(path: &Path) -> bool {
    path.extension().and_then(|s| s.to_str()).is_some_and(|e| {
        matches!(
            e.to_ascii_lowercase().as_str(),
            "php" | "phtml" | "phar" | "php5" | "php7"
        )
    })
}

/// Plugins put an empty `index.php` in their upload directories to prevent listings.
/// Only exact, known contents count, so nothing can hide behind a comment.
fn is_empty_index(path: &Path) -> bool {
    if path.file_name().is_none_or(|n| n != "index.php")
        || fs::metadata(path).map_or(true, |m| m.len() > 128)
    {
        return false;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let code: String = text.to_ascii_lowercase().split_whitespace().collect();
    matches!(
        code.trim_end_matches("?>"),
        "" | "<?php" | "<?php//silenceisgolden" | "<?php//silenceisgolden."
    )
}

fn scan_uploads_for_php(dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        // `file_type` doesn't follow symlinks, so a link to a parent directory can't loop
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            scan_uploads_for_php(&p, out);
        } else if is_php_file(&p) && !is_empty_index(&p) {
            out.push(p.display().to_string());
        }
    }
}

/// Look for world-writable paths everywhere, and for webshell code outside `skip_code_scan`.
fn scan_webroot(dir: &Path, webroot: &Path, skip_code_scan: &[&str], r: &mut WpAuditSiteResult) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        // Like `lstat`: a symlink always has mode 0777, which says nothing about its target
        let Ok(meta) = e.metadata() else { continue };
        if meta.is_symlink() {
            continue;
        }
        if meta.permissions().mode() & 0o002 != 0 {
            r.world_writable_paths.push(p.display().to_string());
        }
        if meta.is_dir() {
            scan_webroot(&p, webroot, skip_code_scan, r);
            continue;
        }
        let skipped = p
            .strip_prefix(webroot)
            .is_ok_and(|rel| skip_code_scan.iter().any(|s| rel.starts_with(s)));
        if skipped || !is_php_file(&p) || !is_recent(&meta) {
            continue;
        }
        // Webshells often contain bytes that are not valid UTF-8
        if fs::read(&p).is_ok_and(|b| looks_like_webshell(&String::from_utf8_lossy(&b))) {
            r.recent_webshell_hits.push(p.display().to_string());
        }
    }
}

fn is_recent(meta: &fs::Metadata) -> bool {
    // A time in the future (`Err`) is suspicious too, so it counts as recent
    meta.modified()
        .is_ok_and(|m| SystemTime::now().duration_since(m).map_or(true, |d| d < RECENT))
}

/// Whether the code runs text as PHP that it first decoded or took from the request.
/// Many plugins use `eval` or a decoder on its own, so neither counts alone.
fn looks_like_webshell(code: &str) -> bool {
    let code = code.to_ascii_lowercase();
    let found = call_args(&code, "eval").any(|arg| {
        is_hidden_input(arg)
            || first_variable(arg).is_some_and(|var| {
                assigned_values(&code, var).any(is_hidden_input)
            })
    });
    found
}

/// Whether an expression decodes text or reads the visitor's request.
fn is_hidden_input(expr: &str) -> bool {
    const DECODERS: [&str; 5] = [
        "base64_decode",
        "gzinflate",
        "gzuncompress",
        "gzdecode",
        "str_rot13",
    ];
    const REQUEST: [&str; 4] = ["$_get", "$_post", "$_request", "$_cookie"];
    DECODERS.iter().any(|d| call_args(expr, d).next().is_some())
        || REQUEST.iter().any(|r| expr.contains(r))
}

/// For each call of the plain function `name` (not a method or a longer name ending in it),
/// the rest of its statement.
fn call_args<'a>(code: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    code.match_indices(name).filter_map(move |(i, _)| {
        let before = code[..i].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || "_>:$".contains(c)) {
            return None;
        }
        let arg = code[i + name.len()..].trim_start().strip_prefix('(')?;
        Some(statement(arg))
    })
}

fn statement(code: &str) -> &str {
    code.split(';').next().unwrap_or(code)
}

/// The first variable in an expression, including its `$`.
fn first_variable(expr: &str) -> Option<&str> {
    let var = &expr[expr.find('$')?..];
    let end = var[1..]
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(var.len(), |e| e + 1);
    (end > 1).then(|| &var[..end])
}

/// Everything assigned to the variable `var` with `=` or `.=`.
fn assigned_values<'a>(code: &'a str, var: &'a str) -> impl Iterator<Item = &'a str> {
    code.match_indices(var).filter_map(move |(i, _)| {
        let rest = code[i + var.len()..].trim_start();
        let value = rest.strip_prefix('.').unwrap_or(rest).strip_prefix('=')?;
        // `==` and `=>` are not assignments
        (!value.starts_with(['=', '>'])).then(|| statement(value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_check_separates_changes_from_failures() {
        assert_eq!(parse_core_check(true, "").ok, Some(true));

        let changed = parse_core_check(
            false,
            "Warning: File doesn't verify against checksum: wp-login.php\n\
             Error: WordPress installation doesn't verify against checksums.",
        );
        assert_eq!(changed.ok, Some(false));
        assert_eq!(changed.issues, ["wp-login.php (changed)"]);

        // WP-CLI succeeds despite an extra file, which is how a backdoor would look
        let extra = parse_core_check(true, "Warning: File should not exist: wp-includes/x.php");
        assert_eq!(extra.ok, Some(false));

        let offline = parse_core_check(
            false,
            "PHP Deprecated: something\nError: Couldn't get checksums from WordPress.org.",
        );
        assert_eq!(offline.ok, None);
        assert_eq!(
            offline.error.as_deref(),
            Some("Couldn't get checksums from WordPress.org.")
        );
    }

    #[test]
    fn webshell_runs_decoded_or_requested_text() {
        for bad in [
            "<?php eval(base64_decode('eA=='));",
            "<?php @EVAL ( gzinflate( str_rot13($x)));",
            "<?php $b = '..'; $a = gzinflate($b); $c = 1; eval($a);",
            "<?php $a .= base64_decode($b); eval('?>' . $a);",
            "<?php eval($_POST['x']);",
            "<?php $q=$_REQUEST['q'];eval($q);",
        ] {
            assert!(looks_like_webshell(bad), "{bad}");
        }
        for fine in [
            "<?php $a = gzinflate($b);",
            "<?php $redis->eval(base64_decode($lua)); medieval(base64_decode($x));",
            // Expression evaluators next to unrelated decoding, as in awesome-xp and phpseclib
            "<?php $r = '1+1'; $v = eval('return ' . $r . ';'); $t = base64_decode($x);",
            "<?php if ($a == base64_decode($x)) { eval($a); }",
            "<?php $ab = base64_decode($x); eval($a);",
        ] {
            assert!(!looks_like_webshell(fine), "{fine}");
        }
    }

    #[test]
    fn file_edit_constant_must_be_active_and_true() {
        assert!(disallows_file_edit("define( 'DISALLOW_FILE_EDIT', true );"));
        assert!(!disallows_file_edit(
            "define('DISALLOW_FILE_EDIT', false);\ndefine('WP_CACHE', true);"
        ));
        assert!(!disallows_file_edit("// define('DISALLOW_FILE_EDIT', true);"));
    }

    #[test]
    fn scan_ignores_empty_index_files_symlinks_and_checked_core() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let uploads = root.join("wp-content/uploads");
        fs::create_dir_all(uploads.join("plugin")).unwrap();
        fs::create_dir(root.join("wp-includes")).unwrap();
        let shell = "<?php eval(base64_decode('eA=='));";
        fs::write(uploads.join("index.php"), "<?php\n// Silence is golden.\n").unwrap();
        fs::write(uploads.join("plugin/index.php"), "<?php // x\neval($_GET[1]);").unwrap();
        fs::write(uploads.join("a.PHTML"), "x").unwrap();
        fs::write(root.join("wp-includes/core.php"), shell).unwrap();
        fs::write(root.join("bad.php"), [shell.as_bytes(), b"\xff\xfe"].concat()).unwrap();
        std::os::unix::fs::symlink(root, uploads.join("loop")).unwrap();

        let mut found = Vec::new();
        scan_uploads_for_php(&uploads, &mut found);
        found.sort();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].ends_with("a.PHTML") && found[1].ends_with("plugin/index.php"));

        let mut r = WpAuditSiteResult::default();
        scan_webroot(root, root, &["wp-admin", "wp-includes"], &mut r);
        r.recent_webshell_hits.sort();
        assert_eq!(r.recent_webshell_hits.len(), 2, "{:?}", r.recent_webshell_hits);
        assert!(r.recent_webshell_hits[0].ends_with("bad.php"));
        assert!(r.recent_webshell_hits[1].ends_with("uploads/plugin/index.php"));
        assert!(r.world_writable_paths.is_empty(), "{:?}", r.world_writable_paths);
    }
}
