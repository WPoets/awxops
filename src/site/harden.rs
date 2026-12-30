//! Puts a site's security settings into effect on disk: who may write its code, its Redis
//! instance, and the mu-plugin. Everything is derived from the files as they are, so it can run
//! again at any time (`awxops sync`, after a restore, after an update).

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use askama::Template;

use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::redis;
use crate::os::systemd::reload;
use crate::os::users::{
    add_user_to_group, chown_recursive, enforce_webroot_permissions, ensure_nginx_site_access,
    in_group, remove_from_group, remove_site_user, run_as_user, set_webroot_modes, user_exists,
};
use crate::security::baseline;
use crate::templates::WpSecurityMuPluginTemplate;
use crate::util::output::OutputContext;
use crate::util::tx::atomic_write_file;
use crate::wp::{is_wordpress, SiteWp};

const MU_PLUGIN: &str = "wp-content/mu-plugins/awxops-security.php";
const CODE_TMP_ROOT: &str = "/var/lib/awxops/code-tmp";

/// Data folders of common plugins. PHP may write to those that exist.
pub const DATA_DIRS: [&str; 9] = [
    "wp-content/uploads",
    "wp-content/blogs.dir",
    "wp-content/cache",
    "wp-content/et-cache",
    "wp-content/litespeed",
    "wp-content/w3tc-config",
    "wp-content/wflogs",
    "wp-content/wp-rocket-config",
    "wp-content/ai1wm-backups",
];

/// Owner of a site's code while it is read-only for PHP (`awc_<slug>`).
pub fn code_user(slug: &str) -> String {
    format!("awc_{}", slug.chars().take(28).collect::<String>())
}

pub fn code_tmp_dir(slug: &str) -> String {
    format!("{CODE_TMP_ROOT}/{slug}")
}

fn site_user(site: &SiteRecord) -> &str {
    site.linux_user.as_deref().unwrap_or("www-data")
}

fn wp_config(site: &SiteRecord) -> PathBuf {
    Path::new(&site.webroot).join("wp-config.php")
}

/// Whether this site's code belongs to its code user.
pub fn is_readonly(site: &SiteRecord) -> bool {
    site.security.readonly_code && is_wordpress(site) && site_user(site) != "www-data"
}

fn ensure_code_user(site: &SiteRecord) -> Result<()> {
    let name = code_user(&site.slug);
    let user = site_user(site);
    if !user_exists(&name) {
        crate::os::users::create_system_user(&name)?;
    }
    // Reads uploads, and keeps the setgid bit on the folders it makes
    add_user_to_group(&name, user);
    // PHP reads wp-config.php through this group. Nginx is not in it.
    add_user_to_group(user, &name);
    let tmp = code_tmp_dir(&site.slug);
    fs::create_dir_all(&tmp)?;
    chown_recursive(Path::new(&tmp), &name, &name)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Set owner and mode of everything in the webroot, according to the site's settings.
pub fn apply_permissions(site: &SiteRecord) -> Result<()> {
    let webroot = Path::new(&site.webroot);
    let user = site_user(site);
    if !is_readonly(site) {
        return enforce_webroot_permissions(webroot, user);
    }
    let code = code_user(&site.slug);
    ensure_code_user(site)?;
    ensure_nginx_site_access(user)?;
    chown_recursive(webroot, &code, user)?;
    set_webroot_modes(webroot)?;
    let config = wp_config(site);
    if config.exists() {
        chown_recursive(&config, &code, &code)?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o640))?;
    }
    for dir in ["wp-content/uploads", "wp-content/cache"] {
        fs::create_dir_all(webroot.join(dir))?;
    }
    let extra = site.security.writable.iter().map(String::as_str);
    for dir in DATA_DIRS.into_iter().chain(extra) {
        let path = webroot.join(dir);
        // Not a symlink: `chown` would follow it out of the site
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            chown_recursive(&path, user, user)?;
        }
    }
    Ok(())
}

/// Run `work` while the site user owns its code, for jobs that build or replace a whole site.
pub fn with_code_unlocked<T>(site: &SiteRecord, work: impl FnOnce() -> Result<T>) -> Result<T> {
    if !is_readonly(site) || !wp_config(site).exists() {
        return work();
    }
    enforce_webroot_permissions(Path::new(&site.webroot), site_user(site))?;
    let result = work();
    let locked = apply_permissions(site);
    let value = result?;
    locked?;
    Ok(value)
}

/// Rewrite `wp-config.php` and keep its owner and mode.
pub(crate) fn edit_wp_config(site: &SiteRecord, edit: impl FnOnce(&str) -> String) -> Result<bool> {
    let path = wp_config(site);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() {
        return Err(AwxError::Runtime(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let old = fs::read_to_string(&path)?;
    let new = edit(&old);
    if new == old {
        return Ok(false);
    }
    // Written without access for others until it has its owner back
    atomic_write_file(&path, new.as_bytes(), 0o600)?;
    std::os::unix::fs::chown(&path, Some(meta.uid()), Some(meta.gid()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(meta.mode() & 0o777))?;
    Ok(true)
}

/// Point every mention of a Redis socket at the one this site should use.
fn use_redis_socket(text: &str, socket: &str) -> String {
    let mut out = text.replace(redis::SHARED_SOCKET, socket);
    let mut from = 0;
    while let Some(pos) = out[from..].find("/run/awxops-redis/") {
        let start = from + pos;
        let Some(len) = out[start..].find("/redis.sock") else {
            break;
        };
        let end = start + len + "/redis.sock".len();
        out.replace_range(start..end, socket);
        from = start + socket.len();
    }
    out
}

/// A copied `wp-config.php` with the Redis instance of the site it is for.
pub fn with_redis_of(site: &SiteRecord, text: &str) -> String {
    use_redis_socket(text, &redis::socket(site))
}

pub const TMP_MARKER: &str = "AWXOPS_TMP";

/// Whether awxops made the constants in this `wp-config.php` for read-only code.
fn has_readonly_constants(text: &str) -> bool {
    text.contains(TMP_MARKER)
}

fn set_readonly_constants(site: &SiteRecord, on: bool) -> Result<()> {
    let wp = SiteWp::as_owner_of(site, &wp_config(site))?;
    let tmp = format!("/var/www/{}/tmp/wp", site.domain);
    let set = |name: &str, value: &str| {
        wp.run(&["config", "set", name, value, "--type=constant", "--raw"])
    };
    if on {
        // Updates unpack in a folder that PHP can't reach, or a hacked site could swap the files
        set("WP_TEMP_DIR", &format!("getenv('{TMP_MARKER}') ?: '{tmp}'"))?;
        set("DISALLOW_FILE_MODS", "true")?;
    } else {
        set("WP_TEMP_DIR", &format!("'{tmp}'"))?;
        let _ = wp.run(&["config", "delete", "DISALLOW_FILE_MODS", "--type=constant"]);
    }
    Ok(())
}

fn write_mu_plugin(site: &SiteRecord) -> Result<bool> {
    let path = Path::new(&site.webroot).join(MU_PLUGIN);
    if !site.security.needs_mu_plugin() {
        if path.exists() {
            fs::remove_file(&path)?;
            return Ok(true);
        }
        return Ok(false);
    }
    let text = WpSecurityMuPluginTemplate::from_site(site).render()?;
    if fs::read_to_string(&path).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    atomic_write_file(&path, text.as_bytes(), 0o640)?;
    Ok(true)
}

/// Writes `$2` to `$1`, replacing whatever is there.
const WRITE_FILE: &str = r#"set -e
dir=$(dirname "$1")
[ -d "$dir" ] || mkdir -m 2750 "$dir"
tmp="$dir/.awxops-tmp.$$"
trap 'rm -f "$tmp"' EXIT
umask 077
printf '%s' "$2" > "$tmp"
chmod 640 "$tmp"
mv -f "$tmp" "$1""#;

/// Update a file of awxops in the code of a live site.
///
/// It is written by the user who owns the code, never by root: without read-only code, the site's
/// PHP owns the folder and could put a symlink to another site there. With it, PHP must not become
/// the owner of the file.
pub(crate) fn write_code_file(site: &SiteRecord, file: &str, text: &str) -> Result<()> {
    let path = Path::new(&site.webroot).join(file);
    if fs::read_to_string(&path).is_ok_and(|old| old == text) {
        return Ok(());
    }
    let code = code_user(&site.slug);
    let writer = if is_readonly(site) {
        code.as_str()
    } else {
        site_user(site)
    };
    let path = path.display().to_string();
    baseline::accept_changes_of(site, || {
        run_as_user(writer, &[], "sh", &["-c", WRITE_FILE, "--", &path, text])
    })
    // The error would repeat the whole file
    .map_err(|_| AwxError::Runtime(format!("{writer} could not write {path}")))?;
    Ok(())
}

fn ensure_two_factor_plugin(site: &SiteRecord) -> Result<bool> {
    let dir = Path::new(&site.webroot).join("wp-content/plugins/two-factor");
    if dir.exists() {
        return Ok(false);
    }
    // The mu-plugin activates it
    SiteWp::as_owner_of(site, &wp_config(site))?.run(&["plugin", "install", "two-factor"])?;
    Ok(true)
}

fn owner(path: &Path) -> Option<String> {
    let uid = fs::symlink_metadata(path).ok()?.uid();
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.name)
}

/// Bring one WordPress site in line with its settings. Does nothing before WordPress has a config.
pub fn apply(site: &SiteRecord, cfg: &AwxConfig) -> Result<()> {
    if !is_wordpress(site) || !wp_config(site).exists() {
        return Ok(());
    }
    baseline::accept_changes_of(site, || apply_to_files(site, cfg))
}

fn apply_to_files(site: &SiteRecord, cfg: &AwxConfig) -> Result<()> {
    let config = wp_config(site);
    let user = site_user(site);
    let readonly = is_readonly(site);
    let socket = redis::socket(site);
    let isolated = socket != redis::SHARED_SOCKET;
    let php_unit = format!(
        "php{}-fpm.service",
        site.php_version
            .as_deref()
            .unwrap_or(&cfg.php.default_version)
    );

    if readonly {
        ensure_code_user(site)?;
        if owner(&config).as_deref() != Some(&code_user(&site.slug)) {
            // Workers read group membership when they start, and need it for wp-config.php
            reload(&php_unit)?;
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    let mut changed = false;
    let text = fs::read_to_string(&config)?;
    if has_readonly_constants(&text) != readonly {
        set_readonly_constants(site, readonly)?;
        changed = true;
    }
    if edit_wp_config(site, |t| use_redis_socket(t, &socket))? {
        changed = true;
    }
    if site.security.require_2fa {
        changed |= ensure_two_factor_plugin(site)?;
    }
    changed |= write_mu_plugin(site)?;

    let expected_owner = if readonly {
        code_user(&site.slug)
    } else {
        user.to_string()
    };
    if changed || owner(&config).as_deref() != Some(&expected_owner) {
        apply_permissions(site)?;
    }

    if user != "www-data" && in_group(user, "redis") == isolated {
        if isolated {
            remove_from_group(user, "redis");
        } else {
            add_user_to_group(user, "redis");
        }
        changed = true;
    }
    if !isolated {
        redis::remove_instance(user);
    }
    if changed {
        reload(&php_unit)?;
        redis::flush_site(site);
    }
    Ok(())
}

/// Apply the settings that depend on all sites together: Redis memory and outgoing connections.
pub fn apply_server_wide(
    db: &StateDb,
    cfg: &AwxConfig,
    redis_mb: u64,
    out: &mut OutputContext,
) -> Result<()> {
    let sites = db.list_sites()?;
    for site in sites.iter().filter(|s| is_readonly(s)) {
        ensure_code_user(site)?;
    }
    redis::sync_instances(&sites, redis_mb)?;
    if let Err(e) = crate::os::egress::refresh(&sites, &cfg.security.egress_allow) {
        out.warn(e.to_string());
    }
    Ok(())
}

/// Remove what `apply` made for a site that is being deleted.
pub fn remove(site: &SiteRecord) {
    baseline::remove(site);
    if let Some(ref user) = site.linux_user {
        redis::remove_instance(user);
    }
    let code = code_user(&site.slug);
    if user_exists(&code) {
        // `userdel` keeps a group that still has members
        crate::os::users::remove_from_group(site_user(site), &code);
        remove_site_user(&code);
    }
    let _ = fs::remove_dir_all(code_tmp_dir(&site.slug));
}

/// `--vhostonly` sites keep the web installer until WordPress is installed.
pub fn close_installer(site: &mut SiteRecord) {
    if site.security.allow_install
        && wp_config(site).exists()
        && SiteWp::prepare(site)
            .and_then(|wp| wp.run(&["core", "is-installed", "--skip-plugins", "--skip-themes"]))
            .is_ok()
    {
        site.security.allow_install = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_socket_is_replaced_wherever_it_is_named() {
        let own = redis::site_socket("awx_a_com");
        let shared = "define('WP_REDIS_PATH', '/run/redis/redis-server.sock');\n\
                      define('REDIS_HOST', '/run/redis/redis-server.sock');\n";
        let isolated = use_redis_socket(shared, &own);
        assert_eq!(isolated.matches(own.as_str()).count(), 2);
        assert_eq!(use_redis_socket(&isolated, &own), isolated);
        assert_eq!(use_redis_socket(&isolated, redis::SHARED_SOCKET), shared);
        // A config copied from another site
        let other = use_redis_socket(shared, &redis::site_socket("awx_b_com"));
        assert_eq!(use_redis_socket(&other, &own), isolated);
    }

    #[test]
    fn write_file_script_replaces_a_symlink_instead_of_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &Path, text: &str| {
            std::process::Command::new("sh")
                .args(["-c", WRITE_FILE, "--"])
                .args([path.as_os_str(), text.as_ref()])
                .status()
                .unwrap()
                .success()
        };
        let folder = dir.path().join("mu-plugins");
        let file = folder.join("a.php");
        let text = "<?php\n// 100% \\n '$x' \"`id`\"\n";
        assert!(write(&file, text));
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o640);

        let other = dir.path().join("other.php");
        fs::write(&other, "theirs").unwrap();
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&other, &file).unwrap();
        assert!(write(&file, "new"));
        assert_eq!(fs::read_to_string(&other).unwrap(), "theirs");
        assert!(fs::symlink_metadata(&file).unwrap().is_file());
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }

    #[test]
    fn code_user_names_fit_linux() {
        assert_eq!(code_user("a_com"), "awc_a_com");
        assert_eq!(code_user(&"x".repeat(60)).len(), 32);
    }
}
