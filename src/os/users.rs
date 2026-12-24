use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use crate::error::{AwxError, Result};

pub fn require_root() -> Result<()> {
    #[cfg(unix)]
    unsafe {
        if libc::geteuid() != 0 {
            return Err(AwxError::PermissionDenied(
                "This command must be run as root (or via sudo)".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn user_exists(username: &str) -> bool {
    Command::new("id")
        .arg(username)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Ensure unprivileged isolated site user (`awx_<slug>`) exists with `/usr/sbin/nologin`
/// and is a member of the `redis` group so it can connect to `/run/redis/redis-server.sock`.
pub fn ensure_site_user(username: &str) -> Result<()> {
    if !user_exists(username) {
        let out = Command::new("useradd")
            .args([
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "--user-group",
                username,
            ])
            .output()
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("useradd {username}"),
                detail: e.to_string(),
            })?;
        if !out.status.success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("useradd {username}"),
                detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
    }
    add_user_to_group(username, "redis");
    Ok(())
}

pub fn add_user_to_group(username: &str, group: &str) {
    let _ = Command::new("usermod")
        .args(["-aG", group, username])
        .status();
}

pub fn remove_site_user(username: &str) {
    if user_exists(username) {
        let _ = Command::new("userdel").arg(username).status();
    }
}

/// Run a command as an unprivileged site user via `runuser` (never `--allow-root`).
pub fn run_as_user(
    username: &str,
    env_vars: &[(&str, &str)],
    program: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    let mut cmd = Command::new("runuser");
    cmd.args(["-u", username, "--", "env"]);
    for (k, v) in env_vars {
        cmd.arg(format!("{k}={v}"));
    }
    cmd.arg(program);
    cmd.args(args);

    let out = cmd.output().map_err(|e| AwxError::ExternalCommandFailed {
        cmd: format!("runuser -u {username} -- {program} {}", args.join(" ")),
        detail: e.to_string(),
    })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("runuser -u {username} -- {program} {}", args.join(" ")),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out)
}

/// Set `owner:group` recursively via `chown -R`.
pub fn chown_recursive(path: &Path, owner: &str, group: &str) -> Result<()> {
    let spec = format!("{owner}:{group}");
    let out = Command::new("chown")
        .args(["-R", &spec])
        .arg(path)
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("chown -R {spec} {}", path.display()),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("chown -R {spec} {}", path.display()),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Enforce SpinupWP-style directory `2750` (setgid) and file `0640` permissions inside webroot.
pub fn enforce_webroot_permissions(webroot: &Path, owner: &str) -> Result<()> {
    chown_recursive(webroot, owner, "www-data")?;
    walk_set_modes(webroot)?;
    let wp_config = webroot.join("wp-config.php");
    if wp_config.exists() {
        let _ = Command::new("chown")
            .args([&format!("{owner}:{owner}")])
            .arg(&wp_config)
            .status();
        fs::set_permissions(&wp_config, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Ensure `/var/www/<domain>/tmp` (PHP sessions) stays private (`0750 user:user`),
/// while `/var/www/<domain>/tmp/wp` (`WP_TEMP_DIR` / `TMPDIR`) uses setgid `2750`
/// with group `www-data` so plugin, theme, and upload unpacks inherit group `www-data`.
pub fn ensure_site_tmp_permissions(site_base: &Path, owner: &str) -> Result<()> {
    let tmp_dir = site_base.join("tmp");
    let wp_tmp = tmp_dir.join("wp");
    let wp_cli_tmp = tmp_dir.join("wp-cli");
    fs::create_dir_all(&wp_tmp)?;
    fs::create_dir_all(&wp_cli_tmp)?;

    if owner == "www-data" {
        chown_recursive(&tmp_dir, "www-data", "www-data")?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o750))?;
        fs::set_permissions(&wp_cli_tmp, fs::Permissions::from_mode(0o750))?;
        fs::set_permissions(&wp_tmp, fs::Permissions::from_mode(0o2750))?;
    } else {
        chown_recursive(&tmp_dir, owner, owner)?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o750))?;
        fs::set_permissions(&wp_cli_tmp, fs::Permissions::from_mode(0o750))?;
        chown_recursive(&wp_tmp, owner, "www-data")?;
        fs::set_permissions(&wp_tmp, fs::Permissions::from_mode(0o2750))?;
    }
    Ok(())
}

fn walk_set_modes(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o2750))?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                walk_set_modes(&path)?;
            } else if entry.file_type()?.is_file() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
            }
        }
    }
    Ok(())
}
