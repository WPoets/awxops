use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use crate::error::{AwxError, Result};
use crate::os::systemd::{is_active, reload};

/// User that Nginx workers (and the shared PHP pool) run as.
const NGINX_USER: &str = "www-data";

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
        create_system_user(username)?;
    }
    add_user_to_group(username, "redis");
    Ok(())
}

/// Create a user that can't log in, with a private group of the same name.
pub fn create_system_user(username: &str) -> Result<()> {
    let mut cmd = Command::new("useradd");
    cmd.args([
        "--system",
        "--no-create-home",
        "--shell",
        "/usr/sbin/nologin",
    ]);
    // `--user-group` fails if a group of that name was left behind by an earlier site
    if group_id(username).is_some() {
        cmd.args(["--gid", username]);
    } else {
        cmd.arg("--user-group");
    }
    let out = cmd
        .arg(username)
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
    Ok(())
}

pub fn in_group(username: &str, group: &str) -> bool {
    nix::unistd::Group::from_name(group)
        .ok()
        .flatten()
        .is_some_and(|g| g.mem.iter().any(|m| m == username))
}

pub fn remove_from_group(username: &str, group: &str) {
    let _ = Command::new("gpasswd")
        .args(["-d", username, group])
        .output();
}

pub fn add_user_to_group(username: &str, group: &str) {
    if !in_group(username, group) {
        let _ = Command::new("usermod")
            .args(["-aG", group, username])
            .status();
    }
}

fn group_id(name: &str) -> Option<u32> {
    nix::unistd::Group::from_name(name)
        .ok()
        .flatten()
        .map(|g| g.gid.as_raw())
}

/// Delete a site's Linux user and its private group.
///
/// `userdel` keeps a group that still has members, so Nginx leaves the group first.
pub fn remove_site_user(username: &str) {
    if group_id(username).is_some() {
        let _ = Command::new("gpasswd")
            .args(["-d", NGINX_USER, username])
            .output();
    }
    if user_exists(username) {
        let _ = Command::new("userdel").arg(username).status();
    }
    if !user_exists(username) && group_id(username).is_some() {
        let _ = Command::new("groupdel").arg(username).status();
    }
}

/// Let Nginx read an isolated site's files by adding `www-data` to the site's private group.
///
/// Files are `user:user`, so whatever PHP, WP Admin or WP-CLI creates gets a group Nginx can
/// read without relying on setgid. (WordPress `chmod`s the directories it creates, and Linux
/// drops setgid when the caller isn't in the directory's group.) Other site users are not in
/// the group, so sites stay isolated from each other.
///
/// Returns only once a running Nginx worker has the group: group membership is read when a
/// worker starts, so changing file ownership earlier would cause 403s.
pub fn ensure_nginx_site_access(username: &str) -> Result<()> {
    if username == NGINX_USER {
        return Ok(());
    }
    let is_member = || in_group(NGINX_USER, username);
    if !is_member() {
        add_user_to_group(NGINX_USER, username);
        if !is_member() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("usermod -aG {username} {NGINX_USER}"),
                detail: format!("{NGINX_USER} could not be added to group {username}"),
            });
        }
    }
    let Some(gid) = group_id(username) else {
        return Err(AwxError::NotFound(format!("Group not found: {username}")));
    };
    if !is_active("nginx.service") || nginx_worker_has_group(gid) {
        return Ok(());
    }
    reload("nginx.service")?;
    for _ in 0..50 {
        if nginx_worker_has_group(gid) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(AwxError::Runtime(format!(
        "Nginx workers did not pick up group {username} after a reload; check `nginx -t`, then retry"
    )))
}

/// Whether any Nginx worker currently runs with supplementary group `gid`.
fn nginx_worker_has_group(gid: u32) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    entries.flatten().any(|e| {
        let proc_dir = e.path();
        fs::read_to_string(proc_dir.join("comm")).is_ok_and(|c| c.trim() == "nginx")
            && fs::read_to_string(proc_dir.join("status"))
                .is_ok_and(|s| proc_status_has_group(&s, gid))
    })
}

fn proc_status_has_group(status: &str, gid: u32) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Groups:"))
        .is_some_and(|groups| {
            groups
                .split_whitespace()
                .any(|g| g.parse::<u32>() == Ok(gid))
        })
}

/// Run a command as an unprivileged site user via `runuser` (never `--allow-root`).
pub fn run_as_user(
    username: &str,
    env_vars: &[(&str, &str)],
    program: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    let out = run_as_user_any_status(username, env_vars, program, args)?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("runuser -u {username} -- {program} {}", args.join(" ")),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out)
}

/// Like [`run_as_user`], for programs whose output matters when they fail too.
pub fn run_as_user_any_status(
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

    cmd.output().map_err(|e| AwxError::ExternalCommandFailed {
        cmd: format!("runuser -u {username} -- {program} {}", args.join(" ")),
        detail: e.to_string(),
    })
}

/// Let Nginx's workers read the HTTP Basic Auth files; without this every protected page is a 500.
pub fn give_nginx_htpasswd_access() -> Result<()> {
    let dir = Path::new("/etc/awxops/htpasswd");
    if !dir.exists() {
        return Ok(());
    }
    chown_recursive(dir, "root", "www-data")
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

/// Enforce `owner:owner` ownership, directory `2750` and file `0640` inside webroot.
/// Setgid keeps files that root creates there in the site's group.
pub fn enforce_webroot_permissions(webroot: &Path, owner: &str) -> Result<()> {
    ensure_nginx_site_access(owner)?;
    chown_recursive(webroot, owner, owner)?;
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

/// Ensure `/var/www/<domain>/tmp` (PHP sessions, WP-CLI cache, and the `tmp/wp` unpack
/// directory used as `WP_TEMP_DIR` / `TMPDIR`) exists and belongs to the site user.
pub fn ensure_site_tmp_permissions(site_base: &Path, owner: &str) -> Result<()> {
    let tmp_dir = site_base.join("tmp");
    let wp_tmp = tmp_dir.join("wp");
    let wp_cli_tmp = tmp_dir.join("wp-cli");
    fs::create_dir_all(&wp_tmp)?;
    fs::create_dir_all(&wp_cli_tmp)?;

    chown_recursive(&tmp_dir, owner, owner)?;
    for dir in [&tmp_dir, &wp_cli_tmp, &wp_tmp] {
        // Private to the site user: Nginx is in the site's group but has no business here
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Folders 2750 and files 0640.
pub fn set_webroot_modes(webroot: &Path) -> Result<()> {
    walk_set_modes(webroot)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proc_status_has_group() {
        let status = "Name:\tnginx\nGid:\t33\t33\t33\t33\nGroups:\t33 112 998 \nVmPeak:\t1 kB\n";
        assert!(proc_status_has_group(status, 998));
        assert!(!proc_status_has_group(status, 99));
        assert!(!proc_status_has_group("Groups:\t\n", 33));
        assert!(!proc_status_has_group("", 33));
    }
}
