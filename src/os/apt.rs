use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{AwxError, Result};
use crate::os::release::{Distro, OsRelease};
use crate::util::tx::atomic_write_file;

const KEYRINGS_DIR: &str = "/etc/apt/keyrings";
const SOURCES_DIR: &str = "/etc/apt/sources.list.d";

/// Wait for dpkg/apt locks up to `timeout_secs` before running apt-get.
pub fn wait_for_apt_lock(timeout_secs: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let locks = [
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/apt/lists/lock",
    ];
    loop {
        let busy = locks.iter().any(|p| {
            if !Path::new(p).exists() {
                return false;
            }
            Command::new("fuser")
                .arg(p)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        });
        if !busy {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(AwxError::AptLockTimeout(format!(
                "APT/dpkg lock remained held for {timeout_secs}s"
            )));
        }
        thread::sleep(Duration::from_secs(2));
    }
}

pub fn run_apt(args: &[&str]) -> Result<()> {
    wait_for_apt_lock(120)?;
    let out = Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(args)
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("apt-get {}", args.join(" ")),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("apt-get {}", args.join(" ")),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

pub fn apt_update() -> Result<()> {
    run_apt(&["update", "-q"])
}

pub fn apt_install(packages: &[&str]) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let mut args = vec![
        "install",
        "-y",
        "-q",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ];
    args.extend_from_slice(packages);
    run_apt(&args)
}

pub fn apt_install_only_upgrade(packages: &[&str]) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let mut args = vec![
        "install",
        "--only-upgrade",
        "-y",
        "-q",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ];
    args.extend_from_slice(packages);
    run_apt(&args)
}

pub fn apt_remove(packages: &[&str], purge: bool) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let op = if purge { "purge" } else { "remove" };
    let mut args = vec![op, "-y", "-q"];
    args.extend_from_slice(packages);
    run_apt(&args)
}

const AUTO_UPGRADES_CONF: &str = "/etc/apt/apt.conf.d/52awxops-auto-upgrades";

/// APT's own setting for daily security updates: `None` if nothing sets it.
fn periodic_setting() -> Option<String> {
    let out = Command::new("apt-config")
        .args(["shell", "v", "APT::Periodic::Unattended-Upgrade"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let value = text
        .trim()
        .strip_prefix("v=")?
        .trim_matches('\'')
        .to_string();
    (!value.is_empty()).then_some(value)
}

pub fn automatic_updates_enabled() -> bool {
    Path::new("/usr/bin/unattended-upgrade").exists()
        && periodic_setting().is_some_and(|v| v != "0")
}

/// Turn on daily security updates, unless an administrator turned them off explicitly.
/// Returns whether they are on.
pub fn ensure_automatic_updates() -> Result<bool> {
    if periodic_setting().is_none() {
        crate::util::tx::atomic_write_file(
            Path::new(AUTO_UPGRADES_CONF),
            b"// Written by awxops. To turn automatic updates off, set these to \"0\" in a file that sorts later.\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
            0o644,
        )?;
    }
    Ok(automatic_updates_enabled())
}

pub fn apt_upgrade(security_only: bool) -> Result<()> {
    apt_update()?;
    if security_only {
        // Prefer unattended-upgrade if installed, fallback to dist-upgrade
        if Path::new("/usr/bin/unattended-upgrade").exists() {
            let out = Command::new("unattended-upgrade")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .output()
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: "unattended-upgrade".to_string(),
                    detail: e.to_string(),
                })?;
            if !out.status.success() {
                return Err(AwxError::ExternalCommandFailed {
                    cmd: "unattended-upgrade".to_string(),
                    detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                });
            }
            return Ok(());
        }
    }
    run_apt(&[
        "dist-upgrade",
        "-y",
        "-q",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
    ])?;
    run_apt(&["autoremove", "-y", "-q"])?;
    run_apt(&["autoclean", "-q"])?;
    Ok(())
}

/// Write deb822 `.sources` files and fetch GPG keyrings into `/etc/apt/keyrings/` (never `apt-key`).
pub fn sync_upstream_repos(
    os: &OsRelease,
    nginx_repo: &str,
    nginx_branch: &str,
    mariadb_version: &str,
    dry_run: bool,
) -> Result<Vec<(String, String)>> {
    let mut generated = Vec::new();
    let distro = os.distro.as_str();
    let codename = &os.codename;
    let arch = &os.apt_arch;

    // 0. Ensure curl & gpg exist before fetching upstream keys
    if !dry_run && (!Path::new("/usr/bin/gpg").exists() || !Path::new("/usr/bin/curl").exists()) {
        apt_update()?;
        apt_install(&["curl", "gnupg", "ca-certificates"])?;
    }

    // 1. Nginx upstream (nginx.org) if selected
    if nginx_repo == "nginx_org" {
        let suite_prefix = if nginx_branch == "stable" {
            "https://nginx.org/packages"
        } else {
            "https://nginx.org/packages/mainline"
        };
        let keyring = format!("{KEYRINGS_DIR}/awxops-nginx.gpg");
        let sources_path = format!("{SOURCES_DIR}/awxops-nginx.sources");
        let content = format!(
            "Types: deb\nURIs: {suite_prefix}/{distro}\nSuites: {codename}\nComponents: nginx\nArchitectures: {arch}\nSigned-By: {keyring}\n"
        );
        if !dry_run {
            fetch_dearmor_key(
                "https://nginx.org/keys/nginx_signing.key",
                Path::new(&keyring),
            )?;
            atomic_write_file(Path::new(&sources_path), content.as_bytes(), 0o644)?;
        }
        generated.push((sources_path, content));
    } else if !dry_run {
        let _ = fs::remove_file(format!("{SOURCES_DIR}/awxops-nginx.sources"));
    }

    // 2. PHP (ondrej PPA on Ubuntu 22.04/24.04, sury on Debian and Ubuntu 26.04)
    {
        let keyring = format!("{KEYRINGS_DIR}/awxops-php.gpg");
        let sources_path = format!("{SOURCES_DIR}/awxops-php.sources");
        // The PPA's "resolute" suite exists but is empty; the same maintainer publishes 26.04 on sury.
        let use_ppa = os.distro == Distro::Ubuntu && os.codename != "resolute";
        let (uri, key_url) = if use_ppa {
            (
                "https://ppa.launchpadcontent.net/ondrej/php/ubuntu",
                "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xB8DC7E53946656EFBCE4C1DD71DAEAAB4AD4CAB6",
            )
        } else {
            (
                "https://packages.sury.org/php",
                "https://packages.sury.org/php/apt.gpg",
            )
        };
        let content = format!(
            "Types: deb\nURIs: {uri}\nSuites: {codename}\nComponents: main\nArchitectures: {arch}\nSigned-By: {keyring}\n"
        );
        if !dry_run {
            if use_ppa {
                fetch_dearmor_key(key_url, Path::new(&keyring))?;
            } else {
                download_raw_key(key_url, Path::new(&keyring))?;
            }
            atomic_write_file(Path::new(&sources_path), content.as_bytes(), 0o644)?;
        }
        generated.push((sources_path, content));
    }

    // 3. MariaDB LTS (deb.mariadb.org)
    {
        let mdb_ver = mariadb_version.trim();
        let mdb_ver = if mdb_ver.is_empty() { "12.3" } else { mdb_ver };
        if !mdb_ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.')
        {
            return Err(AwxError::InvalidArgs(format!(
                "Invalid MariaDB version '{mdb_ver}'; expected e.g. 12.3 or 11.8"
            )));
        }
        let keyring = format!("{KEYRINGS_DIR}/awxops-mariadb.gpg");
        let sources_path = format!("{SOURCES_DIR}/awxops-mariadb.sources");
        let content = format!(
            "Types: deb\nURIs: https://deb.mariadb.org/{mdb_ver}/{distro}\nSuites: {codename}\nComponents: main\nArchitectures: {arch}\nSigned-By: {keyring}\n"
        );
        if !dry_run {
            fetch_dearmor_key(
                "https://mariadb.org/mariadb_release_signing_key.pgp",
                Path::new(&keyring),
            )?;
            atomic_write_file(Path::new(&sources_path), content.as_bytes(), 0o644)?;
        }
        generated.push((sources_path, content));
    }

    // 4. Redis (packages.redis.io/deb)
    {
        let keyring = format!("{KEYRINGS_DIR}/awxops-redis.gpg");
        let sources_path = format!("{SOURCES_DIR}/awxops-redis.sources");
        let content = format!(
            "Types: deb\nURIs: https://packages.redis.io/deb\nSuites: {codename}\nComponents: main\nArchitectures: {arch}\nSigned-By: {keyring}\n"
        );
        if !dry_run {
            fetch_dearmor_key("https://packages.redis.io/keys/deb", Path::new(&keyring))?;
            atomic_write_file(Path::new(&sources_path), content.as_bytes(), 0o644)?;
        }
        generated.push((sources_path, content));
    }

    Ok(generated)
}

fn fetch_dearmor_key(url: &str, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("asc");
    let status = Command::new("curl")
        .args(["-fsSL", url, "-o"])
        .arg(&tmp)
        .status()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("curl {url}"),
            detail: e.to_string(),
        })?;
    if !status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("curl {url}"),
            detail: "Failed to download GPG key".to_string(),
        });
    }
    let gpg = Command::new("gpg")
        .args(["--dearmor", "--yes", "-o"])
        .arg(dest)
        .arg(&tmp)
        .status()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "gpg --dearmor".to_string(),
            detail: e.to_string(),
        })?;
    let _ = fs::remove_file(&tmp);
    if !gpg.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "gpg --dearmor".to_string(),
            detail: format!("Failed to dearmor key from {url}"),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

fn download_raw_key(url: &str, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let status = Command::new("curl")
        .args(["-fsSL", url, "-o"])
        .arg(dest)
        .status()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("curl {url}"),
            detail: e.to_string(),
        })?;
    if !status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("curl {url}"),
            detail: "Failed to download keyring".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_upstream_repos_uses_configured_mariadb_lts() {
        let os = OsRelease {
            distro: Distro::Ubuntu,
            version_id: "24.04".to_string(),
            codename: "noble".to_string(),
            apt_arch: "amd64".to_string(),
        };
        let sources = sync_upstream_repos(&os, "nginx_org", "mainline", "12.3", true).unwrap();
        let mdb = sources
            .iter()
            .find(|(p, _)| p.ends_with("awxops-mariadb.sources"))
            .unwrap();
        assert!(mdb.1.contains("https://deb.mariadb.org/12.3/ubuntu"));
        assert!(sync_upstream_repos(&os, "nginx_org", "mainline", "12.3/bad", true).is_err());
    }

    #[test]
    fn php_repo_has_packages_for_each_release() {
        for (distro, version_id, codename, uri) in [
            (
                Distro::Ubuntu,
                "22.04",
                "jammy",
                "https://ppa.launchpadcontent.net/ondrej/php/ubuntu",
            ),
            (
                Distro::Ubuntu,
                "24.04",
                "noble",
                "https://ppa.launchpadcontent.net/ondrej/php/ubuntu",
            ),
            (
                Distro::Ubuntu,
                "26.04",
                "resolute",
                "https://packages.sury.org/php",
            ),
            (
                Distro::Debian,
                "13",
                "trixie",
                "https://packages.sury.org/php",
            ),
        ] {
            let os = OsRelease {
                distro,
                version_id: version_id.to_string(),
                codename: codename.to_string(),
                apt_arch: "amd64".to_string(),
            };
            let sources = sync_upstream_repos(&os, "nginx_org", "mainline", "12.3", true).unwrap();
            let php = &sources
                .iter()
                .find(|(p, _)| p.ends_with("awxops-php.sources"))
                .unwrap()
                .1;
            assert!(
                php.contains(&format!("URIs: {uri}\nSuites: {codename}\n")),
                "{php}"
            );
        }
    }
}
