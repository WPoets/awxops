use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{AwxError, Result};
use crate::util::tx::atomic_write_file;

const ZONEINFO: &str = "/usr/share/zoneinfo";

/// Reject names that are not an IANA zone under `/usr/share/zoneinfo`.
pub fn validate_timezone(tz: &str) -> Result<String> {
    let tz = tz.trim();
    if tz.is_empty()
        || tz.starts_with('/')
        || tz.contains('\0')
        || tz.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        || !tz
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-'))
    {
        return Err(AwxError::InvalidArgs(format!(
            "Invalid timezone '{tz}'; use an IANA name such as UTC or Asia/Kolkata"
        )));
    }
    let path = Path::new(ZONEINFO).join(tz);
    if !path.is_file() {
        return Err(AwxError::InvalidArgs(format!(
            "Unknown timezone '{tz}'; expected a zoneinfo name such as UTC or Asia/Kolkata"
        )));
    }
    Ok(tz.to_string())
}

pub fn timezone_dropin(tz: &str) -> String {
    format!("; Managed by awxops from [general].timezone\ndate.timezone = {tz}\n")
}

pub fn timezone_plan_command(tz: &str) -> String {
    format!("timedatectl set-timezone {tz}")
}

pub fn php_timezone_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let Ok(entries) = fs::read_dir("/etc/php") else {
        return paths;
    };
    for entry in entries.flatten() {
        let ver = entry.file_name();
        let ver = ver.to_string_lossy();
        if ver.is_empty() {
            continue;
        }
        for sapi in ["fpm", "cli"] {
            let dir = PathBuf::from(format!("/etc/php/{ver}/{sapi}/conf.d"));
            if dir.is_dir() {
                paths.push(dir.join("99-awxops-timezone.ini"));
            }
        }
    }
    paths.sort();
    paths
}

/// Set the OS timezone and PHP `date.timezone` for every installed PHP SAPI.
pub fn apply_timezone(tz: &str) -> Result<String> {
    let tz = validate_timezone(tz)?;
    set_system_timezone(&tz)?;
    for path in php_timezone_paths() {
        atomic_write_file(&path, timezone_dropin(&tz).as_bytes(), 0o644)?;
    }
    reload_php_fpm();
    Ok(tz)
}

fn set_system_timezone(tz: &str) -> Result<()> {
    if Command::new("timedatectl")
        .args(["set-timezone", tz])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return Ok(());
    }

    let zone = Path::new(ZONEINFO).join(tz);
    let _ = fs::remove_file("/etc/localtime");
    std::os::unix::fs::symlink(&zone, "/etc/localtime").map_err(|e| {
        AwxError::ExternalCommandFailed {
            cmd: format!("set timezone {tz}"),
            detail: e.to_string(),
        }
    })?;
    atomic_write_file(
        Path::new("/etc/timezone"),
        format!("{tz}\n").as_bytes(),
        0o644,
    )?;
    Ok(())
}

fn reload_php_fpm() {
    let Ok(entries) = fs::read_dir("/etc/php") else {
        return;
    };
    for entry in entries.flatten() {
        let ver = entry.file_name();
        let unit = format!("php{}-fpm.service", ver.to_string_lossy());
        let _ = Command::new("systemctl").args(["reload", &unit]).status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_utc_and_rejects_path_escape() {
        assert_eq!(validate_timezone("UTC").unwrap(), "UTC");
        assert_eq!(validate_timezone("Asia/Kolkata").unwrap(), "Asia/Kolkata");
        assert!(validate_timezone("../UTC").is_err());
        assert!(validate_timezone("/UTC").is_err());
        assert!(validate_timezone("Not/AZone").is_err());
        assert!(validate_timezone("").is_err());
        assert!(timezone_dropin("UTC").contains("date.timezone = UTC"));
    }
}
