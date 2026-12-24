use std::fs;
use std::process::Command;

use crate::error::{AwxError, Result};

pub fn daemon_reload() -> Result<()> {
    run_systemctl(&["daemon-reload"])
}

pub fn enable_now(unit: &str) -> Result<()> {
    run_systemctl(&["enable", "--now", unit])
}

pub fn disable_now(unit: &str) -> Result<()> {
    run_systemctl(&["disable", "--now", unit])
}

#[allow(dead_code)]
pub fn reload(unit: &str) -> Result<()> {
    run_systemctl(&["reload", unit])
}

#[allow(dead_code)]
pub fn restart(unit: &str) -> Result<()> {
    run_systemctl(&["restart", unit])
}

pub fn is_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn is_enabled(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-enabled", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn unit_memory_bytes(unit: &str) -> Option<u64> {
    let out = Command::new("systemctl")
        .args(["show", unit, "-p", "MemoryCurrent", "--value"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    raw.parse::<u64>().ok()
}

pub fn run_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("systemctl {}", args.join(" ")),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("systemctl {}", args.join(" ")),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Apply sysctl and tmpfiles configuration on live Linux systems.
pub fn apply_kernel_configs() -> Result<()> {
    let _ = Command::new("sysctl").args(["--system"]).status();
    let _ = Command::new("systemd-tmpfiles").args(["--create"]).status();
    // Restart journald so SystemMaxUse applies cleanly
    let _ = Command::new("systemctl")
        .args(["restart", "systemd-journald"])
        .status();
    Ok(())
}

/// Read `/etc/fstab` and append line if missing.
pub fn ensure_fstab_line(line: &str) -> Result<()> {
    let path = "/etc/fstab";
    let existing = fs::read_to_string(path).unwrap_or_default();
    if existing.lines().any(|l| l.trim() == line.trim()) {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.ends_with('\n') && !updated.is_empty() {
        updated.push('\n');
    }
    updated.push_str(line);
    updated.push('\n');
    crate::util::tx::atomic_write_file(std::path::Path::new(path), updated.as_bytes(), 0o644)
}
