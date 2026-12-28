use std::path::Path;
use std::process::Command;

use askama::Template;

use crate::error::{AwxError, Result};
use crate::os::systemd::{daemon_reload, enable_now, ensure_fstab_line};
use crate::templates::SystemdZramServiceTemplate;
use crate::util::tx::atomic_write_file;

pub fn probe_zram_available() -> bool {
    if Path::new("/sys/block/zram0").exists() {
        return true;
    }
    Command::new("modprobe")
        .args(["zram", "num_devices=1"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn resolve_zram_available(has_zram: bool, probe: impl FnOnce() -> bool) -> bool {
    has_zram || probe()
}

pub fn setup_zram_and_swap(zram_mb: u64, swapfile_mb: u64) -> Result<bool> {
    let zram_ok = if zram_mb > 0 {
        probe_zram_available()
    } else {
        false
    };

    if zram_ok {
        let zram_bytes = format!("{}M", zram_mb);
        let unit = SystemdZramServiceTemplate {
            zram_size: zram_bytes,
        }
        .render()?;
        atomic_write_file(
            Path::new("/etc/systemd/system/awxops-zram.service"),
            unit.as_bytes(),
            0o644,
        )?;
        daemon_reload()?;
        enable_now("awxops-zram.service")?;
    }

    let swap_path = Path::new("/swapfile");
    if !swap_path.exists() && swapfile_mb > 0 {
        let size_arg = format!("{swapfile_mb}M");
        let fallocate_ok = Command::new("fallocate")
            .args(["-l", &size_arg, "/swapfile"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !fallocate_ok {
            let count = swapfile_mb.to_string();
            let dd = Command::new("dd")
                .args([
                    "if=/dev/zero",
                    "of=/swapfile",
                    "bs=1M",
                    &format!("count={count}"),
                    "status=none",
                ])
                .status()
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: "dd /swapfile".to_string(),
                    detail: e.to_string(),
                })?;
            if !dd.success() {
                return Err(AwxError::ExternalCommandFailed {
                    cmd: "dd /swapfile".to_string(),
                    detail: "Failed to allocate /swapfile".to_string(),
                });
            }
        }
        let _ = Command::new("chmod").args(["0600", "/swapfile"]).status();
        let mk = Command::new("mkswap")
            .arg("/swapfile")
            .status()
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: "mkswap /swapfile".to_string(),
                detail: e.to_string(),
            })?;
        if !mk.success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: "mkswap /swapfile".to_string(),
                detail: "mkswap failed".to_string(),
            });
        }
        let _ = Command::new("swapon")
            .args(["-p", "10", "/swapfile"])
            .status();
        ensure_fstab_line("/swapfile none swap sw,pri=10 0 0")?;
    }

    Ok(zram_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_zram_uses_probe_when_device_absent() {
        assert!(resolve_zram_available(false, || true));
        assert!(!resolve_zram_available(false, || false));
        let mut called = false;
        assert!(resolve_zram_available(true, || {
            called = true;
            false
        }));
        assert!(!called);
    }
}
