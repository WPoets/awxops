use std::process::Command;

use crate::error::{AwxError, Result};

pub fn run_ufw(args: &[&str]) -> Result<()> {
    let out =
        Command::new("ufw")
            .args(args)
            .output()
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("ufw {}", args.join(" ")),
                detail: e.to_string(),
            })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("ufw {}", args.join(" ")),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

pub fn configure_default_ufw(ssh_port: u16) -> Result<()> {
    run_ufw(&["default", "deny", "incoming"])?;
    run_ufw(&["default", "allow", "outgoing"])?;
    let ssh_rule = format!("{ssh_port}/tcp");
    run_ufw(&["allow", &ssh_rule])?;
    run_ufw(&["allow", "80/tcp"])?;
    run_ufw(&["allow", "443/tcp"])?;
    run_ufw(&["allow", "443/udp"])?;
    run_ufw(&["--force", "enable"])?;
    Ok(())
}

pub fn allow_backend_port_for_cidrs(port: u16, cidrs: &[String]) -> Result<()> {
    for cidr in cidrs {
        run_ufw(&[
            "allow",
            "from",
            cidr,
            "to",
            "any",
            "port",
            &port.to_string(),
            "proto",
            "tcp",
        ])?;
    }
    Ok(())
}
