//! Firewall rules for connections that website users open.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use askama::Template;

use crate::db::SiteRecord;
use crate::error::{AwxError, Result};
use crate::os::systemd::{daemon_reload, run_systemctl};
use crate::security::policy::validate_cidr;
use crate::site::harden::code_user;
use crate::templates::SystemdEgressServiceTemplate;
use crate::util::tx::atomic_write_file;

const RULES: &str = "/etc/awxops/egress.nft";
const UNIT: &str = "/etc/systemd/system/awxops-egress.service";

/// `address`, `address:port` or `[v6 address]:port`, with an optional prefix length.
pub fn parse_allow(entry: &str) -> Result<(String, Option<u16>)> {
    let bad = || {
        AwxError::InvalidArgs(format!(
            "Invalid egress_allow entry '{entry}'; expected e.g. 10.0.0.5:9200, 10.0.0.0/24 or [fd00::5]:9200"
        ))
    };
    let (addr, port) = if let Some(rest) = entry.strip_prefix('[') {
        let (addr, port) = rest.split_once("]:").ok_or_else(bad)?;
        (addr, Some(port))
    } else if entry.matches(':').count() == 1 {
        let (addr, port) = entry.split_once(':').ok_or_else(bad)?;
        (addr, Some(port))
    } else {
        (entry, None)
    };
    validate_cidr(addr).map_err(|_| bad())?;
    let port = port
        .map(|p| p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad))
        .transpose()?;
    Ok((addr.to_string(), port))
}

fn allow_rule(addr: &str, port: Option<u16>) -> String {
    let is_v6 = addr
        .split('/')
        .next()
        .and_then(|a| a.parse::<IpAddr>().ok())
        .is_some_and(|a| a.is_ipv6());
    let family = if is_v6 { "ip6" } else { "ip" };
    let port = port.map_or(String::new(), |p| format!(" th dport {p}"));
    let proto = if port.is_empty() {
        ""
    } else {
        " meta l4proto { tcp, udp }"
    };
    format!("        {family} daddr {addr}{proto}{port} accept\n")
}

/// `uids`: Linux users of the sites that use the filter.
fn render(uids: &[u32], shared_uid: Option<u32>, allow: &[(String, Option<u16>)]) -> String {
    let list = uids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let sites = if uids.is_empty() {
        String::new()
    } else {
        format!("        meta skuid {{ {list} }} goto site\n")
    };
    let shared = shared_uid.map_or(String::new(), |uid| {
        format!("        meta skuid {uid} goto metadata\n")
    });
    let allowed: String = allow.iter().map(|(a, p)| allow_rule(a, *p)).collect();
    format!(
        "# Managed by awxops. Exceptions: egress_allow under [security] in /etc/awxops/config.toml.
table inet awxops_egress {{}}
delete table inet awxops_egress
table inet awxops_egress {{
    chain output {{
        type filter hook output priority filter; policy accept;
{sites}{shared}    }}

    # Cloud servers hand out credentials on these addresses
    chain metadata {{
        ct state established,related accept
        meta l4proto {{ tcp, udp }} th dport 53 accept
        ip daddr {{ 169.254.0.0/16, 168.63.129.16, 100.100.100.200 }} reject with icmpx admin-prohibited
        ip6 daddr {{ fd00:ec2::254, fe80::/10 }} reject with icmpx admin-prohibited
    }}

    chain site {{
        ct state established,related accept
        meta l4proto {{ tcp, udp }} th dport 53 accept
{allowed}        # This server: its websites (WordPress calls itself), MariaDB and mail
        oifname \"lo\" tcp dport {{ 25, 80, 443, 587, 3306 }} accept
        oifname \"lo\" reject with icmpx admin-prohibited
        ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }} reject with icmpx admin-prohibited
        ip6 daddr {{ ::1, fc00::/7, fe80::/10 }} reject with icmpx admin-prohibited
    }}
}}
"
    )
}

fn uid(name: &str) -> Option<u32> {
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw())
}

/// Write and load the rules for the current list of sites.
pub fn refresh(sites: &[SiteRecord], allow: &[String]) -> Result<()> {
    if !Path::new("/usr/sbin/nft").exists() {
        return Err(AwxError::PreflightFailed(
            "outgoing connections of sites are not filtered: run `apt install nftables`, then `awxops sync`"
                .to_string(),
        ));
    }
    let mut uids: Vec<u32> = sites
        .iter()
        .filter(|s| s.security.egress_filter)
        .filter_map(|s| s.linux_user.as_deref().map(|u| (s, u)))
        .filter(|(_, u)| *u != "www-data")
        .flat_map(|(s, u)| [uid(u), uid(&code_user(&s.slug))])
        .flatten()
        .collect();
    uids.sort_unstable();
    uids.dedup();
    let allow = allow
        .iter()
        .map(|e| parse_allow(e))
        .collect::<Result<Vec<_>>>()?;
    let text = render(&uids, uid("www-data"), &allow);

    let staged = format!("{RULES}.new");
    atomic_write_file(Path::new(&staged), text.as_bytes(), 0o600)?;
    let check = Command::new("/usr/sbin/nft")
        .args(["-c", "-f", &staged])
        .output()?;
    let _ = fs::remove_file(&staged);
    if !check.status.success() {
        return Err(AwxError::ConfigValidationFailed {
            message: "nft rejected the outgoing connection rules".to_string(),
            detail: String::from_utf8_lossy(&check.stderr).trim().to_string(),
        });
    }
    atomic_write_file(Path::new(RULES), text.as_bytes(), 0o600)?;
    let unit = SystemdEgressServiceTemplate.render()?;
    if fs::read_to_string(UNIT).map_or(true, |old| old != unit) {
        atomic_write_file(Path::new(UNIT), unit.as_bytes(), 0o644)?;
        daemon_reload()?;
        run_systemctl(&["enable", "awxops-egress.service"])?;
    }
    run_systemctl(&["reload-or-restart", "awxops-egress.service"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_cover_the_right_users_and_exceptions() {
        assert_eq!(
            parse_allow("10.0.0.5:9200").unwrap(),
            ("10.0.0.5".into(), Some(9200))
        );
        assert_eq!(parse_allow("fd00::/8").unwrap(), ("fd00::/8".into(), None));
        assert_eq!(
            parse_allow("[fd00::5]:80").unwrap(),
            ("fd00::5".into(), Some(80))
        );
        for bad in [
            "",
            "db.internal:3306",
            "10.0.0.5:0",
            "10.0.0.5:99999",
            "1.2.3.4 accept",
        ] {
            assert!(parse_allow(bad).is_err(), "{bad}");
        }

        let text = render(&[998, 997], Some(33), &[("10.0.0.5".into(), Some(9200))]);
        assert!(text.contains("meta skuid { 998, 997 } goto site"));
        assert!(text.contains("meta skuid 33 goto metadata"));
        let allow = text.find("ip daddr 10.0.0.5 meta l4proto { tcp, udp } th dport 9200 accept");
        assert!(allow.unwrap() < text.find("oifname \"lo\" reject").unwrap());
        assert!(!render(&[], None, &[]).contains("goto"));
    }
}
