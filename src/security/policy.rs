//! Per-site security settings: how they are stored, set from the CLI, and turned into Nginx config.

use serde::{Deserialize, Serialize};

use crate::cli::site::SecurityFlags;
use crate::config::SecurityConfig;
use crate::db::SiteRecord;
use crate::error::{AwxError, Result};

/// Rule names that `--waf-skip` accepts. They match `conf.d/02-awxops-security.conf`.
pub const WAF_RULES: [&str; 8] = [
    "sqli",
    "xss",
    "traversal",
    "nullbyte",
    "linebreak",
    "sysfile",
    "rce",
    "scanner",
];

/// A policy that breaks no normal WordPress page, so its reports are worth reading.
pub const DEFAULT_CSP: &str =
    "default-src 'self' https: data: blob: 'unsafe-inline' 'unsafe-eval'; \
object-src 'none'; base-uri 'self'; frame-ancestors 'self'";

pub const UPDATE_KINDS: [&str; 3] = ["core", "plugins", "themes"];

/// Stored as JSON in `sites.security`.
///
/// `Default` is what a site created before v0.2.0 gets: nothing that could break it. New sites
/// start from [`SiteSecurity::for_new_site`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteSecurity {
    /// Request filter: `block`, `log` or `off`
    pub waf: String,
    pub waf_skip: Vec<String>,
    pub waf_skip_paths: Vec<String>,
    /// PHP files that visitors start by URL although WordPress doesn't expect it: `block`, `log`
    /// or `off`
    pub php_allowlist: String,
    /// Such files that this site needs. A folder ends in `/`
    pub php_allow_paths: Vec<String>,
    pub rate_limits: bool,
    /// Empty: everyone may open the login page and WP Admin
    pub login_ips: Vec<String>,
    pub hide_users: bool,
    /// `on`, `off`, or the only roles that may use them, separated by commas
    pub app_passwords: String,
    pub require_2fa: bool,
    pub admin_alerts: bool,
    /// Only logged-in users may use the REST API's batch endpoint
    pub lock_batch_api: bool,
    /// PHP can't write to the site's code
    pub readonly_code: bool,
    /// Keep PHP away from cloud metadata, private networks and local services
    pub egress_filter: bool,
    /// Paths below `htdocs` that PHP can write to in addition to uploads and cache
    pub writable: Vec<String>,
    /// The site has its own Redis instance
    pub redis_isolated: bool,
    pub hsts_subdomains: bool,
    /// `report`, `enforce` or `off`
    pub csp: String,
    /// Empty: [`DEFAULT_CSP`]
    pub csp_policy: String,
    pub cloudflare_only: bool,
    /// Any of [`UPDATE_KINDS`]
    pub auto_update: Vec<String>,
    pub auto_update_exclude: Vec<String>,
    /// WordPress isn't installed yet (`--vhostonly`), so its web installer must stay reachable
    pub allow_install: bool,
}

impl Default for SiteSecurity {
    fn default() -> Self {
        Self {
            waf: "log".to_string(),
            waf_skip: Vec::new(),
            waf_skip_paths: Vec::new(),
            php_allowlist: "log".to_string(),
            php_allow_paths: Vec::new(),
            rate_limits: true,
            login_ips: Vec::new(),
            hide_users: false,
            app_passwords: "on".to_string(),
            require_2fa: false,
            admin_alerts: false,
            lock_batch_api: false,
            readonly_code: false,
            egress_filter: false,
            writable: Vec::new(),
            redis_isolated: false,
            // `--hsts` always covered subdomains before v0.2.0, and browsers remember it
            hsts_subdomains: true,
            csp: "report".to_string(),
            csp_policy: String::new(),
            cloudflare_only: false,
            auto_update: Vec::new(),
            auto_update_exclude: Vec::new(),
            allow_install: false,
        }
    }
}

impl SiteSecurity {
    pub fn for_new_site(cfg: &SecurityConfig, is_wp: bool, isolated: bool) -> Self {
        Self {
            waf: cfg.waf.clone(),
            php_allowlist: if is_wp {
                cfg.php_allowlist.clone()
            } else {
                "off".to_string()
            },
            hide_users: is_wp && cfg.hide_users,
            require_2fa: is_wp && cfg.require_2fa,
            admin_alerts: is_wp && cfg.admin_alerts,
            lock_batch_api: is_wp && cfg.lock_batch_api,
            // Both rely on the site having its own Linux user
            readonly_code: is_wp && isolated && cfg.readonly_code,
            redis_isolated: is_wp && isolated && cfg.redis_isolation,
            egress_filter: isolated && cfg.egress_filter,
            hsts_subdomains: false,
            csp: cfg.csp.clone(),
            auto_update: if is_wp {
                cfg.auto_update.clone()
            } else {
                Vec::new()
            },
            ..Self::default()
        }
    }

    /// These settings, with each one raised to at least what new WordPress sites start with.
    /// Nothing gets weaker, and exceptions stay. `trial`: filters only log.
    pub fn raised(&self, cfg: &SecurityConfig, isolated: bool, trial: bool) -> Self {
        let new = Self::for_new_site(cfg, true, isolated);
        let filter = |now: &str, wanted: &str| {
            let wanted = if trial && wanted == "block" {
                "log"
            } else {
                wanted
            };
            stronger(now, wanted, &["off", "log", "block"])
        };
        let mut out = self.clone();
        out.waf = filter(&self.waf, &new.waf);
        out.php_allowlist = filter(&self.php_allowlist, &new.php_allowlist);
        out.csp = stronger(&self.csp, &new.csp, &["off", "report", "enforce"]);
        out.rate_limits |= new.rate_limits;
        out.hide_users |= new.hide_users;
        out.require_2fa |= new.require_2fa;
        out.admin_alerts |= new.admin_alerts;
        out.lock_batch_api |= new.lock_batch_api;
        out.readonly_code |= new.readonly_code;
        out.egress_filter |= new.egress_filter;
        out.redis_isolated |= new.redis_isolated;
        for kind in new.auto_update {
            if !out.auto_update.contains(&kind) {
                out.auto_update.push(kind);
            }
        }
        out
    }

    /// The flags that differ between two sets of settings, as `(--flag=old, --flag=new)`.
    pub fn differences(&self, new: &Self) -> Vec<(String, String)> {
        let (old, new) = (self.summary(), new.summary());
        new.into_iter()
            .filter(|n| !old.contains(n))
            .map(|n| {
                let name = n.split('=').next().unwrap_or_default();
                let before = old
                    .iter()
                    .find(|o| o.split('=').next() == Some(name))
                    .cloned()
                    .unwrap_or(format!("{name}=off"));
                (format!("--{before}"), format!("--{n}"))
            })
            .collect()
    }

    /// Apply the flags of `site create` / `site update`.
    pub fn apply_flags(&mut self, f: &SecurityFlags, isolated: bool) -> Result<()> {
        if let Some(ref v) = f.waf {
            self.waf = one_of("--waf", v, &["block", "log", "off"])?;
        }
        if let Some(ref v) = f.waf_skip {
            self.waf_skip = list_or_none(v);
            for rule in &self.waf_skip {
                one_of("--waf-skip", rule, &WAF_RULES)?;
            }
        }
        if let Some(ref v) = f.waf_skip_path {
            self.waf_skip_paths = list_or_none(v);
            for p in &self.waf_skip_paths {
                if !p.starts_with('/') || p.len() < 2 || !p.chars().all(is_safe_path_char) {
                    return Err(AwxError::InvalidArgs(format!(
                        "Invalid --waf-skip-path '{p}'; expected the start of a URL path, e.g. /wp-json/my-plugin/"
                    )));
                }
            }
        }
        if let Some(ref v) = f.php_allowlist {
            self.php_allowlist = one_of("--php-allowlist", v, &["block", "log", "off"])?;
        }
        if let Some(ref v) = f.php_allow_path {
            self.php_allow_paths = list_or_none(v);
            for p in &self.php_allow_paths {
                let is_path = p.starts_with('/') && p.len() > 1 && !p.contains("//");
                let ends_well = p.ends_with('/') || p.ends_with(".php");
                if !is_path || !ends_well || !p.chars().all(is_safe_path_char) {
                    return Err(AwxError::InvalidArgs(format!(
                        "Invalid --php-allow-path '{p}'; expected a folder like /wp-content/plugins/my-plugin/ or a file like /tool.php"
                    )));
                }
            }
        }
        if let Some(ref v) = f.login_ip {
            self.login_ips = if v == "off" {
                Vec::new()
            } else {
                list_or_none(v)
            };
            for cidr in &self.login_ips {
                validate_cidr(cidr)?;
            }
        }
        if let Some(ref v) = f.app_passwords {
            let valid = !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ','));
            if !valid {
                return Err(AwxError::InvalidArgs(format!(
                    "Invalid --app-passwords '{v}'; expected on, off or a list of roles"
                )));
            }
            self.app_passwords = v.clone();
        }
        if let Some(ref v) = f.writable {
            self.writable = list_or_none(v)
                .iter()
                .map(|p| validate_writable(p))
                .collect::<Result<_>>()?;
        }
        if let Some(ref v) = f.csp {
            self.csp = one_of("--csp", v, &["report", "enforce", "off"])?;
        }
        if let Some(ref v) = f.csp_policy {
            self.csp_policy = if v == "default" {
                String::new()
            } else {
                validate_csp(v)?
            };
        }
        if let Some(ref v) = f.auto_update {
            self.auto_update = match v.as_str() {
                "off" => Vec::new(),
                "all" => UPDATE_KINDS.map(String::from).to_vec(),
                list => list_or_none(list),
            };
            for kind in &self.auto_update {
                one_of("--auto-update", kind, &UPDATE_KINDS)?;
            }
        }
        if let Some(ref v) = f.auto_update_exclude {
            self.auto_update_exclude = list_or_none(v);
        }
        for (name, value, target) in [
            ("--rate-limits", &f.rate_limits, &mut self.rate_limits),
            ("--hide-users", &f.hide_users, &mut self.hide_users),
            ("--require-2fa", &f.require_2fa, &mut self.require_2fa),
            ("--admin-alerts", &f.admin_alerts, &mut self.admin_alerts),
            (
                "--lock-batch-api",
                &f.lock_batch_api,
                &mut self.lock_batch_api,
            ),
            ("--readonly-code", &f.readonly_code, &mut self.readonly_code),
            ("--egress-filter", &f.egress_filter, &mut self.egress_filter),
            (
                "--redis-isolation",
                &f.redis_isolation,
                &mut self.redis_isolated,
            ),
            (
                "--cloudflare-only",
                &f.cloudflare_only,
                &mut self.cloudflare_only,
            ),
        ] {
            if let Some(v) = value {
                *target = parse_on_off(name, v)?;
            }
        }
        if !isolated && (self.readonly_code || self.redis_isolated || self.egress_filter) {
            return Err(AwxError::InvalidArgs(
                "--readonly-code, --redis-isolation and --egress-filter need a Linux user of the \
                 site's own; use --pool=isolated"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Whether any setting is enforced by the `awxops-security` mu-plugin.
    pub fn needs_mu_plugin(&self) -> bool {
        self.hide_users
            || self.require_2fa
            || self.admin_alerts
            || self.lock_batch_api
            || self.app_passwords != "on"
    }

    /// The settings as `flag=value`, for `site info`.
    pub fn summary(&self) -> Vec<String> {
        let mut out = vec![
            format!("waf={}", self.waf),
            format!("php-allowlist={}", self.php_allowlist),
            format!("csp={}", self.csp),
        ];
        for (name, on) in [
            ("rate-limits", self.rate_limits),
            ("hide-users", self.hide_users),
            ("require-2fa", self.require_2fa),
            ("admin-alerts", self.admin_alerts),
            ("lock-batch-api", self.lock_batch_api),
            ("readonly-code", self.readonly_code),
            ("redis-isolation", self.redis_isolated),
            ("egress-filter", self.egress_filter),
            ("cloudflare-only", self.cloudflare_only),
        ] {
            out.push(format!("{name}={}", if on { "on" } else { "off" }));
        }
        out.push(format!("app-passwords={}", self.app_passwords));
        for (name, list) in [
            ("login-ip", &self.login_ips),
            ("waf-skip", &self.waf_skip),
            ("waf-skip-path", &self.waf_skip_paths),
            ("php-allow-path", &self.php_allow_paths),
            ("writable", &self.writable),
            ("auto-update", &self.auto_update),
            ("auto-update-exclude", &self.auto_update_exclude),
        ] {
            if !list.is_empty() {
                out.push(format!("{name}={}", list.join(",")));
            }
        }
        out
    }

    fn csp_header(&self) -> &str {
        if self.csp_policy.is_empty() {
            DEFAULT_CSP
        } else {
            &self.csp_policy
        }
    }
}

pub fn parse_on_off(flag: &str, v: &str) -> Result<bool> {
    Ok(one_of(flag, v, &["on", "off"])? == "on")
}

fn one_of(flag: &str, v: &str, allowed: &[&str]) -> Result<String> {
    if allowed.contains(&v) {
        return Ok(v.to_string());
    }
    Err(AwxError::InvalidArgs(format!(
        "Invalid {flag} '{v}'; expected {}",
        allowed.join("|")
    )))
}

/// The later of two values in `order`.
fn stronger(a: &str, b: &str, order: &[&str]) -> String {
    let rank = |v: &str| order.iter().position(|o| *o == v);
    if rank(b) > rank(a) { b } else { a }.to_string()
}

/// Split `a,b`; the word `none` empties the list.
fn list_or_none(v: &str) -> Vec<String> {
    if v == "none" {
        return Vec::new();
    }
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn is_safe_path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "/_-.~".contains(c)
}

/// Accept an IPv4/IPv6 address with an optional prefix length.
pub fn validate_cidr(cidr: &str) -> Result<()> {
    let (addr, prefix) = match cidr.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (cidr, None),
    };
    let max = match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => Some(32),
        Ok(std::net::IpAddr::V6(_)) => Some(128),
        Err(_) => None,
    };
    let ok = max.is_some_and(|max| {
        prefix.is_none_or(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u8>().is_ok_and(|n| n <= max)
        })
    });
    if ok {
        return Ok(());
    }
    Err(AwxError::InvalidArgs(format!(
        "Invalid IP address or range '{cidr}'; expected e.g. 203.0.113.5 or 203.0.113.0/24"
    )))
}

/// A directory below `htdocs`. Core directories and `wp-content` itself must stay read-only.
fn validate_writable(path: &str) -> Result<String> {
    let p = path.trim_matches('/');
    let safe = !p.is_empty()
        && p.chars().all(is_safe_path_char)
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..");
    let is_code = matches!(
        p,
        "wp-content" | "wp-content/plugins" | "wp-content/themes" | "wp-content/mu-plugins"
    ) || p.starts_with("wp-admin")
        || p.starts_with("wp-includes")
        || p.starts_with("wp-content/mu-plugins/")
        || p.ends_with(".php");
    if safe && !is_code {
        return Ok(p.to_string());
    }
    Err(AwxError::InvalidArgs(format!(
        "Invalid --writable '{path}'; expected a directory below htdocs that holds no code, e.g. wp-content/languages"
    )))
}

fn validate_csp(v: &str) -> Result<String> {
    let v = v.trim();
    // `"`, `\` and `$` would change the meaning of the Nginx string it is written into
    if v.is_empty() || v.len() > 4000 || v.chars().any(|c| c.is_control() || "\"\\${}".contains(c))
    {
        return Err(AwxError::InvalidArgs(
            "Invalid --csp-policy; it can't be empty or contain line breaks, double quotes, \\, $, { or }"
                .to_string(),
        ));
    }
    Ok(v.to_string())
}

pub fn hsts_value(site: &SiteRecord) -> String {
    match (
        site.ssl_enabled && site.hsts_enabled,
        site.security.hsts_subdomains,
    ) {
        (false, _) => String::new(),
        (true, true) => "max-age=31536000; includeSubDomains".to_string(),
        (true, false) => "max-age=31536000".to_string(),
    }
}

/// `geo` and `map` blocks for one site. They go above its `server` blocks.
pub fn nginx_http_block(site: &SiteRecord) -> String {
    let sec = &site.security;
    let slug = &site.slug;
    let mut out = String::new();
    if !sec.login_ips.is_empty() {
        out.push_str(&format!(
            "geo $awx_login_ok_{slug} {{\n    default 0;\n    127.0.0.0/8 1;\n    ::1 1;\n"
        ));
        for ip in &sec.login_ips {
            out.push_str(&format!("    {ip} 1;\n"));
        }
        out.push_str("}\n");
    }
    if !sec.waf_skip_paths.is_empty() {
        out.push_str(&format!(
            "map $uri $awx_waf_path_{slug} {{\n    default 0;\n"
        ));
        for p in &sec.waf_skip_paths {
            out.push_str(&format!("    \"~^{}\" 1;\n", p.replace('.', "\\.")));
        }
        out.push_str("}\n");
    }
    out
}

/// The variables that the shared security files read. They go inside the `server` block that
/// serves the site, after its other `set` lines.
pub fn nginx_server_block(site: &SiteRecord) -> String {
    let sec = &site.security;
    let slug = &site.slug;
    let (enforce, report) = match sec.csp.as_str() {
        "enforce" => (sec.csp_header(), ""),
        "report" => ("", sec.csp_header()),
        _ => ("", ""),
    };
    let skip = if sec.waf_skip.is_empty() {
        String::new()
    } else {
        format!(",{},", sec.waf_skip.join(","))
    };
    let php_allow = if sec.php_allow_paths.is_empty() {
        String::new()
    } else {
        format!(",{},", sec.php_allow_paths.join(","))
    };
    let path_ok = if sec.waf_skip_paths.is_empty() {
        "0".to_string()
    } else {
        format!("$awx_waf_path_{slug}")
    };
    let login_ok = if sec.login_ips.is_empty() {
        "1".to_string()
    } else {
        format!("$awx_login_ok_{slug}")
    };
    let flag = |on: bool| if on { "1" } else { "0" };
    format!(
        "    # Security settings of this site. Change them with `awxops site update {domain}`.
    set $awx_site \"{domain}\";
    set $awx_csp \"{enforce}\";
    set $awx_csp_report \"{report}\";
    set $awx_waf_mode \"{waf}\";
    set $awx_waf_skip \"{skip}\";
    set $awx_waf_path_ok \"{path_ok}\";
    set $awx_php_mode \"{php_mode}\";
    set $awx_php_allow \"{php_allow}\";
    set $awx_login_ok \"{login_ok}\";
    set $awx_cf_only \"{cf}\";
    set $awx_limits \"{limits}\";
    set $awx_allow_install \"{install}\";
    include /etc/nginx/common/request-guard.conf;",
        domain = site.domain,
        waf = sec.waf,
        php_mode = sec.php_allowlist,
        cf = flag(sec.cloudflare_only),
        limits = flag(sec.rate_limits),
        install = flag(sec.allow_install),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_settings_of_an_older_site_change_nothing_risky() {
        let old: SiteSecurity = serde_json::from_str("{}").unwrap();
        assert_eq!(old, SiteSecurity::default());
        assert_eq!(
            (old.waf.as_str(), old.php_allowlist.as_str()),
            ("log", "log")
        );
        assert!(!old.readonly_code && !old.require_2fa && !old.redis_isolated);
        assert!(old.hsts_subdomains);
        assert!(!old.needs_mu_plugin());

        let new = SiteSecurity::for_new_site(&SecurityConfig::default(), true, true);
        assert_eq!(
            (new.waf.as_str(), new.php_allowlist.as_str()),
            ("block", "block")
        );
        assert!(new.readonly_code && !new.redis_isolated && !new.hsts_subdomains);
        let own_redis = SecurityConfig {
            redis_isolation: true,
            ..Default::default()
        };
        assert!(SiteSecurity::for_new_site(&own_redis, true, true).redis_isolated);
        let shared = SiteSecurity::for_new_site(&own_redis, true, false);
        assert!(!shared.readonly_code && !shared.redis_isolated);
    }

    #[test]
    fn hardening_only_raises_settings() {
        let cfg = SecurityConfig::default();
        let old = SiteSecurity {
            csp: "enforce".to_string(),
            waf_skip: vec!["sqli".to_string()],
            php_allow_paths: vec!["/a.php".to_string()],
            ..Default::default()
        };
        let new = old.raised(&cfg, true, false);
        assert_eq!(new.waf, "block");
        assert_eq!(new.csp, "enforce");
        assert!(new.readonly_code && new.egress_filter && new.require_2fa && new.hide_users);
        assert_eq!(
            (&new.waf_skip, &new.php_allow_paths),
            (&old.waf_skip, &old.php_allow_paths)
        );
        assert_eq!(
            new.raised(&cfg, true, false),
            new,
            "a second run changes nothing"
        );
        assert_eq!(
            new.raised(&cfg, true, true).waf,
            "block",
            "a trial never weakens"
        );

        let trial = old.raised(&cfg, true, true);
        assert_eq!(
            (trial.waf.as_str(), trial.php_allowlist.as_str()),
            ("log", "log")
        );
        assert!(trial.readonly_code);
        // Needs a Linux user of the site's own
        let shared = old.raised(&cfg, false, false);
        assert!(!shared.readonly_code && !shared.egress_filter && shared.require_2fa);

        let changes = old.differences(&new);
        assert!(changes.contains(&("--waf=log".to_string(), "--waf=block".to_string())));
        assert!(changes.contains(&(
            "--readonly-code=off".to_string(),
            "--readonly-code=on".to_string()
        )));
        assert!(!changes.iter().any(|(_, n)| n.starts_with("--csp")));
    }

    #[test]
    fn flags_are_validated() {
        let apply = |f: SecurityFlags| {
            let mut s = SiteSecurity::default();
            s.apply_flags(&f, true).map(|()| s)
        };
        let some = |v: &str| Some(v.to_string());
        for bad in [
            SecurityFlags {
                waf: some("on"),
                ..Default::default()
            },
            SecurityFlags {
                waf_skip: some("sqli,nope"),
                ..Default::default()
            },
            SecurityFlags {
                waf_skip_path: some("/a\" 1; }"),
                ..Default::default()
            },
            SecurityFlags {
                php_allowlist: some("on"),
                ..Default::default()
            },
            SecurityFlags {
                php_allow_path: some("/"),
                ..Default::default()
            },
            SecurityFlags {
                php_allow_path: some("/a|b/"),
                ..Default::default()
            },
            SecurityFlags {
                php_allow_path: some("/wp-content/plugins/x"),
                ..Default::default()
            },
            SecurityFlags {
                login_ip: some("10.0.0.0/33"),
                ..Default::default()
            },
            SecurityFlags {
                login_ip: some("1.2.3.4;"),
                ..Default::default()
            },
            SecurityFlags {
                csp_policy: some("default-src \"x\""),
                ..Default::default()
            },
            SecurityFlags {
                csp_policy: some("default-src $host"),
                ..Default::default()
            },
            SecurityFlags {
                writable: some("wp-content/plugins"),
                ..Default::default()
            },
            SecurityFlags {
                writable: some("../b.com"),
                ..Default::default()
            },
            SecurityFlags {
                app_passwords: some("a;b"),
                ..Default::default()
            },
            SecurityFlags {
                auto_update: some("everything"),
                ..Default::default()
            },
        ] {
            assert_eq!(apply(bad.clone()).unwrap_err().exit_code(), 2, "{bad:?}");
        }
        let s = apply(SecurityFlags {
            waf: some("block"),
            waf_skip: some("sqli,xss"),
            login_ip: some("203.0.113.5,2001:db8::/32"),
            writable: some("/wp-content/languages/"),
            php_allow_path: some("/bs.php,/wp-content/plugins/x/"),
            auto_update: some("all"),
            hide_users: some("on"),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.login_ips.len(), 2);
        assert_eq!(s.writable, ["wp-content/languages"]);
        let site = SiteRecord {
            security: s.clone(),
            ..Default::default()
        };
        assert!(nginx_server_block(&site)
            .contains("set $awx_php_allow \",/bs.php,/wp-content/plugins/x/,\";"));
        assert_eq!(s.auto_update, UPDATE_KINDS);
        assert!(s.hide_users && s.needs_mu_plugin());
    }
}
