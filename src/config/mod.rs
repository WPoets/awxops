pub mod profile;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::util::tx::atomic_write_file;

pub const CONFIG_PATH: &str = "/etc/awxops/config.toml";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AwxConfig {
    pub general: GeneralConfig,
    pub nginx: NginxConfig,
    pub php: PhpConfig,
    pub mariadb: MariaDbConfig,
    pub redis: RedisConfig,
    pub ssl: SslConfig,
    pub security: SecurityConfig,
    pub backup: BackupConfig,
    pub monitor: MonitorConfig,
    pub alerts: AlertsConfig,
    pub wordpress: WordPressConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WordPressConfig {
    pub default_user: String,
    pub default_email: String,
    pub default_collection: String,
    pub permalink_structure: String,
    pub wp_config: BTreeMap<String, toml::Value>,
    pub collections: BTreeMap<String, WpCollection>,
}

impl Default for WordPressConfig {
    fn default() -> Self {
        Self {
            default_user: String::new(),
            default_email: String::new(),
            default_collection: String::new(),
            permalink_structure: "/%postname%/".to_string(),
            wp_config: BTreeMap::new(),
            collections: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WpCollection {
    pub description: String,
    pub remove_default_plugins: bool,
    pub wp_config: BTreeMap<String, toml::Value>,
    pub plugins: Vec<String>,
    pub inactive_plugins: Vec<String>,
    pub themes: Vec<String>,
    pub activate_theme: Option<String>,
    /// WXR XML files (HTTPS URL or absolute local path) imported in order
    pub imports: Vec<String>,
    /// Extra capabilities granted to the site's admin user
    pub admin_caps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub profile: String,
    pub timezone: String,
    pub tools_port: u16,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            profile: "auto".to_string(),
            timezone: "Asia/Kolkata".to_string(),
            tools_port: 22222,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NginxConfig {
    pub repo: String,
    pub branch: String,
    pub cache_storage: String,
    pub fastcgi_inactive: String,
    pub fastcgi_valid_200: String,
    pub fastcgi_valid_other: String,
}

impl Default for NginxConfig {
    fn default() -> Self {
        Self {
            repo: "nginx_org".to_string(),
            branch: "mainline".to_string(),
            cache_storage: "disk".to_string(),
            fastcgi_inactive: "24h".to_string(),
            fastcgi_valid_200: "24h".to_string(),
            fastcgi_valid_other: "1m".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PhpConfig {
    pub default_version: String,
    pub pool_mode: String,
    pub jit_enabled: bool,
}

impl Default for PhpConfig {
    fn default() -> Self {
        Self {
            default_version: "8.4".to_string(),
            pool_mode: "isolated".to_string(),
            jit_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MariaDbConfig {
    pub version: String,
    pub strict_acid: bool,
    pub db_heavy: bool,
}

impl Default for MariaDbConfig {
    fn default() -> Self {
        Self {
            version: "12.3".to_string(),
            strict_acid: false,
            db_heavy: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RedisConfig {
    pub persist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SslConfig {
    pub email: String,
    pub ca: String,
    pub renew_before_days: u32,
    pub cloudflare: CloudflareSslConfig,
}

impl Default for SslConfig {
    fn default() -> Self {
        Self {
            email: String::new(),
            ca: "letsencrypt".to_string(),
            renew_before_days: 30,
            cloudflare: CloudflareSslConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudflareSslConfig {
    pub api_token_env: String,
}

impl Default for CloudflareSslConfig {
    fn default() -> Self {
        Self {
            api_token_env: "AWXOPS_CF_TOKEN".to_string(),
        }
    }
}

/// The first group of keys only sets what new sites start with.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub waf: String,
    pub php_allowlist: String,
    pub hide_users: bool,
    pub require_2fa: bool,
    pub admin_alerts: bool,
    pub lock_batch_api: bool,
    pub readonly_code: bool,
    pub redis_isolation: bool,
    pub hsts: bool,
    pub csp: String,
    pub egress_filter: bool,
    pub auto_update: Vec<String>,

    /// Where filtered sites may connect to anyway: `address:port` or `address`
    pub egress_allow: Vec<String>,
    /// Nightly audit of the server and of every WordPress site
    pub scheduled_audit: bool,
    /// Look up installed plugins and themes on wpvulnerability.net every night
    pub vulnerability_check: bool,
    /// Daily summary of blocked requests and logins through the alert channels
    pub daily_digest: bool,
    /// How long the access and error logs of the sites are kept
    pub log_days: u32,
    pub log_forward: LogForwardConfig,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            waf: "block".to_string(),
            php_allowlist: "block".to_string(),
            hide_users: true,
            require_2fa: true,
            admin_alerts: true,
            lock_batch_api: true,
            readonly_code: true,
            redis_isolation: false,
            hsts: true,
            csp: "report".to_string(),
            egress_filter: true,
            auto_update: Vec::new(),
            egress_allow: Vec::new(),
            scheduled_audit: true,
            vulnerability_check: true,
            daily_digest: true,
            log_days: 90,
            log_forward: LogForwardConfig::default(),
        }
    }
}

/// Set with `awxops secure --log-forward`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LogForwardConfig {
    /// `host:port` of a syslog server that accepts TLS; empty turns forwarding off
    pub target: String,
    pub ca_file: String,
    pub cert_file: String,
    pub key_file: String,
    /// Sites whose access logs are sent too: `all`, or domains
    pub access_logs: Vec<String>,
    /// With query strings, which can contain passwords and tokens
    pub access_queries: bool,
}

/// Every site, those created later included.
pub const ALL_SITES: &str = "all";

impl LogForwardConfig {
    pub fn sends_access_logs(&self) -> bool {
        !self.target.is_empty() && !self.access_logs.is_empty()
    }
}

/// Off-site backups. `awxops backup init` sets `enabled` and `bucket`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    pub enabled: bool,
    pub bucket: String,
    pub frequency: String,
    pub retention_days: i64,
    pub keep_all_backups: bool,
    /// Extra database backups; 0 = every 6 hours for WooCommerce sites only
    pub db_interval_hours: u32,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// KiB/s; 0 = unlimited
    pub limit_upload_kib: u64,
    /// Age that raises an alert; 0 = derived from each site's frequency
    pub max_age_hours: u32,
    pub heartbeat_url_env: String,
    /// Weekly reminder of what is missing before the backups can save this server
    pub remind: bool,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bucket: String::new(),
            frequency: "1d".to_string(),
            retention_days: 180,
            keep_all_backups: false,
            db_interval_hours: 0,
            include: Vec::new(),
            exclude: Vec::new(),
            limit_upload_kib: 0,
            max_age_hours: 0,
            heartbeat_url_env: "AWXOPS_BACKUP_HEARTBEAT_URL".to_string(),
            remind: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub ram_warn_percent: f64,
    pub ram_critical_percent: f64,
    pub swap_warn_percent: f64,
    /// 5-minute load average per CPU core
    pub load_warn_per_core: f64,
    pub disk_warn_percent: f64,
    pub ssl_warn_days: i64,
    pub auto_relief_php_reload: bool,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 15,
            ram_warn_percent: 82.0,
            ram_critical_percent: 92.0,
            swap_warn_percent: 60.0,
            load_warn_per_core: 4.0,
            disk_warn_percent: 85.0,
            ssl_warn_days: 14,
            auto_relief_php_reload: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertsConfig {
    pub cooldown_secs: u64,
    pub telegram: TelegramAlertConfig,
    pub webhook: WebhookAlertConfig,
    pub slack: SlackAlertConfig,
    pub teams: TeamsAlertConfig,
    pub smtp: SmtpAlertConfig,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            cooldown_secs: 1800,
            telegram: TelegramAlertConfig::default(),
            webhook: WebhookAlertConfig::default(),
            slack: SlackAlertConfig::default(),
            teams: TeamsAlertConfig::default(),
            smtp: SmtpAlertConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramAlertConfig {
    pub enabled: bool,
    pub bot_token_env: String,
    pub chat_id: String,
}

impl Default for TelegramAlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token_env: "AWXOPS_TG_TOKEN".to_string(),
            chat_id: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookAlertConfig {
    pub enabled: bool,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SlackAlertConfig {
    pub enabled: bool,
    pub webhook_url_env: String,
}

impl Default for SlackAlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url_env: "AWXOPS_SLACK_WEBHOOK".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TeamsAlertConfig {
    pub enabled: bool,
    pub webhook_url_env: String,
    /// Sign-in emails or Microsoft Entra object IDs
    pub critical_mentions: Vec<String>,
}

impl Default for TeamsAlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url_env: "AWXOPS_TEAMS_WEBHOOK".to_string(),
            critical_mentions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpAlertConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_env: String,
    pub from: String,
    pub to: String,
}

impl Default for SmtpAlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 587,
            username: String::new(),
            password_env: "AWXOPS_SMTP_PASSWORD".to_string(),
            from: String::new(),
            to: String::new(),
        }
    }
}

impl AwxConfig {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn load_default_path() -> Result<Self> {
        Self::load_or_default(Path::new(CONFIG_PATH))
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| crate::error::AwxError::Runtime(format!("Serialize config.toml: {e}")))?;
        atomic_write_file(path, content.as_bytes(), 0o644)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_roundtrip() {
        let cfg = AwxConfig::default();
        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        let parsed: AwxConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.general.tools_port, 22222);
        assert_eq!(parsed.php.default_version, "8.4");
        assert_eq!(parsed.monitor.ram_warn_percent, 82.0);
        assert_eq!(parsed.monitor.ram_critical_percent, 92.0);
    }

    #[test]
    fn test_wordpress_collection_config_parse() {
        let raw = r#"
[wordpress]
default_user = "wpoetsops"
default_email = "ops@example.com"
default_collection = "agency"

[wordpress.wp_config]
WP_MEMORY_LIMIT = "256M"
WP_DEBUG = false

[wordpress.collections.agency]
description = "Standard agency plugins and theme"
remove_default_plugins = true
plugins = ["redis-cache", "seo-by-rank-math"]
inactive_plugins = ["query-monitor"]
themes = ["kadence"]
activate_theme = "kadence"
imports = ["https://example.com/a.xml", "/srv/b.xml"]
admin_caps = ["develop_for_awesomeui"]

[wordpress.collections.agency.wp_config]
SITE_URL = "{site_url}"
REDIS_PORT = 0
"#;
        let parsed: AwxConfig = toml::from_str(raw).unwrap();
        assert_eq!(parsed.wordpress.default_user, "wpoetsops");
        assert_eq!(parsed.wordpress.default_email, "ops@example.com");
        assert_eq!(parsed.wordpress.default_collection, "agency");
        assert_eq!(
            parsed
                .wordpress
                .wp_config
                .get("WP_MEMORY_LIMIT")
                .and_then(|v| v.as_str()),
            Some("256M")
        );
        assert_eq!(
            parsed
                .wordpress
                .wp_config
                .get("WP_DEBUG")
                .and_then(|v| v.as_bool()),
            Some(false)
        );
        let col = parsed.wordpress.collections.get("agency").unwrap();
        assert!(col.remove_default_plugins);
        assert_eq!(col.plugins, vec!["redis-cache", "seo-by-rank-math"]);
        assert_eq!(col.inactive_plugins, vec!["query-monitor"]);
        assert_eq!(col.themes, vec!["kadence"]);
        assert_eq!(col.activate_theme.as_deref(), Some("kadence"));
        assert_eq!(col.imports, vec!["https://example.com/a.xml", "/srv/b.xml"]);
        assert_eq!(col.admin_caps, vec!["develop_for_awesomeui"]);
        assert_eq!(
            col.wp_config.get("SITE_URL").and_then(|v| v.as_str()),
            Some("{site_url}")
        );
        assert_eq!(
            col.wp_config.get("REDIS_PORT").and_then(|v| v.as_integer()),
            Some(0)
        );
    }

    #[test]
    fn test_example_config_matches_defaults() {
        let raw = include_str!("../../config.example.toml");
        let parsed: AwxConfig = toml::from_str(raw).unwrap();
        let def = AwxConfig::default();
        assert_eq!(
            toml::Value::try_from(&parsed).unwrap(),
            toml::Value::try_from(&def).unwrap()
        );
        assert_eq!(parsed.general.profile, def.general.profile);
        assert_eq!(parsed.general.timezone, def.general.timezone);
        assert_eq!(parsed.general.timezone, "Asia/Kolkata");
        assert_eq!(parsed.general.tools_port, def.general.tools_port);
        assert_eq!(parsed.nginx.repo, def.nginx.repo);
        assert_eq!(parsed.nginx.cache_storage, def.nginx.cache_storage);
        assert_eq!(parsed.php.default_version, def.php.default_version);
        assert_eq!(parsed.mariadb.version, "12.3");
        assert_eq!(parsed.mariadb.version, def.mariadb.version);
        assert_eq!(parsed.mariadb.strict_acid, def.mariadb.strict_acid);
        assert_eq!(parsed.redis.persist, def.redis.persist);
        assert_eq!(parsed.ssl.ca, def.ssl.ca);
        assert_eq!(parsed.monitor.interval_secs, def.monitor.interval_secs);
        assert_eq!(parsed.alerts.cooldown_secs, def.alerts.cooldown_secs);
        assert_eq!(parsed.wordpress.permalink_structure, "/%postname%/");
        assert_eq!(
            parsed.wordpress.permalink_structure,
            def.wordpress.permalink_structure
        );
        assert!(parsed.wordpress.default_collection.is_empty());
    }
}
