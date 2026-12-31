use askama::Template;

use crate::config::profile::ComputedProfile;
use crate::config::AwxConfig;
use crate::db::SiteRecord;
use crate::security::policy::{hsts_value, nginx_http_block, nginx_server_block};

// Askama looks for templates relative to CARGO_MANIFEST_DIR/templates

#[derive(Template)]
#[template(path = "nginx/nginx.conf.j2", escape = "none")]
pub struct NginxConfTemplate {
    pub nginx_workers: String,
    pub nginx_worker_connections: u32,
    pub open_file_cache_max: u32,
    pub fastcgi_cache_dir: String,
    pub keys_zone_size: String,
    pub fastcgi_max_size: String,
    pub fastcgi_inactive: String,
}

impl NginxConfTemplate {
    pub fn from_profile(profile: &ComputedProfile, cfg: &AwxConfig) -> Self {
        let fastcgi_cache_dir = if cfg.nginx.cache_storage == "tmpfs" {
            "/var/cache/nginx-tmpfs".to_string()
        } else {
            "/var/cache/nginx".to_string()
        };
        Self {
            nginx_workers: profile.nginx_workers.clone(),
            nginx_worker_connections: profile.nginx_worker_connections,
            open_file_cache_max: profile.open_file_cache_max,
            fastcgi_cache_dir,
            keys_zone_size: profile.fastcgi_keys_zone.clone(),
            fastcgi_max_size: profile.fastcgi_max_size.clone(),
            fastcgi_inactive: cfg.nginx.fastcgi_inactive.clone(),
        }
    }
}

#[derive(Template)]
#[template(path = "nginx/conf.d/00-default-server.conf.j2", escape = "none")]
pub struct DefaultServerTemplate {
    pub has_quic: bool,
}

#[derive(Template)]
#[template(path = "nginx/conf.d/01-cloudflare-realip.conf.j2", escape = "none")]
pub struct CloudflareRealIpTemplate {
    pub ranges: Vec<String>,
}

#[derive(Template)]
#[template(
    path = "nginx/conf.d/01-awxops-cloudflare-ranges.conf.j2",
    escape = "none"
)]
pub struct CloudflareRangesTemplate {
    pub ranges: Vec<String>,
}

#[derive(Template)]
#[template(path = "nginx/conf.d/02-awxops-security.conf.j2", escape = "none")]
pub struct NginxSecurityTemplate {
    pub set_timeouts: bool,
    pub forward_access: bool,
    /// Regular expressions for domains; empty means every site
    pub forward_sites: Vec<String>,
    pub forward_queries: bool,
}

#[derive(Template)]
#[template(path = "nginx/common/request-guard.conf.j2", escape = "none")]
pub struct RequestGuardTemplate {
    /// Access logs go to another server, so write a copy of them for rsyslog
    pub forward_access: bool,
}

#[derive(Debug, Template)]
#[template(path = "nginx/common/php-allowlist.conf.j2", escape = "none")]
pub struct PhpAllowlistTemplate;

#[derive(Template)]
#[template(path = "nginx/snippets/security-headers-base.conf.j2", escape = "none")]
pub struct SecurityHeadersBaseTemplate;

#[derive(Template)]
#[template(path = "nginx/snippets/security-headers.conf.j2", escape = "none")]
pub struct SecurityHeadersTemplate;

#[derive(Template)]
#[template(path = "nginx/common/wpfc.conf.j2", escape = "none")]
pub struct WpfcConfTemplate {
    pub fastcgi_valid_200: String,
    pub fastcgi_valid_other: String,
}

#[derive(Template)]
#[template(path = "nginx/common/wp-security.conf.j2", escape = "none")]
pub struct WpSecurityConfTemplate {
    /// Render `wp-security-auth.conf`, which also asks for HTTP Basic Auth on login and WP Admin
    pub admin_auth: bool,
}

#[derive(Template)]
#[template(path = "nginx/common/wpcommon-php.conf.j2", escape = "none")]
pub struct WpCommonPhpConfTemplate;

#[derive(Template)]
#[template(path = "nginx/common/wprocket.conf.j2", escape = "none")]
pub struct WpRocketConfTemplate;

#[derive(Template)]
#[template(path = "nginx/common/locations.conf.j2", escape = "none")]
pub struct LocationsConfTemplate;

#[derive(Template)]
#[template(path = "nginx/sites/vhost-wp.conf.j2", escape = "none")]
pub struct VhostWpTemplate {
    pub guard_http: String,
    pub guard: String,
    pub domain: String,
    pub server_name: String,
    pub site_slug: String,
    pub pool_slug: String,
    pub php_version: String,
    pub ssl_enabled: bool,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub http2_modern: bool,
    pub has_quic: bool,
    pub hsts_value: String,
    pub alt_svc_value: String,
    pub xmlrpc_flag: String,
    pub php_admin_value: String,
    pub wp_admin_auth: bool,
    pub use_wpfc: bool,
    pub use_wprocket: bool,
    pub custom_cache_valid: bool,
    pub custom_cache_200: String,
    pub custom_cache_other: String,
}

impl VhostWpTemplate {
    pub fn from_site(site: &SiteRecord, http2_modern: bool, has_quic: bool) -> Self {
        let pool_slug = if site.pool_mode == "shared" {
            "shared".to_string()
        } else {
            site.slug.clone()
        };
        let php_admin_value = if site.pool_mode == "shared" {
            format!(
                "open_basedir=/var/www/{}/htdocs:/var/lib/awxops/shared-tmp:/usr/share/php",
                site.domain
            )
        } else {
            String::new()
        };
        let hsts_value = hsts_value(site);
        let alt_svc_value = if site.ssl_enabled && has_quic {
            r#"h3=":443"; ma=86400"#.to_string()
        } else {
            String::new()
        };
        let custom_cache_valid = site.cache_valid_200.is_some() || site.cache_valid_other.is_some();
        let server_name = if site.site_type == "wpsubdomain" {
            format!("{} www.{} *.{}", site.domain, site.domain, site.domain)
        } else {
            format!("{} www.{}", site.domain, site.domain)
        };

        Self {
            guard_http: nginx_http_block(site),
            guard: nginx_server_block(site),
            domain: site.domain.clone(),
            server_name,
            site_slug: site.slug.clone(),
            pool_slug,
            php_version: site
                .php_version
                .clone()
                .unwrap_or_else(|| "8.4".to_string()),
            ssl_enabled: site.ssl_enabled,
            ssl_cert_path: format!("/etc/awxops/ssl/{}/fullchain.pem", site.domain),
            ssl_key_path: format!("/etc/awxops/ssl/{}/key.pem", site.domain),
            http2_modern,
            has_quic,
            hsts_value,
            alt_svc_value,
            xmlrpc_flag: if site.xmlrpc_enabled { "1" } else { "0" }.to_string(),
            php_admin_value,
            wp_admin_auth: site.wp_admin_auth,
            use_wpfc: matches!(site.cache_type.as_str(), "wpfc" | "wpredis"),
            use_wprocket: site.cache_type == "wprocket",
            custom_cache_valid,
            custom_cache_200: site
                .cache_valid_200
                .clone()
                .unwrap_or_else(|| "24h".to_string()),
            custom_cache_other: site
                .cache_valid_other
                .clone()
                .unwrap_or_else(|| "1m".to_string()),
        }
    }
}

#[derive(Template)]
#[template(path = "nginx/sites/vhost-php.conf.j2", escape = "none")]
pub struct VhostPhpTemplate {
    pub guard_http: String,
    pub guard: String,
    pub domain: String,
    pub pool_slug: String,
    pub php_version: String,
    pub ssl_enabled: bool,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub http2_modern: bool,
    pub has_quic: bool,
    pub hsts_value: String,
    pub alt_svc_value: String,
    pub php_admin_value: String,
}

impl VhostPhpTemplate {
    pub fn from_site(site: &SiteRecord, http2_modern: bool, has_quic: bool) -> Self {
        let pool_slug = if site.pool_mode == "shared" {
            "shared".to_string()
        } else {
            site.slug.clone()
        };
        let php_admin_value = if site.pool_mode == "shared" {
            format!(
                "open_basedir=/var/www/{}/htdocs:/var/lib/awxops/shared-tmp:/usr/share/php",
                site.domain
            )
        } else {
            String::new()
        };
        Self {
            guard_http: nginx_http_block(site),
            guard: nginx_server_block(site),
            domain: site.domain.clone(),
            pool_slug,
            php_version: site
                .php_version
                .clone()
                .unwrap_or_else(|| "8.4".to_string()),
            ssl_enabled: site.ssl_enabled,
            ssl_cert_path: format!("/etc/awxops/ssl/{}/fullchain.pem", site.domain),
            ssl_key_path: format!("/etc/awxops/ssl/{}/key.pem", site.domain),
            http2_modern,
            has_quic,
            hsts_value: hsts_value(site),
            alt_svc_value: if site.ssl_enabled && has_quic {
                r#"h3=":443"; ma=86400"#.to_string()
            } else {
                String::new()
            },
            php_admin_value,
        }
    }
}

#[derive(Template)]
#[template(path = "nginx/sites/vhost-html.conf.j2", escape = "none")]
pub struct VhostHtmlTemplate {
    pub guard_http: String,
    pub guard: String,
    pub domain: String,
    pub ssl_enabled: bool,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub http2_modern: bool,
    pub has_quic: bool,
    pub hsts_value: String,
    pub alt_svc_value: String,
}

impl VhostHtmlTemplate {
    pub fn from_site(site: &SiteRecord, http2_modern: bool, has_quic: bool) -> Self {
        Self {
            guard_http: nginx_http_block(site),
            guard: nginx_server_block(site),
            domain: site.domain.clone(),
            ssl_enabled: site.ssl_enabled,
            ssl_cert_path: format!("/etc/awxops/ssl/{}/fullchain.pem", site.domain),
            ssl_key_path: format!("/etc/awxops/ssl/{}/key.pem", site.domain),
            http2_modern,
            has_quic,
            hsts_value: hsts_value(site),
            alt_svc_value: if site.ssl_enabled && has_quic {
                r#"h3=":443"; ma=86400"#.to_string()
            } else {
                String::new()
            },
        }
    }
}

#[derive(Template)]
#[template(path = "nginx/sites/vhost-proxy.conf.j2", escape = "none")]
pub struct VhostProxyTemplate {
    pub guard_http: String,
    pub guard: String,
    pub domain: String,
    pub proxy_target: String,
    pub ssl_enabled: bool,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub http2_modern: bool,
    pub has_quic: bool,
    pub hsts_value: String,
    pub alt_svc_value: String,
}

impl VhostProxyTemplate {
    pub fn from_site(site: &SiteRecord, http2_modern: bool, has_quic: bool) -> Self {
        Self {
            guard_http: nginx_http_block(site),
            guard: nginx_server_block(site),
            domain: site.domain.clone(),
            proxy_target: site
                .proxy_target
                .clone()
                .unwrap_or_else(|| "127.0.0.1:3000".to_string()),
            ssl_enabled: site.ssl_enabled,
            ssl_cert_path: format!("/etc/awxops/ssl/{}/fullchain.pem", site.domain),
            ssl_key_path: format!("/etc/awxops/ssl/{}/key.pem", site.domain),
            http2_modern,
            has_quic,
            hsts_value: hsts_value(site),
            alt_svc_value: if site.ssl_enabled && has_quic {
                r#"h3=":443"; ma=86400"#.to_string()
            } else {
                String::new()
            },
        }
    }
}

#[derive(Template)]
#[template(path = "nginx/sites/vhost-alias.conf.j2", escape = "none")]
pub struct VhostAliasTemplate {
    pub domain: String,
    pub alias_target: String,
    pub ssl_enabled: bool,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub http2_modern: bool,
}

impl VhostAliasTemplate {
    pub fn from_site(site: &SiteRecord, http2_modern: bool) -> Self {
        Self {
            domain: site.domain.clone(),
            alias_target: site.alias_target.clone().unwrap_or_default(),
            ssl_enabled: site.ssl_enabled,
            ssl_cert_path: format!("/etc/awxops/ssl/{}/fullchain.pem", site.domain),
            ssl_key_path: format!("/etc/awxops/ssl/{}/key.pem", site.domain),
            http2_modern,
        }
    }
}

#[derive(Template)]
#[template(path = "nginx/sites/vhost-backend.conf.j2", escape = "none")]
pub struct VhostBackendTemplate {
    pub tools_port: u16,
    pub php_version: String,
    pub has_ssl: bool,
    pub http2_modern: bool,
    pub ssl_cert_path: String,
    pub ssl_key_path: String,
    pub allow_ips: Vec<String>,
    pub auth_enabled: bool,
    pub htpasswd_path: String,
}

#[derive(Template)]
#[template(path = "php/php.ini.j2", escape = "none")]
pub struct PhpIniTemplate {
    pub timezone: String,
    pub memory_limit: String,
    pub opcache_memory_consumption: u32,
    pub opcache_max_accelerated_files: u32,
    pub jit_enabled: bool,
    pub opcache_jit_buffer_size: String,
}

impl PhpIniTemplate {
    pub fn from_profile(profile: &ComputedProfile, jit_enabled: bool, timezone: &str) -> Self {
        Self {
            timezone: timezone.to_string(),
            memory_limit: profile.php_memory_limit_wp.clone(),
            opcache_memory_consumption: profile.opcache_memory_consumption,
            opcache_max_accelerated_files: profile.opcache_max_accelerated_files,
            jit_enabled,
            opcache_jit_buffer_size: profile.opcache_jit_buffer_size.clone(),
        }
    }
}

#[derive(Template)]
#[template(path = "php/php-fpm.conf.j2", escape = "none")]
pub struct PhpFpmConfTemplate {
    pub php_version: String,
}

#[derive(Template)]
#[template(path = "php/pool.conf.j2", escape = "none")]
pub struct PhpPoolTemplate {
    pub pool_slug: String,
    pub site_user: String,
    pub php_version: String,
    pub pm_mode: String,
    pub pm_max_children: u32,
    pub pm_start_servers: u32,
    pub pm_min_spare_servers: u32,
    pub pm_max_spare_servers: u32,
    pub slowlog_path: String,
    pub is_isolated: bool,
    pub domain: String,
    pub woo_memory_limit: bool,
    pub woo_memory_limit_val: String,
}

#[derive(Template)]
#[template(path = "wordpress/awxops-purge.php.j2", escape = "none")]
pub struct WpPurgeMuPluginTemplate {
    pub domain: String,
}

#[derive(Template)]
#[template(path = "fail2ban/fail2ban-awxops.conf.j2", escape = "none")]
pub struct Fail2BanDaemonConfTemplate;

#[derive(Template)]
#[template(path = "fail2ban/00-awxops.conf.j2", escape = "none")]
pub struct Fail2BanDefaultsTemplate;

#[derive(Template)]
#[template(path = "fail2ban/awxops.conf.j2", escape = "none")]
pub struct Fail2BanJailTemplate {
    pub ssh_port: u16,
}

#[derive(Template)]
#[template(path = "fail2ban/awxops-waf.conf.j2", escape = "none")]
pub struct Fail2BanWafFilterTemplate;

#[derive(Template)]
#[template(path = "rsyslog/90-awxops-forward.conf.j2", escape = "none")]
pub struct RsyslogForwardTemplate {
    pub host: String,
    pub port: u16,
    pub dir: String,
    pub client_cert: bool,
    pub access: bool,
}

#[derive(Template)]
#[template(path = "fail2ban/awxops-wplogin.conf.j2", escape = "none")]
pub struct Fail2BanWpLoginFilterTemplate;

#[derive(Template)]
#[template(path = "ssh/00-awxops.conf.j2", escape = "none")]
pub struct SshdConfTemplate {
    pub allow_password: bool,
    pub ssh_port: u16,
}

#[derive(Template)]
#[template(path = "mariadb/99-awxops.cnf.j2", escape = "none")]
pub struct MariaDbConfTemplate {
    pub performance_schema: String,
    pub innodb_buffer_pool_size: String,
    pub innodb_log_file_size: String,
    pub innodb_log_buffer_size: String,
    pub innodb_flush_log_at_trx_commit: u8,
    pub innodb_flush_method: String,
    pub innodb_io_capacity: u32,
    pub innodb_io_capacity_max: u32,
    pub aria_pagecache_buffer_size: String,
    pub max_connections: u32,
    pub thread_cache_size: u32,
    pub table_open_cache: u32,
    pub table_definition_cache: u32,
    pub tmp_table_size: String,
    pub max_heap_table_size: String,
    pub sort_buffer_size: String,
    pub read_buffer_size: String,
    pub read_rnd_buffer_size: String,
    pub join_buffer_size: String,
}

impl MariaDbConfTemplate {
    pub fn from_profile(p: &ComputedProfile) -> Self {
        Self {
            performance_schema: if p.mariadb_performance_schema {
                "ON"
            } else {
                "OFF"
            }
            .to_string(),
            innodb_buffer_pool_size: format!("{}M", p.innodb_buffer_pool_size_mb),
            innodb_log_file_size: format!("{}M", p.innodb_log_file_size_mb),
            innodb_log_buffer_size: format!("{}M", p.innodb_log_buffer_size_mb),
            innodb_flush_log_at_trx_commit: p.innodb_flush_log_at_trx_commit,
            innodb_flush_method: String::new(),
            innodb_io_capacity: p.innodb_io_capacity,
            innodb_io_capacity_max: p.innodb_io_capacity_max,
            aria_pagecache_buffer_size: format!("{}M", p.aria_pagecache_buffer_size_mb),
            max_connections: p.mariadb_max_connections,
            thread_cache_size: p.mariadb_thread_cache_size,
            table_open_cache: p.mariadb_table_open_cache,
            table_definition_cache: p.mariadb_table_definition_cache,
            tmp_table_size: format!("{}M", p.mariadb_tmp_table_size_mb),
            max_heap_table_size: format!("{}M", p.mariadb_tmp_table_size_mb),
            sort_buffer_size: "512K".to_string(),
            read_buffer_size: "256K".to_string(),
            read_rnd_buffer_size: "512K".to_string(),
            join_buffer_size: "512K".to_string(),
        }
    }
}

#[derive(Template)]
#[template(path = "redis/redis.conf.j2", escape = "none")]
pub struct RedisConfTemplate {
    pub redis_maxmemory: String,
    pub redis_persist: bool,
    pub redis_io_threads: u32,
}

impl RedisConfTemplate {
    pub fn from_profile(p: &ComputedProfile, persist: bool) -> Self {
        let allow_persist = persist && p.ram_mb >= 1800;
        Self {
            redis_maxmemory: format!("{}mb", p.redis_maxmemory_mb),
            redis_persist: allow_persist,
            redis_io_threads: p.redis_io_threads,
        }
    }
}

#[derive(Template)]
#[template(path = "logrotate/awxops.j2", escape = "none")]
pub struct LogrotateTemplate {
    pub days: u32,
}

#[derive(Template)]
#[template(path = "sysctl/99-awxops.conf.j2", escape = "none")]
pub struct SysctlTemplate;

#[derive(Template)]
#[template(path = "journald/99-awxops.conf.j2", escape = "none")]
pub struct JournaldTemplate;

#[derive(Template)]
#[template(path = "tmpfiles/awxops-thp.conf.j2", escape = "none")]
pub struct TmpfilesThpTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-monitor.service.j2", escape = "none")]
pub struct SystemdMonitorServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-purge@.path.j2", escape = "none")]
pub struct SystemdPurgePathTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-purge@.service.j2", escape = "none")]
pub struct SystemdPurgeServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-ssl-renew.service.j2", escape = "none")]
pub struct SystemdSslRenewServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-ssl-renew.timer.j2", escape = "none")]
pub struct SystemdSslRenewTimerTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-wpcron.service.j2", escape = "none")]
pub struct SystemdWpCronServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-wpcron.timer.j2", escape = "none")]
pub struct SystemdWpCronTimerTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-zram.service.j2", escape = "none")]
pub struct SystemdZramServiceTemplate {
    pub zram_size: String,
}

#[derive(Template)]
#[template(path = "systemd/mariadb-awxops.conf.j2", escape = "none")]
pub struct SystemdMariaDbDropInTemplate {
    pub jemalloc_path: String,
}

#[derive(Template)]
#[template(path = "systemd/php-fpm-awxops.conf.j2", escape = "none")]
pub struct SystemdPhpFpmDropInTemplate {
    pub no_new_privileges: bool,
}

#[derive(Template)]
#[template(path = "systemd/awxops-redis@.service.j2", escape = "none")]
pub struct SystemdRedisSiteTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-backup.service.j2", escape = "none")]
pub struct SystemdBackupServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-backup.timer.j2", escape = "none")]
pub struct SystemdBackupTimerTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-copy.service.j2", escape = "none")]
pub struct SystemdCopyServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-copy.timer.j2", escape = "none")]
pub struct SystemdCopyTimerTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-daily.service.j2", escape = "none")]
pub struct SystemdDailyServiceTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-daily.timer.j2", escape = "none")]
pub struct SystemdDailyTimerTemplate;

#[derive(Template)]
#[template(path = "logrotate/awxops-waf.j2", escape = "none")]
pub struct LogrotateWafTemplate;

#[derive(Template)]
#[template(path = "systemd/awxops-egress.service.j2", escape = "none")]
pub struct SystemdEgressServiceTemplate;

#[derive(Template)]
#[template(path = "redis/site.conf.j2", escape = "none")]
pub struct RedisSiteConfTemplate {
    pub socket: String,
    pub user: String,
    pub maxmemory_mb: u64,
}

#[derive(Template)]
#[template(path = "wordpress/awxops-security.php.j2", escape = "none")]
pub struct WpSecurityMuPluginTemplate {
    pub hide_users: bool,
    pub require_2fa: bool,
    pub admin_alerts: bool,
    pub app_passwords: String,
    pub lock_batch_api: bool,
    pub queue: String,
}

impl WpSecurityMuPluginTemplate {
    pub fn from_site(site: &SiteRecord) -> Self {
        let sec = &site.security;
        Self {
            hide_users: sec.hide_users,
            require_2fa: sec.require_2fa,
            admin_alerts: sec.admin_alerts,
            app_passwords: sec.app_passwords.clone(),
            lock_batch_api: sec.lock_batch_api,
            queue: format!("/var/www/{}/tmp/admin-events.log", site.domain),
        }
    }
}

#[derive(Template)]
#[template(path = "systemd/var-cache-nginx-tmpfs.mount.j2", escape = "none")]
pub struct SystemdNginxTmpfsMountTemplate {
    pub tmpfs_size: String,
}

pub fn render_site_vhost(
    site: &SiteRecord,
    http2_modern: bool,
    has_quic: bool,
) -> crate::error::Result<String> {
    let rendered = match site.site_type.as_str() {
        "wp" | "wpsubdir" | "wpsubdomain" => {
            VhostWpTemplate::from_site(site, http2_modern, has_quic).render()?
        }
        "php" | "mysql" => VhostPhpTemplate::from_site(site, http2_modern, has_quic).render()?,
        "html" => VhostHtmlTemplate::from_site(site, http2_modern, has_quic).render()?,
        "proxy" => VhostProxyTemplate::from_site(site, http2_modern, has_quic).render()?,
        "alias" => VhostAliasTemplate::from_site(site, http2_modern).render()?,
        other => {
            return Err(crate::error::AwxError::InvalidArgs(format!(
                "Unsupported site_type: {other}"
            )));
        }
    };
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nginx refuses to start if a shared file reads a variable that no server sets, and a new
    /// server has no sites yet.
    #[test]
    fn purged_pages_are_not_kept_open() {
        for (name, text) in [
            (
                "wpfc",
                include_str!("../../templates/nginx/common/wpfc.conf.j2"),
            ),
            (
                "vhost",
                include_str!("../../templates/nginx/sites/vhost-wp.conf.j2"),
            ),
            (
                "wprocket",
                include_str!("../../templates/nginx/common/wprocket.conf.j2"),
            ),
        ] {
            let mut places = 0;
            for location in text.split("location ").filter(|l| {
                l.contains("fastcgi_cache WORDPRESS;") || l.contains("try_files $rocket_uri ")
            }) {
                places += 1;
                assert!(location.contains("open_file_cache off;"), "{name}");
            }
            assert!(places > 0, "{name}");
        }
    }

    #[test]
    fn the_default_server_sets_every_variable_of_the_shared_files() {
        let names = |text: &str, before: &str, after: &str| -> std::collections::BTreeSet<String> {
            text.split(before)
                .skip(1)
                .filter_map(|rest| {
                    let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
                    rest[end..]
                        .starts_with(after)
                        .then(|| rest[..end].to_string())
                })
                .collect()
        };
        let security = NginxSecurityTemplate {
            set_timeouts: true,
            forward_access: true,
            forward_sites: vec![r"a\.test".to_string()],
            forward_queries: false,
        }
        .render()
        .unwrap();
        let ranges = CloudflareRangesTemplate { ranges: vec![] }
            .render()
            .unwrap();
        let default_server = DefaultServerTemplate { has_quic: true }.render().unwrap();

        let mut known = names(&default_server, "set $", " ");
        for text in [&security, &ranges] {
            known.extend(names(text, " $", " {"));
            known.extend(names(text, "?<", ">"));
        }
        let missing: Vec<String> = names(&security, "$", "")
            .into_iter()
            .filter(|v| v.starts_with("awx_") && !known.contains(v))
            .collect();
        assert_eq!(missing, Vec::<String>::new());
    }

    #[test]
    fn both_wp_security_files_block_the_same_paths() {
        let locations = |admin_auth: bool| -> Vec<String> {
            WpSecurityConfTemplate { admin_auth }
                .render()
                .unwrap()
                .lines()
                .filter(|l| l.starts_with("location"))
                .map(str::to_string)
                .collect()
        };
        let plain = locations(false);
        let mut auth = locations(true);
        assert!(plain.iter().any(|l| l.contains("wp-config")));
        auth.retain(|l| {
            l != "location = /wp-admin/admin-ajax.php {" && l != "location ^~ /wp-admin/ {"
        });
        assert_eq!(plain, auth);
    }

    #[test]
    fn every_location_that_runs_php_by_name_has_the_allowlist() {
        let site = SiteRecord {
            domain: "example.com".to_string(),
            site_type: "wp".to_string(),
            cache_type: "wpfc".to_string(),
            cache_valid_200: Some("2h".to_string()),
            ..Default::default()
        };
        let wpfc = WpfcConfTemplate {
            fastcgi_valid_200: "1h".to_string(),
            fastcgi_valid_other: "1m".to_string(),
        };
        for text in [
            WpSecurityConfTemplate { admin_auth: true }
                .render()
                .unwrap(),
            WpCommonPhpConfTemplate.render().unwrap(),
            wpfc.render().unwrap(),
            WpRocketConfTemplate.render().unwrap(),
            render_site_vhost(&site, true, false).unwrap(),
        ] {
            let blocks: Vec<&str> = text.split("location ~ \\.php$ {\n").skip(1).collect();
            assert!(!blocks.is_empty(), "{text}");
            for block in blocks {
                let first = block.lines().next().unwrap_or("").trim();
                assert_eq!(first, "include /etc/nginx/common/php-allowlist.conf;");
            }
        }
    }

    use crate::config::profile::{compute_profile, HardwareInfo, ScalingOptions, StorageKind};

    fn profile_1gb() -> ComputedProfile {
        let hw = HardwareInfo {
            total_ram_mb: 1024,
            cpu_cores: 1,
            storage_kind: StorageKind::Ssd,
            page_size_bytes: 4096,
            arch: "x86_64".to_string(),
            has_zram: true,
        };
        compute_profile(&hw, &ScalingOptions::default())
    }

    #[test]
    fn golden_1gb_nginx_conf() {
        let p = profile_1gb();
        let cfg = AwxConfig::default();
        let rendered = NginxConfTemplate::from_profile(&p, &cfg).render().unwrap();
        assert!(rendered.contains("worker_processes 1;"));
        assert!(rendered.contains("worker_connections 2048;"));
        assert!(rendered.contains("open_file_cache max=5000 inactive=30s;"));
        assert!(rendered.contains(
            "fastcgi_cache_path /var/cache/nginx levels=1:2 keys_zone=WORDPRESS:10m max_size=256m inactive=24h use_temp_path=off;"
        ));
        assert!(rendered.contains("map $request_uri $request_path"));
        assert!(rendered.contains("map $args $clean_args"));
        assert!(!rendered.contains("ssl_stapling"));
    }

    #[test]
    fn golden_1gb_mariadb_and_redis_and_php() {
        let p = profile_1gb();
        let mdb = MariaDbConfTemplate::from_profile(&p).render().unwrap();
        assert!(mdb.contains("performance_schema = OFF"));
        assert!(mdb.contains("innodb_buffer_pool_size = 128M"));
        assert!(mdb.contains("innodb_log_file_size = 32M"));
        assert!(mdb.contains("max_connections = 30"));
        assert!(!mdb.contains("innodb_buffer_pool_instances"));
        assert!(!mdb.contains("innodb_flush_method"));

        let red = RedisConfTemplate::from_profile(&p, false).render().unwrap();
        assert!(red.contains("port 0"));
        assert!(red.contains("unixsocket /run/redis/redis-server.sock"));
        assert!(red.contains("maxmemory 64mb"));
        assert!(red.contains("save \"\""));
        assert!(red.contains("databases 64"));

        let php = PhpIniTemplate::from_profile(&p, true, "UTC")
            .render()
            .unwrap();
        assert!(php.contains("date.timezone = UTC"));
        assert!(php.contains("memory_limit = 128M"));
        assert!(php.contains("opcache.memory_consumption = 96"));
        assert!(php.contains("opcache.validate_permission = 1"));
        assert!(php.contains("opcache.restrict_api = /usr/lib/awxops/opcache-api-disabled/"));
    }

    #[test]
    fn golden_wp_security_include_order_and_nginx_versions() {
        let site = SiteRecord {
            id: 1,
            domain: "example.com".to_string(),
            slug: "example_com".to_string(),
            site_type: "wp".to_string(),
            cache_type: "wpfc".to_string(),
            cache_valid_200: None,
            cache_valid_other: None,
            object_cache: true,
            redis_db: Some(1),
            php_version: Some("8.4".to_string()),
            pool_mode: "isolated".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: Some(7),
            woo_profile: false,
            linux_user: Some("awx_example_com".to_string()),
            webroot: "/var/www/example.com/htdocs".to_string(),
            db_name: Some("wp_example_com".to_string()),
            db_user: Some("wp_example_com".to_string()),
            db_host: Some("localhost".to_string()),
            ssl_enabled: true,
            ssl_provider: Some("letsencrypt".to_string()),
            ssl_client: Some("native".to_string()),
            dns_provider: None,
            ssl_expires_at: None,
            hsts_enabled: true,
            xmlrpc_enabled: false,
            wp_admin_auth: false,
            is_enabled: true,
            proxy_target: None,
            alias_target: None,
            security: Default::default(),
            created_at: String::new(),
            updated_at: String::new(),
        };

        let modern = render_site_vhost(&site, true, true).unwrap();
        let sec_pos = modern.find("common/wp-security.conf").unwrap();
        let wpfc_pos = modern.find("common/wpfc.conf").unwrap();
        let user_pos = modern.find("conf/nginx/*.conf").unwrap();
        assert!(sec_pos < wpfc_pos && wpfc_pos < user_pos);
        assert!(modern.contains("http2 on;"));
        assert!(modern.contains("http3 on;"));
        assert!(modern.contains("listen 443 quic;"));
        assert!(modern.contains("max-age=31536000; includeSubDomains"));

        let legacy = render_site_vhost(&site, false, false).unwrap();
        assert!(legacy.contains("listen 443 ssl http2;"));
        assert!(!legacy.contains("http2 on;"));
        assert!(!legacy.contains("quic"));
        assert!(legacy.contains("set $awx_alt_svc  '';"));
    }

    #[test]
    fn golden_fail2ban_definition_and_jail_templates() {
        let daemon_conf = Fail2BanDaemonConfTemplate.render().unwrap();
        assert!(daemon_conf.contains("[Definition]"));
        assert!(daemon_conf.contains("allowipv6 = auto"));

        let jail_conf = Fail2BanJailTemplate { ssh_port: 2222 }.render().unwrap();
        assert!(!jail_conf.contains("allowipv6"));
        assert!(jail_conf.contains("port = 2222"));
        // Without this the distro's `backend = systemd` leaves the website jails with no logs
        assert_eq!(jail_conf.matches("backend = auto").count(), 4);
        assert_eq!(jail_conf.matches("%(default/ignoreip)s").count(), 4);
        assert!(Fail2BanDefaultsTemplate
            .render()
            .unwrap()
            .contains("[DEFAULT]\nignoreip = "));

        // Fail2Ban matches this after cutting out the date, which leaves `[]`
        let filter = Fail2BanWpLoginFilterTemplate.render().unwrap();
        assert!(filter.contains(r#"\[[^\]]*\] "POST /wp-login"#));

        let pool_conf = PhpPoolTemplate {
            pool_slug: "example_com".to_string(),
            site_user: "awx_example_com".to_string(),
            php_version: "8.4".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: 7,
            pm_start_servers: 1,
            pm_min_spare_servers: 1,
            pm_max_spare_servers: 2,
            slowlog_path: "/var/www/example.com/logs/php-slow.log".to_string(),
            is_isolated: true,
            domain: "example.com".to_string(),
            woo_memory_limit: false,
            woo_memory_limit_val: "256M".to_string(),
        }
        .render()
        .unwrap();
        assert!(pool_conf.contains("session.save_path] = /var/www/example.com/tmp\n"));
        assert!(pool_conf.contains("upload_tmp_dir] = /var/www/example.com/tmp/wp\n"));
        assert!(pool_conf.contains("sys_temp_dir] = /var/www/example.com/tmp/wp\n"));
        assert!(pool_conf.contains("env[TMPDIR] = /var/www/example.com/tmp/wp\n"));
    }

    #[test]
    fn wpsubdomain_vhost_includes_wildcard_server_name() {
        let mut site = SiteRecord {
            id: 1,
            domain: "example.com".to_string(),
            slug: "example_com".to_string(),
            site_type: "wpsubdomain".to_string(),
            cache_type: "wpfc".to_string(),
            cache_valid_200: None,
            cache_valid_other: None,
            object_cache: true,
            redis_db: Some(0),
            php_version: Some("8.4".to_string()),
            pool_mode: "isolated".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: Some(2),
            woo_profile: false,
            linux_user: Some("awx_example_com".to_string()),
            webroot: "/var/www/example.com/htdocs".to_string(),
            db_name: Some("wp_ex".to_string()),
            db_user: Some("wp_ex".to_string()),
            db_host: Some("localhost".to_string()),
            ssl_enabled: true,
            ssl_provider: Some("le_native".to_string()),
            ssl_client: Some("native".to_string()),
            dns_provider: None,
            ssl_expires_at: None,
            hsts_enabled: false,
            xmlrpc_enabled: false,
            wp_admin_auth: false,
            is_enabled: true,
            proxy_target: None,
            alias_target: None,
            security: Default::default(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let rendered_ssl = VhostWpTemplate::from_site(&site, true, false)
            .render()
            .unwrap();
        assert_eq!(
            rendered_ssl
                .matches("server_name example.com www.example.com *.example.com;")
                .count(),
            2
        );

        site.ssl_enabled = false;
        let rendered_http = VhostWpTemplate::from_site(&site, true, false)
            .render()
            .unwrap();
        assert!(rendered_http.contains("server_name example.com www.example.com *.example.com;"));

        site.site_type = "wpsubdir".to_string();
        let rendered_subdir = VhostWpTemplate::from_site(&site, true, false)
            .render()
            .unwrap();
        assert!(rendered_subdir.contains("server_name example.com www.example.com;"));
        assert!(!rendered_subdir.contains("*.example.com"));
    }

    #[test]
    fn wprocket_vhost_and_common_rules_differ_from_plain_wp() {
        let mut site = SiteRecord {
            id: 1,
            domain: "rocket.com".to_string(),
            slug: "rocket_com".to_string(),
            site_type: "wp".to_string(),
            cache_type: "wprocket".to_string(),
            cache_valid_200: None,
            cache_valid_other: None,
            object_cache: true,
            redis_db: Some(1),
            php_version: Some("8.4".to_string()),
            pool_mode: "isolated".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: Some(2),
            woo_profile: false,
            linux_user: Some("awx_rocket_com".to_string()),
            webroot: "/var/www/rocket.com/htdocs".to_string(),
            db_name: Some("wp_rocket".to_string()),
            db_user: Some("wp_rocket".to_string()),
            db_host: Some("localhost".to_string()),
            ssl_enabled: true,
            ssl_provider: Some("letsencrypt".to_string()),
            ssl_client: Some("native".to_string()),
            dns_provider: None,
            ssl_expires_at: None,
            hsts_enabled: false,
            xmlrpc_enabled: false,
            wp_admin_auth: false,
            is_enabled: true,
            proxy_target: None,
            alias_target: None,
            security: Default::default(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let rocket_ssl = render_site_vhost(&site, true, false).unwrap();
        assert!(rocket_ssl.contains("include /etc/nginx/common/wprocket.conf;"));
        assert!(!rocket_ssl.contains("include /etc/nginx/common/wpcommon-php.conf;"));

        site.ssl_enabled = false;
        let rocket_http = render_site_vhost(&site, true, false).unwrap();
        assert!(rocket_http.contains("include /etc/nginx/common/wprocket.conf;"));
        assert!(!rocket_http.contains("include /etc/nginx/common/wpcommon-php.conf;"));

        site.cache_type = "none".to_string();
        let plain_wp = render_site_vhost(&site, true, false).unwrap();
        assert!(plain_wp.contains("include /etc/nginx/common/wpcommon-php.conf;"));
        assert!(!plain_wp.contains("include /etc/nginx/common/wprocket.conf;"));

        let rules = WpRocketConfTemplate.render().unwrap();
        assert!(rules.contains(
            "/wp-content/cache/wp-rocket/$http_host$request_path/index$rocket_https.html"
        ));
        assert!(rules.contains("wp_rocket_bypass"));
        assert!(rules.contains("try_files $rocket_uri $uri $uri/ /index.php?$args;"));
        assert!(rules.contains("include /etc/nginx/snippets/security-headers.conf;"));
        assert!(rules.contains("add_header X-Cache-Status $rocket_status always;"));
        assert!(!rules.contains("fastcgi_cache WORDPRESS;"));
    }

    #[test]
    fn mariadb_templates_render_flush_method_and_jemalloc_when_set() {
        let p = profile_1gb();
        let default_mdb = MariaDbConfTemplate::from_profile(&p).render().unwrap();
        assert!(!default_mdb.contains("innodb_flush_method"));

        let mut fallback = MariaDbConfTemplate::from_profile(&p);
        fallback.innodb_flush_method = "fsync".to_string();
        let fallback_mdb = fallback.render().unwrap();
        assert!(fallback_mdb.contains("innodb_flush_method = fsync"));

        let dropin_plain = SystemdMariaDbDropInTemplate {
            jemalloc_path: String::new(),
        }
        .render()
        .unwrap();
        assert!(dropin_plain.contains("MALLOC_ARENA_MAX=2"));
        assert!(!dropin_plain.contains("LD_PRELOAD"));

        let dropin_jemalloc = SystemdMariaDbDropInTemplate {
            jemalloc_path: "/usr/lib/aarch64-linux-gnu/libjemalloc.so.2".to_string(),
        }
        .render()
        .unwrap();
        assert!(dropin_jemalloc.contains("LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libjemalloc.so.2"));
    }

    #[test]
    fn backend_vhost_denies_all_until_auth_and_allowlist_and_uses_dynamic_htpasswd() {
        let base = VhostBackendTemplate {
            tools_port: 22223,
            php_version: "8.4".to_string(),
            has_ssl: true,
            http2_modern: true,
            ssl_cert_path: "/etc/awxops/ssl/backend/fullchain.pem".to_string(),
            ssl_key_path: "/etc/awxops/ssl/backend/key.pem".to_string(),
            allow_ips: Vec::new(),
            auth_enabled: false,
            htpasswd_path: "/etc/awxops/htpasswd/22223".to_string(),
        };
        let closed = base.render().unwrap();
        assert!(closed.contains("listen 22223 ssl;"));
        assert!(closed.contains("deny all;"));
        assert!(!closed.contains("allow "));

        let auth_only = VhostBackendTemplate {
            auth_enabled: true,
            ..base
        };
        let auth_only_rendered = auth_only.render().unwrap();
        assert!(auth_only_rendered.contains("deny all;"));
        assert!(auth_only_rendered.contains("auth_basic_user_file /etc/awxops/htpasswd/22223;"));

        let open = VhostBackendTemplate {
            allow_ips: vec!["203.0.113.10/32".to_string()],
            ..auth_only
        }
        .render()
        .unwrap();
        assert!(open.contains("allow 203.0.113.10/32;"));
        assert!(open.contains("deny all;"));
        assert!(open.contains("auth_basic_user_file /etc/awxops/htpasswd/22223;"));
        assert!(!open.contains("/etc/awxops/htpasswd/22222"));
    }

    #[test]
    fn purge_mu_plugin_notifies_cloudflare() {
        let rendered = WpPurgeMuPluginTemplate {
            domain: "example.com".to_string(),
        }
        .render()
        .unwrap();
        assert!(rendered.contains("/var/www/example.com/tmp/purge.queue"));
        assert!(rendered.contains("do_action('weo_purge_all')"));
        assert!(rendered.contains("do_action('weo_purge', $urls)"));
        assert!(rendered.contains("awxops_notify_edge_purge($items)"));
    }
}
