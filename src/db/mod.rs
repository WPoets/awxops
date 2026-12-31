use std::path::Path;

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::{AwxError, Result};
use crate::security::policy::SiteSecurity;

pub const DB_PATH: &str = "/var/lib/awxops/awxops.db";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SiteRecord {
    pub id: i64,
    pub domain: String,
    pub slug: String,
    pub site_type: String,
    pub cache_type: String,
    pub cache_valid_200: Option<String>,
    pub cache_valid_other: Option<String>,
    pub object_cache: bool,
    pub redis_db: Option<i64>,
    pub php_version: Option<String>,
    pub pool_mode: String,
    pub pm_mode: String,
    pub pm_max_children: Option<i64>,
    pub woo_profile: bool,
    pub linux_user: Option<String>,
    pub webroot: String,
    pub db_name: Option<String>,
    pub db_user: Option<String>,
    pub db_host: Option<String>,
    pub ssl_enabled: bool,
    pub ssl_provider: Option<String>,
    pub ssl_client: Option<String>,
    pub dns_provider: Option<String>,
    pub ssl_expires_at: Option<String>,
    pub hsts_enabled: bool,
    pub xmlrpc_enabled: bool,
    pub wp_admin_auth: bool,
    pub is_enabled: bool,
    pub proxy_target: Option<String>,
    pub alias_target: Option<String>,
    #[serde(default)]
    pub security: SiteSecurity,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct NewSite {
    pub domain: String,
    pub slug: String,
    pub site_type: String,
    pub cache_type: String,
    pub cache_valid_200: Option<String>,
    pub cache_valid_other: Option<String>,
    pub object_cache: bool,
    pub redis_db: Option<i64>,
    pub php_version: Option<String>,
    pub pool_mode: String,
    pub pm_mode: String,
    pub pm_max_children: Option<i64>,
    pub woo_profile: bool,
    pub linux_user: Option<String>,
    pub webroot: String,
    pub db_name: Option<String>,
    pub db_user: Option<String>,
    pub db_host: Option<String>,
    pub ssl_enabled: bool,
    pub ssl_provider: Option<String>,
    pub ssl_client: Option<String>,
    pub dns_provider: Option<String>,
    pub ssl_expires_at: Option<String>,
    pub hsts_enabled: bool,
    pub xmlrpc_enabled: bool,
    pub wp_admin_auth: bool,
    pub is_enabled: bool,
    pub proxy_target: Option<String>,
    pub alias_target: Option<String>,
    pub security: SiteSecurity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: i64,
    pub site_id: Option<i64>,
    pub dest_type: String,
    pub location: String,
    pub size_bytes: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertLogRecord {
    pub id: i64,
    pub severity: String,
    pub category: String,
    pub message: String,
    pub created_at: String,
}

/// Differences from the server's backup settings, and the schedule of one site.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BackupPolicy {
    pub site_key: String,
    pub domain: String,
    pub frequency: Option<String>,
    pub retention_days: Option<i64>,
    pub keep_all: Option<bool>,
    pub heartbeat_url_env: Option<String>,
    pub next_run_at: Option<String>,
    pub failures: i64,
}

#[derive(Debug, Clone, Default)]
pub struct BackupRun {
    pub id: String,
    pub site_key: String,
    pub domain: String,
    /// `full`, `db`, `server` or `test_restore`
    pub kind: String,
    /// `running`, `ok` or `failed`
    pub status: String,
    pub files: i64,
    pub bytes: i64,
    pub db_bytes: i64,
    pub bytes_added: i64,
    pub error: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    pub fn open_default() -> Result<Self> {
        Self::open(Path::new(DB_PATH))
    }

    /// For commands that may change nothing. Doesn't create or upgrade the database.
    pub fn open_read_only() -> Result<Self> {
        let conn =
            Connection::open_with_flags(DB_PATH, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sites (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                domain            TEXT NOT NULL UNIQUE,
                slug              TEXT NOT NULL UNIQUE,
                site_type         TEXT NOT NULL,
                cache_type        TEXT NOT NULL DEFAULT 'none',
                cache_valid_200   TEXT,
                cache_valid_other TEXT,
                object_cache      INTEGER NOT NULL DEFAULT 0,
                redis_db          INTEGER UNIQUE,
                php_version       TEXT,
                pool_mode         TEXT NOT NULL DEFAULT 'isolated',
                pm_mode           TEXT NOT NULL DEFAULT 'ondemand',
                pm_max_children   INTEGER,
                woo_profile       INTEGER NOT NULL DEFAULT 0,
                linux_user        TEXT,
                webroot           TEXT NOT NULL,
                db_name           TEXT,
                db_user           TEXT,
                db_host           TEXT DEFAULT 'localhost',
                ssl_enabled       INTEGER NOT NULL DEFAULT 0,
                ssl_provider      TEXT,
                ssl_client        TEXT,
                dns_provider      TEXT,
                ssl_expires_at    TEXT,
                hsts_enabled      INTEGER NOT NULL DEFAULT 0,
                xmlrpc_enabled    INTEGER NOT NULL DEFAULT 0,
                wp_admin_auth     INTEGER NOT NULL DEFAULT 0,
                is_enabled        INTEGER NOT NULL DEFAULT 1,
                proxy_target      TEXT,
                alias_target      TEXT,
                security          TEXT NOT NULL DEFAULT '{}',
                created_at        TEXT NOT NULL,
                updated_at        TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS backups (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id     INTEGER REFERENCES sites(id) ON DELETE CASCADE,
                dest_type   TEXT NOT NULL,
                location    TEXT NOT NULL,
                size_bytes  INTEGER NOT NULL DEFAULT 0,
                created_at  TEXT NOT NULL
            );

            -- Not tied to `sites`, so the history of a deleted site stays
            CREATE TABLE IF NOT EXISTS backup_runs (
                id          TEXT PRIMARY KEY,
                site_key    TEXT NOT NULL,
                domain      TEXT NOT NULL,
                kind        TEXT NOT NULL,
                status      TEXT NOT NULL,
                files       INTEGER NOT NULL DEFAULT 0,
                bytes       INTEGER NOT NULL DEFAULT 0,
                db_bytes    INTEGER NOT NULL DEFAULT 0,
                bytes_added INTEGER NOT NULL DEFAULT 0,
                error       TEXT,
                started_at  TEXT NOT NULL,
                finished_at TEXT
            );

            CREATE TABLE IF NOT EXISTS backup_policies (
                site_key          TEXT PRIMARY KEY,
                domain            TEXT NOT NULL,
                frequency         TEXT,
                retention_days    INTEGER,
                keep_all          INTEGER,
                heartbeat_url_env TEXT,
                next_run_at       TEXT,
                failures          INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS alerts_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                severity    TEXT NOT NULL,
                category    TEXT NOT NULL,
                message     TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );
            "#,
        )?;
        // Databases from before v0.2.0 don't have this column
        let has_security = self
            .conn
            .prepare("SELECT 1 FROM pragma_table_info('sites') WHERE name = 'security'")?
            .exists([])?;
        if !has_security {
            self.conn.execute_batch(
                "ALTER TABLE sites ADD COLUMN security TEXT NOT NULL DEFAULT '{}'",
            )?;
        }
        Ok(())
    }

    /// WP-Cron stays off on a migrated site until its domain points here, so that scheduled
    /// emails and renewals don't run on the old and the new server at once.
    pub fn is_cron_paused(&self, domain: &str) -> Result<bool> {
        Ok(self.get_meta(&cron_paused_key(domain))?.is_some())
    }

    pub fn set_cron_paused(&self, domain: &str, paused: bool) -> Result<()> {
        let key = cron_paused_key(domain);
        if paused {
            return self.set_meta(&key, "1");
        }
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let val = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn allocate_redis_db(&self) -> Result<i64> {
        let mut stmt = self.conn.prepare(
            "SELECT redis_db FROM sites WHERE redis_db IS NOT NULL ORDER BY redis_db ASC",
        )?;
        let used: Vec<i64> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for candidate in 1..=63 {
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(AwxError::PreflightFailed(
            "All 63 Redis databases (1..63) are currently allocated".to_string(),
        ))
    }

    pub fn insert_site(&self, s: &NewSite) -> Result<SiteRecord> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            r#"
            INSERT INTO sites (
                domain, slug, site_type, cache_type, cache_valid_200, cache_valid_other,
                object_cache, redis_db, php_version, pool_mode, pm_mode, pm_max_children,
                woo_profile, linux_user, webroot, db_name, db_user, db_host,
                ssl_enabled, ssl_provider, ssl_client, dns_provider, ssl_expires_at,
                hsts_enabled, xmlrpc_enabled, wp_admin_auth, is_enabled,
                proxy_target, alias_target, created_at, updated_at, security
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23,
                ?24, ?25, ?26, ?27,
                ?28, ?29, ?30, ?31, ?32
            )
            "#,
            params![
                s.domain,
                s.slug,
                s.site_type,
                s.cache_type,
                s.cache_valid_200,
                s.cache_valid_other,
                s.object_cache as i32,
                s.redis_db,
                s.php_version,
                s.pool_mode,
                s.pm_mode,
                s.pm_max_children,
                s.woo_profile as i32,
                s.linux_user,
                s.webroot,
                s.db_name,
                s.db_user,
                s.db_host,
                s.ssl_enabled as i32,
                s.ssl_provider,
                s.ssl_client,
                s.dns_provider,
                s.ssl_expires_at,
                s.hsts_enabled as i32,
                s.xmlrpc_enabled as i32,
                s.wp_admin_auth as i32,
                s.is_enabled as i32,
                s.proxy_target,
                s.alias_target,
                now,
                now,
                security_json(&s.security)?,
            ],
        )?;
        self.get_site_required(&s.domain)
    }

    pub fn update_site(&self, s: &SiteRecord) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            r#"
            UPDATE sites SET
                site_type = ?1,
                cache_type = ?2,
                cache_valid_200 = ?3,
                cache_valid_other = ?4,
                object_cache = ?5,
                redis_db = ?6,
                php_version = ?7,
                pool_mode = ?8,
                pm_mode = ?9,
                pm_max_children = ?10,
                woo_profile = ?11,
                linux_user = ?12,
                webroot = ?13,
                db_name = ?14,
                db_user = ?15,
                db_host = ?16,
                ssl_enabled = ?17,
                ssl_provider = ?18,
                ssl_client = ?19,
                dns_provider = ?20,
                ssl_expires_at = ?21,
                hsts_enabled = ?22,
                xmlrpc_enabled = ?23,
                wp_admin_auth = ?24,
                is_enabled = ?25,
                proxy_target = ?26,
                alias_target = ?27,
                updated_at = ?28,
                security = ?29
            WHERE id = ?30
            "#,
            params![
                s.site_type,
                s.cache_type,
                s.cache_valid_200,
                s.cache_valid_other,
                s.object_cache as i32,
                s.redis_db,
                s.php_version,
                s.pool_mode,
                s.pm_mode,
                s.pm_max_children,
                s.woo_profile as i32,
                s.linux_user,
                s.webroot,
                s.db_name,
                s.db_user,
                s.db_host,
                s.ssl_enabled as i32,
                s.ssl_provider,
                s.ssl_client,
                s.dns_provider,
                s.ssl_expires_at,
                s.hsts_enabled as i32,
                s.xmlrpc_enabled as i32,
                s.wp_admin_auth as i32,
                s.is_enabled as i32,
                s.proxy_target,
                s.alias_target,
                now,
                security_json(&s.security)?,
                s.id,
            ],
        )?;
        Ok(())
    }

    pub fn get_site(&self, domain: &str) -> Result<Option<SiteRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, domain, slug, site_type, cache_type, cache_valid_200, cache_valid_other,
                        object_cache, redis_db, php_version, pool_mode, pm_mode, pm_max_children,
                        woo_profile, linux_user, webroot, db_name, db_user, db_host,
                        ssl_enabled, ssl_provider, ssl_client, dns_provider, ssl_expires_at,
                        hsts_enabled, xmlrpc_enabled, wp_admin_auth, is_enabled,
                        proxy_target, alias_target, created_at, updated_at, security
                 FROM sites WHERE domain = ?1",
                params![domain],
                Self::map_site_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_site_required(&self, domain: &str) -> Result<SiteRecord> {
        self.get_site(domain)?
            .ok_or_else(|| AwxError::SiteNotFound(domain.to_string()))
    }

    pub fn list_sites(&self) -> Result<Vec<SiteRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, domain, slug, site_type, cache_type, cache_valid_200, cache_valid_other,
                    object_cache, redis_db, php_version, pool_mode, pm_mode, pm_max_children,
                    woo_profile, linux_user, webroot, db_name, db_user, db_host,
                    ssl_enabled, ssl_provider, ssl_client, dns_provider, ssl_expires_at,
                    hsts_enabled, xmlrpc_enabled, wp_admin_auth, is_enabled,
                    proxy_target, alias_target, created_at, updated_at, security
             FROM sites ORDER BY domain ASC",
        )?;
        let rows = stmt
            .query_map([], Self::map_site_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_site(&self, domain: &str) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM sites WHERE domain = ?1", params![domain])?;
        if changed == 0 {
            return Err(AwxError::SiteNotFound(domain.to_string()));
        }
        Ok(())
    }

    pub fn insert_backup(
        &self,
        site_id: Option<i64>,
        dest_type: &str,
        location: &str,
        size_bytes: i64,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO backups (site_id, dest_type, location, size_bytes, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![site_id, dest_type, location, size_bytes, now],
        )?;
        Ok(())
    }

    pub fn delete_backup(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM backups WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_backups(&self, site_id: Option<i64>) -> Result<Vec<BackupRecord>> {
        let mut out = Vec::new();
        if let Some(sid) = site_id {
            let mut stmt = self.conn.prepare(
                "SELECT id, site_id, dest_type, location, size_bytes, created_at FROM backups WHERE site_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![sid], |r| {
                Ok(BackupRecord {
                    id: r.get(0)?,
                    site_id: r.get(1)?,
                    dest_type: r.get(2)?,
                    location: r.get(3)?,
                    size_bytes: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, site_id, dest_type, location, size_bytes, created_at FROM backups ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(BackupRecord {
                    id: r.get(0)?,
                    site_id: r.get(1)?,
                    dest_type: r.get(2)?,
                    location: r.get(3)?,
                    size_bytes: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn get_backup_policy(&self, site_key: &str) -> Result<Option<BackupPolicy>> {
        Ok(self
            .conn
            .query_row(
                "SELECT site_key, domain, frequency, retention_days, keep_all, heartbeat_url_env, next_run_at, failures
                 FROM backup_policies WHERE site_key = ?1",
                params![site_key],
                |r| {
                    Ok(BackupPolicy {
                        site_key: r.get(0)?,
                        domain: r.get(1)?,
                        frequency: r.get(2)?,
                        retention_days: r.get(3)?,
                        keep_all: r.get(4)?,
                        heartbeat_url_env: r.get(5)?,
                        next_run_at: r.get(6)?,
                        failures: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn save_backup_policy(&self, p: &BackupPolicy) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO backup_policies
             (site_key, domain, frequency, retention_days, keep_all, heartbeat_url_env, next_run_at, failures)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                p.site_key,
                p.domain,
                p.frequency,
                p.retention_days,
                p.keep_all,
                p.heartbeat_url_env,
                p.next_run_at,
                p.failures
            ],
        )?;
        Ok(())
    }

    /// Insert or update a run. Old finished runs are dropped after two years.
    pub fn save_backup_run(&self, r: &BackupRun) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO backup_runs
             (id, site_key, domain, kind, status, files, bytes, db_bytes, bytes_added, error, started_at, finished_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                r.id,
                r.site_key,
                r.domain,
                r.kind,
                r.status,
                r.files,
                r.bytes,
                r.db_bytes,
                r.bytes_added,
                r.error,
                r.started_at,
                r.finished_at
            ],
        )?;
        let old = (Utc::now() - chrono::Duration::days(730)).to_rfc3339();
        self.conn.execute(
            "DELETE FROM backup_runs WHERE started_at < ?1",
            params![old],
        )?;
        Ok(())
    }

    fn find_backup_run(
        &self,
        condition: &str,
        site_key: &str,
        kind: &str,
    ) -> Result<Option<BackupRun>> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT id, site_key, domain, kind, status, files, bytes, db_bytes, bytes_added, error, started_at, finished_at
                     FROM backup_runs WHERE site_key = ?1 AND {condition} ORDER BY started_at DESC LIMIT 1"
                ),
                params![site_key, kind],
                |r| {
                    Ok(BackupRun {
                        id: r.get(0)?,
                        site_key: r.get(1)?,
                        domain: r.get(2)?,
                        kind: r.get(3)?,
                        status: r.get(4)?,
                        files: r.get(5)?,
                        bytes: r.get(6)?,
                        db_bytes: r.get(7)?,
                        bytes_added: r.get(8)?,
                        error: r.get(9)?,
                        started_at: r.get(10)?,
                        finished_at: r.get(11)?,
                    })
                },
            )
            .optional()?)
    }

    /// The newest good run of a kind. Without `kind`, any that saved the database.
    pub fn last_backup_run(&self, site_key: &str, kind: Option<&str>) -> Result<Option<BackupRun>> {
        match kind {
            Some(k) => self.find_backup_run("status = 'ok' AND kind = ?2", site_key, k),
            None => self.find_backup_run(
                "status = 'ok' AND kind IN ('full', 'db') AND ?2 = ''",
                site_key,
                "",
            ),
        }
    }

    /// The newest run, if it failed.
    pub fn last_failed_backup_run(&self, site_key: &str) -> Result<Option<BackupRun>> {
        Ok(self
            .find_backup_run("status IN ('ok', 'failed') AND ?2 = ''", site_key, "")?
            .filter(|r| r.status == "failed"))
    }

    /// Write a consistent copy of this database to a new file.
    pub fn copy_to(&self, path: &Path) -> Result<()> {
        self.conn
            .execute("VACUUM INTO ?1", params![path.display().to_string()])?;
        Ok(())
    }

    /// Finish all writes to the file.
    pub fn close(self) -> Result<()> {
        self.conn
            .close()
            .map_err(|(_, e)| crate::error::AwxError::from(e))
    }

    pub fn delete_meta(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn log_alert(&self, severity: &str, category: &str, message: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO alerts_log (severity, category, message, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![severity, category, message, now],
        )?;
        Ok(())
    }

    pub fn recent_alerts(&self, limit: usize) -> Result<Vec<AlertLogRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, severity, category, message, created_at FROM alerts_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(AlertLogRecord {
                    id: r.get(0)?,
                    severity: r.get(1)?,
                    category: r.get(2)?,
                    message: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn map_site_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SiteRecord> {
        Ok(SiteRecord {
            id: r.get(0)?,
            domain: r.get(1)?,
            slug: r.get(2)?,
            site_type: r.get(3)?,
            cache_type: r.get(4)?,
            cache_valid_200: r.get(5)?,
            cache_valid_other: r.get(6)?,
            object_cache: r.get::<_, i32>(7)? != 0,
            redis_db: r.get(8)?,
            php_version: r.get(9)?,
            pool_mode: r.get(10)?,
            pm_mode: r.get(11)?,
            pm_max_children: r.get(12)?,
            woo_profile: r.get::<_, i32>(13)? != 0,
            linux_user: r.get(14)?,
            webroot: r.get(15)?,
            db_name: r.get(16)?,
            db_user: r.get(17)?,
            db_host: r.get(18)?,
            ssl_enabled: r.get::<_, i32>(19)? != 0,
            ssl_provider: r.get(20)?,
            ssl_client: r.get(21)?,
            dns_provider: r.get(22)?,
            ssl_expires_at: r.get(23)?,
            hsts_enabled: r.get::<_, i32>(24)? != 0,
            xmlrpc_enabled: r.get::<_, i32>(25)? != 0,
            wp_admin_auth: r.get::<_, i32>(26)? != 0,
            is_enabled: r.get::<_, i32>(27)? != 0,
            proxy_target: r.get(28)?,
            alias_target: r.get(29)?,
            created_at: r.get(30)?,
            updated_at: r.get(31)?,
            security: serde_json::from_str(&r.get::<_, String>(32)?).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    32,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
        })
    }
}

fn security_json(s: &SiteSecurity) -> Result<String> {
    Ok(serde_json::to_string(s)?)
}

fn cron_paused_key(domain: &str) -> String {
    format!("cron_paused:{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_from_before_v0_2_is_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        StateDb::open(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "ALTER TABLE sites DROP COLUMN security;
             INSERT INTO sites (domain, slug, site_type, webroot, created_at, updated_at)
             VALUES ('old.com', 'old_com', 'wp', '/var/www/old.com/htdocs', '', '');",
        )
        .unwrap();
        drop(conn);
        let db = StateDb::open(&path).unwrap();
        assert_eq!(
            db.get_site_required("old.com").unwrap().security,
            SiteSecurity::default()
        );
    }

    #[test]
    fn test_sqlite_schema_and_redis_db_allocation() {
        let db = StateDb::open_in_memory().unwrap();
        assert_eq!(db.allocate_redis_db().unwrap(), 1);

        let s1 = db
            .insert_site(&NewSite {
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
                ssl_enabled: false,
                ssl_provider: None,
                ssl_client: None,
                dns_provider: None,
                ssl_expires_at: None,
                hsts_enabled: false,
                xmlrpc_enabled: false,
                wp_admin_auth: false,
                is_enabled: true,
                proxy_target: None,
                alias_target: None,
                security: SiteSecurity {
                    waf: "block".to_string(),
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(s1.security.waf, "block");
        let mut changed = s1.clone();
        changed.security.readonly_code = true;
        db.update_site(&changed).unwrap();
        assert!(
            db.get_site_required("example.com")
                .unwrap()
                .security
                .readonly_code
        );
        assert_eq!(s1.domain, "example.com");
        assert_eq!(db.allocate_redis_db().unwrap(), 2);

        db.set_cron_paused("example.com", true).unwrap();
        assert!(db.is_cron_paused("example.com").unwrap());
        assert!(!db.is_cron_paused("other.com").unwrap());
        db.set_cron_paused("example.com", false).unwrap();
        assert!(!db.is_cron_paused("example.com").unwrap());

        db.set_meta("shared_pool_max_children", "3").unwrap();
        assert_eq!(
            db.get_meta("shared_pool_max_children").unwrap().as_deref(),
            Some("3")
        );
    }
}
