use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::Serialize;

use crate::cli::db::{DbArgs, DbSubcommand};
use crate::cli::GlobalOpts;
use crate::config::profile::{compute_profile, detect_hardware, ProfileName};
use crate::config::AwxConfig;
use crate::db::StateDb;
use crate::error::{AwxError, Result};
use crate::os::users::require_root;
use crate::stack::stage_mariadb_config;
use crate::util::output::OutputContext;
use crate::util::tx::ConfigTransaction;

#[derive(Debug, Serialize)]
pub struct DbTuneReport {
    pub buffer_pool_hit_ratio_pct: f64,
    pub tmp_disk_table_ratio_pct: f64,
    pub max_used_connections: u64,
    pub configured_pool_mb: u64,
    pub recommended_pool_mb: u64,
    pub recommended_max_connections: u32,
    pub applied: bool,
}

#[derive(Debug, Serialize)]
pub struct DbOptimizeSiteReport {
    pub domain: String,
    pub db_name: String,
    pub autoload_bytes: u64,
    pub autoload_warning: bool,
    pub top_autoload_options: Vec<(String, u64)>,
    pub myisam_tables: Vec<String>,
    pub converted_tables: Vec<String>,
    pub expired_transients_cleaned: u64,
    pub missing_indexes: Vec<String>,
}

pub fn handle_db(args: DbArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    match args.command {
        DbSubcommand::Tune { apply, strict_acid } => db_tune(apply, strict_acid, global, out),
        DbSubcommand::Optimize {
            domain,
            convert_innodb,
            clean_transients,
        } => db_optimize(domain, convert_innodb, clean_transients, global, out),
        DbSubcommand::Slowlog { domain: _, lines } => db_slowlog(lines, global, out),
    }
}

fn db_tune(
    apply: bool,
    strict_acid: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if apply && !global.dry_run {
        require_root()?;
    }

    let mut cfg = AwxConfig::load_default_path()?;
    if strict_acid {
        cfg.mariadb.strict_acid = true;
    }

    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let sites = StateDb::open_default()
        .and_then(|db| db.list_sites())
        .unwrap_or_default();
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(&cfg, &sites, hw.has_zram),
    );

    let status = query_mariadb_status().unwrap_or_default();
    let read_req = status
        .get("Innodb_buffer_pool_read_requests")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0);
    let reads = status
        .get("Innodb_buffer_pool_reads")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let hit_ratio = if read_req > 0.0 {
        ((read_req - reads) / read_req * 100.0).clamp(0.0, 100.0)
    } else {
        100.0
    };

    let tmp_tables = status
        .get("Created_tmp_tables")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(1.0);
    let tmp_disk = status
        .get("Created_tmp_disk_tables")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let tmp_disk_ratio = if tmp_tables > 0.0 {
        (tmp_disk / tmp_tables * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let max_used = status
        .get("Max_used_connections")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    let mut tx = ConfigTransaction::default_new();
    stage_mariadb_config(&mut tx, &computed)?;

    if global.dry_run {
        out.print_dry_run(&tx.dry_run_steps());
        return Ok(());
    }

    if apply {
        tx.commit()?;
    }

    let report = DbTuneReport {
        buffer_pool_hit_ratio_pct: (hit_ratio * 100.0).round() / 100.0,
        tmp_disk_table_ratio_pct: (tmp_disk_ratio * 100.0).round() / 100.0,
        max_used_connections: max_used,
        configured_pool_mb: computed.innodb_buffer_pool_size_mb,
        recommended_pool_mb: computed.innodb_buffer_pool_size_mb,
        recommended_max_connections: computed.mariadb_max_connections,
        applied: apply,
    };

    if global.json {
        out.print_json_ok(&report);
    } else {
        out.info(format!(
            "MariaDB analysis: InnoDB hit ratio {:.2}%, tmp disk ratio {:.2}%, peak connections {}",
            report.buffer_pool_hit_ratio_pct,
            report.tmp_disk_table_ratio_pct,
            report.max_used_connections
        ));
        out.info(format!(
            "Recommended InnoDB buffer pool: {}M, max_connections: {} (applied: {})",
            report.recommended_pool_mb, report.recommended_max_connections, report.applied
        ));
    }
    Ok(())
}

fn db_optimize(
    domain: Option<String>,
    convert_innodb: bool,
    clean_transients: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if !global.dry_run {
        require_root()?;
    }
    let db = StateDb::open_default()?;
    let sites = db.list_sites()?;
    let targets: Vec<_> = sites
        .into_iter()
        .filter(|s| s.db_name.is_some())
        .filter(|s| domain.as_deref().is_none_or(|d| d == s.domain))
        .collect();

    if let Some(ref d) = domain {
        if targets.is_empty() {
            return Err(AwxError::SiteNotFound(d.clone()));
        }
    }

    if global.dry_run {
        let steps: Vec<_> = targets
            .iter()
            .map(|s| crate::util::output::PlanStep::Run {
                command: format!(
                    "mariadb-check --optimize {} (convert_innodb={}, clean_transients={})",
                    s.db_name.as_deref().unwrap_or(""),
                    convert_innodb,
                    clean_transients
                ),
            })
            .collect();
        out.print_dry_run(&steps);
        return Ok(());
    }

    let mut reports = Vec::new();
    for s in &targets {
        let db_name = s.db_name.as_deref().unwrap_or("");
        let prefix = detect_wp_table_prefix(Path::new(&s.webroot)).unwrap_or_else(|| "wp_".into());
        let opts_table = format!("{prefix}options");
        let postmeta_table = format!("{prefix}postmeta");

        let autoload_bytes = query_scalar_u64(
            db_name,
            &format!(
                "SELECT COALESCE(SUM(LENGTH(option_value)),0) FROM `{opts_table}` WHERE autoload IN ('yes','on','auto')"
            ),
        )
        .unwrap_or(0);

        let top_autoload_options = query_autoload_top10(db_name, &opts_table);
        let myisam_tables = query_myisam_tables(db_name);
        let mut converted_tables = Vec::new();

        if convert_innodb {
            for tbl in &myisam_tables {
                if run_mariadb_exec(db_name, &format!("ALTER TABLE `{tbl}` ENGINE=InnoDB")).is_ok()
                {
                    converted_tables.push(tbl.clone());
                }
            }
        }

        let mut expired_transients_cleaned = 0;
        if clean_transients {
            let now_ts = chrono::Utc::now().timestamp();
            let sql = format!(
                "DELETE a, b FROM `{opts_table}` a \
                 LEFT JOIN `{opts_table}` b ON b.option_name = REPLACE(a.option_name, '_timeout', '') \
                 WHERE a.option_name LIKE '\\_transient\\_timeout\\_%' AND CAST(a.option_value AS UNSIGNED) < {now_ts}"
            );
            if run_mariadb_exec(db_name, &sql).is_ok() {
                expired_transients_cleaned = query_scalar_u64(db_name, "SELECT ROW_COUNT()").unwrap_or(0);
            }
        }

        let options_idx_cols = query_leading_index_columns(db_name, &opts_table);
        let postmeta_idx_cols = query_leading_index_columns(db_name, &postmeta_table);
        let missing_indexes = find_missing_wp_indexes(
            &prefix,
            options_idx_cols.as_deref(),
            postmeta_idx_cols.as_deref(),
        );

        let _ = Command::new("mariadb-check")
            .args(["--optimize", db_name])
            .output();

        reports.push(DbOptimizeSiteReport {
            domain: s.domain.clone(),
            db_name: db_name.to_string(),
            autoload_bytes,
            autoload_warning: autoload_bytes > 800 * 1024,
            top_autoload_options,
            myisam_tables,
            converted_tables,
            expired_transients_cleaned,
            missing_indexes,
        });
    }

    if global.json {
        out.print_json_ok(&reports);
    } else {
        for r in &reports {
            let idx_note = if r.missing_indexes.is_empty() {
                String::new()
            } else {
                format!(" | missing indexes: {}", r.missing_indexes.join(", "))
            };
            out.info(format!(
                "{} ({}): autoload={} KB{} | MyISAM tables={} (converted={}){idx_note}",
                r.domain,
                r.db_name,
                r.autoload_bytes / 1024,
                if r.autoload_warning { " [HIGH >800KB]" } else { "" },
                r.myisam_tables.len(),
                r.converted_tables.len()
            ));
        }
    }
    Ok(())
}

fn db_slowlog(lines: usize, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let path = Path::new("/var/log/mysql/mariadb-slow.log");
    if !path.exists() {
        if global.json {
            out.print_json_ok(&serde_json::json!({ "entries": [], "path": path.display().to_string() }));
        } else {
            out.info("No MariaDB slow query log entries found.");
        }
        return Ok(());
    }
    let raw = fs::read_to_string(path)?;
    let tail: Vec<String> = raw
        .lines()
        .rev()
        .take(lines)
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "path": path.display().to_string(),
            "lines": tail
        }));
    } else {
        for l in tail {
            println!("{l}");
        }
    }
    Ok(())
}

pub fn run_mariadb_admin_sql(sql: &str) -> Result<String> {
    let out = Command::new("mariadb")
        .args(["-N", "-B", "-e", sql])
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "mariadb".to_string(),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "mariadb".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn run_mariadb_exec(db: &str, sql: &str) -> Result<String> {
    let out = Command::new("mariadb")
        .args(["-N", "-B", db, "-e", sql])
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "mariadb".to_string(),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "mariadb".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn query_mariadb_status() -> Option<BTreeMap<String, String>> {
    let raw = run_mariadb_admin_sql("SHOW GLOBAL STATUS").ok()?;
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('\t') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    Some(map)
}

fn query_scalar_u64(db: &str, sql: &str) -> Option<u64> {
    let raw = run_mariadb_exec(db, sql).ok()?;
    raw.trim().parse::<u64>().ok()
}

fn query_autoload_top10(db: &str, opts_table: &str) -> Vec<(String, u64)> {
    let sql = format!(
        "SELECT option_name, LENGTH(option_value) AS sz FROM `{opts_table}` \
         WHERE autoload IN ('yes','on','auto') ORDER BY sz DESC LIMIT 10"
    );
    let Ok(raw) = run_mariadb_exec(db, &sql) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|l| {
            let (name, sz) = l.split_once('\t')?;
            Some((name.to_string(), sz.trim().parse::<u64>().ok()?))
        })
        .collect()
}

fn query_myisam_tables(db: &str) -> Vec<String> {
    let sql = format!(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = '{db}' AND engine = 'MyISAM'"
    );
    let Ok(raw) = run_mariadb_exec(db, &sql) else {
        return Vec::new();
    };
    raw.lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn query_leading_index_columns(db: &str, table: &str) -> Option<Vec<String>> {
    let exists_sql = format!(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '{db}' AND table_name = '{table}'"
    );
    if query_scalar_u64(db, &exists_sql).unwrap_or(0) == 0 {
        return None;
    }
    let sql = format!(
        "SELECT DISTINCT column_name FROM information_schema.statistics \
         WHERE table_schema = '{db}' AND table_name = '{table}' AND seq_in_index = 1"
    );
    let raw = run_mariadb_exec(db, &sql).ok()?;
    Some(
        raw.lines()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

fn find_missing_wp_indexes(
    prefix: &str,
    options_cols: Option<&[String]>,
    postmeta_cols: Option<&[String]>,
) -> Vec<String> {
    let mut missing = Vec::new();
    if let Some(cols) = options_cols {
        if !cols.iter().any(|c| c.eq_ignore_ascii_case("autoload")) {
            missing.push(format!("{prefix}options(autoload)"));
        }
    }
    if let Some(cols) = postmeta_cols {
        if !cols.iter().any(|c| c.eq_ignore_ascii_case("meta_key")) {
            missing.push(format!("{prefix}postmeta(meta_key(191))"));
        }
    }
    missing
}

fn detect_wp_table_prefix(webroot: &Path) -> Option<String> {
    let wp_cfg = fs::read_to_string(webroot.join("wp-config.php")).ok()?;
    for line in wp_cfg.lines() {
        let l = line.trim();
        if l.starts_with("$table_prefix") {
            if let Some(rest) = l.split('=').nth(1) {
                let cleaned = rest
                    .trim()
                    .trim_end_matches(';')
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_missing_wordpress_indexes() {
        let opts_missing = vec!["option_id".to_string(), "option_name".to_string()];
        let postmeta_ok = vec!["meta_id".to_string(), "meta_key".to_string()];
        let missing = find_missing_wp_indexes("wp_", Some(&opts_missing), Some(&postmeta_ok));
        assert_eq!(missing, vec!["wp_options(autoload)".to_string()]);

        let opts_ok = vec!["option_id".to_string(), "autoload".to_string()];
        assert!(find_missing_wp_indexes("wp_", Some(&opts_ok), Some(&postmeta_ok)).is_empty());

        let both_missing = find_missing_wp_indexes("awx_", Some(&[]), Some(&[]));
        assert_eq!(
            both_missing,
            vec![
                "awx_options(autoload)".to_string(),
                "awx_postmeta(meta_key(191))".to_string()
            ]
        );

        assert!(find_missing_wp_indexes("wp_", None, None).is_empty());
    }
}
