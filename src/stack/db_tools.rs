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
use crate::security::host::read_limited;
use crate::stack::stage_mariadb_config;
use crate::util::output::OutputContext;
use crate::util::tx::ConfigTransaction;

#[derive(Debug, Serialize)]
pub struct DbTuneReport {
    pub uptime_secs: u64,
    pub innodb_buffer_pool_reads: u64,
    pub innodb_buffer_pool_read_requests: u64,
    pub buffer_pool_hit_ratio_pct: f64,
    pub created_tmp_disk_tables: u64,
    pub tmp_disk_table_ratio_pct: f64,
    pub max_used_connections: u64,
    pub threads_created: u64,
    pub opened_tables: u64,
    pub max_possible_ram_mb: f64,
    pub ram_limit_85pct_mb: f64,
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
        DbSubcommand::Slowlog { domain, lines } => db_slowlog(domain, lines, global, out),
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
    let physical_ram_mb = detect_hardware(ProfileName::Auto).total_ram_mb;
    let sites = StateDb::open_default()
        .and_then(|db| db.list_sites())
        .unwrap_or_default();
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(&cfg, &sites, hw.has_zram),
    );

    let status = query_mariadb_status().unwrap_or_default();
    let status_u64 = |key: &str| {
        status
            .get(key)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let uptime_secs = status_u64("Uptime");
    let read_req_u64 = status_u64("Innodb_buffer_pool_read_requests");
    let reads_u64 = status_u64("Innodb_buffer_pool_reads");
    let hit_ratio = if read_req_u64 > 0 {
        ((read_req_u64 as f64 - reads_u64 as f64) / read_req_u64 as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        100.0
    };

    let tmp_tables = status_u64("Created_tmp_tables");
    let tmp_disk = status_u64("Created_tmp_disk_tables");
    let tmp_disk_ratio = if tmp_tables > 0 {
        (tmp_disk as f64 / tmp_tables as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let max_used = status_u64("Max_used_connections");
    let threads_created = status_u64("Threads_created");
    let opened_tables = status_u64("Opened_tables");
    let max_possible_ram_mb = estimate_mariadb_max_ram_mb(&computed);
    let ram_limit_85pct_mb = (physical_ram_mb as f64 * 0.85 * 10.0).round() / 10.0;

    let mut tx = ConfigTransaction::default_new();
    stage_mariadb_config(&mut tx, &computed)?;

    if global.dry_run {
        out.print_dry_run(&tx.dry_run_steps());
        return Ok(());
    }

    if apply {
        check_mariadb_ram_safety(max_possible_ram_mb, physical_ram_mb)?;
        tx.commit()?;
    }

    let report = DbTuneReport {
        uptime_secs,
        innodb_buffer_pool_reads: reads_u64,
        innodb_buffer_pool_read_requests: read_req_u64,
        buffer_pool_hit_ratio_pct: (hit_ratio * 100.0).round() / 100.0,
        created_tmp_disk_tables: tmp_disk,
        tmp_disk_table_ratio_pct: (tmp_disk_ratio * 100.0).round() / 100.0,
        max_used_connections: max_used,
        threads_created,
        opened_tables,
        max_possible_ram_mb,
        ram_limit_85pct_mb,
        configured_pool_mb: computed.innodb_buffer_pool_size_mb,
        recommended_pool_mb: computed.innodb_buffer_pool_size_mb,
        recommended_max_connections: computed.mariadb_max_connections,
        applied: apply,
    };

    if global.json {
        out.print_json_ok(&report);
    } else {
        out.info(format!(
            "MariaDB analysis (uptime {}s): InnoDB hit ratio {:.2}% (reads={}/{}), tmp disk ratio {:.2}% ({}), peak connections {}, threads_created {}, opened_tables {}",
            report.uptime_secs,
            report.buffer_pool_hit_ratio_pct,
            report.innodb_buffer_pool_reads,
            report.innodb_buffer_pool_read_requests,
            report.tmp_disk_table_ratio_pct,
            report.created_tmp_disk_tables,
            report.max_used_connections,
            report.threads_created,
            report.opened_tables
        ));
        out.info(format!(
            "Worst-case MariaDB RAM: {:.1} MB / {:.1} MB safety limit (85% of {} MB)",
            report.max_possible_ram_mb, report.ram_limit_85pct_mb, physical_ram_mb
        ));
        out.info(format!(
            "Recommended InnoDB buffer pool: {}M, max_connections: {} (applied: {})",
            report.recommended_pool_mb, report.recommended_max_connections, report.applied
        ));
    }
    Ok(())
}

/// Worst-case MariaDB memory using the global and per-thread buffer values rendered in 99-awxops.cnf.
fn estimate_mariadb_max_ram_mb(p: &crate::config::profile::ComputedProfile) -> f64 {
    // sort_buffer (512K) + read_buffer (256K) + read_rnd_buffer (512K) + join_buffer (512K)
    const PER_THREAD_MB: f64 = 1.75;
    let global_mb = (p.innodb_buffer_pool_size_mb
        + p.innodb_log_buffer_size_mb
        + p.aria_pagecache_buffer_size_mb) as f64;
    let total = global_mb + (p.mariadb_max_connections as f64) * PER_THREAD_MB;
    (total * 10.0).round() / 10.0
}

fn check_mariadb_ram_safety(max_possible_ram_mb: f64, physical_ram_mb: u64) -> Result<()> {
    let limit_mb = physical_ram_mb as f64 * 0.85;
    if max_possible_ram_mb >= limit_mb {
        return Err(AwxError::OomRisk(format!(
            "Refusing to apply MariaDB tuning: worst-case memory ({max_possible_ram_mb:.1} MB) reaches or exceeds 85% of physical RAM ({limit_mb:.1} MB of {physical_ram_mb} MB)."
        )));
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
                expired_transients_cleaned =
                    query_scalar_u64(db_name, "SELECT ROW_COUNT()").unwrap_or(0);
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
                if r.autoload_warning {
                    " [HIGH >800KB]"
                } else {
                    ""
                },
                r.myisam_tables.len(),
                r.converted_tables.len()
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct SlowlogPattern {
    pub fingerprint: String,
    pub count: usize,
    pub total_time_secs: f64,
    pub max_time_secs: f64,
    pub avg_time_secs: f64,
    pub rows_examined_total: u64,
    pub schemas: Vec<String>,
}

#[derive(Debug, Clone)]
struct SlowlogEntry {
    schema: Option<String>,
    query_time: f64,
    rows_examined: u64,
    sql: String,
}

fn parse_slowlog_kv(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = line[idx + key.len()..].trim_start();
    let val = rest.split_whitespace().next()?;
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn normalize_sql_pattern(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    let mut last_space = true;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push('?');
            last_space = false;
            continue;
        }
        if c.is_ascii_digit()
            && (out.is_empty()
                || out.ends_with(|p: char| !p.is_ascii_alphanumeric() && p != '_' && p != '$'))
        {
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            out.push('?');
            last_space = false;
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            i += 1;
            continue;
        }
        out.push(c);
        last_space = false;
        i += 1;
    }
    out.trim().trim_end_matches(';').trim().to_string()
}

fn parse_slowlog_entries(raw: &str) -> Vec<SlowlogEntry> {
    let mut entries = Vec::new();
    let mut current_schema: Option<String> = None;
    let mut entry_schema: Option<String> = None;
    let mut query_time: Option<f64> = None;
    let mut rows_examined: u64 = 0;
    let mut sql_lines: Vec<&str> = Vec::new();

    let flush = |entries: &mut Vec<SlowlogEntry>,
                 qt: &mut Option<f64>,
                 re: &mut u64,
                 es: &mut Option<String>,
                 lines: &mut Vec<&str>| {
        if let Some(t) = qt.take() {
            let sql = lines.join(" ").trim().to_string();
            if !sql.is_empty() {
                entries.push(SlowlogEntry {
                    schema: es.take(),
                    query_time: t,
                    rows_examined: *re,
                    sql,
                });
            }
        }
        *re = 0;
        *es = None;
        lines.clear();
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if trimmed.starts_with("# Time:") {
                flush(
                    &mut entries,
                    &mut query_time,
                    &mut rows_examined,
                    &mut entry_schema,
                    &mut sql_lines,
                );
            } else if trimmed.starts_with("# Query_time:") {
                flush(
                    &mut entries,
                    &mut query_time,
                    &mut rows_examined,
                    &mut entry_schema,
                    &mut sql_lines,
                );
                query_time = parse_slowlog_kv(trimmed, "Query_time:").and_then(|v| v.parse().ok());
                rows_examined = parse_slowlog_kv(trimmed, "Rows_examined:")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if let Some(schema) = parse_slowlog_kv(trimmed, "Schema:") {
                    current_schema = Some(schema.clone());
                    entry_schema = Some(schema);
                } else {
                    entry_schema = current_schema.clone();
                }
            } else if let Some(schema) = parse_slowlog_kv(trimmed, "Schema:") {
                current_schema = Some(schema.clone());
                entry_schema = Some(schema);
            }
            continue;
        }
        if query_time.is_some() {
            if let Some(rest) = trimmed
                .strip_prefix("use ")
                .or_else(|| trimmed.strip_prefix("USE "))
            {
                let db = rest.trim().trim_end_matches(';').trim().trim_matches('`');
                if !db.is_empty() {
                    current_schema = Some(db.to_string());
                    entry_schema = Some(db.to_string());
                    continue;
                }
            }
            if trimmed.starts_with("SET timestamp=") {
                continue;
            }
            sql_lines.push(trimmed);
        }
    }
    flush(
        &mut entries,
        &mut query_time,
        &mut rows_examined,
        &mut entry_schema,
        &mut sql_lines,
    );
    entries
}

fn rank_slowlog_patterns(
    raw: &str,
    schema_filter: Option<&str>,
    limit: usize,
) -> Vec<SlowlogPattern> {
    #[derive(Default)]
    struct Acc {
        count: usize,
        total_time: f64,
        max_time: f64,
        rows_examined: u64,
        schemas: std::collections::BTreeSet<String>,
    }
    let mut map: BTreeMap<String, Acc> = BTreeMap::new();
    for entry in parse_slowlog_entries(raw) {
        if let Some(filter) = schema_filter {
            match entry.schema.as_deref() {
                Some(s) if s.eq_ignore_ascii_case(filter) => {}
                _ => continue,
            }
        }
        let fp = normalize_sql_pattern(&entry.sql);
        if fp.is_empty() {
            continue;
        }
        let acc = map.entry(fp).or_default();
        acc.count += 1;
        acc.total_time += entry.query_time;
        if entry.query_time > acc.max_time {
            acc.max_time = entry.query_time;
        }
        acc.rows_examined += entry.rows_examined;
        if let Some(s) = entry.schema {
            acc.schemas.insert(s);
        }
    }

    let mut ranked: Vec<SlowlogPattern> = map
        .into_iter()
        .map(|(fingerprint, acc)| {
            let avg = if acc.count > 0 {
                acc.total_time / acc.count as f64
            } else {
                0.0
            };
            SlowlogPattern {
                fingerprint,
                count: acc.count,
                total_time_secs: (acc.total_time * 1000.0).round() / 1000.0,
                max_time_secs: (acc.max_time * 1000.0).round() / 1000.0,
                avg_time_secs: (avg * 1000.0).round() / 1000.0,
                rows_examined_total: acc.rows_examined,
                schemas: acc.schemas.into_iter().collect(),
            }
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.total_time_secs
            .total_cmp(&a.total_time_secs)
            .then_with(|| b.count.cmp(&a.count))
    });
    ranked.truncate(limit);
    ranked
}

fn db_slowlog(
    domain: Option<String>,
    lines: usize,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let schema_filter = if let Some(ref d) = domain {
        let db = StateDb::open_default()?;
        let site = db.get_site_required(d)?;
        site.db_name
    } else {
        None
    };

    let path = Path::new("/var/log/mysql/mariadb-slow.log");
    if !path.exists() {
        if global.json {
            out.print_json_ok(&serde_json::json!({
                "entries": [],
                "path": path.display().to_string(),
                "schema_filter": schema_filter,
            }));
        } else {
            out.info("No MariaDB slow query log entries found.");
        }
        return Ok(());
    }
    let raw = fs::read_to_string(path)?;
    let entries = rank_slowlog_patterns(&raw, schema_filter.as_deref(), lines);

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "path": path.display().to_string(),
            "schema_filter": schema_filter,
            "entries": entries,
        }));
    } else if entries.is_empty() {
        out.info("No matching MariaDB slow query patterns found.");
    } else {
        for e in &entries {
            out.info(format!(
                "count={} total={:.3}s avg={:.3}s max={:.3}s rows={} | {}",
                e.count,
                e.total_time_secs,
                e.avg_time_secs,
                e.max_time_secs,
                e.rows_examined_total,
                e.fingerprint
            ));
        }
    }
    Ok(())
}

fn run_mariadb_stdin(args: &[&str], sql: &str) -> Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("mariadb")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "mariadb".to_string(),
            detail: e.to_string(),
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        let mut buf = sql.to_string();
        if !buf.ends_with('\n') {
            buf.push('\n');
        }
        stdin
            .write_all(buf.as_bytes())
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: "mariadb".to_string(),
                detail: e.to_string(),
            })?;
    }
    let out = child
        .wait_with_output()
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

pub fn run_mariadb_admin_sql(sql: &str) -> Result<String> {
    run_mariadb_stdin(&["-N", "-B"], sql)
}

fn run_mariadb_exec(db: &str, sql: &str) -> Result<String> {
    run_mariadb_stdin(&["-N", "-B", db], sql)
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

pub fn detect_wp_table_prefix(webroot: &Path) -> Option<String> {
    let wp_cfg = read_limited(&webroot.join("wp-config.php")).ok()?;
    for line in String::from_utf8_lossy(&wp_cfg).lines() {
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

    #[test]
    fn ranks_and_filters_slowlog_patterns() {
        let log = "\
# Time: 261227 10:00:01
# User@Host: wp_a[wp_a] @ localhost []
# Thread_id: 10  Schema: wp_a  QC_hit: No
# Query_time: 1.500  Lock_time: 0.001  Rows_sent: 1  Rows_examined: 500
SET timestamp=1798365601;
SELECT * FROM wp_options WHERE option_name = 'foo';
# Query_time: 2.000  Lock_time: 0.002  Rows_sent: 1  Rows_examined: 700
SET timestamp=1798365602;
SELECT * FROM wp_options WHERE option_name = 'bar';
# Thread_id: 11  Schema: wp_b  QC_hit: No
# Query_time: 5.000  Lock_time: 0.000  Rows_sent: 10  Rows_examined: 9000
SET timestamp=1798365603;
SELECT ID FROM wp_posts WHERE post_author = 42;
";
        let all = rank_slowlog_patterns(log, None, 10);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].total_time_secs, 5.0);
        assert_eq!(
            all[0].fingerprint,
            "SELECT ID FROM wp_posts WHERE post_author = ?"
        );
        assert_eq!(all[1].count, 2);
        assert_eq!(all[1].total_time_secs, 3.5);
        assert_eq!(all[1].rows_examined_total, 1200);
        assert_eq!(
            all[1].fingerprint,
            "SELECT * FROM wp_options WHERE option_name = ?"
        );

        let only_a = rank_slowlog_patterns(log, Some("wp_a"), 10);
        assert_eq!(only_a.len(), 1);
        assert_eq!(only_a[0].schemas, vec!["wp_a".to_string()]);
    }

    #[test]
    fn enforces_mariadb_85pct_ram_safety_check() {
        let hw_1gb = crate::config::profile::HardwareInfo {
            total_ram_mb: 1024,
            cpu_cores: 1,
            storage_kind: crate::config::profile::StorageKind::Ssd,
            page_size_bytes: 4096,
            arch: "x86_64".to_string(),
            has_zram: true,
        };
        let p_1gb = compute_profile(&hw_1gb, &crate::config::profile::ScalingOptions::default());
        let est_1gb = estimate_mariadb_max_ram_mb(&p_1gb);
        assert!(check_mariadb_ram_safety(est_1gb, 1024).is_ok());

        let hw_16gb = crate::config::profile::HardwareInfo {
            total_ram_mb: 16384,
            ..hw_1gb
        };
        let p_16gb = compute_profile(&hw_16gb, &crate::config::profile::ScalingOptions::default());
        let est_16gb = estimate_mariadb_max_ram_mb(&p_16gb);
        let err = check_mariadb_ram_safety(est_16gb, 1024).unwrap_err();
        assert_eq!(err.exit_code(), 4);
        assert!(err.to_string().contains("85%"));
    }
}
