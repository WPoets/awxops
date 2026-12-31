use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;

use crate::error::{AwxError, Result};
use crate::util::output::PlanStep;

#[derive(Debug, Clone)]
pub enum StagedOp {
    Write {
        path: PathBuf,
        content: Vec<u8>,
        mode: u32,
    },
    Symlink {
        source: PathBuf,
        target: PathBuf,
    },
    Remove {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ValidationTarget {
    Nginx,
    PhpFpm(String),
    Sshd,
    MariaDb,
    Redis,
}

#[derive(Debug, Clone)]
pub struct ServiceReload {
    pub unit: String,
    pub restart: bool,
}

#[derive(Debug, Clone)]
enum SnapshotEntry {
    Absent,
    File { content: Vec<u8>, mode: u32 },
    Symlink { target: PathBuf },
}

#[derive(Debug)]
pub struct ConfigTransaction {
    pub id: String,
    pub backup_dir: PathBuf,
    pub stage_dir: PathBuf,
    pub ops: Vec<StagedOp>,
    pub validators: Vec<ValidationTarget>,
    pub reloads: Vec<ServiceReload>,
    pub health_urls: Vec<String>,
    snapshots: BTreeMap<PathBuf, SnapshotEntry>,
    committed: bool,
}

impl ConfigTransaction {
    pub fn new(backup_root: &Path, stage_root: &Path) -> Self {
        let ts = Utc::now().format("%Y%m%d-%H%M%S-%3f").to_string();
        let id = format!("tx-{ts}-{}", std::process::id());
        Self {
            backup_dir: backup_root.join(&id),
            stage_dir: stage_root.join(&id),
            id,
            ops: Vec::new(),
            validators: Vec::new(),
            reloads: Vec::new(),
            health_urls: Vec::new(),
            snapshots: BTreeMap::new(),
            committed: false,
        }
    }

    pub fn default_new() -> Self {
        Self::new(
            Path::new("/var/backups/awxops"),
            Path::new("/var/lib/awxops/stage"),
        )
    }

    pub fn write_file(&mut self, path: impl Into<PathBuf>, content: impl Into<Vec<u8>>, mode: u32) {
        self.ops.push(StagedOp::Write {
            path: path.into(),
            content: content.into(),
            mode,
        });
    }

    pub fn symlink(&mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) {
        self.ops.push(StagedOp::Symlink {
            source: source.into(),
            target: target.into(),
        });
    }

    pub fn remove_file(&mut self, path: impl Into<PathBuf>) {
        self.ops.push(StagedOp::Remove { path: path.into() });
    }

    pub fn add_validator(&mut self, v: ValidationTarget) {
        if !self.validators.contains(&v) {
            self.validators.push(v);
        }
    }

    pub fn add_reload(&mut self, unit: impl Into<String>, restart: bool) {
        let unit = unit.into();
        if !self.reloads.iter().any(|r| r.unit == unit) {
            self.reloads.push(ServiceReload { unit, restart });
        }
    }

    #[allow(dead_code)]
    pub fn add_health_url(&mut self, url: impl Into<String>) {
        let url = url.into();
        if !self.health_urls.contains(&url) {
            self.health_urls.push(url);
        }
    }

    /// Build dry-run plan steps without touching the filesystem.
    pub fn dry_run_steps(&self) -> Vec<PlanStep> {
        let mut steps = Vec::new();
        for op in &self.ops {
            match op {
                StagedOp::Write { path, content, .. } => {
                    let old = fs::read_to_string(path).ok();
                    let new = String::from_utf8_lossy(content).to_string();
                    let diff = compute_simple_diff(old.as_deref(), &new);
                    steps.push(PlanStep::Write {
                        path: path.display().to_string(),
                        diff: Some(diff),
                    });
                }
                StagedOp::Symlink { source, target } => steps.push(PlanStep::Symlink {
                    source: source.display().to_string(),
                    target: target.display().to_string(),
                }),
                StagedOp::Remove { path } => steps.push(PlanStep::Remove {
                    path: path.display().to_string(),
                }),
            }
        }
        for v in &self.validators {
            let cmd = match v {
                ValidationTarget::Nginx => "nginx -t (staged mount namespace)".to_string(),
                ValidationTarget::PhpFpm(ver) => {
                    format!("php-fpm{ver} -t (staged mount namespace)")
                }
                ValidationTarget::Sshd => "sshd -t (staged)".to_string(),
                ValidationTarget::MariaDb => "mariadb-admin ping (post-restart)".to_string(),
                ValidationTarget::Redis => "redis-cli ping (post-restart)".to_string(),
            };
            steps.push(PlanStep::Run { command: cmd });
        }
        for r in &self.reloads {
            let action = if r.restart { "restart" } else { "reload" };
            steps.push(PlanStep::Run {
                command: format!("systemctl {action} {}", r.unit),
            });
        }
        steps
    }

    /// Execute: Snapshot -> Stage -> Validate -> Swap -> Reload -> Healthcheck.
    /// Automatically rolls back on failure in steps 4-6.
    pub fn commit(&mut self) -> Result<()> {
        // Another transaction would change files while this one copies and validates them
        let _lock = crate::util::lock::config()?;

        // 1. Snapshot current target files
        self.snapshot_targets()?;

        // 2. Stage affected config trees + 3. Validate before touching live files
        if let Err(e) = self.stage_and_validate() {
            let _ = fs::remove_dir_all(&self.stage_dir);
            return Err(e);
        }
        let _ = fs::remove_dir_all(&self.stage_dir);

        // 4. Atomic swap
        if let Err(e) = self.apply_atomic_swaps() {
            self.rollback();
            return Err(e);
        }

        // 5. Reload / restart services + 6. Health checks
        if let Err(e) = self.reload_and_healthcheck() {
            self.rollback();
            self.reload_services_best_effort();
            return Err(e);
        }

        self.committed = true;
        tracing::debug!(tx_id = %self.id, "ConfigTransaction committed");
        Ok(())
    }

    /// Commit file swaps only without invoking systemctl (useful in tests or pre-start setup).
    #[allow(dead_code)]
    pub fn commit_files_only(&mut self) -> Result<()> {
        self.snapshot_targets()?;
        if let Err(e) = self.apply_atomic_swaps() {
            self.rollback();
            return Err(e);
        }
        self.committed = true;
        tracing::debug!(tx_id = %self.id, "ConfigTransaction committed");
        Ok(())
    }

    fn snapshot_targets(&mut self) -> Result<()> {
        fs::create_dir_all(&self.backup_dir)?;
        for op in &self.ops {
            let path = match op {
                StagedOp::Write { path, .. }
                | StagedOp::Symlink { target: path, .. }
                | StagedOp::Remove { path } => path,
            };
            if self.snapshots.contains_key(path) {
                continue;
            }
            let entry = match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = fs::read_link(path)?;
                    SnapshotEntry::Symlink { target }
                }
                Ok(meta) if meta.file_type().is_file() => {
                    let content = fs::read(path)?;
                    let mode = meta.permissions().mode() & 0o7777;
                    let rel = path.strip_prefix("/").unwrap_or(path);
                    let bak_path = self.backup_dir.join(rel);
                    if let Some(parent) = bak_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&bak_path, &content)?;
                    let _ = fs::set_permissions(&bak_path, fs::Permissions::from_mode(mode));
                    SnapshotEntry::File { content, mode }
                }
                _ => SnapshotEntry::Absent,
            };
            self.snapshots.insert(path.clone(), entry);
        }
        Ok(())
    }

    fn stage_and_validate(&self) -> Result<()> {
        let needs_nginx = self.validators.contains(&ValidationTarget::Nginx);
        let php_versions: Vec<String> = self
            .validators
            .iter()
            .filter_map(|v| match v {
                ValidationTarget::PhpFpm(ver) => Some(ver.clone()),
                _ => None,
            })
            .collect();
        let needs_sshd = self.validators.contains(&ValidationTarget::Sshd);

        if !needs_nginx && php_versions.is_empty() && !needs_sshd {
            return Ok(());
        }

        fs::create_dir_all(&self.stage_dir)?;

        if needs_nginx {
            // `nginx -t` opens every log file, but doesn't create their folders
            #[cfg(target_os = "linux")]
            crate::stack::ensure_waf_log()?;
            let live_nginx = Path::new("/etc/nginx");
            let staged_nginx = self.stage_dir.join("etc/nginx");
            if live_nginx.exists() {
                copy_dir_recursive(live_nginx, &staged_nginx)?;
            } else {
                fs::create_dir_all(&staged_nginx)?;
            }
        }

        for ver in &php_versions {
            let live_php = PathBuf::from(format!("/etc/php/{ver}/fpm"));
            let staged_php = self.stage_dir.join(format!("etc/php/{ver}/fpm"));
            if live_php.exists() {
                copy_dir_recursive(&live_php, &staged_php)?;
            } else {
                fs::create_dir_all(&staged_php)?;
            }
        }

        if needs_sshd {
            let live_ssh = Path::new("/etc/ssh");
            let staged_ssh = self.stage_dir.join("etc/ssh");
            if live_ssh.exists() {
                copy_dir_recursive(live_ssh, &staged_ssh)?;
            } else {
                fs::create_dir_all(&staged_ssh)?;
            }
        }

        // Apply staged ops inside stage_dir
        for op in &self.ops {
            let target_rel = match op {
                StagedOp::Write { path, .. }
                | StagedOp::Symlink { target: path, .. }
                | StagedOp::Remove { path } => path.strip_prefix("/").unwrap_or(path),
            };
            // Only mirror ops inside the staged trees (/etc/nginx, /etc/php, /etc/ssh)
            let s = target_rel.to_string_lossy();
            if !(s.starts_with("etc/nginx/")
                || s.starts_with("etc/php/")
                || s.starts_with("etc/ssh/"))
            {
                continue;
            }
            let staged_target = self.stage_dir.join(target_rel);
            match op {
                StagedOp::Write { content, mode, .. } => {
                    if let Some(parent) = staged_target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&staged_target, content)?;
                    fs::set_permissions(&staged_target, fs::Permissions::from_mode(*mode))?;
                }
                StagedOp::Symlink { source, .. } => {
                    if let Some(parent) = staged_target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = fs::remove_file(&staged_target);
                    std::os::unix::fs::symlink(source, &staged_target)?;
                }
                StagedOp::Remove { .. } => {
                    let _ = fs::remove_file(&staged_target);
                }
            }
        }

        // Run syntax validators in a private mount namespace on Linux
        if needs_nginx {
            validate_in_mount_ns(
                &self.stage_dir.join("etc/nginx"),
                Path::new("/etc/nginx"),
                "nginx",
                &["-t"],
            )?;
        }
        for ver in &php_versions {
            let live_path = PathBuf::from(format!("/etc/php/{ver}/fpm"));
            let staged_path = self.stage_dir.join(format!("etc/php/{ver}/fpm"));
            let bin = format!("php-fpm{ver}");
            validate_in_mount_ns(&staged_path, &live_path, &bin, &["-t"])?;
        }
        if needs_sshd {
            // `sshd -t` needs it as well. With socket activation (Ubuntu 24.04), systemd makes it
            // at the first login after a restart.
            #[cfg(target_os = "linux")]
            fs::create_dir_all("/run/sshd")?;
            validate_in_mount_ns(
                &self.stage_dir.join("etc/ssh"),
                Path::new("/etc/ssh"),
                "sshd",
                &["-t"],
            )?;
        }

        Ok(())
    }

    fn apply_atomic_swaps(&self) -> Result<()> {
        for op in &self.ops {
            match op {
                StagedOp::Write {
                    path,
                    content,
                    mode,
                } => {
                    atomic_write_file(path, content, *mode)?;
                }
                StagedOp::Symlink { source, target } => {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let tmp_link = hidden_tmp_path(target)?;
                    let _ = fs::remove_file(&tmp_link);
                    std::os::unix::fs::symlink(source, &tmp_link)?;
                    fs::rename(&tmp_link, target)?;
                }
                StagedOp::Remove { path } => {
                    if path.exists() || path.is_symlink() {
                        fs::remove_file(path)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn reload_and_healthcheck(&self) -> Result<()> {
        for r in &self.reloads {
            let action = if r.restart { "restart" } else { "reload" };
            let out = Command::new("systemctl")
                .args([action, &r.unit])
                .output()
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: format!("systemctl {action} {}", r.unit),
                    detail: e.to_string(),
                })?;
            if !out.status.success() {
                return Err(AwxError::ConfigValidationFailed {
                    message: format!("systemctl {action} {} failed", r.unit),
                    detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                });
            }

            let active = Command::new("systemctl")
                .args(["is-active", "--quiet", &r.unit])
                .status()
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: format!("systemctl is-active {}", r.unit),
                    detail: e.to_string(),
                })?;
            if !active.success() {
                return Err(AwxError::ConfigValidationFailed {
                    message: format!("{} is not active after {action}", r.unit),
                    detail: String::new(),
                });
            }
        }

        if self.validators.contains(&ValidationTarget::MariaDb) {
            wait_for_service_ping("mariadb-admin", &["ping"], 30)?;
        }
        if self.validators.contains(&ValidationTarget::Redis) {
            wait_for_service_ping(
                "redis-cli",
                &["-s", "/run/redis/redis-server.sock", "ping"],
                30,
            )?;
        }
        for v in &self.validators {
            if let ValidationTarget::PhpFpm(ver) = v {
                let sock = PathBuf::from(format!("/run/php/php{ver}-fpm-ping.sock"));
                if sock.exists() {
                    wait_for_fpm_ping(&sock, 10)?;
                }
            }
        }
        if !self.health_urls.is_empty() {
            for url in &self.health_urls {
                wait_for_http_health(url, 10)?;
            }
        } else if self.validators.contains(&ValidationTarget::Nginx) {
            wait_for_http_health("http://127.0.0.1/", 10)?;
        }

        Ok(())
    }

    fn reload_services_best_effort(&self) {
        for r in &self.reloads {
            let action = if r.restart { "restart" } else { "reload" };
            let _ = Command::new("systemctl").args([action, &r.unit]).status();
        }
    }

    pub fn rollback(&self) {
        for (path, entry) in &self.snapshots {
            match entry {
                SnapshotEntry::File { content, mode } => {
                    let _ = atomic_write_file(path, content, *mode);
                }
                SnapshotEntry::Symlink { target } => {
                    if let Some(parent) = path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Ok(tmp_link) = hidden_tmp_path(path) {
                        let _ = fs::remove_file(&tmp_link);
                        if std::os::unix::fs::symlink(target, &tmp_link).is_ok() {
                            let _ = fs::rename(&tmp_link, path);
                        }
                    }
                }
                SnapshotEntry::Absent => {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    #[cfg(test)]
    fn commit_with_health_check<F>(&mut self, check: F) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        self.snapshot_targets()?;
        if let Err(e) = self.apply_atomic_swaps() {
            self.rollback();
            return Err(e);
        }
        if let Err(e) = check() {
            self.rollback();
            return Err(e);
        }
        self.committed = true;
        Ok(())
    }
}

pub fn atomic_write_file(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = hidden_tmp_path(path)?;
    {
        // Some folders belong to a site's user, who could have put a symlink here
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn hidden_tmp_path(target: &Path) -> Result<PathBuf> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AwxError::Runtime(format!("Invalid target path: {}", target.display())))?;
    Ok(parent.join(format!(".{name}.awxops-tmp")))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            let _ = fs::remove_file(&dst_path);
            std::os::unix::fs::symlink(link_target, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_in_mount_ns(staged: &Path, live: &Path, bin: &str, args: &[&str]) -> Result<()> {
    use nix::mount::{mount, MsFlags};
    use nix::sched::{unshare, CloneFlags};
    use std::os::unix::process::CommandExt;

    let staged_owned = staged.to_path_buf();
    let live_owned = live.to_path_buf();

    let mut cmd = Command::new(bin);
    cmd.args(args);
    unsafe {
        cmd.pre_exec(move || {
            unshare(CloneFlags::CLONE_NEWNS).map_err(std::io::Error::other)?;
            mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                None::<&str>,
            )
            .map_err(std::io::Error::other)?;
            mount(
                Some(staged_owned.as_path()),
                live_owned.as_path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(std::io::Error::other)?;
            Ok(())
        });
    }

    let out = cmd.output().map_err(|e| AwxError::ConfigValidationFailed {
        message: format!("{bin} {} failed to execute", args.join(" ")),
        detail: e.to_string(),
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(AwxError::ConfigValidationFailed {
            message: format!("{bin} {} failed", args.join(" ")),
            detail,
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn validate_in_mount_ns(_staged: &Path, _live: &Path, bin: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(bin).args(args).output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(AwxError::ConfigValidationFailed {
            message: format!("{bin} {} failed", args.join(" ")),
            detail: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        }),
        Err(e) => Err(AwxError::ConfigValidationFailed {
            message: format!("{bin} validation unavailable on non-Linux host"),
            detail: e.to_string(),
        }),
    }
}

fn wait_for_service_ping(bin: &str, args: &[&str], timeout_secs: u64) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let ok = Command::new(bin)
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(AwxError::ConfigValidationFailed {
                message: format!("{bin} failed health check within {timeout_secs}s"),
                detail: String::new(),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// A FastCGI GET request for one of PHP-FPM's own pages, such as `/fpm-ping`.
pub fn build_fcgi_request(path: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(128);
    // FCGI_BEGIN_REQUEST (version=1, type=1, req_id=1, content_len=8, pad=0, res=0)
    pkt.extend_from_slice(&[1, 1, 0, 1, 0, 8, 0, 0]);
    // role=FCGI_RESPONDER (1), flags=0
    pkt.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);

    let mut params = Vec::new();
    for (k, v) in [
        ("REQUEST_METHOD", "GET"),
        ("SCRIPT_NAME", path),
        ("SCRIPT_FILENAME", path),
    ] {
        params.push(k.len() as u8);
        params.push(v.len() as u8);
        params.extend_from_slice(k.as_bytes());
        params.extend_from_slice(v.as_bytes());
    }
    let len = params.len() as u16;
    // FCGI_PARAMS (type=4)
    pkt.extend_from_slice(&[1, 4, 0, 1, (len >> 8) as u8, len as u8, 0, 0]);
    pkt.extend_from_slice(&params);
    // Terminating empty FCGI_PARAMS
    pkt.extend_from_slice(&[1, 4, 0, 1, 0, 0, 0, 0]);
    pkt
}

fn wait_for_fpm_ping(sock: &Path, timeout_secs: u64) -> Result<()> {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let req = build_fcgi_request("/fpm-ping");
    loop {
        if let Ok(mut stream) = UnixStream::connect(sock) {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            if stream.write_all(&req).is_ok() {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf);
                if String::from_utf8_lossy(&buf).contains("pong") {
                    return Ok(());
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(AwxError::ConfigValidationFailed {
                message: format!(
                    "PHP-FPM /fpm-ping failed on {} within {timeout_secs}s",
                    sock.display()
                ),
                detail: String::new(),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn wait_for_http_health(url: &str, timeout_secs: u64) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AwxError::Runtime(format!("Failed creating HTTP healthcheck runtime: {e}")))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| AwxError::Runtime(format!("Failed building HTTP healthcheck client: {e}")))?;

    loop {
        let last_err = match rt.block_on(async { client.get(url).send().await }) {
            Ok(resp) if resp.status().as_u16() < 500 => return Ok(()),
            Ok(resp) => format!("HTTP {}", resp.status()),
            // The catch-all server answers `return 444`: Nginx accepts the request, then closes the
            // connection without a reply. On a server with no sites yet, that is the healthy answer.
            Err(e) if !e.is_connect() && !e.is_timeout() => return Ok(()),
            Err(e) => e.to_string(),
        };
        if std::time::Instant::now() >= deadline {
            return Err(AwxError::ConfigValidationFailed {
                message: format!("Health check failed for {url} within {timeout_secs}s"),
                detail: last_err,
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn compute_simple_diff(old: Option<&str>, new: &str) -> String {
    match old {
        None => format!("+++ new file ({} bytes)", new.len()),
        Some(o) if o == new => "(unchanged)".to_string(),
        Some(o) => {
            let old_lines: Vec<&str> = o.lines().collect();
            let new_lines: Vec<&str> = new.lines().collect();
            let mut out = Vec::new();
            let max_len = old_lines.len().max(new_lines.len());
            for i in 0..max_len {
                match (old_lines.get(i), new_lines.get(i)) {
                    (Some(a), Some(b)) if a == b => {}
                    (Some(a), Some(b)) => {
                        out.push(format!("-{a}"));
                        out.push(format!("+{b}"));
                    }
                    (Some(a), None) => out.push(format!("-{a}")),
                    (None, Some(b)) => out.push(format!("+{b}")),
                    (None, None) => {}
                }
            }
            if out.is_empty() {
                "(whitespace diff)".to_string()
            } else {
                out.join("\n")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_health_accepts_a_444_but_not_a_closed_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            use std::io::Read;
            let (mut conn, _) = listener.accept().unwrap();
            let _ = conn.read(&mut [0u8; 1024]);
            // Dropping the connection without a reply is what `return 444` does
        });
        assert!(wait_for_http_health(&url, 2).is_ok());
        server.join().unwrap();
        assert!(wait_for_http_health(&url, 0).is_err());
    }
    use tempfile::TempDir;

    #[test]
    fn test_atomic_swap_and_rollback() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("nginx/sites-available/example.com");
        atomic_write_file(&target, b"original", 0o644).unwrap();

        let mut tx = ConfigTransaction::new(&tmp.path().join("bak"), &tmp.path().join("stage"));
        tx.write_file(&target, b"broken-update", 0o644);
        tx.commit_files_only().unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "broken-update");

        tx.rollback();
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
    }

    #[test]
    fn test_failed_validation_preserves_live_file() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("test.conf");
        atomic_write_file(&target, b"live-good", 0o644).unwrap();

        let mut tx = ConfigTransaction::new(&tmp.path().join("bak"), &tmp.path().join("stage"));
        tx.write_file(&target, b"bad-new", 0o644);
        // Force a validation error by requesting a non-existent validator binary via PhpFpm
        tx.add_validator(ValidationTarget::PhpFpm("99.99".to_string()));
        let res = tx.commit();
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().exit_code(), 4);
        assert_eq!(fs::read_to_string(&target).unwrap(), "live-good");
    }

    #[test]
    fn test_rollback_preserves_mode_and_symlink_on_failed_healthcheck() {
        let tmp = TempDir::new().unwrap();
        let htpasswd = tmp.path().join("htpasswd");
        atomic_write_file(&htpasswd, b"old-secret", 0o640).unwrap();

        let avail = tmp.path().join("sites-available/example.com");
        let enabled = tmp.path().join("sites-enabled/example.com");
        atomic_write_file(&avail, b"server {}", 0o644).unwrap();
        fs::create_dir_all(enabled.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&avail, &enabled).unwrap();

        let mut tx = ConfigTransaction::new(&tmp.path().join("bak"), &tmp.path().join("stage"));
        tx.write_file(&htpasswd, b"new-secret", 0o600);
        tx.remove_file(&enabled);

        let err = tx
            .commit_with_health_check(|| {
                Err(AwxError::ConfigValidationFailed {
                    message: "health check failed".to_string(),
                    detail: "HTTP 502".to_string(),
                })
            })
            .unwrap_err();
        assert_eq!(err.exit_code(), 4);

        // File content and original 0640 mode are restored
        assert_eq!(fs::read_to_string(&htpasswd).unwrap(), "old-secret");
        assert_eq!(
            fs::metadata(&htpasswd).unwrap().permissions().mode() & 0o777,
            0o640
        );

        // Existing symlink is restored with its original target
        assert!(fs::symlink_metadata(&enabled)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&enabled).unwrap(), avail);
    }
}
