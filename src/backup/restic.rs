//! The encrypted restic repository that holds the off-site backups.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::config::BackupConfig;
use crate::error::{AwxError, Result};

pub const VERSION: &str = "0.20.0";
const SHA256_AMD64: &str = "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7";
const SHA256_ARM64: &str = "1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef";
const DIR: &str = "/usr/local/lib/awxops";
const CACHE: &str = "/var/lib/awxops/restic-cache";
pub const PASSWORD_FILE: &str = "/etc/awxops/secrets/backup-repo.key";
pub const B2_ENV: &str = "/etc/awxops/secrets/backup-b2.env";
/// Snapshots of one site must have the same host to share a parent, even after a server move
const HOST: &str = "awxops";

fn binary() -> PathBuf {
    Path::new(DIR).join(format!("restic-{VERSION}"))
}

pub fn install() -> Result<()> {
    let dest = binary();
    if dest.exists() {
        return Ok(());
    }
    let (arch, sha) = match std::env::consts::ARCH {
        "x86_64" => ("amd64", SHA256_AMD64),
        "aarch64" => ("arm64", SHA256_ARM64),
        other => {
            return Err(AwxError::PreflightFailed(format!(
                "Off-site backups support x86_64 and aarch64, not {other}"
            )))
        }
    };
    fs::create_dir_all(DIR)?;
    let archive = dest.with_extension("bz2");
    let url = format!(
        "https://github.com/restic/restic/releases/download/v{VERSION}/restic_{VERSION}_linux_{arch}.bz2"
    );
    crate::stack::download_verified_sha256("restic", &url, sha, &archive)?;
    let partial = dest.with_extension("new");
    let status = Command::new("bzip2")
        .args(["-dc"])
        .arg(&archive)
        .stdout(File::create(&partial)?)
        .status()?;
    let _ = fs::remove_file(&archive);
    if !status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "bzip2 -dc".to_string(),
            detail: "Could not unpack restic".to_string(),
        });
    }
    fs::set_permissions(
        &partial,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )?;
    fs::rename(partial, dest)?;
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub files_unmodified: i64,
    pub total_files_processed: i64,
    pub total_bytes_processed: i64,
    pub data_added_packed: i64,
    pub snapshot_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub time: DateTime<Utc>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub summary: Summary,
}

impl Snapshot {
    /// The value of a tag such as `run:<id>`.
    pub fn tag(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find_map(|t| t.strip_prefix(name)?.strip_prefix(':'))
    }
}

/// What to do about files that restic could not read.
pub struct Saved {
    pub summary: Summary,
    /// restic saved a snapshot, but some files were unreadable
    pub incomplete: bool,
}

pub struct Repo {
    location: String,
    env: Vec<(String, String)>,
    limit_upload_kib: u64,
}

/// A bucket given as an absolute path is a folder on this server, such as a mounted disk.
pub fn is_local(bucket: &str) -> bool {
    bucket.starts_with('/')
}

pub fn read_b2_key() -> Result<(String, String)> {
    let text = fs::read_to_string(B2_ENV)
        .map_err(|e| AwxError::NotFound(format!("Cannot read {B2_ENV}: {e}")))?;
    let value = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_string)
            .ok_or_else(|| AwxError::NotFound(format!("{name} is missing in {B2_ENV}")))
    };
    Ok((value("B2_ACCOUNT_ID")?, value("B2_ACCOUNT_KEY")?))
}

impl Repo {
    pub fn open(cfg: &BackupConfig) -> Result<Self> {
        let mut env = vec![
            (
                "RESTIC_PASSWORD_FILE".to_string(),
                PASSWORD_FILE.to_string(),
            ),
            ("RESTIC_CACHE_DIR".to_string(), CACHE.to_string()),
            ("GOMAXPROCS".to_string(), "1".to_string()),
            ("GOGC".to_string(), "20".to_string()),
        ];
        let location = if is_local(&cfg.bucket) {
            cfg.bucket.clone()
        } else {
            let (id, key) = read_b2_key()?;
            env.push(("B2_ACCOUNT_ID".to_string(), id));
            env.push(("B2_ACCOUNT_KEY".to_string(), key));
            format!("b2:{}", cfg.bucket)
        };
        Ok(Self {
            location,
            env,
            limit_upload_kib: cfg.limit_upload_kib,
        })
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new("nice");
        c.args(["-n", "19", "ionice", "-c3"]).arg(binary()).args([
            "--repo",
            &self.location,
            "--quiet",
        ]);
        if self.limit_upload_kib > 0 {
            c.arg(format!("--limit-upload={}", self.limit_upload_kib));
        }
        c.args(args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null());
        c
    }

    fn error(args: &[&str], stderr: &[u8]) -> AwxError {
        let text = String::from_utf8_lossy(stderr);
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        AwxError::ExternalCommandFailed {
            cmd: format!("restic {}", args.first().unwrap_or(&"")),
            detail: lines[lines.len().saturating_sub(5)..].join("\n"),
        }
    }

    pub fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = self.command(args).output()?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(Self::error(args, &out.stderr))
        }
    }

    /// Whether a repository that this password opens is already there.
    pub fn exists(&self) -> bool {
        self.run(&["cat", "config"]).is_ok()
    }

    pub fn init(&self) -> Result<()> {
        self.run(&["init"]).map(|_| ())
    }

    /// Remove locks of runs that were killed. Locks of a running restic stay.
    pub fn unlock_stale(&self) -> Result<()> {
        self.run(&["unlock"]).map(|_| ())
    }

    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let out = self.run(&["snapshots", "--json"])?;
        serde_json::from_slice(&out)
            .map_err(|e| AwxError::Runtime(format!("Unexpected answer of restic: {e}")))
    }

    fn save(&self, mut c: Command, input: Option<&[u8]>) -> Result<Saved> {
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        if input.is_some() {
            c.stdin(Stdio::piped());
        }
        let mut child = c.spawn()?;
        if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
            stdin.write_all(bytes)?;
        }
        let out = child.wait_with_output()?;
        let incomplete = out.status.code() == Some(3);
        if !out.status.success() && !incomplete {
            return Err(Self::error(&["backup"], &out.stderr));
        }
        let summary = String::from_utf8_lossy(&out.stdout)
            .lines()
            .rev()
            .filter(|l| l.contains("\"summary\""))
            .find_map(|l| serde_json::from_str::<Summary>(l).ok())
            .filter(|s| !s.snapshot_id.is_empty())
            .ok_or_else(|| AwxError::Runtime("restic did not report a snapshot".to_string()))?;
        Ok(Saved {
            summary,
            incomplete,
        })
    }

    fn backup_command(&self, tags: &[String]) -> Command {
        let mut c = self.command(&["backup", "--json", "--host", HOST]);
        for t in tags {
            c.args(["--tag", t]);
        }
        c
    }

    /// Save `paths`, relative to `base`.
    pub fn save_files(
        &self,
        base: &Path,
        paths: &[String],
        excludes: &[String],
        tags: &[String],
    ) -> Result<Saved> {
        let mut list = tempfile::NamedTempFile::new()?;
        list.write_all(excludes.join("\n").as_bytes())?;
        let mut c = self.backup_command(tags);
        c.arg("--exclude-file")
            .arg(list.path())
            .arg("--")
            .args(paths)
            .current_dir(base);
        self.save(c, None)
    }

    /// Save what `program` prints. restic keeps nothing if the program fails.
    pub fn save_output(&self, name: &str, program: &[&str], tags: &[String]) -> Result<Saved> {
        let mut c = self.backup_command(tags);
        c.args(["--stdin-from-command", "--stdin-filename", name, "--"])
            .args(program);
        self.save(c, None)
    }

    pub fn save_bytes(&self, name: &str, bytes: &[u8], tags: &[String]) -> Result<Saved> {
        let mut c = self.backup_command(tags);
        c.args(["--stdin", "--stdin-filename", name]);
        self.save(c, Some(bytes))
    }

    /// Write one saved file to `dest`.
    pub fn dump_to(&self, snapshot: &str, path: &str, dest: &Path) -> Result<()> {
        let args = ["dump", snapshot, path];
        let out = self
            .command(&args)
            .stdout(File::create(dest)?)
            .stderr(Stdio::piped())
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Self::error(&args, &out.stderr))
        }
    }

    pub fn restore(&self, snapshot: &str, target: &Path, includes: &[String]) -> Result<()> {
        let target = target.display().to_string();
        let mut args = vec!["restore", snapshot, "--target", &target, "--verify"];
        for i in includes {
            args.extend(["--include", i]);
        }
        self.run(&args).map(|_| ())
    }

    /// Up to `count` files, spread over the whole snapshot.
    pub fn sample_files(&self, snapshot: &str, count: usize) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Node {
            #[serde(default)]
            path: String,
            #[serde(default, rename = "type")]
            kind: String,
        }
        let mut child = self
            .command(&["ls", "--json", snapshot])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut picked: Vec<String> = Vec::new();
        let mut seen = 0usize;
        if let Some(out) = child.stdout.take() {
            for line in BufReader::new(out)
                .lines()
                .map_while(std::result::Result::ok)
            {
                let Ok(node) = serde_json::from_str::<Node>(&line) else {
                    continue;
                };
                // `--include` reads these as patterns
                if node.kind != "file" || node.path.contains(['*', '?', '[', '\\', '$']) {
                    continue;
                }
                seen += 1;
                if picked.len() < count {
                    picked.push(node.path);
                } else {
                    let i = rand::random::<u32>() as usize % seen;
                    if i < count {
                        picked[i] = node.path;
                    }
                }
            }
        }
        let mut stderr = Vec::new();
        if let Some(mut e) = child.stderr.take() {
            e.read_to_end(&mut stderr)?;
        }
        if child.wait()?.success() {
            Ok(picked)
        } else {
            Err(Self::error(&["ls"], &stderr))
        }
    }

    /// Forget exactly these snapshots, in groups that fit on a command line.
    pub fn forget(&self, snapshots: &[String]) -> Result<()> {
        for group in snapshots.chunks(100) {
            let mut args = vec!["forget"];
            args.extend(group.iter().map(String::as_str));
            self.run(&args)?;
        }
        Ok(())
    }

    pub fn prune(&self) -> Result<()> {
        self.run(&["prune", "--max-unused", "20%", "--max-repack-size", "500M"])
            .map(|_| ())
    }

    pub fn check(&self, subset: Option<&str>) -> Result<()> {
        let part = subset.map(|s| format!("--read-data-subset={s}"));
        let mut args = vec!["check"];
        args.extend(part.as_deref());
        self.run(&args).map(|_| ())
    }

    /// Bytes stored in the repository.
    pub fn stored_bytes(&self) -> Result<i64> {
        let out = self.run(&["stats", "--mode", "raw-data", "--json"])?;
        serde_json::from_slice::<serde_json::Value>(&out)
            .ok()
            .and_then(|v| v["total_size"].as_i64())
            .ok_or_else(|| AwxError::Runtime("Unexpected answer of restic stats".to_string()))
    }
}
