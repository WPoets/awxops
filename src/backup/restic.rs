//! The encrypted restic repository that holds the off-site backups.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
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
    // A machine that only keeps a copy has no stack, which would bring it
    if !Path::new("/usr/bin/bzip2").exists() && !Path::new("/bin/bzip2").exists() {
        crate::os::apt::apt_update()?;
        crate::os::apt::apt_install(&["bzip2"])?;
    }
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

/// A line of `restic ls`.
#[derive(Deserialize)]
struct Node {
    #[serde(default)]
    path: String,
    #[serde(default, rename = "type")]
    kind: String,
}

/// What to do about files that restic could not read.
pub struct Saved {
    pub summary: Summary,
    /// restic saved a snapshot, but some files were unreadable
    pub incomplete: bool,
}

pub struct Repo {
    location: String,
    password_file: PathBuf,
    /// Credentials of the storage
    keys: Vec<(String, String)>,
    limit_upload_kib: u64,
    /// Never write, not even a lock: the key may only read
    read_only: bool,
}

/// `us-west-004` of `s3:https://s3.us-west-004.backblazeb2.com/bucket`
fn region(location: &str) -> String {
    location
        .split("//s3.")
        .nth(1)
        .and_then(|h| h.split('.').next())
        .unwrap_or("us-east-1")
        .to_string()
}

/// A bucket given as an absolute path is a folder on this server, such as a mounted disk.
pub fn is_local(bucket: &str) -> bool {
    bucket.starts_with('/')
}

pub fn read_b2_key() -> Result<(String, String)> {
    read_b2_key_from(Path::new(B2_ENV))
}

pub fn read_b2_key_from(path: &Path) -> Result<(String, String)> {
    let shown = path.display();
    let text = fs::read_to_string(path)
        .map_err(|e| AwxError::NotFound(format!("Cannot read {shown}: {e}")))?;
    let value = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_string)
            .ok_or_else(|| AwxError::NotFound(format!("{name} is missing in {shown}")))
    };
    Ok((value("B2_ACCOUNT_ID")?, value("B2_ACCOUNT_KEY")?))
}

impl Repo {
    pub fn open(cfg: &BackupConfig) -> Result<Self> {
        Self::open_with(
            &cfg.bucket,
            Path::new(PASSWORD_FILE),
            Path::new(B2_ENV),
            cfg.limit_upload_kib,
        )
    }

    pub fn open_with(
        bucket: &str,
        password_file: &Path,
        b2_env: &Path,
        limit_upload_kib: u64,
    ) -> Result<Self> {
        let (location, keys) = if is_local(bucket) {
            (bucket.to_string(), Vec::new())
        } else {
            let (id, key) = read_b2_key_from(b2_env)?;
            let keys = vec![
                ("B2_ACCOUNT_ID".to_string(), id),
                ("B2_ACCOUNT_KEY".to_string(), key),
            ];
            (format!("b2:{bucket}"), keys)
        };
        Ok(Self {
            location,
            password_file: password_file.to_path_buf(),
            keys,
            limit_upload_kib,
            read_only: false,
        })
    }

    /// Another server's repository, only for reading. restic has one set of credentials per kind
    /// of storage, so the source of a copy is read through B2's S3 interface: the copy itself uses
    /// the B2 one, with a key of another account.
    pub fn open_source(location: &str, password_file: &Path, b2_env: &Path) -> Result<Self> {
        let keys = if is_local(location) {
            Vec::new()
        } else {
            let (id, key) = read_b2_key_from(b2_env)?;
            vec![
                ("AWS_ACCESS_KEY_ID".to_string(), id),
                ("AWS_SECRET_ACCESS_KEY".to_string(), key),
                ("AWS_DEFAULT_REGION".to_string(), region(location)),
            ]
        };
        Ok(Self {
            location: location.to_string(),
            password_file: password_file.to_path_buf(),
            keys,
            limit_upload_kib: 0,
            read_only: true,
        })
    }

    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new("nice");
        c.args(["-n", "19", "ionice", "-c3"]).arg(binary()).args([
            "--repo",
            &self.location,
            "--quiet",
        ]);
        if self.read_only {
            c.arg("--no-lock");
        }
        if self.limit_upload_kib > 0 {
            c.arg(format!("--limit-upload={}", self.limit_upload_kib));
        }
        c.args(args)
            .env("RESTIC_PASSWORD_FILE", &self.password_file)
            .env("RESTIC_CACHE_DIR", CACHE)
            .env("GOMAXPROCS", "1")
            .env("GOGC", "20")
            .envs(self.keys.iter().map(|(k, v)| (k, v)))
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
        let mut picked: Vec<String> = Vec::new();
        let mut seen = 0usize;
        self.each_node(&["ls", "--json", snapshot], |node| {
            // `--include` reads these as patterns
            if node.kind != "file" || node.path.contains(['*', '?', '[', '\\', '$']) {
                return;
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
        })?;
        Ok(picked)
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

    /// Copy these snapshots from another repository. The ones that are here already are skipped.
    pub fn copy_from(&self, source: &Repo, snapshots: &[String]) -> Result<()> {
        for group in snapshots.chunks(100) {
            // The source's key can't write a lock
            let mut args = vec!["copy", "--no-lock"];
            args.extend(group.iter().map(String::as_str));
            let out = self
                .command(&args)
                .env("RESTIC_FROM_REPOSITORY", &source.location)
                .env("RESTIC_FROM_PASSWORD_FILE", &source.password_file)
                .envs(source.keys.iter().map(|(k, v)| (k, v)))
                .output()?;
            if !out.status.success() {
                return Err(Self::error(&args, &out.stderr));
            }
        }
        Ok(())
    }

    /// Calls `found` with the path of every file in a folder of a snapshot.
    pub fn each_file(&self, snapshot: &str, dir: &str, mut found: impl FnMut(&str)) -> Result<()> {
        self.each_node(&["ls", "--json", "--recursive", snapshot, dir], |n| {
            if n.kind == "file" {
                found(&n.path);
            }
        })
    }

    fn each_node(&self, args: &[&str], mut found: impl FnMut(Node)) -> Result<()> {
        // To a file: a full pipe that nobody reads would stop restic
        let errors = tempfile::tempfile()?;
        let mut child = self
            .command(args)
            .stdout(Stdio::piped())
            .stderr(errors.try_clone()?)
            .spawn()?;
        if let Some(out) = child.stdout.take() {
            for line in BufReader::new(out).lines() {
                if let Ok(node) = serde_json::from_str::<Node>(&line?) {
                    found(node);
                }
            }
        }
        if child.wait()?.success() {
            return Ok(());
        }
        let mut errors = errors;
        errors.seek(SeekFrom::Start(0))?;
        let mut text = Vec::new();
        errors.read_to_end(&mut text)?;
        Err(Self::error(args, &text))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_of_an_s3_address() {
        assert_eq!(
            region("s3:https://s3.eu-central-003.backblazeb2.com/b"),
            "eu-central-003"
        );
        assert_eq!(region("s3:http://127.0.0.1:9000/b"), "us-east-1");
    }
}
