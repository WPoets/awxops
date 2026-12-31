//! `awxops secure --collect-evidence`: saves what shows how a break-in happened in one archive.
//!
//! It runs as root on a server that somebody else may control. So it never follows a link out of
//! the folder it reads, never runs a site's code, and writes nothing but the archive. What
//! disappears first is saved first, and a source that fails doesn't stop the others.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::{DateTime, Duration, NaiveDate, SecondsFormat, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::backup::recover::parse_before;
use crate::cli::secure::SecureArgs;
use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::users::require_root;
use crate::security::audit::{audit_site, AuditOptions};
use crate::security::{baseline, host};
use crate::stack::db_tools::{detect_wp_table_prefix, run_mariadb_admin_sql};
use crate::util::output::{OutputContext, PlanStep};
use crate::wp::is_wordpress;

const SITES: &str = "/var/www";
const DEFAULT_DAYS: i64 = 30;
/// Left free on the disk, because a full disk would stop the sites.
const RESERVE: u64 = 512 << 20;
/// Larger files are listed without a hash. A sparse file could keep the command busy for days.
const MAX_HASHED: u64 = 512 << 20;

/// Never saved, whatever points to them.
const SECRETS: [&str; 8] = [
    "/etc/awxops",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/security/opasswd",
    "/etc/ssl",
    "/etc/letsencrypt",
];

const LEFT_OUT: [&str; 5] = [
    "secrets of awxops (/etc/awxops), password hashes (/etc/shadow) and private keys",
    "the content of changed files; only their names, dates, owners and hashes are listed",
    "hashes of files in /etc, /root and home folders, because short secrets can be guessed from them",
    "environment variables of processes, because they contain passwords",
    "checksums of WordPress and its plugins, which need a download: run `awxops secure --wp-audit` afterwards",
];

/// Next to what the audit of the server watches: files that run at login or at boot.
const ALSO_SAVED: [&str; 8] = [
    "etc/passwd",
    "etc/group",
    "etc/profile",
    "etc/profile.d",
    "etc/bash.bashrc",
    "etc/pam.d",
    "etc/modules-load.d",
    "etc/udev/rules.d",
];
const IN_HOMES: [&str; 6] = [
    ".ssh/rc",
    ".bashrc",
    ".profile",
    ".bash_profile",
    ".bash_logout",
    ".config/systemd/user",
];

/// Outside the sites, where intruders like to leave files.
const SYSTEM_FOLDERS: [&str; 7] = [
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/usr/local",
    "/etc",
    "/root",
    "/home",
];

#[derive(Debug, Serialize)]
struct Entry {
    name: String,
    /// The file, or the command whose output this is
    source: String,
    bytes: u64,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Serialize)]
struct Problem {
    source: String,
    problem: String,
}

#[derive(Debug, Serialize)]
struct Manifest {
    awxops_version: &'static str,
    hostname: String,
    started_at: String,
    finished_at: String,
    /// Domains whose files, logs and audits are in here
    sites: Vec<String>,
    since: String,
    until: String,
    /// Before compression
    max_bytes: u64,
    files: Vec<Entry>,
    /// Sources that could not be read, or not completely
    problems: Vec<Problem>,
    /// Logs that no longer fitted
    over_limit: Vec<String>,
    left_out_on_purpose: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct Report {
    archive: String,
    sha256: String,
    bytes: u64,
    files: usize,
    problems: Vec<Problem>,
    over_limit: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct Range {
    since: DateTime<Utc>,
    until: DateTime<Utc>,
}

impl Range {
    fn parse(since: Option<&str>, until: Option<&str>, now: DateTime<Utc>) -> Result<Self> {
        let range = Self {
            since: match since {
                Some(s) => parse_before(s)?,
                None => now - Duration::days(DEFAULT_DAYS),
            },
            until: match until {
                // A day includes all of its hours
                Some(u) if u.parse::<NaiveDate>().is_ok() => parse_before(u)? + Duration::days(1),
                Some(u) => parse_before(u)?,
                None => now,
            },
        };
        if range.since >= range.until {
            return Err(AwxError::InvalidArgs(
                "--since must be before --until".to_string(),
            ));
        }
        Ok(range)
    }

    /// Anyone can set the modification time of their file to any date, but not the change time.
    fn has(&self, meta: &Metadata) -> bool {
        meta.mtime().max(meta.ctime()) >= self.since.timestamp()
            && meta.mtime().min(meta.ctime()) <= self.until.timestamp()
    }
}

/// `500M`, `2G` or a number of bytes.
fn parse_size(text: &str) -> Result<u64> {
    let t = text.trim().to_ascii_uppercase();
    let t = t.strip_suffix('B').unwrap_or(&t);
    let (number, shift) = match t.chars().last() {
        Some('K') => (&t[..t.len() - 1], 10),
        Some('M') => (&t[..t.len() - 1], 20),
        Some('G') => (&t[..t.len() - 1], 30),
        _ => (t, 0),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .filter(|n| *n > 0)
        .ok_or_else(|| AwxError::InvalidArgs(format!("'{text}' is not a size such as 500M or 2G")))
}

/// Counts and hashes everything that is written.
struct Hashing<W> {
    inner: W,
    hash: Sha256,
    bytes: u64,
}

impl<W: Write> Hashing<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            bytes: 0,
        }
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Exactly `left` bytes of a source. An archive states the size of a file before its content, so
/// what is missing at the end is filled with zeros.
struct Exactly<'a> {
    source: &'a mut dyn Read,
    left: u64,
    missing: u64,
    error: Option<String>,
    hash: Sha256,
}

impl Read for Exactly<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = (buf.len() as u64).min(self.left) as usize;
        let buf = &mut buf[..len];
        if buf.is_empty() {
            return Ok(0);
        }
        let mut n = 0;
        if self.missing == 0 {
            match self.source.read(buf) {
                Ok(0) => self.missing = self.left,
                Ok(read) => n = read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
                Err(e) => {
                    self.missing = self.left;
                    self.error = Some(e.to_string());
                }
            }
        }
        if n == 0 {
            buf.fill(0);
            n = buf.len();
        }
        self.hash.update(&buf[..n]);
        self.left -= n as u64;
        Ok(n)
    }
}

/// Stops at a limit, so that no source can fill the disk.
struct Limited<W> {
    inner: W,
    left: u64,
}

impl<W: Write> Write for Limited<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.left {
            return Err(io::Error::other("cut off at the size limit"));
        }
        let n = self.inner.write(buf)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct Archive {
    tar: tar::Builder<GzEncoder<Hashing<File>>>,
    /// For the output of commands, whose size is only known at the end
    folder: PathBuf,
    left: u64,
    files: Vec<Entry>,
    problems: Vec<Problem>,
    over_limit: Vec<String>,
}

impl Archive {
    fn create(path: &Path, max: u64) -> Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => {
                    AwxError::InvalidArgs(format!("{} already exists", path.display()))
                }
                _ => AwxError::Runtime(format!("Cannot create {}: {e}", path.display())),
            })?;
        Ok(Self {
            tar: tar::Builder::new(GzEncoder::new(Hashing::new(file), Compression::default())),
            folder: path.parent().unwrap_or(Path::new("/")).to_path_buf(),
            left: max,
            files: Vec::new(),
            problems: Vec::new(),
            over_limit: Vec::new(),
        })
    }

    fn problem(&mut self, source: impl ToString, problem: impl ToString) {
        self.problems.push(Problem {
            source: source.to_string(),
            problem: problem.to_string(),
        });
    }

    /// Add `size` bytes of a source. It only fails if the archive can't be written.
    fn add(
        &mut self,
        name: &str,
        source: &str,
        reader: &mut dyn Read,
        size: u64,
        mtime: i64,
        note: Option<String>,
    ) -> Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_mode(0o600);
        header.set_mtime(mtime.max(0) as u64);
        let mut content = Exactly {
            source: reader,
            left: size,
            missing: 0,
            error: None,
            hash: Sha256::new(),
        };
        self.tar.append_data(&mut header, name, &mut content)?;
        if content.missing > 0 {
            let why = content.error.take().unwrap_or("it got shorter".to_string());
            let problem = format!("the last {} bytes are missing: {why}", content.missing);
            self.problems.push(Problem {
                source: source.to_string(),
                problem,
            });
        }
        self.files.push(Entry {
            name: name.to_string(),
            source: source.to_string(),
            bytes: size,
            sha256: hex::encode(content.hash.finalize()),
            note,
        });
        self.left = self.left.saturating_sub(size);
        Ok(())
    }

    /// Add what `fill` writes, even if it fails halfway.
    fn add_output(
        &mut self,
        name: &str,
        source: &str,
        fill: impl FnOnce(&mut dyn Write, &mut Vec<Problem>) -> std::result::Result<(), String>,
    ) -> Result<()> {
        // Has no name, so nobody else can open it, and it is gone when this ends
        let spool = tempfile::tempfile_in(&self.folder)?;
        let mut out = Limited {
            inner: BufWriter::new(spool),
            left: self.left,
        };
        let result = fill(&mut out, &mut self.problems);
        let mut spool = out
            .inner
            .into_inner()
            .map_err(|e| AwxError::from(e.into_error()))?;
        if let Err(e) = result {
            self.problem(source, e);
        }
        let size = spool.stream_position()?;
        spool.rewind()?;
        self.add(name, source, &mut spool, size, Utc::now().timestamp(), None)
    }

    fn add_json(&mut self, name: &str, source: &str, value: &impl Serialize) -> Result<()> {
        let text = serde_json::to_vec_pretty(value)?;
        let now = Utc::now().timestamp();
        self.add(name, source, &mut &text[..], text.len() as u64, now, None)
    }

    /// Add the output of a program that comes with the system.
    fn run(&mut self, name: &str, seconds: u32, command: &[&str]) -> Result<()> {
        let source = command.join(" ");
        let folder = self.folder.clone();
        self.add_output(name, &source, |out, _| {
            let mut errors = tempfile::tempfile_in(folder).map_err(|e| e.to_string())?;
            let stderr = errors.try_clone().map_err(|e| e.to_string())?;
            let mut child = Command::new("timeout")
                .args(["-k", "5", &seconds.to_string()])
                .args(command)
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C.UTF-8")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(stderr)
                .spawn()
                .map_err(|e| e.to_string())?;
            // Closing the pipe early, at the size limit, ends the command as well
            let copied = match child.stdout.take() {
                Some(mut pipe) => io::copy(&mut pipe, out).map(|_| ()),
                None => Ok(()),
            };
            let status = child.wait().map_err(|e| e.to_string())?;
            copied.map_err(|e| e.to_string())?;
            if status.success() {
                return Ok(());
            }
            let mut text = String::new();
            let _ = errors.rewind();
            let _ = errors.take(1000).read_to_string(&mut text);
            Err(match status.code() {
                Some(124) => format!("stopped after {seconds} seconds"),
                Some(127) => "not installed".to_string(),
                _ => format!("{status}: {}", text.trim()),
            })
        })
    }

    /// Copy one small file, such as a list of scheduled jobs.
    fn copy_setting(&mut self, path: &Path, base: &Path) -> Result<()> {
        let source = path.display().to_string();
        let read = open_inside(path, base).and_then(|file| {
            let mtime = file.metadata()?.mtime();
            let mut bytes = Vec::new();
            file.take(MAX_SETTING + 1).read_to_end(&mut bytes)?;
            Ok((mtime, bytes))
        });
        let (mtime, bytes) = match read {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                self.problem(&source, e);
                return Ok(());
            }
        };
        if bytes.len() as u64 > MAX_SETTING {
            self.problem(&source, "left out: too large");
            return Ok(());
        }
        if bytes.windows(11).any(|w| w == b"PRIVATE KEY") {
            self.problem(&source, "left out: contains a private key");
            return Ok(());
        }
        let name = format!("persistence/files{source}");
        let size = bytes.len() as u64;
        self.add(&name, &source, &mut &bytes[..], size, mtime, None)
    }

    fn copy_log(&mut self, log: &Log) -> Result<()> {
        let source = log.path.display().to_string();
        let opened = open_inside(&log.path, &log.base).and_then(|f| f.metadata().map(|m| (f, m)));
        let (mut file, meta) = match opened {
            Ok(o) => o,
            // It was rotated since it was listed
            Err(e) => {
                self.problem(&source, e);
                return Ok(());
            }
        };
        let (mut size, mut note) = (meta.len(), None);
        if size > self.left {
            // The end is the newest part, but no program can unpack the end of a compressed file
            let packed = log
                .path
                .extension()
                .is_some_and(|e| e != "log" && !is_number(e));
            if packed || self.left < 1 << 20 {
                self.over_limit.push(source);
                return Ok(());
            }
            note = Some(format!("only the last {} of {size} bytes", self.left));
            if let Err(e) = file.seek(SeekFrom::Start(size - self.left)) {
                self.problem(&source, e);
                return Ok(());
            }
            size = self.left;
            self.over_limit.push(format!("{source} (its beginning)"));
        }
        let name = format!("logs{source}");
        self.add(&name, &source, &mut file, size, meta.mtime(), note)
    }

    /// Write the manifest and finish. Returns the hash and size of the archive.
    fn finish(mut self, mut manifest: Manifest) -> Result<Report> {
        manifest.finished_at = Utc::now().to_rfc3339();
        manifest.files = std::mem::take(&mut self.files);
        manifest.problems = std::mem::take(&mut self.problems);
        manifest.over_limit = std::mem::take(&mut self.over_limit);
        self.add_json("manifest.json", "awxops", &manifest)?;
        let out = self.tar.into_inner()?.finish()?;
        out.inner.sync_all()?;
        Ok(Report {
            archive: String::new(),
            sha256: hex::encode(out.hash.finalize()),
            bytes: out.bytes,
            files: manifest.files.len(),
            problems: manifest.problems,
            over_limit: manifest.over_limit,
        })
    }
}

const MAX_SETTING: u64 = 4 << 20;

fn is_number(text: &std::ffi::OsStr) -> bool {
    text.to_str()
        .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

/// Open a regular file for reading, without changing its access time. The file must really be
/// below `base`, which has no links in it: a site can replace a folder with a link at any moment,
/// so what counts is where the opened file is.
fn open_inside(path: &Path, base: &Path) -> io::Result<File> {
    let open = |flags: i32| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | flags)
            .open(path)
    };
    #[cfg(target_os = "linux")]
    let file = open(libc::O_NOATIME).or_else(|e| match e.raw_os_error() {
        Some(libc::EPERM) => open(0),
        _ => Err(e),
    });
    #[cfg(not(target_os = "linux"))]
    let file = open(0);
    let file = file.map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP) => io::Error::other("is a link"),
        _ => e,
    })?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    #[cfg(target_os = "linux")]
    let real = {
        use std::os::fd::AsRawFd;
        fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?
    };
    #[cfg(not(target_os = "linux"))]
    let real = path.canonicalize()?;
    if !real.starts_with(base) || is_secret(&real) {
        return Err(io::Error::other(format!(
            "leads to {}, which is not part of this",
            real.display()
        )));
    }
    Ok(file)
}

fn is_secret(path: &Path) -> bool {
    let key = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("ssh_host_") && !n.ends_with(".pub"));
    key || SECRETS.iter().any(|s| path.starts_with(s))
}

/// The real place of a folder that root made. If it is a link, root must have made that too.
fn trusted(folder: &Path) -> io::Result<PathBuf> {
    let meta = fs::symlink_metadata(folder)?;
    if meta.is_symlink() && meta.uid() != 0 {
        return Err(io::Error::other("is a link that a user made"));
    }
    folder.canonicalize()
}

type Visit<'a> = dyn FnMut(&Path, &Metadata, &mut Vec<Problem>) -> io::Result<()> + 'a;

/// Visit everything below a folder. Links are visited, but not followed.
fn walk(folder: &Path, problems: &mut Vec<Problem>, visit: &mut Visit) -> io::Result<()> {
    let entries = match fs::read_dir(folder) {
        Ok(e) => e,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                problems.push(Problem {
                    source: folder.display().to_string(),
                    problem: e.to_string(),
                });
            }
            return Ok(());
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Like `lstat`
        let Ok(meta) = entry.metadata() else { continue };
        visit(&path, &meta, problems)?;
        if meta.is_dir() {
            walk(&path, problems, visit)?;
        }
    }
    Ok(())
}

fn time(seconds: i64, nanos: i64) -> Option<String> {
    DateTime::from_timestamp(seconds, nanos as u32)
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Micros, true))
}

/// What is known about a file, without its content.
fn describe(path: &Path, meta: &Metadata, users: &HashMap<u32, String>) -> Value {
    let kind = meta.file_type();
    let mut row = json!({
        "path": path.to_string_lossy(),
        "kind": if kind.is_dir() { "folder" } else if kind.is_symlink() { "link" }
            else if kind.is_file() { "file" } else { "other" },
        "bytes": meta.len(),
        "mode": format!("{:04o}", meta.mode() & 0o7777),
        "uid": meta.uid(),
        "gid": meta.gid(),
        "owner": users.get(&meta.uid()),
        "mtime": time(meta.mtime(), meta.mtime_nsec()),
        "ctime": time(meta.ctime(), meta.ctime_nsec()),
    });
    if kind.is_symlink() {
        row["target"] = json!(fs::read_link(path).unwrap_or_default().to_string_lossy());
    }
    row
}

fn hash_file(path: &Path, base: &Path) -> io::Result<String> {
    let mut file = open_inside(path, base)?.take(MAX_HASHED);
    let mut hash = Hashing::new(io::sink());
    io::copy(&mut file, &mut hash)?;
    Ok(hex::encode(hash.hash.finalize()))
}

fn write_row(out: &mut dyn Write, row: &Value) -> io::Result<()> {
    writeln!(out, "{row}")
}

/// List what changed below a folder in the given time, one JSON object per line.
fn list_changed(
    folder: &Path,
    skip: Option<&Path>,
    range: &Range,
    users: &HashMap<u32, String>,
    out: &mut dyn Write,
    problems: &mut Vec<Problem>,
) -> io::Result<()> {
    let base = trusted(folder)?;
    let skip = skip.map(|s| base.join(s));
    let hashed = !["/etc", "/root", "/home"]
        .iter()
        .any(|f| base.starts_with(f));
    walk(&base, problems, &mut |path, meta, _| {
        if !range.has(meta) || skip.as_ref().is_some_and(|s| path.starts_with(s)) {
            return Ok(());
        }
        let mut row = describe(path, meta, users);
        if meta.is_file() && hashed {
            if meta.len() > MAX_HASHED {
                row["note"] = json!("too large for a hash");
            } else {
                match hash_file(path, &base) {
                    Ok(h) => row["sha256"] = json!(h),
                    Err(e) => row["note"] = json!(format!("no hash: {e}")),
                }
            }
        }
        write_row(out, &row)
    })
}

struct User {
    name: String,
    uid: String,
    home: PathBuf,
}

fn users() -> io::Result<Vec<User>> {
    let passwd =
        String::from_utf8_lossy(&host::read_limited(Path::new("/etc/passwd"))?).into_owned();
    Ok(passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(User {
                name: f.first()?.to_string(),
                uid: f.get(2)?.to_string(),
                home: PathBuf::from(f.get(5)?),
            })
        })
        .collect())
}

/// One process, read from `/proc`: `ps` cuts long commands and doesn't show deleted programs.
fn process(dir: &Path, boot: i64, ticks: i64, users: &HashMap<u32, String>) -> Option<Value> {
    let stat = fs::read(dir.join("stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    // The name can contain spaces and brackets
    let (start, rest) = stat.rsplit_once(')')?;
    let (pid, name) = start.split_once('(')?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let started: i64 = f.get(19)?.parse().ok()?;
    let uid = fs::metadata(dir).ok()?.uid();
    let status = fs::read(dir.join("status")).unwrap_or_default();
    let ids = String::from_utf8_lossy(&status)
        .lines()
        .find_map(|l| l.strip_prefix("Uid:").map(|u| u.trim().replace('\t', " ")));
    let mut command = Vec::new();
    // A process chooses its own command line
    if let Ok(c) = File::open(dir.join("cmdline")) {
        let _ = c.take(1 << 20).read_to_end(&mut command);
    }
    let command: Vec<String> = command
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let cgroup = fs::read_to_string(dir.join("cgroup")).unwrap_or_default();
    // For a deleted program, the kernel adds ` (deleted)`
    let link = |name: &str| {
        let target = fs::read_link(dir.join(name)).ok()?;
        Some(target.to_string_lossy().into_owned())
    };
    Some(json!({
        "pid": pid.trim().parse::<u32>().ok()?,
        "parent": f.get(1)?.parse::<u32>().ok()?,
        "user": users.get(&uid),
        "uids": ids,
        "name": name,
        "command": command.join(" ").trim_end(),
        "program": link("exe"),
        "folder": link("cwd"),
        "state": f.first()?,
        "started_at": time(boot + started / ticks.max(1), 0),
        "service": cgroup.lines().last().and_then(|l| l.splitn(3, ':').nth(2)),
    }))
}

fn list_processes(users: &HashMap<u32, String>, out: &mut dyn Write) -> io::Result<()> {
    let boot = fs::read_to_string("/proc/stat")?
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
        .unwrap_or(0);
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as i64;
    let mut dirs: BTreeMap<u32, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir("/proc")?.flatten() {
        if let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) {
            dirs.insert(pid, entry.path());
        }
    }
    for dir in dirs.values() {
        // It may have ended meanwhile
        if let Some(p) = process(dir, boot, ticks, users) {
            write_row(out, &p)?;
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Log {
    path: PathBuf,
    base: PathBuf,
    mtime: i64,
}

/// Logs that contain something from the given time, the newest first. A log covers the time from
/// the last change of its predecessor to its own last change.
fn in_range(logs: Vec<Log>, range: &Range) -> Vec<Log> {
    let mut groups: BTreeMap<String, Vec<Log>> = BTreeMap::new();
    for log in logs {
        let path = log.path.display().to_string();
        let name_at = path.rfind('/').map_or(0, |i| i + 1);
        // `access.log`, `access.log.1` and `access.log.2.gz`; `wtmp` and `wtmp.1`
        let end = match path[name_at..].find(".log") {
            Some(i) => name_at + i,
            None => path[name_at..]
                .find('.')
                .map_or(path.len(), |i| name_at + i),
        };
        groups.entry(path[..end].to_string()).or_default().push(log);
    }
    let mut out = Vec::new();
    for mut group in groups.into_values() {
        group.sort_by_key(|l| l.mtime);
        let mut begin = i64::MIN;
        for log in group {
            let end = log.mtime;
            if end >= range.since.timestamp() && begin <= range.until.timestamp() {
                out.push(log);
            }
            begin = end;
        }
    }
    out.sort_by_key(|l| std::cmp::Reverse(l.mtime));
    out
}

fn find_logs(folder: &Path, wanted: impl Fn(&str) -> bool, out: &mut Vec<Log>, a: &mut Archive) {
    let base = match trusted(folder) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => return a.problem(folder.display(), e),
    };
    let mut found = Vec::new();
    let _ = walk(&base, &mut a.problems, &mut |path, meta, _| {
        let rel = path.strip_prefix(&base).unwrap_or(path).to_string_lossy();
        if meta.is_file() && meta.len() > 0 && wanted(&rel) {
            found.push(Log {
                path: path.to_path_buf(),
                base: base.clone(),
                mtime: meta.mtime(),
            });
        }
        Ok(())
    });
    out.append(&mut found);
}

/// Logins, bans, installed packages and the logs of this tool, Nginx and PHP. Not MariaDB's: they
/// contain the visitors' data.
fn is_server_log(rel: &str) -> bool {
    const FOLDERS: [&str; 3] = ["awxops/", "nginx/", "apt/"];
    const FILES: [&str; 8] = [
        "auth.log",
        "fail2ban.log",
        "dpkg.log",
        "ufw.log",
        "sudo.log",
        "wtmp",
        "btmp",
        "php",
    ];
    FOLDERS.iter().any(|f| rel.starts_with(f))
        || (!rel.contains('/') && FILES.iter().any(|f| rel.starts_with(f)))
}

#[derive(Debug)]
struct Site {
    domain: String,
    /// Missing if the database of awxops is damaged, or doesn't know the folder
    record: Option<SiteRecord>,
}

/// The sites that awxops knows and every other folder next to them, or just one.
fn find_sites(domain: Option<&str>, problems: &mut Vec<Problem>) -> Result<Vec<Site>> {
    let mut found: BTreeMap<String, Option<SiteRecord>> = BTreeMap::new();
    for entry in fs::read_dir(SITES).into_iter().flatten().flatten() {
        if entry.path().is_dir() {
            found.insert(entry.file_name().to_string_lossy().into_owned(), None);
        }
    }
    match StateDb::open_read_only().and_then(|db| db.list_sites()) {
        Ok(sites) => found.extend(sites.into_iter().map(|s| (s.domain.clone(), Some(s)))),
        Err(e) => problems.push(Problem {
            source: crate::db::DB_PATH.to_string(),
            problem: e.to_string(),
        }),
    }
    if let Some(domain) = domain {
        found.retain(|d, _| d == domain);
        if found.is_empty() {
            return Err(AwxError::SiteNotFound(domain.to_string()));
        }
    }
    Ok(found
        .into_iter()
        .map(|(domain, record)| Site { domain, record })
        .collect())
}

/// Asks the database, because a hacked site's own code can hide users.
fn administrators(site: &SiteRecord) -> Result<String> {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    let db = site.db_name.clone().unwrap_or_default();
    let prefix = detect_wp_table_prefix(Path::new(&site.webroot)).unwrap_or_default();
    if !plain(&db) || !plain(&prefix) {
        return Err(AwxError::NotFound(
            "the database or table prefix of the site is unknown".to_string(),
        ));
    }
    let rows = run_mariadb_admin_sql(&format!(
        "SELECT u.ID, u.user_login, u.user_email, u.user_registered \
         FROM `{db}`.`{prefix}users` u JOIN `{db}`.`{prefix}usermeta` m ON m.user_id = u.ID \
         WHERE m.meta_key = '{prefix}capabilities' AND m.meta_value LIKE '%administrator%' \
         ORDER BY u.ID"
    ))?;
    Ok(format!("id\tlogin\temail\tregistered\n{rows}"))
}

fn collect(a: &mut Archive, sites: &[Site], range: &Range) -> Result<()> {
    let text = |e: io::Error| e.to_string();
    let accounts = users().unwrap_or_else(|e| {
        a.problem("/etc/passwd", e);
        Vec::new()
    });
    let mut names: HashMap<u32, String> = HashMap::new();
    for u in &accounts {
        if let Ok(uid) = u.uid.parse() {
            // Several accounts can share a number, and that is worth seeing
            names
                .entry(uid)
                .and_modify(|n| *n = format!("{n},{}", u.name))
                .or_insert(u.name.clone());
        }
    }

    // What a reboot or the intruder ends
    a.add_output("volatile/processes.jsonl", "/proc", |out, _| {
        list_processes(&names, out).map_err(text)
    })?;
    for (name, command) in [
        ("connections.txt", &["ss", "-tuwanpe"][..]),
        ("logins.txt", &["who", "-a"]),
        ("addresses.txt", &["ip", "address"]),
        ("routes.txt", &["ip", "route", "show", "table", "all"]),
        ("neighbours.txt", &["ip", "neighbour"]),
        ("firewall.txt", &["nft", "list", "ruleset"]),
        (
            "services.txt",
            &["systemctl", "list-units", "--all", "--no-pager", "--plain"],
        ),
        (
            "timers.txt",
            &["systemctl", "list-timers", "--all", "--no-pager"],
        ),
        (
            "installed-services.txt",
            &["systemctl", "list-unit-files", "--no-pager"],
        ),
    ] {
        a.run(&format!("volatile/{name}"), 60, command)?;
    }
    for name in ["mounts", "modules", "uptime"] {
        // The mounts are those of this process
        let path = if name == "mounts" {
            "/proc/self/mounts".into()
        } else {
            format!("/proc/{name}")
        };
        a.add_output(&format!("volatile/{name}.txt"), &path, |out, _| {
            io::copy(&mut File::open(&path).map_err(text)?, out)
                .map(|_| ())
                .map_err(text)
        })?;
    }

    // Ways back in
    let mut settings: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut roots: Vec<(PathBuf, PathBuf)> = ALSO_SAVED
        .iter()
        .chain(&host::WATCHED)
        .map(|p| (Path::new("/").join(p), PathBuf::from("/")))
        // What the audits accepted so far
        .chain([(baseline::DIR.into(), baseline::DIR.into())])
        .collect();
    let key_files = host::key_files();
    let mut homes = BTreeSet::new();
    for u in &accounts {
        let Ok(home) = trusted(&u.home) else { continue };
        for pattern in &key_files {
            let path = host::key_file(pattern, &u.name, &u.uid, &home.to_string_lossy());
            let base = if path.starts_with(&home) {
                home.clone()
            } else {
                "/".into()
            };
            roots.push((path, base));
        }
        if homes.insert(home.clone()) && home != Path::new("/") {
            roots.extend(IN_HOMES.iter().map(|f| (home.join(f), home.clone())));
        }
    }
    a.add_output(
        "persistence/index.jsonl",
        "files that start something or give rights",
        |out, problems| {
            let mut seen = BTreeSet::new();
            for (root, base) in &roots {
                let Ok(meta) = fs::symlink_metadata(root) else {
                    continue;
                };
                let mut visit = |path: &Path, meta: &Metadata, _: &mut Vec<Problem>| {
                    if seen.insert(path.to_path_buf()) {
                        write_row(out, &describe(path, meta, &names))?;
                        if meta.is_file() {
                            settings.push((path.to_path_buf(), base.clone()));
                        }
                    }
                    Ok(())
                };
                visit(root, &meta, problems).map_err(text)?;
                if meta.is_dir() {
                    walk(root, problems, &mut visit).map_err(text)?;
                }
            }
            Ok(())
        },
    )?;
    for (path, base) in &settings {
        a.copy_setting(path, base)?;
    }

    // Before the audits read the same files
    for site in sites {
        let folder = Path::new(SITES).join(&site.domain);
        let name = format!("changed/{}.jsonl", site.domain);
        a.add_output(&name, &folder.display().to_string(), |out, problems| {
            // The logs change all the time, and are saved themselves
            list_changed(
                &folder,
                Some(Path::new("logs")),
                range,
                &names,
                out,
                problems,
            )
            .map_err(text)
        })?;
    }
    a.add_output(
        "changed/server.jsonl",
        &SYSTEM_FOLDERS.join(" "),
        |out, problems| {
            for folder in SYSTEM_FOLDERS {
                if let Err(e) = list_changed(Path::new(folder), None, range, &names, out, problems)
                {
                    if e.kind() != io::ErrorKind::NotFound {
                        return Err(format!("{folder}: {e}"));
                    }
                }
            }
            Ok(())
        },
    )?;

    a.add_json(
        "audit/server.json",
        "audit of the server",
        &host::audit(false, false),
    )?;
    let db = StateDb::open_read_only();
    let cfg = AwxConfig::default();
    for site in sites {
        let Some(record) = site.record.as_ref().filter(|s| is_wordpress(s)) else {
            continue;
        };
        if let Ok(ref db) = db {
            let options = AuditOptions {
                read_only: true,
                full: true,
                accept_changes: false,
            };
            let result = audit_site(db, &cfg, record, options);
            let source = format!("audit of {}", site.domain);
            a.add_json(&format!("audit/{}.json", site.domain), &source, &result)?;
        }
        let source = format!("administrators of {}", site.domain);
        match administrators(record) {
            Ok(rows) => {
                let name = format!("audit/{}-administrators.tsv", site.domain);
                a.add_output(&name, &source, |out, _| {
                    out.write_all(rows.as_bytes()).map_err(text)
                })?;
            }
            Err(e) => a.problem(source, e.detail().map_or(e.to_string(), String::from)),
        }
    }

    // The logs last, because they are what the size limit cuts
    let range_args = [
        format!("--since=@{}", range.since.timestamp()),
        format!("--until=@{}", range.until.timestamp()),
    ];
    a.run(
        "logs/journal-logins.txt",
        900,
        &[
            "journalctl",
            "--no-pager",
            "--output=short-iso-precise",
            "--facility=auth,authpriv,cron",
            &range_args[0],
            &range_args[1],
        ],
    )?;
    let mut logs = Vec::new();
    for site in sites {
        let folder = Path::new(SITES).join(&site.domain).join("logs");
        find_logs(&folder, |_| true, &mut logs, a);
    }
    find_logs(Path::new("/var/log"), is_server_log, &mut logs, a);
    for log in in_range(logs, range) {
        a.copy_log(&log)?;
    }
    Ok(())
}

/// Where the archive goes: not where a site could read it or Nginx could send it to a visitor.
fn output_path(output: &Path) -> Result<PathBuf> {
    let bad = |why: String| AwxError::InvalidArgs(format!("--output {}: {why}", output.display()));
    let name = output
        .file_name()
        .ok_or_else(|| bad("name a file".to_string()))?;
    let folder = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let folder = folder
        .canonicalize()
        .map_err(|e| bad(format!("the folder: {e}")))?;
    if folder.starts_with(SITES) {
        return Err(bad(format!("must be outside {SITES}")));
    }
    let path = folder.join(name);
    if fs::symlink_metadata(&path).is_ok() {
        return Err(bad("already exists".to_string()));
    }
    Ok(path)
}

/// The limit, or half of the free space if that is less: the output of a command is on the disk
/// twice for a moment.
fn fitting_limit(folder: &Path, max: u64) -> Result<u64> {
    let stat = nix::sys::statvfs::statvfs(folder)
        .map_err(|e| AwxError::Runtime(format!("Cannot read the free space: {e}")))?;
    let free = stat.blocks_available() as u64 * stat.fragment_size() as u64;
    let limit = max.min(free.saturating_sub(RESERVE) / 2);
    if limit < 64 << 20 && limit < max {
        return Err(AwxError::PreflightFailed(format!(
            "{} has only {} MB free. Choose a folder on another disk with --output",
            folder.display(),
            free >> 20
        )));
    }
    Ok(limit)
}

pub fn handle(
    domain: &str,
    args: &SecureArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let output = args
        .output
        .as_deref()
        .ok_or_else(|| AwxError::InvalidArgs("--collect-evidence needs --output".to_string()))?;
    let domain = Some(domain).filter(|d| !d.is_empty());
    let started = Utc::now();
    let range = Range::parse(args.since.as_deref(), args.until.as_deref(), started)?;
    let max = parse_size(&args.max_size)?;
    let path = output_path(output)?;
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: format!(
                "collect evidence of the server and {} into {} (changes nothing else)",
                domain.unwrap_or("all sites"),
                path.display()
            ),
        }]);
        return Ok(());
    }
    require_root()?;
    if cfg!(not(target_os = "linux")) {
        return Err(AwxError::PreflightFailed(
            "Collecting evidence needs Linux".to_string(),
        ));
    }
    let limit = fitting_limit(path.parent().unwrap_or(Path::new("/")), max)?;
    let mut problems = Vec::new();
    let sites = find_sites(domain, &mut problems)?;
    let mut archive = Archive::create(&path, limit)?;
    archive.problems = problems;
    let manifest = Manifest {
        awxops_version: env!("CARGO_PKG_VERSION"),
        hostname: nix::unistd::gethostname()
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_default(),
        started_at: started.to_rfc3339(),
        finished_at: String::new(),
        sites: sites.iter().map(|s| s.domain.clone()).collect(),
        since: range.since.to_rfc3339(),
        until: range.until.to_rfc3339(),
        max_bytes: limit,
        files: Vec::new(),
        problems: Vec::new(),
        over_limit: Vec::new(),
        left_out_on_purpose: LEFT_OUT.to_vec(),
    };
    let result = collect(&mut archive, &sites, &range).and_then(|()| archive.finish(manifest));
    let mut report = result.map_err(|e| {
        // What is in it may already be gone from the server
        AwxError::Runtime(format!(
            "{} is incomplete, but was kept: {e}",
            path.display()
        ))
    })?;
    report.archive = path.display().to_string();
    if global.json {
        out.print_json_ok(&report);
        return Ok(());
    }
    out.info(format!(
        "Saved {} files in {} ({} MB).",
        report.files,
        report.archive,
        report.bytes.div_ceil(1 << 20)
    ));
    out.info(format!("SHA-256: {}", report.sha256));
    if !report.problems.is_empty() {
        out.info(format!("Not saved ({}):", report.problems.len()));
        for p in report.problems.iter().take(20) {
            out.info(format!("  {}: {}", p.source, p.problem));
        }
        if report.problems.len() > 20 {
            out.info("  ... the rest is in manifest.json in the archive");
        }
    }
    if !report.over_limit.is_empty() {
        out.info(format!(
            "{} older logs didn't fit into {} MB. Use --max-size, or a disk with more space.",
            report.over_limit.len(),
            limit >> 20
        ));
    }
    out.info("Copy it to another computer now, and note the SHA-256 there. It contains personal data, and can contain passwords from commands and settings.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn manifest() -> Manifest {
        Manifest {
            awxops_version: "1",
            hostname: String::new(),
            started_at: String::new(),
            finished_at: String::new(),
            sites: vec![],
            since: String::new(),
            until: String::new(),
            max_bytes: 0,
            files: vec![],
            problems: vec![],
            over_limit: vec![],
            left_out_on_purpose: vec![],
        }
    }

    fn unpack(path: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut tar = tar::Archive::new(GzDecoder::new(File::open(path).unwrap()));
        tar.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = e.path().unwrap().display().to_string();
                let mut bytes = Vec::new();
                e.read_to_end(&mut bytes).unwrap();
                (name, bytes)
            })
            .collect()
    }

    /// A folder without links in its path; on macOS, `/tmp` is one.
    fn folder() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        (dir, path)
    }

    fn log(path: PathBuf, base: &Path) -> Log {
        Log {
            path,
            base: base.to_path_buf(),
            mtime: 0,
        }
    }

    #[test]
    fn the_archive_holds_everything_and_a_manifest() {
        let (_dir, dir) = folder();
        let path = dir.join("e.tar.gz");
        let mut a = Archive::create(&path, 1 << 30).unwrap();
        a.run("echo.txt", 5, &["echo", "hi"]).unwrap();
        a.run("missing.txt", 5, &["/does/not/exist"]).unwrap();
        // A source that ends too early or fails must not damage what follows
        a.add("short", "short", &mut &b"abc"[..], 10_000, 0, None)
            .unwrap();
        let long = format!("logs/{}/a.log", "x".repeat(200));
        a.add(&long, "long", &mut &b"abc"[..], 3, 0, None).unwrap();
        a.add_output("half", "half", |out, _| {
            out.write_all(b"half").unwrap();
            Err("broke".to_string())
        })
        .unwrap();
        let report = a.finish(manifest()).unwrap();

        let bytes = fs::read(&path).unwrap();
        assert_eq!(report.sha256, hex::encode(Sha256::digest(&bytes)));
        assert_eq!(report.bytes, bytes.len() as u64);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let files = unpack(&path);
        assert_eq!(files["half"], b"half");
        assert_eq!(files[&long], b"abc");
        assert_eq!(files["short"].len(), 10_000);
        assert!(files["short"].starts_with(b"abc\0"));
        let m: Value = serde_json::from_slice(&files["manifest.json"]).unwrap();
        for f in m["files"].as_array().unwrap() {
            let content = &files[f["name"].as_str().unwrap()];
            assert_eq!(f["sha256"], hex::encode(Sha256::digest(content)));
        }
        let failed: Vec<&str> = m["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["source"].as_str().unwrap())
            .collect();
        assert!(
            failed.ends_with(&["/does/not/exist", "short", "half"]),
            "{failed:?}"
        );
        assert!(Archive::create(&path, 1).is_err());
    }

    #[test]
    fn links_and_private_keys_are_not_followed_or_saved() {
        let (_dir, dir) = folder();
        let site = dir.join("site");
        let secrets = dir.join("secrets");
        fs::create_dir_all(site.join("logs")).unwrap();
        fs::create_dir(&secrets).unwrap();
        fs::write(secrets.join("a.log"), "SECRET").unwrap();
        fs::write(
            site.join("key"),
            ["-----BEGIN", "PRIVATE KEY-----"].join(" "),
        )
        .unwrap();
        fs::write(site.join("job"), "* * * * *").unwrap();
        symlink(secrets.join("a.log"), site.join("logs/b.log")).unwrap();
        symlink(&secrets, site.join("swapped")).unwrap();
        let mut a = Archive::create(&dir.join("e.tar.gz"), 1 << 30).unwrap();
        a.copy_log(&log(site.join("logs/b.log"), &site)).unwrap();
        // A folder that became a link after it was listed
        a.copy_log(&log(site.join("swapped/a.log"), &site)).unwrap();
        a.copy_setting(&site.join("key"), &site).unwrap();
        a.copy_setting(&site.join("job"), &site).unwrap();
        assert_eq!(a.files.len(), 1);
        assert_eq!(a.problems.len(), 3, "{:?}", a.problems);

        let mut rows = Vec::new();
        let range = Range::parse(None, None, Utc::now() + Duration::seconds(2)).unwrap();
        let users = HashMap::new();
        list_changed(
            &site,
            Some(Path::new("logs")),
            &range,
            &users,
            &mut rows,
            &mut vec![],
        )
        .unwrap();
        let rows = String::from_utf8(rows).unwrap();
        assert!(rows.contains(&hex::encode(Sha256::digest(b"* * * * *"))));
        assert!(rows.contains("\"target\":"));
        assert!(!rows.contains("a.log") && !rows.contains("b.log"), "{rows}");
        // The link to the folder of a site must be root's own
        assert!(trusted(&site.join("swapped")).is_err() || unsafe { libc::geteuid() } == 0);
        for path in [
            "/etc/shadow",
            "/etc/awxops/secrets/x",
            "/etc/ssh/ssh_host_rsa_key",
        ] {
            assert!(is_secret(Path::new(path)), "{path}");
        }
        assert!(!is_secret(Path::new("/etc/ssh/sshd_config")));
    }

    #[test]
    fn the_limit_keeps_the_newest_part() {
        let (_dir, dir) = folder();
        let mb = 1 << 20;
        let mut text = vec![b'a'; 3 * mb];
        text.extend(vec![b'z'; 2 * mb]);
        fs::write(dir.join("a.log.1"), &text).unwrap();
        fs::write(dir.join("a.log.2.gz"), &text).unwrap();
        let mut a = Archive::create(&dir.join("e.tar.gz"), 2 * mb as u64).unwrap();
        a.copy_log(&log(dir.join("a.log.2.gz"), &dir)).unwrap();
        a.copy_log(&log(dir.join("a.log.1"), &dir)).unwrap();
        a.copy_log(&log(dir.join("a.log.1"), &dir)).unwrap();
        assert_eq!(a.files.len(), 1);
        assert_eq!(
            a.files[0].sha256,
            hex::encode(Sha256::digest(&text[3 * mb..]))
        );
        assert_eq!(a.over_limit.len(), 3);
        assert!(a.problems.is_empty());
    }

    #[test]
    fn logs_are_chosen_by_the_time_they_cover() {
        let day = 86_400;
        let logs = |names: &[(&str, i64)]| -> Vec<Log> {
            names
                .iter()
                .map(|(n, d)| Log {
                    path: PathBuf::from(n),
                    base: PathBuf::new(),
                    mtime: d * day,
                })
                .collect()
        };
        let found = in_range(
            logs(&[
                ("/l/access.log.3.gz", 7),
                ("/l/access.log", 10),
                ("/l/access.log.2.gz", 8),
                ("/l/access.log.1", 9),
                ("/l/error.log", 10),
                ("/l/wtmp.1", 2),
            ]),
            &Range {
                since: DateTime::from_timestamp(8 * day - 5, 0).unwrap(),
                until: DateTime::from_timestamp(8 * day + 5, 0).unwrap(),
            },
        );
        let names: Vec<String> = found.iter().map(|l| l.path.display().to_string()).collect();
        // The only error log can go back to any day
        assert_eq!(
            names,
            ["/l/error.log", "/l/access.log.1", "/l/access.log.2.gz"]
        );
    }

    #[test]
    fn options_are_checked() {
        assert_eq!(parse_size("500M").unwrap(), 500 << 20);
        assert_eq!(parse_size("2gb").unwrap(), 2 << 30);
        for bad in ["", "0", "M", "-1", "99999999999G", "ü"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
        let now = Utc::now();
        let r = Range::parse(Some("2026-12-01"), Some("2026-12-01"), now).unwrap();
        assert_eq!(r.until - r.since, Duration::days(1));
        assert!(Range::parse(Some("2026-12-02"), Some("2026-12-01"), now).is_err());
        assert!(is_server_log("auth.log.1") && is_server_log("awxops/waf/waf.log"));
        assert!(is_server_log("php8.4-fpm.log") && !is_server_log("mysql/mariadb-slow.log"));
        assert!(output_path(Path::new("/does/not/exist/e.tar.gz")).is_err());
    }
}
