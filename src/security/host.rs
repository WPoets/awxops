//! Finds ways back in that an attacker left on the server itself: SSH keys, scheduled jobs,
//! services and privileged users.
//!
//! Like the baseline of a site, the first audit accepts what is there, and later changes are
//! reported until they are accepted. Nothing that a file contains is ever shown: users can put
//! links in their own folders, and the audit runs as root.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use md5::Md5;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cli::GlobalOpts;
use crate::error::{AwxError, Result, AUDIT_PROBLEMS_EXIT_CODE};
use crate::os::users::require_root;
use crate::security::baseline::{changes, merge, Snapshot};
use crate::util::output::{OutputContext, PlanStep};
use crate::util::tx::atomic_write_file;

/// No site can have this name, because a domain starts with a letter or digit.
const BASELINE: &str = "/var/lib/awxops/baseline/_host.json";
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// What a package installed and nobody changed. It isn't reported, so updates raise no alerts.
const FROM_PACKAGE: &str = "from a package";

/// Files that start something or give rights, and folders full of them.
pub const WATCHED: [&str; 19] = [
    "etc/crontab",
    "etc/anacrontab",
    "etc/cron.d",
    "etc/cron.hourly",
    "etc/cron.daily",
    "etc/cron.weekly",
    "etc/cron.monthly",
    "var/spool/cron",
    "etc/init.d",
    "etc/systemd/system",
    "etc/systemd/system-generators",
    "etc/systemd/user",
    "usr/local/lib/systemd/system",
    "etc/rc.local",
    "etc/sudoers",
    "etc/sudoers.d",
    "etc/ld.so.preload",
    "etc/ssh/sshd_config",
    "etc/ssh/sshd_config.d",
];

/// Members can become root, or read every password hash or disk.
const PRIVILEGED_GROUPS: [&str; 9] = [
    "root",
    "sudo",
    "admin",
    "wheel",
    "docker",
    "lxd",
    "incus-admin",
    "disk",
    "shadow",
];

#[derive(Debug, Default)]
struct State {
    items: Snapshot,
    /// Accounts with all rights of root. The first audit doesn't accept them by itself.
    roots: BTreeSet<String>,
    errors: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct HostAudit {
    /// Nothing was found, and every check could run
    pub ok: bool,
    /// This was the first audit: the current state was accepted
    pub first: bool,
    pub findings: Vec<String>,
    pub errors: Vec<String>,
}

impl HostAudit {
    /// One line for alerts. `None` if there is nothing to report.
    pub fn summary(&self) -> Option<String> {
        if self.ok {
            return None;
        }
        let mut parts = Vec::new();
        for (what, items) in [
            ("new or changed", &self.findings),
            ("could not be checked", &self.errors),
        ] {
            if !items.is_empty() {
                let more = if items.len() > 5 { "; ..." } else { "" };
                let named: Vec<&str> = items.iter().take(5).map(String::as_str).collect();
                parts.push(format!(
                    "{} {what}: {}{more}",
                    items.len(),
                    named.join("; ")
                ));
            }
        }
        Some(format!(
            "Audit of the server's SSH keys, scheduled jobs, services and privileged users: {}. Details: sudo awxops secure --host-audit",
            parts.join(". ")
        ))
    }
}

/// The files that packages installed, as `dpkg` recorded them.
#[derive(Debug, Default)]
struct Packages {
    /// MD5 of configuration files, the only checksum that `dpkg` keeps
    conffiles: HashMap<String, String>,
    /// `system/<unit>` and `user/<unit>` in `/usr/lib/systemd`
    units: HashSet<String>,
}

impl Packages {
    fn read(root: &Path) -> io::Result<Self> {
        let dpkg = root.join("var/lib/dpkg");
        let mut out = Self::default();
        // ` /etc/cron.daily/dpkg 94bb6c1363245e46256908a5d52ba4fb`, or `... obsolete`
        for line in fs::read_to_string(dpkg.join("status"))?.lines() {
            if let Some((path, rest)) = line.strip_prefix(" /etc/").and_then(|l| l.split_once(' '))
            {
                let md5 = rest.split(' ').next().unwrap_or_default();
                out.conffiles.insert(format!("etc/{path}"), md5.to_string());
            }
        }
        for entry in fs::read_dir(dpkg.join("info"))? {
            let path = entry?.path();
            if path.extension().is_none_or(|x| x != "list") {
                continue;
            }
            for line in fs::read_to_string(&path)?.lines() {
                if let Some(unit) = unit_name(line) {
                    out.units.insert(unit.to_string());
                }
            }
        }
        Ok(out)
    }

    fn has_conffile(&self, name: &str, bytes: &[u8]) -> bool {
        self.conffiles
            .get(name)
            .is_some_and(|md5| *md5 == hex::encode(Md5::digest(bytes)))
    }

    /// Whether a link only turns on a unit that a package brought.
    fn has_unit(&self, target: &Path) -> bool {
        target
            .to_str()
            .and_then(unit_name)
            .is_some_and(|u| self.units.contains(u))
    }
}

/// `system/ssh.service` for `/usr/lib/systemd/system/ssh.service`. Older packages say `/lib`.
fn unit_name(path: &str) -> Option<&str> {
    let unit = path
        .strip_prefix("/usr")
        .unwrap_or(path)
        .strip_prefix("/lib/systemd/")?;
    let (kind, name) = unit.split_once('/')?;
    (matches!(kind, "system" | "user") && !name.contains('/')).then_some(unit)
}

/// Read a file that a user may have replaced: a pipe must not block, a device not fill the memory.
pub fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    if meta.len() > MAX_FILE {
        return Err(io::Error::other("too large"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Replace the revision numbers of snaps, which change with every automatic update:
/// `snap-core22-1234.mount`, `/snap/core22/1234`, `core22_1234.snap`.
fn without_snap_revisions(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(['-', '/', '_']) {
        let (before, after) = rest.split_at(i + 1);
        out.push_str(before);
        let digits = after.strip_prefix('x').unwrap_or(after);
        let len = digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len());
        let tail = &digits[len..];
        let ends = tail.is_empty()
            || tail.starts_with(['/', '\n', ' '])
            || tail.starts_with(".mount")
            || tail.starts_with(".snap");
        rest = if len > 0 && ends {
            out.push('*');
            tail
        } else {
            after
        };
    }
    out + rest
}

impl State {
    fn read(root: &Path, key_files: &[String]) -> Self {
        let mut out = Self::default();
        let packages = Packages::read(root).unwrap_or_else(|e| {
            out.errors.push(format!("the list of packages: {e}"));
            Packages::default()
        });
        for name in WATCHED {
            out.watch(root, name, &packages);
        }
        out.users(root, key_files);
        out
    }

    fn failed(&mut self, name: &str, e: &io::Error) {
        // Between listing a folder and reading it, files come and go
        if e.kind() != io::ErrorKind::NotFound {
            self.errors.push(format!("/{name}: {e}"));
        }
    }

    fn watch(&mut self, root: &Path, name: &str, packages: &Packages) {
        let path = root.join(name);
        let kind = match fs::symlink_metadata(&path) {
            Ok(m) => m.file_type(),
            Err(e) => return self.failed(name, &e),
        };
        if kind.is_dir() {
            let entries = match fs::read_dir(&path) {
                Ok(e) => e,
                Err(e) => return self.failed(name, &e),
            };
            for entry in entries {
                match entry {
                    Ok(e) => {
                        let child = format!("{name}/{}", e.file_name().to_string_lossy());
                        self.watch(root, &child, packages);
                    }
                    Err(e) => self.failed(name, &e),
                }
            }
            return;
        }
        // Lists of jobs that already ran
        if name.starts_with("var/spool/cron/") && name.ends_with("/.SEQ") {
            return;
        }
        let is_snap = name.starts_with("etc/systemd/system/")
            && name
                .rsplit('/')
                .next()
                .is_some_and(|n| n.starts_with("snap-") || n.starts_with("snap."));
        let mut value = String::new();
        if kind.is_symlink() {
            let mut target = fs::read_link(&path).unwrap_or_default();
            if target.is_relative() {
                let absolute = path.canonicalize().and_then(|p| {
                    let root = root.canonicalize()?;
                    Ok(Path::new("/").join(p.strip_prefix(root).unwrap_or(&p)))
                });
                target = absolute.unwrap_or(target);
            }
            if packages.has_unit(&target) {
                value = FROM_PACKAGE.to_string();
            } else {
                value = format!("link to {}", target.display());
            }
        }
        if value != FROM_PACKAGE {
            match read_limited(&path) {
                Ok(bytes) if packages.has_conffile(name, &bytes) && value.is_empty() => {
                    value = FROM_PACKAGE.to_string();
                }
                Ok(bytes) if is_snap => {
                    let text = without_snap_revisions(&String::from_utf8_lossy(&bytes));
                    value = format!(
                        "{} {}",
                        without_snap_revisions(&value),
                        hash(text.as_bytes())
                    );
                }
                Ok(bytes) => value = format!("{value} {}", hash(&bytes)),
                // A link to nothing or to `/dev/null`, which turns a unit off
                Err(_) if kind.is_symlink() => {}
                Err(e) => return self.failed(name, &e),
            }
        }
        let shown = if is_snap {
            without_snap_revisions(name)
        } else {
            name.to_string()
        };
        self.items
            .insert(format!("/{shown}"), value.trim().to_string());
    }

    fn users(&mut self, root: &Path, key_files: &[String]) {
        let mut read = |name: &str| {
            fs::read_to_string(root.join(name)).unwrap_or_else(|e| {
                self.errors.push(format!("/{name}: {e}"));
                String::new()
            })
        };
        let passwd = read("etc/passwd");
        let group = read("etc/group");
        let mut by_gid: HashMap<&str, Vec<&str>> = HashMap::new();
        for line in passwd.lines() {
            let f: Vec<&str> = line.split(':').collect();
            let [user, _, uid, gid, _, home, ..] = f[..] else {
                continue;
            };
            by_gid.entry(gid).or_default().push(user);
            if uid.parse() == Ok(0) && user != "root" {
                self.roots
                    .insert(format!("account {user} has all rights of root (UID 0)"));
            }
            self.ssh_keys(root, user, uid, home, key_files);
        }
        for line in group.lines() {
            let f: Vec<&str> = line.split(':').collect();
            let [name, _, gid, members] = f[..] else {
                continue;
            };
            if !PRIVILEGED_GROUPS.contains(&name) {
                continue;
            }
            let primary = by_gid.get(gid).into_iter().flatten().copied();
            for user in members.split(',').chain(primary) {
                if !user.is_empty() && user != "root" {
                    self.items
                        .insert(format!("{user} in the group {name}"), String::new());
                }
            }
        }
    }

    fn ssh_keys(&mut self, root: &Path, user: &str, uid: &str, home: &str, files: &[String]) {
        for pattern in files {
            let path = key_file(pattern, user, uid, home);
            let name = path.display().to_string();
            let name = name.trim_start_matches('/');
            // `sshd` follows links here, so the audit has to as well
            let bytes = match read_limited(&root.join(name)) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotADirectory => continue,
                Err(e) => {
                    self.failed(name, &e);
                    continue;
                }
            };
            for line in String::from_utf8_lossy(&bytes).lines() {
                if let Some(key) = fingerprint(line) {
                    self.items.insert(
                        format!("SSH key for {user}: {key} in /{name}"),
                        hash(line.trim().as_bytes()),
                    );
                }
            }
        }
    }
}

/// Type and fingerprint of a public key, as `ssh-keygen -lf` prints them.
fn fingerprint(line: &str) -> Option<String> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    // Options can come first, and can contain spaces
    let mut words = line.split_whitespace();
    let kind = words.find(|w| {
        ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|p| w.starts_with(p))
    })?;
    let blob = decode_base64(words.next()?)?;
    // The key starts with its own type, so other text can't pass as one
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    if blob.get(4..4 + len)? != kind.as_bytes() {
        return None;
    }
    let print = encode_base64(&Sha256::digest(&blob));
    Some(format!("{kind} SHA256:{print}"))
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut n) = (0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        bits = bits << 6 | BASE64.iter().position(|b| *b == c)? as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

/// Without the `=` at the end, as SSH does.
fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let bits = chunk
            .iter()
            .enumerate()
            .fold(0u32, |b, (i, v)| b | (*v as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(BASE64[(bits >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// The file that a pattern of `sshd` stands for.
pub fn key_file(pattern: &str, user: &str, uid: &str, home: &str) -> PathBuf {
    let name = pattern
        .replace("%%", "\0")
        .replace("%h", home)
        .replace("%u", user)
        .replace("%U", uid)
        .replace('\0', "%");
    // An absolute name replaces the home folder
    Path::new(home).join(name)
}

/// Where this server's `sshd` looks for keys.
pub fn key_files() -> Vec<String> {
    let config = Command::new("/usr/sbin/sshd")
        .arg("-T")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    // The defaults too: a `Match` block can differ, and the setting could change back
    let mut files: Vec<String> = [".ssh/authorized_keys", ".ssh/authorized_keys2"]
        .map(String::from)
        .into();
    // `sshd -T` can fail, and doesn't show what applies only to some users
    let mut texts = vec![config];
    let folder = fs::read_dir("/etc/ssh/sshd_config.d").into_iter().flatten();
    for path in folder
        .flatten()
        .map(|e| e.path())
        .chain(["/etc/ssh/sshd_config".into()])
    {
        let bytes = read_limited(&path).unwrap_or_default();
        texts.push(String::from_utf8_lossy(&bytes).into_owned());
    }
    for file in texts.iter().flat_map(|t| configured_key_files(t)) {
        if !files.contains(&file) {
            files.push(file);
        }
    }
    files
}

fn configured_key_files(config: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in config.lines() {
        // Both `Name value` and `Name=value` are allowed
        let mut words = line
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|w| !w.is_empty());
        if words
            .next()
            .is_none_or(|w| !w.eq_ignore_ascii_case("authorizedkeysfile"))
        {
            continue;
        }
        for file in words.take_while(|w| !w.starts_with('#')) {
            let file = file.trim_matches('"');
            let file = file.strip_prefix("%h/").unwrap_or(file);
            if file != "none" {
                out.push(file.to_string());
            }
        }
    }
    out
}

fn load() -> Result<Option<Snapshot>> {
    match fs::read_to_string(BASELINE) {
        Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save(items: &Snapshot) -> Result<()> {
    let text = serde_json::to_string_pretty(items)?;
    atomic_write_file(Path::new(BASELINE), text.as_bytes(), 0o600)
}

/// What to report: anything new or changed, except by a package, and what is gone, except keys.
fn compare(known: &Snapshot, now: &Snapshot) -> Vec<String> {
    let relevant = |from: &Snapshot, other: &Snapshot| -> Snapshot {
        from.iter()
            .filter(|(name, value)| {
                let packaged = |v: Option<&String>| v.is_none_or(|v| v == FROM_PACKAGE);
                !(packaged(Some(value)) && packaged(other.get(*name)))
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let mut found = changes(&relevant(known, now), &relevant(now, known));
    found.retain(|c| !(c.starts_with("SSH key for ") && c.ends_with(" (removed)")));
    found
}

/// Compare the server with its baseline. `save_state`: make the first baseline, or accept the
/// current state with `accept`.
pub fn audit(accept: bool, save_state: bool) -> HostAudit {
    let mut now = State::read(Path::new("/"), &key_files());
    let mut out = HostAudit::default();
    match load() {
        Ok(Some(known)) if !accept => {
            let (accepted, new): (Vec<_>, Vec<_>) =
                now.roots.into_iter().partition(|r| known.contains_key(r));
            now.items
                .extend(accepted.into_iter().map(|r| (r, String::new())));
            out.findings = compare(&known, &now.items);
            out.findings.extend(new);
        }
        Err(e) if !accept => now
            .errors
            .push(format!("the baseline {BASELINE} is damaged: {e}")),
        _ => {
            out.first = !accept;
            if accept {
                for root in std::mem::take(&mut now.roots) {
                    now.items.insert(root, String::new());
                }
            }
            out.findings.extend(now.roots);
            if save_state {
                if let Err(e) = save(&now.items) {
                    now.errors.push(format!("the baseline {BASELINE}: {e}"));
                }
            }
        }
    }
    out.errors = now.errors;
    out.ok = out.findings.is_empty() && out.errors.is_empty();
    out
}

/// Run a command that changes the server for the administrator, and accept what it changed.
pub fn accept_changes_of<T>(work: impl FnOnce() -> T) -> T {
    if !Path::new(BASELINE).exists() || require_root().is_err() {
        return work();
    }
    let files = key_files();
    let before = State::read(Path::new("/"), &files);
    let result = work();
    let after = State::read(Path::new("/"), &key_files());
    // Another awxops command may have accepted its own changes meanwhile
    if let Ok(Some(known)) = load() {
        let merged = merge(&known, &before.items, &after.items);
        if merged != known {
            if let Err(e) = save(&merged) {
                tracing::warn!("Could not update the audit baseline of the server: {e}");
            }
        }
    }
    result
}

pub fn handle(accept: bool, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if global.dry_run {
        let what = if accept {
            "accept the current SSH keys, scheduled jobs, services and privileged users"
        } else {
            "compare SSH keys, scheduled jobs, services and privileged users with the accepted ones"
        };
        out.print_dry_run(&[PlanStep::Run {
            command: what.to_string(),
        }]);
        return Ok(());
    }
    require_root()?;
    if !Path::new("/etc/passwd").exists() || cfg!(not(target_os = "linux")) {
        return Err(AwxError::PreflightFailed(
            "The server audit needs Linux".to_string(),
        ));
    }
    let r = audit(accept, true);
    if global.json {
        out.print_json_ok(&r);
    } else {
        let list = |title: &str, items: &[String]| {
            if !items.is_empty() {
                out.info(format!("{title} ({}):", items.len()));
                items.iter().for_each(|i| out.info(format!("  {i}")));
            }
        };
        if r.first {
            out.info("First audit of this server: what is there now is accepted. If the server may already be hacked, look at it yourself.");
        }
        list("Changed since you last accepted it", &r.findings);
        list("Could not be checked", &r.errors);
        if !r.findings.is_empty() {
            out.info("Look at each of them first. If they are yours: sudo awxops secure --host-audit --accept-changes");
        }
        if r.ok {
            out.info(if accept {
                "Accepted the current SSH keys, scheduled jobs, services and privileged users."
            } else {
                "No unexpected SSH keys, scheduled jobs, services or privileged users."
            });
        }
    }
    if !r.ok {
        std::process::exit(AUDIT_PROBLEMS_EXIT_CODE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_of_ssh_keys_are_read_from_the_configuration() {
        let config = "#AuthorizedKeysFile .ssh/a\nPort 22\nAuthorizedKeysFile %h/.ssh/b /etc/ssh/keys/%u # c\n\
                      Match User x\n\tauthorizedkeysfile = \"/srv/d\"\nAuthorizedKeysFile none\n";
        let files = configured_key_files(config);
        assert_eq!(files, [".ssh/b", "/etc/ssh/keys/%u", "/srv/d"]);
    }
    use std::os::unix::fs::symlink;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    /// `ssh-keygen -lf` of the key above
    const PRINT: &str = "ssh-ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";

    struct Server(tempfile::TempDir);

    impl Server {
        fn new() -> Self {
            let s = Self(tempfile::tempdir().unwrap());
            s.put(
                "etc/passwd",
                "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n\
                 awx_a:x:999:999::/home/awx_a:/usr/sbin/nologin\n",
            );
            s.put("etc/group", "root:x:0:\nsudo:x:27:bob\nusers:x:100:awx_a\n");
            s.put("etc/cron.daily/dpkg", "job");
            s.put(
                "var/lib/dpkg/info/ssh.list",
                "/.\n/usr/lib/systemd/system/ssh.service\n",
            );
            s.packaged("job");
            s
        }
        fn put(&self, name: &str, text: &str) {
            let p = self.0.path().join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        fn packaged(&self, job: &str) {
            let md5 = hex::encode(Md5::digest(job.as_bytes()));
            self.put(
                "var/lib/dpkg/status",
                &format!("Package: dpkg\nConffiles:\n /etc/cron.daily/dpkg {md5}\n"),
            );
        }
        fn read(&self) -> State {
            let s = State::read(self.0.path(), &[".ssh/authorized_keys".to_string()]);
            assert_eq!(s.errors, Vec::<String>::new());
            s
        }
    }

    #[test]
    fn ways_back_in_are_found() {
        let s = Server::new();
        let known = s.read().items;
        assert_eq!(compare(&known, &s.read().items), Vec::<String>::new());

        s.put(
            "home/awx_a/.ssh/authorized_keys",
            &format!("# x\n{KEY} me\n"),
        );
        s.put(
            "root/.ssh/authorized_keys",
            &format!("command=\"a b\" {KEY}\n"),
        );
        s.put("etc/cron.d/x", "* * * * * root x");
        s.put("var/spool/cron/crontabs/bob", "* * * * * x");
        s.put("etc/systemd/system/ssh.service.d/x.conf", "[Service]");
        s.put("etc/ld.so.preload", "/x.so");
        s.put(
            "etc/group",
            "root:x:0:\nsudo:x:27:bob,awx_a\nshadow:x:1000:\n",
        );
        assert_eq!(
            compare(&known, &s.read().items),
            [
                "/etc/cron.d/x (new)".to_string(),
                "/etc/ld.so.preload (new)".to_string(),
                "/etc/systemd/system/ssh.service.d/x.conf (new)".to_string(),
                "/var/spool/cron/crontabs/bob (new)".to_string(),
                format!("SSH key for awx_a: {PRINT} in /home/awx_a/.ssh/authorized_keys (new)"),
                format!("SSH key for root: {PRINT} in /root/.ssh/authorized_keys (new)"),
                "awx_a in the group sudo (new)".to_string(),
                "bob in the group shadow (new)".to_string(),
            ]
        );
        assert!(s.read().roots.is_empty());
        s.put(
            "etc/passwd",
            "root:x:0:0::/root:/bin/sh\neve:x:00:0::/:/bin/sh\n",
        );
        assert_eq!(s.read().roots.len(), 1);
    }

    #[test]
    fn packages_raise_no_findings_unless_somebody_changed_their_files() {
        let s = Server::new();
        let known = s.read().items;
        // An update brings a new job and turns on its service
        s.put("etc/cron.daily/dpkg", "job 2");
        s.packaged("job 2");
        let wants =
            s.0.path()
                .join("etc/systemd/system/multi-user.target.wants");
        fs::create_dir_all(&wants).unwrap();
        symlink(
            "/lib/systemd/system/ssh.service",
            wants.join("sshd.service"),
        )
        .unwrap();
        assert_eq!(compare(&known, &s.read().items), Vec::<String>::new());

        s.put("etc/cron.daily/dpkg", "job 2; evil");
        symlink(
            "/lib/systemd/system/evil.service",
            wants.join("evil.service"),
        )
        .unwrap();
        symlink("/tmp/ssh.service", wants.join("ssh.service")).unwrap();
        assert_eq!(
            compare(&known, &s.read().items),
            [
                "/etc/cron.daily/dpkg (changed)",
                "/etc/systemd/system/multi-user.target.wants/evil.service (new)",
                "/etc/systemd/system/multi-user.target.wants/ssh.service (new)",
            ]
        );
    }

    #[test]
    fn links_show_nothing_of_other_files() {
        let s = Server::new();
        s.put("etc/shadow", "root:$y$secret:1::::::\n");
        fs::create_dir_all(s.0.path().join("home/bob/.ssh")).unwrap();
        let keys = s.0.path().join("home/bob/.ssh/authorized_keys");
        symlink(s.0.path().join("etc/shadow"), &keys).unwrap();
        let state = s.read();
        assert!(!format!("{state:?}").contains("shadow"), "{state:?}");
        assert!(!format!("{state:?}").contains("secret"));

        fs::remove_file(&keys).unwrap();
        fs::create_dir(&keys).unwrap();
        let state = State::read(s.0.path(), &[".ssh/authorized_keys".to_string()]);
        assert_eq!(state.errors.len(), 1, "{:?}", state.errors);
    }

    #[test]
    fn a_new_revision_of_a_snap_is_no_change() {
        let unit = |rev: &str, name: &str| {
            let s = Server::new();
            s.put(
                &format!("etc/systemd/system/snap-{name}-{rev}.mount"),
                &format!("What=/var/lib/snapd/snaps/{name}_{rev}.snap\nWhere=/snap/{name}/{rev}\n"),
            );
            s.read().items
        };
        assert_eq!(
            compare(&unit("1621", "core22"), &unit("x7", "core22")),
            Vec::<String>::new()
        );
        assert_eq!(compare(&unit("1", "core22"), &unit("1", "evil")).len(), 2);
        assert_eq!(without_snap_revisions("a-1b/2 c_3"), "a-1b/* c_*");
    }

    #[test]
    fn only_public_keys_have_a_fingerprint() {
        assert_eq!(fingerprint(KEY).as_deref(), Some(PRINT));
        for bad in [
            "",
            "ssh-rsa",
            "ssh-rsa !!",
            "x ssh-ed25519 c2VjcmV0",
            &format!("#{KEY}"),
        ] {
            assert_eq!(fingerprint(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_summary_names_a_few_findings() {
        let many: Vec<String> = (0..7).map(|i| format!("f{i}")).collect();
        let r = HostAudit {
            findings: many,
            ..Default::default()
        };
        let text = r.summary().unwrap();
        assert!(text.contains("7 new or changed: f0") && text.contains("f4; ..."));
        let ok = HostAudit {
            ok: true,
            ..Default::default()
        };
        assert_eq!(ok.summary(), None);
    }
}
