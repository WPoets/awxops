//! Looks for webshell code in PHP files.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cli::GlobalOpts;
use crate::error::{AwxError, Result, AUDIT_PROBLEMS_EXIT_CODE};
use crate::security::audit::is_php_file;
use crate::util::output::{OutputContext, PlanStep};

/// No real script is larger, and a site could use a huge one to fill the server's memory.
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_TIME: Duration = Duration::from_secs(20);

/// What to look at. Links are never followed.
#[derive(Debug, Default)]
pub struct Scan<'a> {
    /// Only files that changed since then; `None` means files of any age
    pub since: Option<DateTime<Utc>>,
    /// Folders below the root whose code is not looked at
    pub skip: &'a [&'a str],
    /// Files with any name, for folders that hold no plugin or theme code
    pub any_name: bool,
}

#[derive(Debug, Default)]
pub struct Found {
    /// Path of every suspicious file, with a hash of its content
    pub suspicious: BTreeMap<String, String>,
    pub world_writable: Vec<String>,
    pub errors: Vec<String>,
}

impl Scan<'_> {
    pub fn run(&self, root: &Path, out: &mut Found) {
        self.folder(root, root, out);
    }

    fn folder(&self, dir: &Path, root: &Path, out: &mut Found) {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            // Sites delete folders while this runs
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir != root => return,
            Err(e) => return out.errors.push(format!("{}: {e}", dir.display())),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    out.errors.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            };
            let path = entry.path();
            // Like `lstat`: a symlink always has mode 0777, which says nothing about its target
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_symlink() {
                continue;
            }
            if meta.permissions().mode() & 0o002 != 0 {
                out.world_writable.push(path.display().to_string());
            }
            if meta.is_dir() {
                self.folder(&path, root, out);
                continue;
            }
            let skipped = path
                .strip_prefix(root)
                .is_ok_and(|rel| self.skip.iter().any(|s| rel.starts_with(s)));
            let is_php = is_php_file(&path);
            if skipped || !meta.is_file() || !(is_php || self.any_name) || !self.is_recent(&meta) {
                continue;
            }
            let name = path.display().to_string();
            if meta.len() > MAX_FILE {
                if is_php {
                    out.suspicious
                        .insert(name, format!("{} bytes, too large to check", meta.len()));
                }
                continue;
            }
            match read_regular(&path, MAX_FILE) {
                Ok(bytes) => {
                    if let Some(hash) = suspicious_hash(bytes) {
                        out.suspicious.insert(name, hash);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => out.errors.push(format!("{name}: {e}")),
            }
        }
    }

    /// Anyone can set back the modification time of their own file, but not the time at which the
    /// kernel last saw a change. A time in the future is suspicious too, so it counts as recent.
    fn is_recent(&self, meta: &Metadata) -> bool {
        self.since
            .is_none_or(|t| meta.mtime().max(meta.ctime()) >= t.timestamp())
    }
}

/// Open a file for reading, but no link, pipe or device that took its place.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

fn read_regular(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.take(max).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The hash of the content, if it looks like a webshell or could not be judged in time.
fn suspicious_hash(mut bytes: Vec<u8>) -> Option<String> {
    // Without this tag, PHP only prints the file
    if !bytes.windows(2).any(|w| w == b"<?") {
        return None;
    }
    let hash = hex::encode(Sha256::digest(&bytes));
    bytes.make_ascii_lowercase();
    // Webshells often contain bytes that are not valid UTF-8
    let code = String::from_utf8_lossy(&bytes);
    let verdict = looks_like_webshell(&code, Instant::now() + MAX_TIME);
    (verdict != Some(false)).then_some(hash)
}

#[derive(Debug, Serialize)]
struct FolderReport {
    folder: String,
    ok: bool,
    suspicious: Vec<String>,
    errors: Vec<String>,
}

/// `awxops secure --scan-folder`: every PHP file in a folder that isn't a site, such as a backup.
pub fn handle_folder(folder: &Path, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: format!(
                "look for suspicious code in {} (read-only)",
                folder.display()
            ),
        }]);
        return Ok(());
    }
    if !folder.is_dir() {
        return Err(AwxError::NotFound(format!(
            "{} is not a folder",
            folder.display()
        )));
    }
    // The folder itself may be a link; what is in it is not followed
    let root = folder.canonicalize()?;
    let mut found = Found::default();
    Scan::default().run(&root, &mut found);
    let report = FolderReport {
        folder: root.display().to_string(),
        ok: found.suspicious.is_empty() && found.errors.is_empty(),
        suspicious: found.suspicious.into_keys().collect(),
        errors: found.errors,
    };
    if global.json {
        out.print_json_ok(&report);
    } else {
        for (title, items) in [
            ("Suspicious code", &report.suspicious),
            ("Could not be checked", &report.errors),
        ] {
            if !items.is_empty() {
                out.info(format!("{title} ({}):", items.len()));
                items.iter().for_each(|i| out.info(format!("  {i}")));
            }
        }
        if report.ok {
            out.info(format!("No suspicious code in {}.", report.folder));
        }
    }
    if !report.ok {
        std::process::exit(AUDIT_PROBLEMS_EXIT_CODE);
    }
    Ok(())
}

/// Whether the code runs text as PHP that it first decoded or took from the request.
/// Many plugins use `eval` or a decoder on its own, so neither counts alone.
/// `code` is in lower case. `None` if that wasn't clear before `deadline`: every `eval` can need a
/// look at the whole file, so a file made for it could keep the audit busy for days.
fn looks_like_webshell(code: &str, deadline: Instant) -> Option<bool> {
    let mut seen = HashSet::new();
    for arg in call_args(code, "eval") {
        if is_hidden_input(arg) {
            return Some(true);
        }
        let Some(var) = first_variable(arg) else {
            continue;
        };
        if seen.insert(var) {
            for value in assigned_values(code, var) {
                if is_hidden_input(value) {
                    return Some(true);
                }
                if Instant::now() > deadline {
                    return None;
                }
            }
        }
        if Instant::now() > deadline {
            return None;
        }
    }
    Some(false)
}

/// Whether an expression decodes text or reads the visitor's request.
fn is_hidden_input(expr: &str) -> bool {
    const DECODERS: [&str; 5] = [
        "base64_decode",
        "gzinflate",
        "gzuncompress",
        "gzdecode",
        "str_rot13",
    ];
    const REQUEST: [&str; 4] = ["$_get", "$_post", "$_request", "$_cookie"];
    DECODERS.iter().any(|d| call_args(expr, d).next().is_some())
        || REQUEST.iter().any(|r| expr.contains(r))
}

/// For each call of the plain function `name` (not a method or a longer name ending in it),
/// the rest of its statement.
fn call_args<'a>(code: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    code.match_indices(name).filter_map(move |(i, _)| {
        let before = code[..i].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || "_>:$".contains(c)) {
            return None;
        }
        let arg = code[i + name.len()..].trim_start().strip_prefix('(')?;
        Some(statement(arg))
    })
}

fn statement(code: &str) -> &str {
    code.split(';').next().unwrap_or(code)
}

/// The first variable in an expression, including its `$`.
fn first_variable(expr: &str) -> Option<&str> {
    let var = &expr[expr.find('$')?..];
    let end = var[1..]
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(var.len(), |e| e + 1);
    (end > 1).then(|| &var[..end])
}

/// Everything assigned to the variable `var` with `=` or `.=`.
fn assigned_values<'a>(code: &'a str, var: &'a str) -> impl Iterator<Item = &'a str> {
    code.match_indices(var).filter_map(move |(i, _)| {
        let rest = code[i + var.len()..].trim_start();
        let value = rest.strip_prefix('.').unwrap_or(rest).strip_prefix('=')?;
        // `==` and `=>` are not assignments
        (!value.starts_with(['=', '>'])).then(|| statement(value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL: &str = "<?php eval(base64_decode('eA=='));";

    fn check(code: &str) -> Option<bool> {
        looks_like_webshell(&code.to_ascii_lowercase(), Instant::now() + MAX_TIME)
    }

    fn scan(scan: &Scan, root: &Path) -> Vec<String> {
        let mut found = Found::default();
        scan.run(root, &mut found);
        assert_eq!(found.errors, Vec::<String>::new());
        let strip = |p: String| p.strip_prefix(root.to_str().unwrap()).unwrap()[1..].to_string();
        found.suspicious.into_keys().map(strip).collect()
    }

    #[test]
    fn webshell_runs_decoded_or_requested_text() {
        for bad in [
            "<?php eval(base64_decode('eA=='));",
            "<?php @EVAL ( gzinflate( str_rot13($x)));",
            "<?php $b = '..'; $a = gzinflate($b); $c = 1; eval($a);",
            "<?php $a .= base64_decode($b); eval('?>' . $a);",
            "<?php eval($_POST['x']);",
            "<?php $q=$_REQUEST['q'];eval($q);",
        ] {
            assert_eq!(check(bad), Some(true), "{bad}");
        }
        for fine in [
            "<?php $a = gzinflate($b);",
            "<?php $redis->eval(base64_decode($lua)); medieval(base64_decode($x));",
            // Expression evaluators next to unrelated decoding, as in awesome-xp and phpseclib
            "<?php $r = '1+1'; $v = eval('return ' . $r . ';'); $t = base64_decode($x);",
            "<?php if ($a == base64_decode($x)) { eval($a); }",
            "<?php $ab = base64_decode($x); eval($a);",
        ] {
            assert_eq!(check(fine), Some(false), "{fine}");
        }
    }

    #[test]
    fn a_backdated_file_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.php");
        fs::write(&path, SHELL).unwrap();
        let ago = |days: u64| std::time::SystemTime::now() - Duration::from_secs(days * 86400);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(ago(900))
            .unwrap();
        let since = |t| Scan {
            since: Some(t),
            ..Default::default()
        };
        assert_eq!(
            scan(&since(Utc::now() - Duration::from_secs(60)), dir.path()),
            ["a.php"]
        );
        let later = Utc::now() + Duration::from_secs(60);
        assert!(scan(&since(later), dir.path()).is_empty());
        assert_eq!(scan(&Scan::default(), dir.path()), ["a.php"]);
    }

    #[test]
    fn only_code_is_scanned_and_links_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("wp-includes")).unwrap();
        fs::write(root.join("wp-includes/core.php"), SHELL).unwrap();
        fs::write(root.join("sess_1"), SHELL).unwrap();
        fs::write(root.join("text.php"), "eval(base64_decode('eA=='));").unwrap();
        fs::write(
            root.join("bad.php"),
            [SHELL.as_bytes(), b"\xff\xfe"].concat(),
        )
        .unwrap();
        std::os::unix::fs::symlink(root, root.join("loop")).unwrap();
        std::os::unix::fs::symlink(root.join("bad.php"), root.join("link.php")).unwrap();
        let skip = &["wp-admin", "wp-includes"];
        let php = Scan {
            skip,
            ..Default::default()
        };
        assert_eq!(scan(&php, root), ["bad.php"]);
        let any = Scan {
            skip,
            any_name: true,
            ..Default::default()
        };
        assert_eq!(scan(&any, root), ["bad.php", "sess_1"]);
        assert!(open_regular(&root.join("link.php")).is_err());
    }

    #[test]
    fn huge_and_slow_files_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::create(dir.path().join("big.php")).unwrap();
        file.set_len(MAX_FILE + 1).unwrap();
        assert_eq!(scan(&Scan::default(), dir.path()), ["big.php"]);
        let slow: String = (0..100).map(|i| format!("eval($a{i});")).collect();
        assert_eq!(
            looks_like_webshell(&slow, Instant::now() - Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn a_folder_that_cannot_be_read_is_an_error() {
        let mut found = Found::default();
        Scan::default().run(Path::new("/does/not/exist"), &mut found);
        assert_eq!(found.errors.len(), 1);
    }
}
