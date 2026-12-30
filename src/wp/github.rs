//! Plugins and themes from GitHub releases: installing them, and finding and installing updates.
//!
//! WordPress doesn't know about these releases, so awxops remembers where each one came from.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::users::run_as_user;
use crate::security::vulns::compare;
use crate::util::http::{get_bytes, get_text};
use crate::util::tx::atomic_write_file;

const DIR: &str = "/var/lib/awxops/github";
const MAX_PACKAGE: usize = 512 * 1024 * 1024;

/// Our own plugins and themes, for sites that got them before awxops kept a record.
const KNOWN: [(&str, &str, &str); 3] = [
    ("plugin", "awesome-xp", "WPoets/awesome-xp"),
    (
        "plugin",
        "awesome-enterprise-wp",
        "WPoets/awesome-enterprise-wp",
    ),
    ("theme", "monomyth-fse", "WPoets/monomyth-fse"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSpec {
    pub owner: String,
    pub repo: String,
    pub tag: Option<String>,
}

/// Letters that GitHub allows in names, and none that change the meaning of a URL or path.
fn is_name(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with(['.', '-'])
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Parse GitHub release/repo specs such as:
/// - `https://github.com/WPoets/awesome-xp/releases/latest`
/// - `https://github.com/WPoets/awesome-xp/releases/tag/1.2.3`
/// - `https://github.com/WPoets/awesome-xp`
/// - `github:WPoets/awesome-xp` or `github:WPoets/awesome-xp@1.2.3`
pub fn parse_spec(spec: &str) -> Option<ReleaseSpec> {
    let s = spec.trim().trim_end_matches('/');
    let (owner, repo, tag) = if let Some(rest) = s.strip_prefix("github:") {
        let (repo_part, tag) = match rest.split_once('@') {
            Some((r, t)) => (r, Some(t)),
            None => (rest, None),
        };
        let (owner, repo) = repo_part.split_once('/')?;
        (owner, repo, tag.filter(|t| !t.is_empty()))
    } else {
        let path = s
            .strip_prefix("https://github.com/")
            .or_else(|| s.strip_prefix("http://github.com/"))?;
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        match parts[..] {
            [owner, repo] | [owner, repo, "releases", "latest"] => (owner, repo, None),
            [owner, repo, "releases", "tag", tag] => (owner, repo, Some(tag)),
            _ => return None,
        }
    };
    let repo = repo.trim_end_matches(".git");
    (is_name(owner) && is_name(repo) && tag.is_none_or(is_name)).then(|| ReleaseSpec {
        owner: owner.to_string(),
        repo: repo.to_string(),
        tag: tag.map(String::from),
    })
}

/// Where an installed plugin or theme came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub owner: String,
    pub repo: String,
    /// The release that awxops installed. Empty for a plugin that was there before
    #[serde(default)]
    pub tag: String,
    /// The administrator asked for exactly this release, so it is never replaced by itself
    #[serde(default)]
    pub pinned: bool,
}

/// By `plugin/<folder>` or `theme/<folder>`.
pub type Sources = BTreeMap<String, Source>;

fn meta_key(slug: &str) -> String {
    format!("github_{slug}")
}

// In the state database, because that is part of the server's backup
fn recorded(db: &StateDb, slug: &str) -> Result<Sources> {
    Ok(db
        .get_meta(&meta_key(slug))?
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default())
}

fn save(db: &StateDb, slug: &str, sources: &Sources) -> Result<()> {
    db.set_meta(&meta_key(slug), &serde_json::to_string(sources)?)
}

fn record(db: &StateDb, slug: &str, kind: &str, name: &str, source: Source) -> Result<()> {
    let mut all = recorded(db, slug)?;
    all.insert(format!("{kind}/{name}"), source);
    save(db, slug, &all)
}

/// Remember for a copied site what the original knew.
pub fn copy_records(db: &StateDb, from: &SiteRecord, to: &SiteRecord) -> Result<()> {
    save(db, &to.slug, &recorded(db, &from.slug)?)
}

pub fn remove_records(db: &StateDb, site: &SiteRecord) -> Result<()> {
    db.delete_meta(&meta_key(&site.slug))
}

/// The folder of a plugin or theme.
pub fn item_dir(webroot: &str, kind: &str, name: &str) -> PathBuf {
    Path::new(webroot)
        .join("wp-content")
        .join(format!("{kind}s"))
        .join(name)
}

/// GitHub plugins and themes of a site that are installed now: recorded ones, our own, and those
/// that a configured collection names.
pub fn sources(db: &StateDb, cfg: &AwxConfig, site: &SiteRecord) -> Result<Sources> {
    let mut all = Sources::new();
    let known = KNOWN
        .iter()
        .map(|(kind, name, repo)| (*kind, name.to_string(), format!("github:{repo}")));
    let named = crate::site::all_collections(cfg)
        .into_values()
        .flat_map(|(_, col)| {
            let plugins = col.plugins.into_iter().chain(col.inactive_plugins);
            let themes = col.themes.into_iter().chain(col.activate_theme);
            plugins
                .map(|s| ("plugin", String::new(), s))
                .chain(themes.map(|s| ("theme", String::new(), s)))
        });
    // Later ones win: what was really installed is the best answer
    for (kind, name, spec) in named.chain(known) {
        let Some(spec) = parse_spec(&spec) else {
            continue;
        };
        let name = if name.is_empty() { &spec.repo } else { &name };
        all.insert(
            format!("{kind}/{name}"),
            Source {
                owner: spec.owner,
                repo: spec.repo,
                tag: String::new(),
                // A collection is what new sites get, not a decision about this site
                pinned: false,
            },
        );
    }
    all.extend(recorded(db, &site.slug)?);
    all.retain(|key, _| {
        key.split_once('/').is_some_and(|(kind, name)| {
            is_name(name)
                && fs::symlink_metadata(item_dir(&site.webroot, kind, name))
                    .is_ok_and(|m| m.is_dir())
        })
    });
    Ok(all)
}

/// The version that a plugin or theme states in its header, read like WordPress does.
pub fn header_version(dir: &Path, kind: &str) -> Option<String> {
    if kind == "theme" {
        return header(&file_head(&dir.join("style.css"))?, "Version");
    }
    plugin_header(dir)?.1
}

/// Name and version of the plugin in `dir`.
pub fn plugin_header(dir: &Path) -> Option<(String, Option<String>)> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "php"))
        .collect();
    files.sort();
    files.iter().find_map(|p| {
        let text = file_head(p)?;
        Some((header(&text, "Plugin Name")?, header(&text, "Version")))
    })
}

fn file_head(path: &Path) -> Option<String> {
    // Never a link or a pipe: the site can create both
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut head = Vec::new();
    let file = fs::File::open(path).ok()?;
    file.take(8192).read_to_end(&mut head).ok()?;
    Some(String::from_utf8_lossy(&head).into_owned())
}

fn header(text: &str, name: &str) -> Option<String> {
    let start = |c: char| c.is_whitespace() || "/*#@".contains(c);
    text.lines()
        .map(|l| l.trim_start_matches("<?php").trim_start_matches(start))
        .find_map(|l| {
            let value = l.strip_prefix(name)?.strip_prefix(':')?;
            let value = value.trim_end_matches("*/").trim();
            (!value.is_empty()).then(|| value.to_string())
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    tag: String,
    url: String,
    is_zip: bool,
    /// GitHub calculates it for uploaded files, but not for source archives
    sha256: Option<String>,
}

fn parse_release(json: &serde_json::Value, repo: &str) -> Option<Release> {
    let tag = json["tag_name"].as_str().filter(|t| is_name(t))?;
    if let Some(asset) = select_zip_asset(json, repo) {
        return Some(Release {
            tag: tag.to_string(),
            url: asset["browser_download_url"].as_str()?.to_string(),
            is_zip: true,
            sha256: asset["digest"]
                .as_str()
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(String::from),
        });
    }
    Some(Release {
        tag: tag.to_string(),
        url: json["tarball_url"].as_str()?.to_string(),
        is_zip: false,
        sha256: None,
    })
}

fn select_zip_asset<'a>(json: &'a serde_json::Value, repo: &str) -> Option<&'a serde_json::Value> {
    let repo = repo.to_ascii_lowercase();
    let zips = || {
        json["assets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| {
                let name = a["name"].as_str()?.to_ascii_lowercase();
                name.ends_with(".zip").then_some((name, a))
            })
    };
    zips()
        .find(|(name, _)| *name == format!("{repo}.zip"))
        .or_else(|| zips().find(|(name, _)| name.starts_with(&format!("{repo}-"))))
        .or_else(|| zips().next())
        .map(|(_, asset)| asset)
}

/// Whether a release name is a version number, so that it can be compared with an installed one.
fn is_version(tag: &str) -> bool {
    tag.trim_start_matches(['v', 'V'])
        .starts_with(|c: char| c.is_ascii_digit())
}

/// SHA-256 of every file of a release, by its path.
pub type Checksums = BTreeMap<String, String>;

/// Lists kept per repository. Sites can use different versions
const KEEP_CHECKSUMS: usize = 6;

pub fn hash_file(path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut fs::File::open(path)?, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Call `each` with the path below `root` of everything in it that isn't a folder.
pub fn walk(root: &Path, each: &mut dyn FnMut(&str, &fs::DirEntry) -> Result<()>) -> Result<()> {
    fn inner(
        dir: &Path,
        below: &str,
        each: &mut dyn FnMut(&str, &fs::DirEntry) -> Result<()>,
    ) -> Result<()> {
        for e in fs::read_dir(dir)? {
            let e = e?;
            let rel = format!("{below}{}", e.file_name().to_string_lossy());
            if e.file_type()?.is_dir() {
                inner(&e.path(), &format!("{rel}/"), each)?;
            } else {
                each(&rel, &e)?;
            }
        }
        Ok(())
    }
    inner(root, "", each)
}

/// In the format of `sha256sum`. A name with a line break is left out, and so reported later.
fn save_checksums(file: &Path, root: &Path) -> Result<()> {
    let mut text = String::new();
    walk(root, &mut |rel, e| {
        if !rel.contains('\n') {
            text.push_str(&format!("{}  {rel}\n", hash_file(&e.path())?));
        }
        Ok(())
    })?;
    let dir = file.parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(dir)?;
    atomic_write_file(file, text.as_bytes(), 0o600)?;

    let mut old: Vec<_> = fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    old.sort();
    for (_, path) in old.iter().rev().skip(KEEP_CHECKSUMS) {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

fn load_checksums(file: &Path) -> Option<Checksums> {
    let list: Checksums = fs::read_to_string(file)
        .ok()?
        .lines()
        .filter_map(|l| l.split_once("  "))
        .map(|(hash, name)| (name.to_string(), hash.to_string()))
        .collect();
    (!list.is_empty()).then_some(list)
}

/// An unpacked release.
pub struct Package {
    root: PathBuf,
    /// Its top folder, if the project made the archive itself
    folder: Option<String>,
    pub tag: String,
    _stage: tempfile::TempDir,
}

/// Releases looked up and downloaded in this run, so that a server with many sites asks GitHub
/// only once. It allows 60 questions per hour.
pub struct Releases {
    dir: PathBuf,
    seen: HashMap<String, std::result::Result<Release, String>>,
    packages: HashMap<String, Rc<Package>>,
}

impl Default for Releases {
    fn default() -> Self {
        Self {
            dir: PathBuf::from(DIR),
            seen: HashMap::new(),
            packages: HashMap::new(),
        }
    }
}

impl Releases {
    fn find(&mut self, owner: &str, repo: &str, tag: Option<&str>) -> Result<Release> {
        let which = tag.map_or("latest".to_string(), |t| format!("tags/{t}"));
        let url = format!("https://api.github.com/repos/{owner}/{repo}/releases/{which}");
        self.seen
            .entry(url.clone())
            .or_insert_with(|| {
                retry(|| get_text(&url, 8 * 1024 * 1024))
                    .map_err(|e| e.detail().unwrap_or("request failed").to_string())
                    .and_then(|t| {
                        serde_json::from_str(&t)
                            .ok()
                            .and_then(|json| parse_release(&json, repo))
                            .ok_or("unexpected answer".to_string())
                    })
            })
            .clone()
            .map_err(|detail| AwxError::ExternalCommandFailed {
                cmd: format!("look up {owner}/{repo} on GitHub"),
                detail,
            })
    }

    /// The newest release that is newer than `installed`.
    pub fn newer(&mut self, source: &Source, installed: &str) -> Result<Option<String>> {
        let latest = self.find(&source.owner, &source.repo, None)?.tag;
        if !is_version(&latest) {
            return Err(AwxError::Runtime(format!(
                "the release '{latest}' of {}/{} has no version number to compare",
                source.owner, source.repo
            )));
        }
        Ok(compare(&latest, installed).is_gt().then_some(latest))
    }

    fn checksums_file(&self, owner: &str, repo: &str, tag: &str) -> PathBuf {
        self.dir
            .join("checksums")
            .join(owner)
            .join(repo)
            .join(format!("{tag}.sha256"))
    }

    /// The files of the release that states `version`, saved from an earlier download or
    /// downloaded now. `None` if the project never published such a release.
    pub fn checksums(&mut self, source: &Source, version: &str) -> Result<Option<Checksums>> {
        // The tag can be written differently, such as `v1.2` for 1.2.0
        let recorded = is_version(&source.tag) && compare(&source.tag, version).is_eq();
        let tags = if recorded {
            vec![source.tag.clone()]
        } else if is_name(version) {
            vec![version.to_string(), format!("v{version}")]
        } else {
            return Ok(None);
        };
        for tag in &tags {
            let file = self.checksums_file(&source.owner, &source.repo, tag);
            if let Some(list) = load_checksums(&file) {
                return Ok(Some(list));
            }
        }
        for tag in &tags {
            match self.package(&source.owner, &source.repo, Some(tag)) {
                Ok(p) => {
                    let file = self.checksums_file(&source.owner, &source.repo, &p.tag);
                    return Ok(load_checksums(&file));
                }
                Err(e) if is_missing(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn package(&mut self, owner: &str, repo: &str, tag: Option<&str>) -> Result<Rc<Package>> {
        let release = self.find(owner, repo, tag)?;
        let key = format!("{owner}/{repo}@{}", release.tag);
        if let Some(p) = self.packages.get(&key) {
            return Ok(p.clone());
        }
        let package = Rc::new(download(&self.dir, repo, &release)?);
        save_checksums(
            &self.checksums_file(owner, repo, &release.tag),
            &package.root,
        )?;
        self.packages.insert(key, package.clone());
        Ok(package)
    }
}

/// GitHub answered, and there is no such release.
fn is_missing(e: &AwxError) -> bool {
    e.detail().is_some_and(|d| d.starts_with("HTTP 404"))
}

fn retry<T>(op: impl FnMut() -> Result<T>) -> Result<T> {
    crate::site::retry_on_transient(op)
}

/// Unpacked releases of a run that was killed. They can be large.
fn remove_old_stages(dir: &Path) {
    let old = |e: &fs::DirEntry| {
        e.file_name().to_string_lossy().starts_with("stage-")
            && e.metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|d| d.as_secs() > 86_400))
    };
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if old(&e) {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

fn download(dir: &Path, repo: &str, release: &Release) -> Result<Package> {
    let bytes = retry(|| get_bytes(&release.url, MAX_PACKAGE, Duration::from_secs(600)))?;
    if let Some(ref want) = release.sha256 {
        let got = hex::encode(Sha256::digest(&bytes));
        if !want.eq_ignore_ascii_case(&got) {
            return Err(AwxError::Runtime(format!(
                "the download of {repo} {} does not have the checksum that GitHub states",
                release.tag
            )));
        }
    }
    fs::create_dir_all(dir)?;
    remove_old_stages(dir);
    let stage = tempfile::Builder::new().prefix("stage-").tempdir_in(dir)?;
    let archive = stage.path().join("archive");
    fs::write(&archive, &bytes)?;
    drop(bytes);
    let files = stage.path().join("files");
    fs::create_dir(&files)?;
    let mut cmd = if release.is_zip {
        let mut c = Command::new("unzip");
        c.arg("-q").arg(&archive).arg("-d").arg(&files);
        c
    } else {
        let mut c = Command::new("tar");
        c.args(["--no-same-owner", "--no-same-permissions", "-xzf"])
            .arg(&archive)
            .arg("-C")
            .arg(&files);
        c
    };
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("unpack {repo} {}", release.tag),
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    fs::remove_file(&archive)?;
    let root = package_root(&files)?;
    // The site's user copies the files from here. They are public
    open_for_reading(stage.path())?;
    let folder = release
        .is_zip
        .then(|| root.file_name()?.to_str().map(String::from))
        .flatten()
        .filter(|f| root != files && is_name(f));
    Ok(Package {
        root,
        folder,
        tag: release.tag.clone(),
        _stage: stage,
    })
}

/// GitHub's archives, and most others, hold a single folder.
fn package_root(files: &Path) -> Result<PathBuf> {
    let entries: Vec<fs::DirEntry> = fs::read_dir(files)?
        .flatten()
        .filter(|e| e.file_name() != "__MACOSX")
        .collect();
    match entries.as_slice() {
        [] => Err(AwxError::Runtime("the release is empty".to_string())),
        [one] if one.file_type()?.is_dir() => Ok(one.path()),
        _ => Ok(files.to_path_buf()),
    }
}

/// Make a tree readable for everybody. Refuses links, which could lead out of the plugin.
fn open_for_reading(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    for e in fs::read_dir(dir)? {
        let e = e?;
        let kind = e.file_type()?;
        if kind.is_dir() {
            open_for_reading(&e.path())?;
        } else if kind.is_file() {
            fs::set_permissions(e.path(), fs::Permissions::from_mode(0o644))?;
        } else {
            return Err(AwxError::Runtime(format!(
                "the release contains a link or special file: {}",
                e.path().display()
            )));
        }
    }
    Ok(())
}

/// Replaces a folder and keeps the old one until `FINISH`. WordPress skips names with a dot.
const SWAP: &str = r#"set -eu
umask 022
src=$1 dir=$2 name=$3
new="$dir/.awxops-new-$name" old="$dir/.awxops-old-$name"
if [ ! -e "$dir/$name" ] && [ -d "$old" ]; then mv "$old" "$dir/$name"; fi
rm -rf "$new" "$old"
mkdir -p "$dir"
if ! cp -R "$src" "$new"; then rm -rf "$new"; exit 1; fi
if [ -e "$dir/$name" ]; then mv "$dir/$name" "$old"; fi
if ! mv "$new" "$dir/$name"; then
    if [ -d "$old" ]; then mv "$old" "$dir/$name"; fi
    exit 1
fi"#;
const UNDO: &str = r#"set -eu
if [ -d "$1/.awxops-old-$2" ]; then rm -rf "$1/$2"; mv "$1/.awxops-old-$2" "$1/$2"; fi"#;
const FINISH: &str = r#"rm -rf "$1/.awxops-old-$2""#;

/// Files of a site, changed as the Linux user who owns them.
pub struct Target<'a> {
    pub site: &'a SiteRecord,
    pub user: &'a str,
    pub env: &'a [(&'a str, &'a str)],
}

impl Target<'_> {
    fn sh(&self, script: &str, args: &[&str]) -> Result<()> {
        let mut full = vec!["-c", script, "awxops"];
        full.extend_from_slice(args);
        run_as_user(self.user, self.env, "sh", &full).map(|_| ())
    }

    fn parent(&self, kind: &str) -> String {
        format!("{}/wp-content/{kind}s", self.site.webroot)
    }

    fn put(&self, package: &Package, kind: &str, name: &str) -> Result<()> {
        let dir = item_dir(&self.site.webroot, kind, name);
        if fs::symlink_metadata(&dir).is_ok_and(|m| m.is_symlink()) || dir.join(".git").exists() {
            return Err(AwxError::PreflightFailed(format!(
                "{} is a link or a Git checkout, so awxops leaves it alone",
                dir.display()
            )));
        }
        let src = package.root.display().to_string();
        self.sh(SWAP, &[&src, &self.parent(kind), name])
    }

    /// Install what `spec` names. Returns the folder name.
    pub fn install(
        &self,
        db: &StateDb,
        releases: &mut Releases,
        kind: &str,
        spec: &ReleaseSpec,
    ) -> Result<String> {
        let package = releases.package(&spec.owner, &spec.repo, spec.tag.as_deref())?;
        let name = package.folder.as_deref().unwrap_or(&spec.repo).to_string();
        self.put(&package, kind, &name)?;
        let _ = self.sh(FINISH, &[&self.parent(kind), &name]);
        let source = Source {
            owner: spec.owner.clone(),
            repo: spec.repo.clone(),
            tag: package.tag.clone(),
            pinned: spec.tag.is_some(),
        };
        record(db, &self.site.slug, kind, &name, source)?;
        Ok(name)
    }

    /// Replace an installed plugin or theme with release `tag`. Puts the old files back if
    /// `still_works` fails.
    pub fn update(
        &self,
        db: &StateDb,
        releases: &mut Releases,
        (kind, name): (&str, &str),
        source: &Source,
        tag: &str,
        still_works: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let package = releases.package(&source.owner, &source.repo, Some(tag))?;
        // A wrong archive, or a version that would be offered again every night
        let version = header_version(&package.root, kind);
        if !version.as_deref().is_some_and(|v| compare(v, tag).is_eq()) {
            return Err(AwxError::Runtime(format!(
                "release {tag} of {}/{} states version {}",
                source.owner,
                source.repo,
                version.as_deref().unwrap_or("nothing")
            )));
        }
        self.put(&package, kind, name)?;
        let parent = self.parent(kind);
        if let Err(e) = still_works() {
            self.sh(UNDO, &[&parent, name])?;
            return Err(AwxError::Runtime(format!(
                "WordPress does not load with {tag}, so the old files were put back: {}",
                super::brief(&e)
            )));
        }
        let _ = self.sh(FINISH, &[&parent, name]);
        let source = Source {
            tag: tag.to_string(),
            ..source.clone()
        };
        record(db, &self.site.slug, kind, name, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(owner: &str, repo: &str, tag: Option<&str>) -> Option<ReleaseSpec> {
        Some(ReleaseSpec {
            owner: owner.to_string(),
            repo: repo.to_string(),
            tag: tag.map(String::from),
        })
    }

    #[test]
    fn specs_are_parsed() {
        let latest = spec("WPoets", "awesome-xp", None);
        for s in [
            "https://github.com/WPoets/awesome-xp/releases/latest",
            "https://github.com/WPoets/awesome-xp.git",
            "github:WPoets/awesome-xp",
        ] {
            assert_eq!(parse_spec(s), latest, "{s}");
        }
        let pinned = spec("WPoets", "awesome-xp", Some("1.2.3"));
        for s in [
            "https://github.com/WPoets/awesome-xp/releases/tag/1.2.3",
            "github:WPoets/awesome-xp@1.2.3",
        ] {
            assert_eq!(parse_spec(s), pinned, "{s}");
        }
        for s in [
            "https://github.com/WPoets/awesome-xp/releases/latest/download/awesome-xp.zip",
            "github:WPoets/../x",
            "github:a/b?c",
            "github:a/b@../../x",
            "github:/b",
            "woocommerce",
        ] {
            assert_eq!(parse_spec(s), None, "{s}");
        }
    }

    #[test]
    fn the_right_file_of_a_release_is_chosen() {
        let mut json = serde_json::json!({
            "tag_name": "1.2.3",
            "tarball_url": "https://api.example.com/tarball",
            "assets": [
                { "name": "source.zip", "browser_download_url": "https://example.com/source.zip" },
                { "name": "awesome-xp.zip", "digest": "sha256:ab",
                  "browser_download_url": "https://example.com/awesome-xp.zip" }
            ]
        });
        let r = parse_release(&json, "awesome-xp").unwrap();
        assert_eq!(r.url, "https://example.com/awesome-xp.zip");
        assert_eq!(r.sha256.as_deref(), Some("ab"));
        json["assets"] = serde_json::json!([]);
        let r = parse_release(&json, "awesome-xp").unwrap();
        assert!(!r.is_zip && r.url.ends_with("tarball"));
        assert!(parse_release(&serde_json::json!({}), "x").is_none());
    }

    fn releases(tag: &str) -> Releases {
        let mut r = Releases::default();
        r.seen.insert(
            "https://api.github.com/repos/WPoets/awesome-xp/releases/latest".to_string(),
            Ok(Release {
                tag: tag.to_string(),
                url: String::new(),
                is_zip: false,
                sha256: None,
            }),
        );
        r
    }

    #[test]
    fn only_newer_releases_are_offered() {
        let source = Source {
            owner: "WPoets".to_string(),
            repo: "awesome-xp".to_string(),
            tag: String::new(),
            pinned: false,
        };
        let newer = |tag: &str, installed: &str| releases(tag).newer(&source, installed);
        assert_eq!(
            newer("1.2.7.1", "1.2.7").unwrap().as_deref(),
            Some("1.2.7.1")
        );
        assert_eq!(newer("v1.2.7", "1.2.7").unwrap(), None);
        assert_eq!(newer("1.2.7", "1.3.0-beta").unwrap(), None);
        assert!(newer("release-5", "1.0").is_err());
    }

    #[test]
    #[ignore = "downloads from GitHub"]
    fn a_real_release_is_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut releases = Releases {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let p = releases.package("WPoets", "monomyth-fse", None).unwrap();
        let version = header_version(&p.root, "theme").unwrap();
        assert!(compare(&version, &p.tag).is_eq(), "{version} {}", p.tag);
        assert!(p.folder.is_none());
        let source = Source {
            owner: "WPoets".to_string(),
            repo: "monomyth-fse".to_string(),
            tag: String::new(),
            pinned: false,
        };
        let list = releases.checksums(&source, &version).unwrap().unwrap();
        assert_eq!(
            list["style.css"],
            hash_file(&p.root.join("style.css")).unwrap()
        );
        assert!(releases.checksums(&source, "0.0.0").unwrap().is_none());
    }

    #[test]
    fn versions_are_read_from_headers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("a.php"), "<?php\n// Version: 9\n").unwrap();
        fs::write(
            root.join("main.php"),
            "<?php\n/**\n * Plugin Name: X\n * Requires PHP: 8\n * Version: 1.2.7.1\n */",
        )
        .unwrap();
        fs::write(root.join("style.css"), "/*\nTheme Name: X\nVersion: 2.0 */").unwrap();
        assert_eq!(header_version(root, "plugin").as_deref(), Some("1.2.7.1"));
        assert_eq!(header_version(root, "theme").as_deref(), Some("2.0"));
        assert_eq!(header_version(&root.join("none"), "plugin"), None);
    }

    #[test]
    fn folders_are_swapped_and_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let plugins = dir.path().join("plugins");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(plugins.join("x")).unwrap();
        fs::write(src.join("new.php"), "n").unwrap();
        fs::write(plugins.join("x/old.php"), "o").unwrap();
        let sh = |script: &str, args: &[&Path]| {
            let ok = Command::new("sh")
                .args(["-c", script, "awxops"])
                .args(args)
                .status()
                .unwrap()
                .success();
            assert!(ok);
        };
        let name = Path::new("x");
        let has = |f: &str| plugins.join(f).exists();

        sh(SWAP, &[&src, &plugins, name]);
        assert!(has("x/new.php") && !has("x/old.php"));
        sh(UNDO, &[&plugins, name]);
        assert!(has("x/old.php") && !has("x/new.php"));

        // Interrupted between the two moves: the old folder must not be lost
        fs::rename(plugins.join("x"), plugins.join(".awxops-old-x")).unwrap();
        sh(SWAP, &[&src, &plugins, name]);
        assert!(has(".awxops-old-x/old.php") && has("x/new.php"));
        sh(FINISH, &[&plugins, name]);
        assert_eq!(fs::read_dir(&plugins).unwrap().count(), 1);
    }

    #[test]
    fn links_in_a_release_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("p")).unwrap();
        fs::write(dir.path().join("p/a.php"), "x").unwrap();
        assert_eq!(package_root(dir.path()).unwrap(), dir.path().join("p"));
        assert!(open_for_reading(dir.path()).is_ok());
        std::os::unix::fs::symlink("/etc", dir.path().join("p/link")).unwrap();
        assert!(open_for_reading(dir.path()).is_err());
    }

    #[test]
    fn records_and_known_plugins_are_combined() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open_in_memory().unwrap();
        let site = SiteRecord {
            slug: "a_com".to_string(),
            webroot: dir.path().display().to_string(),
            ..Default::default()
        };
        for d in ["plugins/awesome-xp", "plugins/tool", "themes/other"] {
            fs::create_dir_all(dir.path().join("wp-content").join(d)).unwrap();
        }
        let own = Source {
            owner: "acme".to_string(),
            repo: "tool-plugin".to_string(),
            tag: "1.0".to_string(),
            pinned: true,
        };
        record(&db, "a_com", "plugin", "tool", own.clone()).unwrap();
        record(&db, "a_com", "plugin", "deleted", own.clone()).unwrap();
        let all = sources(&db, &AwxConfig::default(), &site).unwrap();
        assert_eq!(
            all.keys().collect::<Vec<_>>(),
            ["plugin/awesome-xp", "plugin/tool"]
        );
        assert_eq!(all["plugin/awesome-xp"].repo, "awesome-xp");
        assert_eq!(all["plugin/tool"], own);
    }
}
