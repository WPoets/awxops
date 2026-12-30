//! `awxops secure --rotate-secrets`: new passwords and keys after somebody could read the old ones.

use std::fs;
use std::ops::Range;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::users::require_root;
use crate::security::baseline;
use crate::site::harden;
use crate::stack::db_tools::run_mariadb_admin_sql;
use crate::util::output::{OutputContext, PlanStep};
use crate::util::password::{random_password, random_wp_salt};
use crate::util::tx::atomic_write_file;
use crate::wp::{is_wordpress, SiteWp};

const SALTS: [&str; 8] = [
    "AUTH_KEY",
    "SECURE_AUTH_KEY",
    "LOGGED_IN_KEY",
    "NONCE_KEY",
    "AUTH_SALT",
    "SECURE_AUTH_SALT",
    "LOGGED_IN_SALT",
    "NONCE_SALT",
];

/// New passwords for all administrators, no application passwords, and nobody logged in. The new
/// passwords are shown to nobody.
const RESET_USERS: &str = r#"
global $wpdb;
$ids = [];
foreach (is_multisite() ? get_sites(['fields' => 'ids', 'number' => 0]) : [get_current_blog_id()] as $blog) {
    $ids = array_merge($ids, get_users(['blog_id' => $blog, 'role' => 'administrator', 'fields' => 'ID']));
}
foreach (is_multisite() ? get_super_admins() : [] as $login) {
    $user = get_user_by('login', $login);
    if ($user) { $ids[] = $user->ID; }
}
$out = ['admins' => [], 'app_passwords' => [], 'key' => hash('sha256', AUTH_KEY)];
foreach (array_unique(array_map('intval', $ids)) as $id) {
    wp_set_password(wp_generate_password(32), $id);
    $user = get_userdata($id);
    $out['admins'][] = ['login' => $user->user_login, 'email' => $user->user_email];
}
$holders = $wpdb->get_col("SELECT DISTINCT user_id FROM $wpdb->usermeta WHERE meta_key = '_application_passwords' AND meta_value NOT IN ('', 'a:0:{}')");
foreach ($holders as $id) {
    $user = get_userdata($id);
    $out['app_passwords'][] = $user ? $user->user_login : 'user ' . $id;
}
delete_metadata('user', 0, '_application_passwords', '', true);
delete_metadata('user', 0, 'session_tokens', '', true);
echo "\n", wp_json_encode($out);
"#;

#[derive(Debug, Serialize, Deserialize)]
struct Admin {
    login: String,
    email: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Users {
    admins: Vec<Admin>,
    app_passwords: Vec<String>,
    /// Hash of the AUTH_KEY that WordPress really uses
    #[serde(skip_serializing)]
    key: String,
}

#[derive(Debug, Serialize)]
pub struct Rotated {
    domain: String,
    #[serde(flatten)]
    users: Users,
    /// Names in `wp-config.php` whose values awxops can't replace
    by_hand: Vec<String>,
}

/// A `define('NAME', ...)` that PHP runs.
struct Define<'a> {
    name: &'a str,
    /// Where the text between the quotes is. `None` if the value is anything but plain text
    value: Option<Range<usize>>,
}

/// Where each `define` is that isn't part of a comment or a string.
fn define_calls(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let skip_to = |from: usize, end: &str| {
        text.get(from..)
            .and_then(|t| t.find(end))
            .map_or(bytes.len(), |p| from + p + end.len())
    };
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        i = match bytes[i] {
            quote @ (b'\'' | b'"') => {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end] != quote {
                    end += if bytes[end] == b'\\' { 2 } else { 1 };
                }
                end + 1
            }
            b'#' => skip_to(i, "\n"),
            _ if rest.starts_with(b"//") => skip_to(i, "\n"),
            _ if rest.starts_with(b"/*") => skip_to(i + 2, "*/"),
            _ if rest.starts_with(b"define") => {
                found.push(i);
                i + "define".len()
            }
            _ => i + 1,
        };
    }
    found
}

/// The text of a quoted PHP string at the start of `rest`. `None` for anything else, also for
/// strings with escapes.
fn quoted(rest: &str) -> Option<&str> {
    let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let inner = &rest[1..];
    let text = &inner[..inner.find(quote)?];
    (!text.contains('\\') && !(quote == '"' && text.contains('$'))).then_some(text)
}

fn defines(text: &str) -> Vec<Define<'_>> {
    let parse = |at: usize| {
        let rest = text[at + "define".len()..].trim_start();
        let rest = rest.strip_prefix('(')?.trim_start();
        let name = quoted(rest)?;
        let rest = rest[name.len() + 2..].trim_start().strip_prefix(',')?;
        let rest = rest.trim_start();
        let start = text.len() - rest.len() + 1;
        // 'text' . 'more' isn't plain text
        let value =
            quoted(rest).filter(|v| rest[v.len() + 2..].trim_start().starts_with([')', ',']));
        Some(Define {
            name,
            value: value.map(|v| start..start + v.len()),
        })
    };
    define_calls(text).into_iter().filter_map(parse).collect()
}

fn value_of(text: &str, name: &str) -> Option<Range<usize>> {
    defines(text).into_iter().find(|d| d.name == name)?.value
}

/// `wp-config.php` with a new database password and new salts.
fn with_new_secrets(text: &str, new_password: &str) -> Result<String> {
    let unsupported = |what: &str| {
        AwxError::PreflightFailed(format!(
            "wp-config.php {what}, so awxops can't change it. Nothing was changed"
        ))
    };
    let mut out = text.to_string();
    let at = value_of(&out, "DB_PASSWORD")
        .ok_or_else(|| unsupported("doesn't set DB_PASSWORD as plain text"))?;
    let old = out[at.clone()].to_string();
    out.replace_range(at, new_password);
    // Awesome Enterprise can name the same database again in CONNECTIONS. A short password could
    // also be some other word.
    if old.len() >= 8 {
        for q in ['\'', '"'] {
            out = out.replace(&format!("{q}{old}{q}"), &format!("{q}{new_password}{q}"));
        }
    }
    let mut missing = String::new();
    for name in SALTS {
        let known = defines(&out).into_iter().find(|d| d.name == name);
        match known.map(|d| d.value) {
            Some(Some(at)) => out.replace_range(at, &random_wp_salt()),
            // Comes from somewhere else, such as the environment
            Some(None) => {}
            None => missing.push_str(&format!("define('{name}', '{}');\n", random_wp_salt())),
        }
    }
    if !missing.is_empty() {
        // Without them, WordPress keeps salts in the database
        let load = out
            .lines()
            .find(|l| l.contains("wp-settings.php") && l.trim_start().starts_with("require"))
            .and_then(|l| out.find(l))
            .ok_or_else(|| unsupported("doesn't load wp-settings.php in the usual way"))?;
        out.insert_str(load, &missing);
    }
    Ok(out)
}

/// Names of other secrets in `wp-config.php`, such as API keys. Their values stay private.
fn other_secrets(text: &str, password: &str) -> Vec<String> {
    let looks_secret = |name: &str| {
        let name = name.to_ascii_uppercase();
        ["KEY", "SECRET", "TOKEN", "PASS", "LICENSE", "SALT"]
            .iter()
            .any(|w| name.contains(w))
    };
    let mut found: Vec<String> = defines(text)
        .into_iter()
        .filter(|d| match d.value {
            Some(ref v) => {
                !v.is_empty() && !SALTS.contains(&d.name) && text[v.clone()] != *password
            }
            None => SALTS.contains(&d.name),
        })
        // The exception is only a prefix in the object cache
        .filter(|d| looks_secret(d.name) && d.name != "WP_CACHE_KEY_SALT")
        .map(|d| d.name.to_string())
        .collect();
    // 'password' => 'text' in arrays such as CONNECTIONS
    for (i, _) in text.match_indices("=>") {
        let key = text[..i].trim_end();
        let Some(key) = key
            .strip_suffix(['\'', '"'])
            .and_then(|k| k.rsplit(['\'', '"']).next())
        else {
            continue;
        };
        let value = quoted(text[i + 2..].trim_start()).unwrap_or_default();
        if looks_secret(key) && !value.is_empty() && value != password {
            found.push(format!("'{key}' in an array"));
        }
    }
    found.sort();
    found.dedup();
    found
}

fn set_database_password(user: &str, password: &str) -> Result<()> {
    let password = password.replace('\\', "\\\\").replace('\'', "\\'");
    run_mariadb_admin_sql(&format!(
        "ALTER USER '{user}'@'localhost' IDENTIFIED BY '{password}';"
    ))
    .map(|_| ())
    // The original text could quote the statement
    .map_err(|_| AwxError::Runtime(format!("MariaDB did not change the password of {user}")))
}

/// Give one WordPress site new secrets. On an error, the old database password works again.
pub fn rotate_site(site: &SiteRecord, cfg: &AwxConfig, out: &mut OutputContext) -> Result<Rotated> {
    let (Some(user), true) = (site.db_user.as_deref(), is_wordpress(site)) else {
        return Err(AwxError::PreflightFailed(
            "awxops doesn't know where this site keeps its passwords. Change them by hand"
                .to_string(),
        ));
    };
    if site.db_host.as_deref().is_some_and(|h| h != "localhost") {
        return Err(AwxError::PreflightFailed(
            "its database is on another server. Change that password by hand".to_string(),
        ));
    }
    let _lock = crate::util::lock::site_data(&site.slug)?;
    let secrets_path = format!("/etc/awxops/secrets/{}.toml", site.slug);
    let secrets_path = Path::new(&secrets_path);
    let old_secrets = fs::read_to_string(secrets_path)?;
    let mut secrets: toml::Table = toml::from_str(&old_secrets)
        .map_err(|_| AwxError::Runtime(format!("Cannot read {}", secrets_path.display())))?;
    let old_config = fs::read_to_string(Path::new(&site.webroot).join("wp-config.php"))?;
    if value_of(&old_config, "DB_USER").map(|r| &old_config[r]) != Some(user) {
        return Err(AwxError::PreflightFailed(format!(
            "wp-config.php doesn't use the database user {user}. Nothing was changed"
        )));
    }
    let old = value_of(&old_config, "DB_PASSWORD").map(|r| old_config[r].to_string());
    let new = random_password(24);
    let new_config = with_new_secrets(&old_config, &new)?;
    secrets.insert("db_pass".to_string(), toml::Value::String(new.clone()));
    let new_secrets = toml::to_string(&secrets)
        .map_err(|e| AwxError::Runtime(format!("Cannot write the new password: {e}")))?;

    baseline::accept_changes_of(site, || {
        let wp = SiteWp::prepare(site)?;
        // First, so that the new password is never lost
        atomic_write_file(secrets_path, new_secrets.as_bytes(), 0o600)?;
        let switched = set_database_password(user, &new)
            .and_then(|()| harden::edit_wp_config(site, |_| new_config.clone()))
            .and_then(|_| {
                wp.run(&[
                    "option",
                    "get",
                    "siteurl",
                    "--skip-plugins",
                    "--skip-themes",
                ])
            });
        if let Err(e) = switched {
            let undone = atomic_write_file(secrets_path, old_secrets.as_bytes(), 0o600)
                .and_then(|()| set_database_password(user, old.as_deref().unwrap_or_default()))
                .and_then(|()| harden::edit_wp_config(site, |_| old_config.clone()));
            let state = match undone {
                Ok(_) => "The old password is back".to_string(),
                Err(u) => format!("The old password could not be put back either ({u})"),
            };
            return Err(AwxError::Runtime(format!(
                "WordPress doesn't work with the new database password: {e}. {state}"
            )));
        }
        // PHP may still have the old file in memory
        crate::wp::refresh_site_caches(site, cfg, out);
        let answer = wp
            .run(&["eval", RESET_USERS, "--skip-plugins", "--skip-themes"])
            // The original text repeats the whole program
            .map_err(|e| match e {
                AwxError::ExternalCommandFailed { detail, .. } => AwxError::Runtime(format!(
                    "The database password and salts are new, but the administrator passwords are not: {detail}"
                )),
                e => e,
            })?;
        let users = parse_users(&answer)?;
        let mut by_hand = other_secrets(&new_config, &new);
        let key = value_of(&new_config, "AUTH_KEY").map(|r| &new_config[r]);
        if key.is_some_and(|k| format!("{:x}", Sha256::digest(k)) != users.key) {
            by_hand.push("the salts, which are set in another file".to_string());
        }
        Ok(Rotated {
            domain: site.domain.clone(),
            users,
            by_hand,
        })
    })
}

/// Plugins can print warnings before the answer.
fn parse_users(answer: &str) -> Result<Users> {
    answer
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .and_then(|l| serde_json::from_str(l).ok())
        .ok_or_else(|| {
            AwxError::Runtime(
                "The database password and salts are new, but WordPress did not confirm the new administrator passwords"
                    .to_string(),
            )
        })
}

pub fn report(r: &Rotated, out: &mut OutputContext) {
    let clean = |s: &str| -> String { s.chars().filter(|c| !c.is_control()).collect() };
    let d = &r.domain;
    out.info(format!(
        "{d}: new database password, salts and administrator passwords. Everybody was logged out."
    ));
    let admins: Vec<String> = r
        .users
        .admins
        .iter()
        .map(|a| format!("{} <{}>", clean(&a.login), clean(&a.email)))
        .collect();
    out.info(format!(
        "  Administrators: {}\n  Delete any that you don't know: they can set a new password by email. The others choose a new password with \"Lost your password?\", or here: sudo awxops wp {d} user update <login> --prompt=user_pass",
        admins.join(", ")
    ));
    if !r.users.app_passwords.is_empty() {
        out.info(format!(
            "  Deleted the application passwords of {}. Their integrations need new ones.",
            clean(&r.users.app_passwords.join(", "))
        ));
    }
    if !r.by_hand.is_empty() {
        out.info(format!(
            "  Replace by hand in wp-config.php, at the service that issued them: {}",
            clean(&r.by_hand.join(", "))
        ));
    }
}

/// What awxops can't do, because other companies issue these.
pub fn remind(out: &mut OutputContext) {
    out.info("Also replace what is stored in the database, such as the API keys of payment, mail and storage plugins.");
    let files: Vec<String> = fs::read_dir("/etc/awxops/secrets")
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "env"))
                .map(|p| p.display().to_string())
                .collect()
        })
        .unwrap_or_default();
    let mut files: Vec<String> = files
        .into_iter()
        .chain(["/etc/awxops/monitor.env".to_string()])
        .filter(|f| Path::new(f).exists())
        .collect();
    files.sort();
    if !files.is_empty() {
        out.info(format!(
            "If somebody could have been root on the old server, also replace SSH keys and the keys in {}.",
            files.join(", ")
        ));
    }
}

pub fn handle(target: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let sites = if target.is_empty() {
        let all = db.list_sites()?;
        all.into_iter().filter(is_wordpress).collect()
    } else {
        vec![crate::wp::require_wordpress(&db, target)?]
    };
    if global.dry_run {
        let steps: Vec<PlanStep> = sites
            .iter()
            .map(|s| PlanStep::Run {
                command: format!(
                    "{}: change the database password, salts and administrator passwords, delete application passwords, log everybody out",
                    s.domain
                ),
            })
            .collect();
        out.print_dry_run(&steps);
        return Ok(());
    }
    let names: Vec<&str> = sites.iter().map(|s| s.domain.as_str()).collect();
    crate::backup::confirm(
        global,
        &format!(
            "Change the database password, salts and administrator passwords of {}? Everybody is logged out, and application passwords stop working.",
            names.join(", ")
        ),
    )?;
    let (mut done, mut failed) = (Vec::new(), Vec::new());
    for site in &sites {
        match rotate_site(site, &cfg, out) {
            Ok(r) => {
                report(&r, out);
                done.push(r);
            }
            Err(e) => failed.push(format!("{}: {e}", site.domain)),
        }
    }
    if !failed.is_empty() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "awxops secure --rotate-secrets".to_string(),
            detail: failed.join("\n"),
        });
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({ "rotated": done }));
    } else {
        remind(out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"<?php
// define('DB_PASSWORD', 'commented');
/*
define('AUTH_KEY', 'commented');
*/
# define('AUTH_KEY', 'commented');
$help = "define('AUTH_KEY', 'commented')";
define( 'DB_USER', 'wp_a' );
define( "DB_PASSWORD", 'old-pass-123' );
define('AUTH_KEY','a#//b'); define('SECURE_AUTH_KEY', 'b/*'); define('NONCE_KEY', getenv('NONCE_KEY'));
define('WP_CACHE_KEY_SALT', 'a.test:');
define('STRIPE_SECRET', 'sk_live');
define('S3_KEY', getenv('S3_KEY'));
define('EMPTY_TOKEN', '');
define('CONNECTIONS', array('main'=>array('db_password'=>'old-pass-123'), 'crm' => array('password' => 'other', 'host'=>'x')));
$table_prefix = 'wp_';
if ( ! defined( 'ABSPATH' ) ) { define( 'ABSPATH', __DIR__ . '/' ); }
require_once ABSPATH . 'wp-settings.php';
"#;

    #[test]
    fn wp_config_gets_new_secrets() {
        let new = with_new_secrets(CONFIG, "N3w!pass").unwrap();
        assert!(!new.contains("old-pass-123"));
        assert_eq!(new.matches("'N3w!pass'").count(), 2);
        assert!(new.contains("// define('DB_PASSWORD', 'commented');"));
        assert_eq!(new.matches("'commented'").count(), 4);
        for name in SALTS.into_iter().filter(|n| *n != "NONCE_KEY") {
            let times = if name == "AUTH_KEY" { 4 } else { 1 };
            assert_eq!(new.matches(&format!("'{name}'")).count(), times);
            let at = value_of(&new, name).unwrap();
            assert_eq!(at.len(), 64, "{name}");
            assert!(at.start < new.find("wp-settings.php").unwrap());
        }
        for same in ["'sk_live'", "getenv('S3_KEY')", "'other'", "'a.test:'"] {
            assert!(new.contains(same), "{same}");
        }
        assert_eq!(
            other_secrets(&new, "N3w!pass"),
            ["'password' in an array", "NONCE_KEY", "STRIPE_SECRET"]
        );
        // Again, as after an interrupted run
        assert!(with_new_secrets(&new, "again").is_ok());
    }

    #[test]
    fn an_unusual_wp_config_is_left_alone() {
        for text in [
            "<?php define('DB_PASSWORD', getenv('DB_PASSWORD')); require 'wp-settings.php';",
            "<?php define('DB_PASSWORD', 'it\\'s'); require 'wp-settings.php';",
            "<?php define('DB_PASSWORD', \"a$b\");",
            "<?php define('DB_PASSWORD', 'a' . 'b'); require 'wp-settings.php';",
            "<?php define('DB_PASSWORD', 'x'); include 'loader.php';",
        ] {
            assert!(with_new_secrets(text, "new").is_err(), "{text}");
        }
        // Too short to be replaced elsewhere
        let text =
            "<?php\ndefine('DB_PASSWORD', 'root');\n$x = 'root';\nrequire 'wp-settings.php';";
        assert!(with_new_secrets(text, "new")
            .unwrap()
            .contains("$x = 'root'"));
    }

    #[test]
    fn the_answer_of_wordpress_is_found() {
        let u = parse_users("PHP Notice: x\n\n{\"admins\":[{\"login\":\"a\",\"email\":\"a@b.c\"}],\"app_passwords\":[],\"key\":\"x\"}").unwrap();
        assert_eq!(u.admins[0].login, "a");
        assert!(parse_users("Error").is_err());
    }
}
