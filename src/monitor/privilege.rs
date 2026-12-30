//! Site users that try to become root. PHP never needs that, so it is a sign of a hacked site.
//!
//! Anybody on the server can write to the system journal, also under the name `sudo`. The worst
//! that does here is a false alert, so what is quoted is short plain text.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};

use crate::db::{SiteRecord, StateDb};
use crate::site::harden::code_user;

const CHECKED_AT: &str = "privilege_checked_at";
/// Programs that change to another user, by the name they log with
const PROGRAMS: [&str; 9] = [
    "sudo",
    "sudo-rs",
    "su",
    "pkexec",
    "polkitd",
    // Ubuntu 22.04
    "polkitd(authority=local)",
    "polkit-agent-helper-1",
    "newgrp",
    "sg",
];
/// More than any normal five minutes; a flood must not fill the monitor's memory
const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, PartialEq)]
struct Attempts {
    count: usize,
    example: String,
}

/// New attempts since the last call, as a cooldown key and a message for each user.
pub fn take(db: &StateDb, sites: &[SiteRecord], now: i64) -> Vec<(String, String)> {
    let last = db
        .get_meta(CHECKED_AT)
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(now - 86_400)
        .clamp(now - 7 * 86_400, now);
    let mut cmd = Command::new("journalctl");
    // Without --all, journalctl leaves out long messages
    cmd.args(["-q", "--all", "-o", "json"])
        .arg("--output-fields=SYSLOG_IDENTIFIER,MESSAGE")
        .arg(format!("--since=@{last}"))
        .arg(format!("--until=@{now}"));
    for p in PROGRAMS {
        cmd.args(["-t", p]);
    }
    let child = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let Ok(mut child) = child else {
        return Vec::new();
    };
    let found = child
        .stdout
        .take()
        .map(|o| collect(BufReader::new(o.take(MAX_BYTES))))
        .unwrap_or_default();
    // After the limit there may be more to read, and nobody to read it
    let _ = child.kill();
    let _ = child.wait();
    let _ = db.set_meta(CHECKED_AT, &now.to_string());
    found
        .into_iter()
        .map(|(user, a)| (format!("privilege_{user}"), message(&user, &a, sites)))
        .collect()
}

fn collect(journal: impl BufRead) -> BTreeMap<String, Attempts> {
    let mut found: BTreeMap<String, Attempts> = BTreeMap::new();
    for line in journal.split(b'\n').map_while(Result::ok) {
        let Ok(entry) = serde_json::from_slice::<serde_json::Value>(&line) else {
            continue;
        };
        let program = field(&entry["SYSLOG_IDENTIFIER"]);
        let text = field(&entry["MESSAGE"]);
        let Some(user) = refused_user(&text).filter(|u| is_site_user(u)) else {
            continue;
        };
        found
            .entry(user.to_string())
            .and_modify(|a| a.count += 1)
            .or_insert_with(|| Attempts {
                count: 1,
                example: quote(&program, &text),
            });
    }
    found
}

/// journalctl prints text with unusual bytes as a list of numbers.
fn field(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().map(|b| b as u8))
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    }
}

/// The user that was refused, if this is how one of the programs reports that.
fn refused_user(text: &str) -> Option<&str> {
    let text = text.trim();
    let word = |s: &'_ str| s.len() - s.trim_start_matches(|c: char| !" ;:'])".contains(c)).len();
    let after = |mark: &str| {
        let rest = &text[text.find(mark)? + mark.len()..];
        Some(&rest[..word(rest)]).filter(|u| !u.is_empty())
    };
    // pam_unix(sudo:auth): authentication failure; ... ruser=www-data rhost= user=www-data
    // pam_unix(sudo:auth): auth could not identify password for [www-data]
    if text.starts_with("pam_") {
        return after("ruser=").or_else(|| after("password for ["));
    }
    // ... FAILED to authenticate to gain authorization for action ... (owned by unix-user:www-data)
    if text.contains("FAILED to authenticate") {
        return after("owned by unix-user:");
    }
    // FAILED SU (to root) www-data on pts/0
    if text.starts_with("FAILED SU (to ") {
        return after(") ");
    }
    // Invalid password for group 'netdata' from 'www-data'
    if text.starts_with("Invalid password for group") {
        return after("from '");
    }
    // www-data : user NOT in sudoers ; TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/sh
    // www-data: Error executing command as another user: Not authorized [USER=root] ...
    // Without a reason before TTY= the command was allowed, by somebody's sudoers file.
    let (user, rest) = text.split_once(':')?;
    let allowed = ["TTY=", "HOST=", "PWD=", "USER=", "Executing command ["];
    (!allowed.iter().any(|a| rest.trim_start().starts_with(a))).then(|| user.trim())
}

/// `awx_` runs a site's PHP, `awc_` owns its code, and `www-data` runs Nginx and shared sites.
fn is_site_user(user: &str) -> bool {
    user == "www-data" || user.starts_with("awx_") || user.starts_with("awc_")
}

/// One log line, without the arguments of the command: they can hold passwords.
fn quote(program: &str, text: &str) -> String {
    let end = text.find("COMMAND=").map_or(text.len(), |at| {
        text[at..].find(' ').map_or(text.len(), |space| at + space)
    });
    format!("{program}: {}", text[..end].trim())
        .chars()
        .filter(|c| c.is_alphanumeric() || " /._-:=;()[]".contains(*c))
        .take(240)
        .collect()
}

fn message(user: &str, a: &Attempts, sites: &[SiteRecord]) -> String {
    let own = sites
        .iter()
        .find(|s| s.linux_user.as_deref() == Some(user) || code_user(&s.slug) == user)
        .filter(|_| user != "www-data");
    let (who, check) = match own {
        Some(s) => (
            format!("The Linux user of {} ({user})", s.domain),
            format!("sudo awxops secure --wp-audit {}", s.domain),
        ),
        None if user == "www-data" => (
            "www-data, the Linux user of Nginx and of sites without their own user,".to_string(),
            "sudo awxops monitor audit".to_string(),
        ),
        None => (
            format!("The Linux user {user}"),
            "sudo awxops monitor audit".to_string(),
        ),
    };
    let more = if a.count > 1 {
        format!(" ({} log lines)", a.count)
    } else {
        String::new()
    };
    format!(
        "{who} tried to get the rights of another user and was refused{more}. Websites never need that, so a site has probably been hacked. Check with: {check}. First line: {}",
        a.example
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_site_users_are_recognised() {
        for text in [
            " www-data : user NOT in sudoers ; TTY=unknown ; PWD=/var/www ; USER=root ; COMMAND=/bin/sh",
            "www-data : 1 incorrect password attempt ; TTY=unknown ; PWD=/ ; USER=root ; COMMAND=list",
            "www-data : a password is required ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
            "pam_unix(sudo:auth): authentication failure; logname= uid=33 euid=0 tty= ruser=www-data rhost=  user=www-data",
            "pam_unix(su:auth): authentication failure; logname= uid=33 euid=0 tty=pts/0 ruser=www-data rhost=  user=root",
            "pam_unix(sudo:auth): auth could not identify password for [www-data]",
            "FAILED SU (to root) www-data on pts/0",
            "Invalid password for group 'netdata' from 'www-data'",
            "www-data: Error executing command as another user: Not authorized [USER=root] [TTY=unknown] [CWD=/] [COMMAND=/bin/sh]",
            // What the PwnKit exploit leaves behind
            "www-data: The value for the SHELL variable was not found the /etc/shells file [USER=root] [TTY=/dev/pts/0] [CWD=/tmp] [COMMAND=GCONV_PATH=./x]",
            "Operator of unix-process:9:1 FAILED to authenticate to gain authorization for action org.x for system-bus-name::1.9 [sh] (owned by unix-user:www-data)",
        ] {
            assert_eq!(refused_user(text), Some("www-data"), "{text}");
        }
        for text in [
            // Allowed by a sudoers file, or an administrator who acts for a site
            "www-data : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/usr/local/bin/deploy",
            "www-data: Executing command [USER=root] [TTY=unknown] [CWD=/] [COMMAND=/bin/x]",
            "ops : TTY=pts/0 ; PWD=/ ; USER=www-data ; COMMAND=/usr/bin/wp",
            "ops : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=awx_a ; COMMAND=/bin/ls",
            "pam_unix(sudo:session): session opened for user awx_a(uid=990) by ops(uid=1000)",
            "pam_unix(sudo:auth): authentication failure; logname=ops uid=1000 euid=0 tty=/dev/pts/0 ruser=ops rhost=  user=ops",
            "Registered Authentication Agent for unix-process:1:2 (system bus name :1.5)",
            "",
        ] {
            assert!(!refused_user(text).is_some_and(is_site_user), "{text}");
        }
    }

    #[test]
    fn attempts_are_grouped_and_quoted_without_arguments() {
        let journal = r#"{"SYSLOG_IDENTIFIER":"sudo","MESSAGE":"awx_a_test : user NOT in sudoers ; TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c <at>x</at> --password=hunter2"}
not json
{"SYSLOG_IDENTIFIER":"sudo","MESSAGE":"pam_unix(sudo:auth): auth could not identify password for [awx_a_test]"}
{"SYSLOG_IDENTIFIER":"su","MESSAGE":[70,65,73,76,69,68,32,83,85,32,40,116,111,32,114,111,111,116,41,32,97,119,99,95,98,32,111,110,32,255]}
{"SYSLOG_IDENTIFIER":"sudo","MESSAGE":null}"#;
        let found = collect(journal.as_bytes());
        assert_eq!(found.keys().collect::<Vec<_>>(), ["awc_b", "awx_a_test"]);
        let site = SiteRecord {
            domain: "a.test".into(),
            slug: "a_test".into(),
            linux_user: Some("awx_a_test".into()),
            ..Default::default()
        };
        let text = message("awx_a_test", &found["awx_a_test"], &[site]);
        assert!(text.contains("of a.test (awx_a_test)"), "{text}");
        assert!(text.contains("(2 log lines)") && text.ends_with("COMMAND=/bin/sh"));
        assert!(message("awc_b", &found["awc_b"], &[]).contains("The Linux user awc_b"));
    }
}
