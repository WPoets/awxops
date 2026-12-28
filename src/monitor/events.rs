//! Changes to administrator accounts, reported by the `awxops-security` mu-plugin.
//!
//! The queue belongs to the site, so a hacked site can write anything to it: it is read without
//! following links, in limited amounts, and only as short plain text.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::Deserialize;

use crate::db::SiteRecord;

const MAX_BYTES: u64 = 16 * 1024;
const MAX_EVENTS: usize = 10;

#[derive(Debug, Deserialize)]
struct Event {
    event: String,
    user: String,
    #[serde(default)]
    by: String,
    #[serde(default)]
    ip: String,
}

/// Read and empty a site's queue. Returns a cooldown key and a message per event.
pub fn take(site: &SiteRecord) -> Vec<(String, String)> {
    if !site.security.admin_alerts {
        return Vec::new();
    }
    let path = format!("/var/www/{}/tmp/admin-events.log", site.domain);
    let messages = read(Path::new(&path), &site.domain);
    messages
        .into_iter()
        .map(|m| (format!("event {m}"), m))
        .collect()
}

fn read(path: &Path, domain: &str) -> Vec<String> {
    let taken = path.with_extension("reading");
    // The site appends to the file by name, so nothing is lost after this
    if fs::rename(path, &taken).is_err() {
        return Vec::new();
    }
    let mut text = Vec::new();
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&taken);
    if let Ok(f) = opened {
        if f.metadata().is_ok_and(|m| m.is_file()) {
            let _ = f.take(MAX_BYTES).read_to_end(&mut text);
        }
    }
    let _ = fs::remove_file(&taken);

    let text = String::from_utf8_lossy(&text);
    let events: Vec<Event> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let mut out: Vec<String> = events
        .iter()
        .take(MAX_EVENTS)
        .filter_map(|e| describe(e, domain))
        .collect();
    if events.len() > MAX_EVENTS {
        out.push(format!(
            "{domain}: {} more changes to administrator accounts",
            events.len() - MAX_EVENTS
        ));
    }
    out
}

fn describe(e: &Event, domain: &str) -> Option<String> {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_alphanumeric() || " @._-:#".contains(*c))
            .take(60)
            .collect()
    };
    let what = match e.event.as_str() {
        "created" => "was created",
        "promoted" => "was given administrator rights",
        "email_changed" => "has a new email address",
        "password_changed" => "has a new password",
        _ => return None,
    };
    let mut msg = format!("{domain}: administrator \"{}\" {what}", clean(&e.user));
    if !e.by.is_empty() {
        msg.push_str(&format!(" by \"{}\"", clean(&e.by)));
    }
    if !e.ip.is_empty() {
        msg.push_str(&format!(" from {}", clean(&e.ip)));
    }
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_read_once_and_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let queue = dir.path().join("admin-events.log");
        fs::write(
            &queue,
            "{\"event\":\"created\",\"user\":\"eve\\n<at>x</at>\",\"by\":\"bob\",\"ip\":\"203.0.113.5\"}\nnot json\n{\"event\":\"other\",\"user\":\"x\"}\n",
        )
        .unwrap();
        assert_eq!(
            read(&queue, "a.com"),
            ["a.com: administrator \"eveatxat\" was created by \"bob\" from 203.0.113.5"]
        );
        assert!(read(&queue, "a.com").is_empty());

        let secret = dir.path().join("secret");
        fs::write(&secret, "{\"event\":\"created\",\"user\":\"x\"}").unwrap();
        std::os::unix::fs::symlink(&secret, &queue).unwrap();
        assert!(read(&queue, "a.com").is_empty());
        assert!(secret.exists());
    }
}
