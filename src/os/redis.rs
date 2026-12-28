//! Where a site's Redis cache lives: the server-wide instance, or one of its own.

use std::fs;
use std::path::Path;
use std::process::Command;

use askama::Template;

use crate::db::SiteRecord;
use crate::error::Result;
use crate::os::systemd::{daemon_reload, disable_now, enable_now, is_active, restart};
use crate::templates::{RedisSiteConfTemplate, SystemdRedisSiteTemplate};
use crate::util::tx::atomic_write_file;

pub const SHARED_SOCKET: &str = "/run/redis/redis-server.sock";
/// Not in `/etc/redis`, which only the `redis` group can enter.
const SITES_DIR: &str = "/etc/awxops-redis";
const UNIT: &str = "/etc/systemd/system/awxops-redis@.service";
/// Below this, eviction empties the cache faster than WordPress fills it.
const MIN_SITE_MB: u64 = 16;

fn own_user(site: &SiteRecord) -> Option<&str> {
    site.linux_user
        .as_deref()
        .filter(|u| site.security.redis_isolated && *u != "www-data")
}

pub fn site_socket(user: &str) -> String {
    format!("/run/awxops-redis/{user}/redis.sock")
}

/// The socket this site's object cache uses.
pub fn socket(site: &SiteRecord) -> String {
    own_user(site).map_or_else(|| SHARED_SOCKET.to_string(), site_socket)
}

/// Group that may open the socket. `www-data` is in the site user's group but must not read the
/// cache, so that group only gets access through the code user's, which has both site users.
fn socket_group(site: &SiteRecord, user: &str) -> String {
    if crate::site::harden::is_readonly(site) {
        crate::site::harden::code_user(&site.slug)
    } else {
        user.to_string()
    }
}

fn unit(user: &str) -> String {
    format!("awxops-redis@{user}.service")
}

/// Names of the services that run isolated caches, for monitoring.
pub fn site_units(sites: &[SiteRecord]) -> Vec<String> {
    sites
        .iter()
        .filter(|s| s.is_enabled)
        .filter_map(own_user)
        .map(unit)
        .collect()
}

pub fn install_unit() -> Result<()> {
    let text = SystemdRedisSiteTemplate.render()?;
    if fs::read_to_string(UNIT).is_ok_and(|old| old == text) {
        return Ok(());
    }
    atomic_write_file(Path::new(UNIT), text.as_bytes(), 0o644)?;
    daemon_reload()
}

/// Give every isolated site a running instance, and share `total_mb` between them.
pub fn sync_instances(sites: &[SiteRecord], total_mb: u64) -> Result<()> {
    let users: Vec<(&str, String)> = sites
        .iter()
        .filter_map(|s| own_user(s).map(|u| (u, socket_group(s, u))))
        .collect();
    if users.is_empty() {
        return Ok(());
    }
    install_unit()?;
    let each = (total_mb / users.len() as u64).max(MIN_SITE_MB);
    for (user, group) in users {
        let path = format!("{SITES_DIR}/{user}.conf");
        let text = RedisSiteConfTemplate {
            socket: site_socket(user),
            user: user.to_string(),
            maxmemory_mb: each,
        }
        .render()?;
        let dropin = format!("/etc/systemd/system/{}.d/group.conf", unit(user));
        let mode = if group == user { "0700" } else { "0750" };
        let group_text = format!("[Service]\nGroup={group}\nRuntimeDirectoryMode={mode}\n");
        let regrouped = fs::read_to_string(&dropin).map_or(true, |old| old != group_text);
        if regrouped {
            atomic_write_file(Path::new(&dropin), group_text.as_bytes(), 0o644)?;
            daemon_reload()?;
        }
        let old = fs::read_to_string(&path).unwrap_or_default();
        if old != text {
            atomic_write_file(Path::new(&path), text.as_bytes(), 0o644)?;
        }
        if !is_active(&unit(user)) {
            enable_now(&unit(user))?;
            continue;
        }
        let without_memory = |t: &str| -> Vec<String> {
            t.lines()
                .filter(|l| !l.starts_with("maxmemory "))
                .map(String::from)
                .collect()
        };
        if regrouped || without_memory(&old) != without_memory(&text) {
            restart(&unit(user))?;
        } else if old != text {
            // Keeps what is cached
            let _ = cli(
                &site_socket(user),
                &["CONFIG", "SET", "maxmemory", &format!("{each}mb")],
            );
        }
    }
    Ok(())
}

pub fn remove_instance(user: &str) {
    let path = format!("{SITES_DIR}/{user}.conf");
    if Path::new(&path).exists() {
        let _ = disable_now(&unit(user));
        let _ = fs::remove_file(path);
        let _ = fs::remove_dir_all(format!("/etc/systemd/system/{}.d", unit(user)));
    }
}

/// Run `redis-cli` and return its output, or `None` if it failed.
pub fn cli(socket: &str, args: &[&str]) -> Option<String> {
    let out = Command::new("redis-cli")
        .args(["-s", socket])
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Empty the site's own Redis database.
pub fn flush_site(site: &SiteRecord) {
    if let Some(db) = site.redis_db {
        let _ = cli(&socket(site), &["-n", &db.to_string(), "FLUSHDB"]);
    }
}
