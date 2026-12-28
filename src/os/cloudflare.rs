//! Cloudflare's own address ranges: shipped with awxops, refreshed by the daily job.

use std::fs;
use std::path::Path;

use crate::error::{AwxError, Result};
use crate::security::policy::validate_cidr;
use crate::util::tx::atomic_write_file;

const RANGES_FILE: &str = "/var/lib/awxops/cloudflare-ips.txt";
const URLS: [&str; 2] = [
    "https://www.cloudflare.com/ips-v4",
    "https://www.cloudflare.com/ips-v6",
];

const BUILT_IN: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// The last downloaded ranges, or those awxops was built with.
pub fn ranges() -> Vec<String> {
    fs::read_to_string(RANGES_FILE)
        .ok()
        .and_then(|text| parse(&text).ok())
        .unwrap_or_else(|| BUILT_IN.map(String::from).to_vec())
}

/// Accept a list only if it looks like Cloudflare's: addresses in it can set the visitor's IP,
/// so a truncated or replaced list must never reach Nginx.
fn parse(text: &str) -> Result<Vec<String>> {
    let list: Vec<String> = text.split_whitespace().map(String::from).collect();
    let bad = |why: &str| {
        Err(AwxError::Runtime(format!(
            "Unexpected Cloudflare IP list: {why}"
        )))
    };
    let (mut v4, mut v6) = (0, 0);
    for cidr in &list {
        validate_cidr(cidr)?;
        let prefix: u8 = cidr
            .split_once('/')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(0);
        let is_v6 = cidr.contains(':');
        if prefix < if is_v6 { 24 } else { 12 } {
            return bad(&format!("{cidr} is too large"));
        }
        if is_v6 {
            v6 += 1;
        } else {
            v4 += 1;
        }
    }
    if !(5..=100).contains(&v4) || !(3..=100).contains(&v6) {
        return bad(&format!("{v4} IPv4 and {v6} IPv6 ranges"));
    }
    Ok(list)
}

/// Download the current ranges. Returns whether they differ from the ones in use.
pub fn refresh() -> Result<bool> {
    let mut text = String::new();
    for url in URLS {
        let body = crate::util::http::get_text(url, 64 * 1024)?;
        text.push_str(&body);
        text.push('\n');
    }
    let mut new = parse(&text)?;
    let mut old = ranges();
    new.sort();
    old.sort();
    if new == old {
        return Ok(false);
    }
    atomic_write_file(
        Path::new(RANGES_FILE),
        (new.join("\n") + "\n").as_bytes(),
        0o644,
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plausible_list_is_accepted() {
        assert_eq!(parse(&BUILT_IN.join("\n")).unwrap().len(), 22);
        assert!(parse("").is_err());
        assert!(parse(&BUILT_IN[..15].join("\n")).is_err());
        assert!(parse(&format!("{}\n0.0.0.0/0", BUILT_IN.join("\n"))).is_err());
        assert!(parse(&format!("{}\n<html>", BUILT_IN.join("\n"))).is_err());
    }
}
