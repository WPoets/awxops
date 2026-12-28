use std::fs;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{AwxError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Distro {
    Ubuntu,
    Debian,
}

impl Distro {
    pub fn as_str(&self) -> &'static str {
        match self {
            Distro::Ubuntu => "ubuntu",
            Distro::Debian => "debian",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsRelease {
    pub distro: Distro,
    pub version_id: String,
    pub codename: String,
    pub apt_arch: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct NginxCapabilities {
    pub installed: bool,
    pub http2_modern: bool,
    pub has_quic: bool,
}

impl Default for NginxCapabilities {
    fn default() -> Self {
        Self {
            installed: false,
            http2_modern: true,
            has_quic: true,
        }
    }
}

pub fn parse_os_release(raw: &str, machine_arch: &str) -> Result<OsRelease> {
    let mut id = String::new();
    let mut version_id = String::new();
    let mut codename = String::new();

    for line in raw.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version_id = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
            codename = v.trim_matches('"').to_string();
        }
    }

    let distro = match (id.as_str(), version_id.as_str()) {
        ("ubuntu", "22.04" | "24.04" | "26.04") => Distro::Ubuntu,
        ("debian", "12" | "13") => Distro::Debian,
        _ => {
            return Err(AwxError::PreflightFailed(format!(
                "Unsupported OS release: ID={id} VERSION_ID={version_id}. Supported: Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13"
            )));
        }
    };

    if codename.is_empty() {
        codename = match (distro.clone(), version_id.as_str()) {
            (Distro::Ubuntu, "22.04") => "jammy".to_string(),
            (Distro::Ubuntu, "24.04") => "noble".to_string(),
            (Distro::Ubuntu, "26.04") => "resolute".to_string(),
            (Distro::Debian, "12") => "bookworm".to_string(),
            (Distro::Debian, "13") => "trixie".to_string(),
            _ => String::new(),
        };
    }

    let apt_arch = match machine_arch {
        "x86_64" | "amd64" => "amd64".to_string(),
        "aarch64" | "arm64" => "arm64".to_string(),
        other => {
            return Err(AwxError::PreflightFailed(format!(
                "Unsupported CPU architecture: {other}"
            )));
        }
    };

    Ok(OsRelease {
        distro,
        version_id,
        codename,
        apt_arch,
    })
}

pub fn detect_os_release() -> Result<OsRelease> {
    let raw = fs::read_to_string("/etc/os-release")
        .map_err(|e| AwxError::PreflightFailed(format!("Cannot read /etc/os-release: {e}")))?;
    parse_os_release(&raw, std::env::consts::ARCH)
}

pub fn detect_nginx_capabilities() -> NginxCapabilities {
    let out = match Command::new("nginx").arg("-V").output() {
        Ok(o) => o,
        Err(_) => return NginxCapabilities::default(),
    };
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    parse_nginx_v_output(&text)
}

pub fn parse_nginx_v_output(text: &str) -> NginxCapabilities {
    let has_quic = text.contains("http_v3_module");
    let mut http2_modern = true;

    for line in text.lines() {
        if let Some(pos) = line.find("nginx/") {
            let ver_str = &line[pos + "nginx/".len()..];
            let ver_tok = ver_str.split_whitespace().next().unwrap_or("");
            let parts: Vec<u32> = ver_tok
                .split('.')
                .filter_map(|p| p.parse::<u32>().ok())
                .collect();
            if parts.len() >= 2 {
                let major = parts[0];
                let minor = parts[1];
                let patch = parts.get(2).copied().unwrap_or(0);
                http2_modern = (major, minor, patch) >= (1, 25, 1);
            }
        }
    }

    NginxCapabilities {
        installed: true,
        http2_modern,
        has_quic,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_supported_os_releases() {
        for (raw, arch, exp_codename, exp_arch) in [
            (
                "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n",
                "x86_64",
                "jammy",
                "amd64",
            ),
            (
                "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
                "aarch64",
                "noble",
                "arm64",
            ),
            (
                "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n",
                "aarch64",
                "resolute",
                "arm64",
            ),
            (
                "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
                "x86_64",
                "bookworm",
                "amd64",
            ),
            (
                "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
                "aarch64",
                "trixie",
                "arm64",
            ),
        ] {
            let os = parse_os_release(raw, arch).unwrap();
            assert_eq!(os.codename, exp_codename);
            assert_eq!(os.apt_arch, exp_arch);
        }
    }

    #[test]
    fn test_unsupported_os_fails() {
        assert!(parse_os_release("ID=centos\nVERSION_ID=\"9\"\n", "x86_64").is_err());
        assert!(parse_os_release("ID=ubuntu\nVERSION_ID=\"20.04\"\n", "x86_64").is_err());
    }

    #[test]
    fn test_nginx_v_parsing() {
        let legacy =
            "nginx version: nginx/1.24.0 (Ubuntu)\nconfigure arguments: --with-http_v2_module";
        let caps = parse_nginx_v_output(legacy);
        assert!(!caps.http2_modern);
        assert!(!caps.has_quic);

        let modern = "nginx version: nginx/1.27.3\nconfigure arguments: --with-http_v2_module --with-http_v3_module";
        let caps = parse_nginx_v_output(modern);
        assert!(caps.http2_modern);
        assert!(caps.has_quic);
    }
}
