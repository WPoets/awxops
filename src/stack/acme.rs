use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use chrono::{DateTime, Utc};
use instant_acme::{
    Account, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::cli::ssl::{SslArgs, SslSubcommand};
use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::release::detect_nginx_capabilities;
use crate::os::users::run_as_user;
use crate::templates::render_site_vhost;
use crate::util::output::OutputContext;
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};

pub const ACME_ACCOUNT_KEY_PATH: &str = "/etc/awxops/keys/acme-account.key";
pub const ACME_SH_DIR: &str = "/var/lib/awxops/acme.sh";

// Pinned acme.sh release tarball & checksum for non-Cloudflare DNS-01 fallback (02 §4.7).
pub const ACME_SH_VERSION: &str = "3.1.0";
pub const ACME_SH_URL: &str =
    "https://github.com/acmesh-official/acme.sh/archive/refs/tags/3.1.0.tar.gz";
pub const ACME_SH_SHA256: &str =
    "d3f5e4222845d05a7d79f2e1f1c5f0b6137f8c3a5cb0a0db4c8309a3c4dc43c3";

#[derive(Debug, Clone)]
pub struct IssuedCert {
    pub ssl_provider: String,
    pub ssl_client: String,
    pub dns_provider: Option<String>,
    pub expires_at: Option<String>,
}

pub fn handle_ssl(args: SslArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    match args.command {
        SslSubcommand::Renew { domain, force } => renew_certificates(domain, force, global, out),
    }
}

pub fn issue_certificate(
    site: &SiteRecord,
    wildcard: bool,
    dns_provider: Option<&str>,
    cfg: &AwxConfig,
) -> Result<IssuedCert> {
    if wildcard {
        let provider = dns_provider.ok_or_else(|| {
            AwxError::InvalidArgs("--le=wildcard requires --dns=<provider>".to_string())
        })?;
        if provider == "dns_cf" {
            let token = read_cloudflare_token(cfg)?;
            run_async(issue_native_cf_wildcard(&site.domain, &token, cfg))?;
            let expires_at = read_cert_expiry(&cert_path(&site.domain));
            Ok(IssuedCert {
                ssl_provider: "wildcard".to_string(),
                ssl_client: "native".to_string(),
                dns_provider: Some("dns_cf".to_string()),
                expires_at,
            })
        } else {
            issue_acme_sh_wildcard(&site.domain, provider)?;
            let expires_at = read_cert_expiry(&cert_path(&site.domain));
            Ok(IssuedCert {
                ssl_provider: "wildcard".to_string(),
                ssl_client: "acme_sh".to_string(),
                dns_provider: Some(provider.to_string()),
                expires_at,
            })
        }
    } else {
        let owner = site.linux_user.as_deref().unwrap_or("www-data");
        run_async(issue_native_http01(
            &site.domain,
            &site.webroot,
            owner,
            cfg,
        ))?;
        let expires_at = read_cert_expiry(&cert_path(&site.domain));
        Ok(IssuedCert {
            ssl_provider: "letsencrypt".to_string(),
            ssl_client: "native".to_string(),
            dns_provider: None,
            expires_at,
        })
    }
}

pub fn renew_certificates(
    domain_filter: Option<String>,
    force: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if !global.dry_run {
        crate::os::users::require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let sites = db.list_sites()?;
    let mut renewed = Vec::new();
    let mut failed = Vec::new();

    for mut site in sites {
        if let Some(ref d) = domain_filter {
            if &site.domain != d {
                continue;
            }
        }
        if !site.ssl_enabled || site.ssl_provider.as_deref() == Some("custom") {
            continue;
        }
        let cp = cert_path(&site.domain);
        let should_renew = force || needs_renewal(&cp, cfg.ssl.renew_before_days);
        if !should_renew {
            continue;
        }
        if global.dry_run {
            renewed.push(site.domain.clone());
            continue;
        }

        let res = if site.ssl_client.as_deref() == Some("acme_sh") {
            renew_acme_sh(&site.domain)
        } else {
            let wildcard = site.ssl_provider.as_deref() == Some("wildcard");
            issue_certificate(&site, wildcard, site.dns_provider.as_deref(), &cfg).map(|_| ())
        };

        match res {
            Ok(()) => {
                site.ssl_expires_at = read_cert_expiry(&cp);
                let _ = db.update_site(&site);
                renewed.push(site.domain.clone());
            }
            Err(e) => {
                let msg = format!("SSL renewal failed for {}: {e}", site.domain);
                let _ = db.log_alert("critical", "ssl", &msg);
                out.warn(msg);
                failed.push(site.domain.clone());
            }
        }
    }

    if !global.dry_run && !renewed.is_empty() {
        let caps = detect_nginx_capabilities();
        let mut tx = ConfigTransaction::default_new();
        for domain in &renewed {
            if let Ok(s) = db.get_site_required(domain) {
                let vhost = render_site_vhost(&s, caps.http2_modern, caps.has_quic)?;
                tx.write_file(
                    format!("/etc/nginx/sites-available/{domain}"),
                    vhost,
                    0o644,
                );
            }
        }
        tx.add_validator(ValidationTarget::Nginx);
        tx.add_reload("nginx.service", false);
        tx.commit()?;
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "renewed": renewed,
            "failed": failed
        }));
    } else {
        out.info(format!(
            "SSL renewal finished: {} renewed, {} failed.",
            renewed.len(),
            failed.len()
        ));
    }

    if !failed.is_empty() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "awxops ssl renew".to_string(),
            detail: format!("Failed domains: {}", failed.join(", ")),
        });
    }
    Ok(())
}

pub fn purge_certificate(domain: &str) -> Result<()> {
    let dir = PathBuf::from(format!("/etc/awxops/ssl/{domain}"));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

fn cert_path(domain: &str) -> PathBuf {
    PathBuf::from(format!("/etc/awxops/ssl/{domain}/fullchain.pem"))
}

fn key_path(domain: &str) -> PathBuf {
    PathBuf::from(format!("/etc/awxops/ssl/{domain}/key.pem"))
}

fn needs_renewal(cert: &Path, renew_before_days: u32) -> bool {
    let Some(exp_str) = read_cert_expiry(cert) else {
        return true;
    };
    let Ok(exp) = DateTime::parse_from_rfc3339(&exp_str) else {
        return true;
    };
    let now = Utc::now();
    let remaining = exp.with_timezone(&Utc) - now;
    remaining.num_days() <= (renew_before_days as i64)
}

pub fn read_cert_expiry(cert: &Path) -> Option<String> {
    let pem_bytes = fs::read(cert).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem_bytes).ok()?;
    let (_, parsed) = X509Certificate::from_der(&pem.contents).ok()?;
    let ts = parsed.validity().not_after.timestamp();
    DateTime::<Utc>::from_timestamp(ts, 0).map(|dt| dt.to_rfc3339())
}

fn run_async<F: std::future::Future<Output = Result<T>>, T>(fut: F) -> Result<T> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AwxError::Runtime(format!("Failed to start async runtime: {e}")))?;
    rt.block_on(fut)
}

async fn load_or_create_acme_account(cfg: &AwxConfig) -> Result<Account> {
    let directory = if cfg.ssl.ca == "letsencrypt_staging" {
        LetsEncrypt::Staging.url()
    } else {
        LetsEncrypt::Production.url()
    };

    let key_file = Path::new(ACME_ACCOUNT_KEY_PATH);
    if key_file.exists() {
        let json = fs::read_to_string(key_file)?;
        if let Ok(creds) = serde_json::from_str(&json) {
            if let Ok(acc) = Account::from_credentials(creds).await {
                return Ok(acc);
            }
        }
    }

    let contact = if cfg.ssl.email.trim().is_empty() {
        Vec::new()
    } else {
        vec![format!("mailto:{}", cfg.ssl.email.trim())]
    };
    let contact_refs: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();
    let (account, creds) = Account::create(
        &NewAccount {
            contact: &contact_refs,
            terms_of_service_agreed: true,
            only_return_existing: false,
        },
        directory,
        None,
    )
    .await
    .map_err(|e| AwxError::ExternalCommandFailed {
        cmd: "acme account create".to_string(),
        detail: e.to_string(),
    })?;

    let creds_json = serde_json::to_string_pretty(&creds)?;
    atomic_write_file(key_file, creds_json.as_bytes(), 0o600)?;
    Ok(account)
}

async fn issue_native_http01(
    domain: &str,
    webroot: &str,
    site_user: &str,
    cfg: &AwxConfig,
) -> Result<()> {
    let account = load_or_create_acme_account(cfg).await?;
    let www = format!("www.{domain}");
    let identifiers = [
        Identifier::Dns(domain.to_string()),
        Identifier::Dns(www.clone()),
    ];
    let mut order = account
        .new_order(&NewOrder {
            identifiers: &identifiers,
        })
        .await
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "acme new_order".to_string(),
            detail: e.to_string(),
        })?;

    let well_known = PathBuf::from(webroot).join(".well-known");
    let challenge_dir = well_known.join("acme-challenge");
    fs::create_dir_all(&challenge_dir)?;
    let (owner, group) = challenge_owner_and_group(site_user);
    if owner != "root" && owner != "www-data" {
        crate::os::users::ensure_nginx_site_access(owner)?;
    }
    crate::os::users::chown_recursive(&well_known, owner, group)?;
    let _ = fs::set_permissions(&well_known, fs::Permissions::from_mode(0o2750));
    let _ = fs::set_permissions(&challenge_dir, fs::Permissions::from_mode(0o2750));

    let mut written_tokens = Vec::new();
    let authorizations = order.authorizations().await.map_err(|e| {
        AwxError::ExternalCommandFailed {
            cmd: "acme authorizations".to_string(),
            detail: e.to_string(),
        }
    })?;

    for auth in authorizations {
        if let Some(ch) = auth
            .challenges
            .iter()
            .find(|c| c.r#type == ChallengeType::Http01)
        {
            let key_auth = order.key_authorization(ch);
            let token_path = challenge_dir.join(&ch.token);
            if site_user == "root" || site_user == "www-data" {
                atomic_write_file(&token_path, key_auth.as_str().as_bytes(), 0o644)?;
            } else {
                // Write challenge token as the site user
                let script = "printf '%s' \"$2\" > \"$1\"";
                run_as_user(
                    site_user,
                    &[],
                    "sh",
                    &["-c", script, "--", &token_path.to_string_lossy(), key_auth.as_str()],
                )?;
                let _ = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o640));
            }
            written_tokens.push(token_path);
            order.set_challenge_ready(&ch.url).await.map_err(|e| {
                AwxError::ExternalCommandFailed {
                    cmd: "acme challenge ready".to_string(),
                    detail: e.to_string(),
                }
            })?;
        }
    }

    let finalize_res = finalize_order_and_write_cert(
        &mut order,
        &[domain.to_string(), www],
        domain,
    )
    .await;

    for p in written_tokens {
        let _ = fs::remove_file(p);
    }

    finalize_res
}

async fn issue_native_cf_wildcard(domain: &str, cf_token: &str, cfg: &AwxConfig) -> Result<()> {
    let account = load_or_create_acme_account(cfg).await?;
    let wildcard = format!("*.{domain}");
    let identifiers = [
        Identifier::Dns(domain.to_string()),
        Identifier::Dns(wildcard.clone()),
    ];
    let mut order = account
        .new_order(&NewOrder {
            identifiers: &identifiers,
        })
        .await
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "acme wildcard new_order".to_string(),
            detail: e.to_string(),
        })?;

    let client = reqwest::Client::new();
    let zone_id = cf_find_zone_id(&client, cf_token, domain).await?;
    let mut created_records = Vec::new();

    let authorizations = order.authorizations().await.map_err(|e| {
        AwxError::ExternalCommandFailed {
            cmd: "acme authorizations".to_string(),
            detail: e.to_string(),
        }
    })?;

    for auth in authorizations {
        if let Some(ch) = auth
            .challenges
            .iter()
            .find(|c| c.r#type == ChallengeType::Dns01)
        {
            let digest = order.key_authorization(ch).dns_value();
            let rec_name = format!("_acme-challenge.{domain}");
            let rec_id = cf_create_txt(&client, cf_token, &zone_id, &rec_name, &digest).await?;
            created_records.push(rec_id);
            tokio::time::sleep(Duration::from_secs(10)).await;
            order.set_challenge_ready(&ch.url).await.map_err(|e| {
                AwxError::ExternalCommandFailed {
                    cmd: "acme dns-01 ready".to_string(),
                    detail: e.to_string(),
                }
            })?;
        }
    }

    let res = finalize_order_and_write_cert(&mut order, &[domain.to_string(), wildcard], domain).await;

    for rec_id in created_records {
        let _ = cf_delete_txt(&client, cf_token, &zone_id, &rec_id).await;
    }

    res
}

async fn finalize_order_and_write_cert(
    order: &mut instant_acme::Order,
    san_domains: &[String],
    domain: &str,
) -> Result<()> {
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let state = order.refresh().await.map_err(|e| {
            AwxError::ExternalCommandFailed {
                cmd: "acme order refresh".to_string(),
                detail: e.to_string(),
            }
        })?;
        match state.status {
            OrderStatus::Ready => break,
            OrderStatus::Valid => {
                if let Some(cert_pem) = order.certificate().await.map_err(|e| {
                    AwxError::ExternalCommandFailed {
                        cmd: "acme download cert".to_string(),
                        detail: e.to_string(),
                    }
                })? {
                    atomic_write_file(&cert_path(domain), cert_pem.as_bytes(), 0o644)?;
                    return Ok(());
                }
            }
            OrderStatus::Invalid => {
                return Err(AwxError::ExternalCommandFailed {
                    cmd: "acme order".to_string(),
                    detail: "ACME order became invalid".to_string(),
                });
            }
            OrderStatus::Pending | OrderStatus::Processing => continue,
        }
    }

    let mut params = CertificateParams::new(san_domains.to_vec()).map_err(|e| {
        AwxError::Runtime(format!("CSR params error: {e}"))
    })?;
    params.distinguished_name = DistinguishedName::new();
    let key_pair = KeyPair::generate().map_err(|e| {
        AwxError::Runtime(format!("KeyPair generation error: {e}"))
    })?;
    let csr = params.serialize_request(&key_pair).map_err(|e| {
        AwxError::Runtime(format!("CSR serialize error: {e}"))
    })?;

    order.finalize(csr.der()).await.map_err(|e| {
        AwxError::ExternalCommandFailed {
            cmd: "acme finalize".to_string(),
            detail: e.to_string(),
        }
    })?;

    let cert_pem = loop {
        match order.certificate().await.map_err(|e| {
            AwxError::ExternalCommandFailed {
                cmd: "acme fetch cert".to_string(),
                detail: e.to_string(),
            }
        })? {
            Some(c) => break c,
            None => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    };

    atomic_write_file(&cert_path(domain), cert_pem.as_bytes(), 0o644)?;
    atomic_write_file(
        &key_path(domain),
        key_pair.serialize_pem().as_bytes(),
        0o600,
    )?;
    Ok(())
}

fn read_cloudflare_token(cfg: &AwxConfig) -> Result<String> {
    if let Ok(tok) = std::env::var(&cfg.ssl.cloudflare.api_token_env) {
        if !tok.trim().is_empty() {
            return Ok(tok.trim().to_string());
        }
    }
    let env_file = Path::new("/etc/awxops/secrets/dns-dns_cf.env");
    if env_file.exists() {
        let raw = fs::read_to_string(env_file)?;
        for line in raw.lines() {
            if let Some(v) = line.strip_prefix("CF_Token=").or_else(|| {
                line.strip_prefix(&format!("{}=", cfg.ssl.cloudflare.api_token_env))
            }) {
                return Ok(v.trim().trim_matches('"').to_string());
            }
        }
    }
    Err(AwxError::PreflightFailed(format!(
        "Cloudflare API token not found in ${} or /etc/awxops/secrets/dns-dns_cf.env",
        cfg.ssl.cloudflare.api_token_env
    )))
}

async fn cf_find_zone_id(
    client: &reqwest::Client,
    token: &str,
    domain: &str,
) -> Result<String> {
    // Walk domain labels from specific to apex to find Cloudflare zone
    let labels: Vec<&str> = domain.split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        let candidate = labels[i..].join(".");
        let url = format!("https://api.cloudflare.com/client/v4/zones?name={candidate}");
        let resp: serde_json::Value = client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: "cloudflare zones".to_string(),
                detail: e.to_string(),
            })?
            .json()
            .await
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: "cloudflare json".to_string(),
                detail: e.to_string(),
            })?;
        if let Some(id) = resp["result"][0]["id"].as_str() {
            return Ok(id.to_string());
        }
    }
    Err(AwxError::NotFound(format!(
        "No Cloudflare DNS zone found for {domain}"
    )))
}

async fn cf_create_txt(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    name: &str,
    content: &str,
) -> Result<String> {
    let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
    let resp: serde_json::Value = client
        .post(&url)
        .bearer_auth(token)
        .json(&serde_json::json!({
            "type": "TXT",
            "name": name,
            "content": content,
            "ttl": 120
        }))
        .send()
        .await
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "cloudflare create TXT".to_string(),
            detail: e.to_string(),
        })?
        .json()
        .await
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "cloudflare create TXT json".to_string(),
            detail: e.to_string(),
        })?;
    resp["result"]["id"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| AwxError::ExternalCommandFailed {
            cmd: "cloudflare create TXT".to_string(),
            detail: resp.to_string(),
        })
}

async fn cf_delete_txt(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    record_id: &str,
) -> Result<()> {
    let url = format!(
        "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}"
    );
    let _ = client.delete(&url).bearer_auth(token).send().await;
    Ok(())
}

fn ensure_acme_sh_installed() -> Result<PathBuf> {
    let bin = PathBuf::from(ACME_SH_DIR).join("acme.sh");
    if bin.exists() {
        return Ok(bin);
    }

    let tmp_tar = PathBuf::from("/var/lib/awxops/acme-sh.tar.gz");
    let out = Command::new("curl")
        .args(["-fsSL", ACME_SH_URL, "-o"])
        .arg(&tmp_tar)
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "curl acme.sh".to_string(),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "curl acme.sh".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    let bytes = fs::read(&tmp_tar)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    if digest != ACME_SH_SHA256 {
        let _ = fs::remove_file(&tmp_tar);
        return Err(AwxError::ChecksumMismatch(format!(
            "acme.sh {ACME_SH_VERSION} SHA-256 mismatch: expected {ACME_SH_SHA256}, got {digest}"
        )));
    }

    let extract_dir = PathBuf::from("/var/lib/awxops/acme-sh-src");
    fs::create_dir_all(&extract_dir)?;
    let tar_status = Command::new("tar")
        .args(["xzf"])
        .arg(&tmp_tar)
        .args(["--strip-components=1", "-C"])
        .arg(&extract_dir)
        .status()?;
    let _ = fs::remove_file(&tmp_tar);
    if !tar_status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "tar acme.sh".to_string(),
            detail: "Failed to unpack acme.sh".to_string(),
        });
    }

    let install_status = Command::new("sh")
        .current_dir(&extract_dir)
        .args([
            "acme.sh",
            "--install",
            "--nocron",
            "--home",
            ACME_SH_DIR,
            "--config-home",
            &format!("{ACME_SH_DIR}/config"),
        ])
        .status()?;
    let _ = fs::remove_dir_all(&extract_dir);
    if !install_status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "acme.sh --install --nocron".to_string(),
            detail: "acme.sh install failed".to_string(),
        });
    }

    Ok(bin)
}

fn load_provider_env(provider: &str) -> Result<Vec<(String, String)>> {
    let path = PathBuf::from(format!("/etc/awxops/secrets/dns-{provider}.env"));
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    let mut vars = Vec::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            vars.push((
                k.trim().to_string(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            ));
        }
    }
    Ok(vars)
}

fn issue_acme_sh_wildcard(domain: &str, provider: &str) -> Result<()> {
    let bin = ensure_acme_sh_installed()?;
    let envs = load_provider_env(provider)?;
    let wildcard = format!("*.{domain}");

    let mut cmd = Command::new(&bin);
    cmd.args([
        "--issue",
        "--home",
        ACME_SH_DIR,
        "--server",
        "letsencrypt",
        "--dns",
        provider,
        "-d",
        domain,
        "-d",
        &wildcard,
    ]);
    for (k, v) in &envs {
        cmd.env(k, v);
    }
    let out = cmd.output().map_err(|e| AwxError::ExternalCommandFailed {
        cmd: "acme.sh --issue".to_string(),
        detail: e.to_string(),
    })?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "acme.sh --issue".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    install_acme_sh_cert(&bin, domain)
}

fn renew_acme_sh(domain: &str) -> Result<()> {
    let bin = ensure_acme_sh_installed()?;
    let out = Command::new(&bin)
        .args([
            "--renew",
            "--home",
            ACME_SH_DIR,
            "--server",
            "letsencrypt",
            "-d",
            domain,
        ])
        .output()?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "acme.sh --renew".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    install_acme_sh_cert(&bin, domain)
}

fn challenge_owner_and_group(site_user: &str) -> (&str, &str) {
    (site_user, site_user)
}

fn install_acme_sh_cert(bin: &Path, domain: &str) -> Result<()> {
    fs::create_dir_all(format!("/etc/awxops/ssl/{domain}"))?;
    let cp = cert_path(domain);
    let kp = key_path(domain);
    let out = Command::new(bin)
        .args([
            "--install-cert",
            "--home",
            ACME_SH_DIR,
            "-d",
            domain,
            "--fullchain-file",
            &cp.to_string_lossy(),
            "--key-file",
            &kp.to_string_lossy(),
        ])
        .output()?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "acme.sh --install-cert".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http01_challenge_keeps_site_user_and_group() {
        assert_eq!(
            challenge_owner_and_group("awx_example_com"),
            ("awx_example_com", "awx_example_com")
        );
        assert_eq!(
            challenge_owner_and_group("www-data"),
            ("www-data", "www-data")
        );
    }
}
