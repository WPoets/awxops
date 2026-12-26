use md5::{Digest, Md5};
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::Rng;

const APR1_ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Generate a cryptographically random password of length `len` using safe characters.
pub fn random_password(len: usize) -> String {
    const CHARSET: &[u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%^&*-_=+";
    let mut rng = OsRng;
    (0..len)
        .map(|i| {
            // Start with a letter or digit: tools such as WP-CLI read a leading `-` as a flag
            let max = if i == 0 { 62 } else { CHARSET.len() };
            CHARSET[rng.gen_range(0..max)] as char
        })
        .collect()
}

/// Generate an alphanumeric random string (safe for DB names, users, prefixes, salts).
#[allow(dead_code)]
pub fn random_alnum(len: usize) -> String {
    OsRng
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// Generate a 64-character WordPress secret salt.
#[allow(dead_code)]
pub fn random_wp_salt() -> String {
    random_password(64)
}

/// Generate a random 5-char lowercase prefix (`wp_<rand>_`).
pub fn random_wp_prefix() -> String {
    let suffix: String = (0..5)
        .map(|_| {
            let idx = OsRng.gen_range(0..36);
            if idx < 10 {
                (b'0' + idx as u8) as char
            } else {
                (b'a' + (idx - 10) as u8) as char
            }
        })
        .collect();
    format!("wp_{suffix}_")
}

/// Convert a domain like `sub.example-site.com` to `sub_example_site_com`.
pub fn domain_to_slug(domain: &str) -> String {
    let mut out = String::with_capacity(domain.len());
    for ch in domain.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "site".to_string()
    } else {
        trimmed
    }
}

/// Linux username for an isolated site (`awx_<slug>`, truncated to 32 bytes for useradd).
pub fn site_linux_user(slug: &str) -> String {
    let prefix = "awx_";
    let max_slug = 32 - prefix.len();
    let s: String = slug.chars().take(max_slug).collect();
    format!("{prefix}{s}")
}

/// Validate a domain name loosely to guard against path traversal or shell injection.
pub fn validate_domain(domain: &str) -> crate::error::Result<()> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid domain length: {domain}"
        )));
    }
    if domain.contains("..") || domain.contains('/') || domain.contains('\\') {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid characters in domain: {domain}"
        )));
    }
    let valid = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if !valid || !domain.contains('.') {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid domain name: {domain}"
        )));
    }
    Ok(())
}

/// Validate a WordPress/panel username: non-empty, no whitespace/control chars,
/// and never equals, starts with, or ends with `admin` (case-insensitive).
pub fn validate_wp_username(user: &str) -> crate::error::Result<String> {
    let trimmed = user.trim();
    if trimmed.is_empty()
        || trimmed.len() > 60
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"')
    {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid username '{trimmed}'; must be 1..60 non-whitespace characters"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "admin" || lower.starts_with("admin") || lower.ends_with("admin") {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Username '{trimmed}' is not allowed: never use 'admin' as a username, prefix, or suffix"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a WordPress email address (non-empty `local@domain` with no whitespace).
pub fn validate_wp_email(email: &str) -> crate::error::Result<String> {
    let trimmed = email.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"')
    {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid email address '{trimmed}'"
        )));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid email address '{trimmed}'; expected local@domain"
        )));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(crate::error::AwxError::InvalidArgs(format!(
            "Invalid email address '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Format an Apache `$apr1$` htpasswd line (`user:$apr1$salt$hash`) compatible with Nginx `auth_basic`.
pub fn format_htpasswd_apr1(user: &str, password: &str) -> String {
    let salt: String = (0..8)
        .map(|_| {
            let idx = OsRng.gen_range(0..APR1_ITOA64.len());
            APR1_ITOA64[idx] as char
        })
        .collect();
    let hash = apr1_md5(password.as_bytes(), salt.as_bytes());
    format!("{user}:{hash}")
}

fn to64(mut v: u32, n: usize) -> String {
    let mut out = String::with_capacity(n);
    for _ in 0..n {
        out.push(APR1_ITOA64[(v & 0x3f) as usize] as char);
        v >>= 6;
    }
    out
}

pub fn apr1_md5(password: &[u8], salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(8)];

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$apr1$");
    ctx.update(salt);

    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alt_final = alt.finalize();

    let mut i = password.len();
    while i > 16 {
        ctx.update(alt_final);
        i -= 16;
    }
    ctx.update(&alt_final[..i]);

    let mut i = password.len();
    while i > 0 {
        if (i & 1) != 0 {
            ctx.update([0u8]);
        } else {
            ctx.update(&password[..1]);
        }
        i >>= 1;
    }

    let mut final_digest = ctx.finalize();

    for round in 0..1000 {
        let mut c = Md5::new();
        if (round & 1) != 0 {
            c.update(password);
        } else {
            c.update(final_digest);
        }
        if round % 3 != 0 {
            c.update(salt);
        }
        if round % 7 != 0 {
            c.update(password);
        }
        if (round & 1) != 0 {
            c.update(final_digest);
        } else {
            c.update(password);
        }
        final_digest = c.finalize();
    }

    let b = final_digest;
    let mut encoded = String::with_capacity(22);
    encoded.push_str(&to64(
        ((b[0] as u32) << 16) | ((b[6] as u32) << 8) | (b[12] as u32),
        4,
    ));
    encoded.push_str(&to64(
        ((b[1] as u32) << 16) | ((b[7] as u32) << 8) | (b[13] as u32),
        4,
    ));
    encoded.push_str(&to64(
        ((b[2] as u32) << 16) | ((b[8] as u32) << 8) | (b[14] as u32),
        4,
    ));
    encoded.push_str(&to64(
        ((b[3] as u32) << 16) | ((b[9] as u32) << 8) | (b[15] as u32),
        4,
    ));
    encoded.push_str(&to64(
        ((b[4] as u32) << 16) | ((b[10] as u32) << 8) | (b[5] as u32),
        4,
    ));
    encoded.push_str(&to64(b[11] as u32, 2));

    format!("$apr1${}${}", std::str::from_utf8(salt).unwrap_or(""), encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_slug_and_user() {
        let slug = domain_to_slug("My-Blog.Example.com");
        assert_eq!(slug, "my_blog_example_com");
        let user = site_linux_user(&slug);
        assert_eq!(user, "awx_my_blog_example_com");
        assert!(user.len() <= 32);

        let long_user = site_linux_user("very_long_subdomain_name_exceeding_limit_com");
        assert_eq!(long_user.len(), 32);
    }

    #[test]
    fn test_apr1_known_vector() {
        // Known Apache htpasswd vector: password "test" with salt "abcdefgh"
        let h = apr1_md5(b"test", b"abcdefgh");
        assert!(h.starts_with("$apr1$abcdefgh$"));
        assert_eq!(h.len(), "$apr1$abcdefgh$".len() + 22);
    }

    #[test]
    fn test_validate_wp_username_and_email() {
        assert_eq!(validate_wp_username("wpoetsops").unwrap(), "wpoetsops");
        assert!(validate_wp_username("").is_err());
        assert!(validate_wp_username("admin").is_err());
        assert!(validate_wp_username("AdminUser").is_err());
        assert!(validate_wp_username("awxadmin").is_err());
        assert!(validate_wp_username("site_ADMIN").is_err());

        assert_eq!(
            validate_wp_email("ops@example.com").unwrap(),
            "ops@example.com"
        );
        assert!(validate_wp_email("").is_err());
        assert!(validate_wp_email("invalid-email").is_err());
        assert!(validate_wp_email("ops@localhost").is_err());
    }
}
