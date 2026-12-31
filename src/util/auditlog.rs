use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use chrono::Utc;

pub const AWXOPS_LOG: &str = "/var/log/awxops/awxops.log";

/// Append one CLI action line. Logging must never fail the command.
pub fn log_cli_action(args: &[String], exit_code: i32, error: Option<&str>) {
    let _ = write_cli_action(Path::new(AWXOPS_LOG), args, exit_code, error);
}

fn write_cli_action(
    path: &Path,
    args: &[String],
    exit_code: i32,
    error: Option<&str>,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let redacted = redact_args(args);
    let mut line = format!(
        "{} uid={} exit={} cmd={}",
        Utc::now().to_rfc3339(),
        current_uid(),
        exit_code,
        redacted.join(" ")
    );
    if let Some(err) = error {
        let clean = err.replace('\n', " ");
        line.push_str(" error=");
        line.push_str(&clean);
    }
    line.push('\n');

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    Ok(())
}

pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let wp_value = wp_value(args);
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if Some(i) == wp_value {
            out.push("***".to_string());
            i += 1;
            continue;
        }
        if let Some((flag, _)) = secret_assignment(arg) {
            out.push(format!("{flag}=***"));
            i += 1;
            continue;
        }
        if is_secret_flag(arg) {
            out.push(arg.clone());
            if i + 1 < args.len() {
                out.push("***".to_string());
                i += 2;
                continue;
            }
        }
        if arg == "--auth" {
            out.push(arg.clone());
            if i + 1 < args.len() {
                out.push(args[i + 1].clone());
            }
            if i + 2 < args.len() {
                out.push("***".to_string());
                i += 3;
                continue;
            }
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn secret_assignment(arg: &str) -> Option<(&str, &str)> {
    let (flag, value) = arg.split_once('=')?;
    let name = flag.strip_prefix("--")?.to_ascii_lowercase();
    // Flags of awxops and of WP-CLI. `--app-passwords` is a setting.
    let is_secret = ["pass", "secret", "token", "api-key", "api_key", "apikey"]
        .iter()
        .any(|w| name.contains(w))
        && name != "app-passwords";
    is_secret.then_some((flag, value))
}

/// Where WP-CLI takes a value without a flag, such as `config set <name> <value>`.
fn wp_value(args: &[String]) -> Option<usize> {
    let words: Vec<usize> = (1..args.len())
        .filter(|i| !args[*i].starts_with('-'))
        .collect();
    let word = |n: usize| words.get(n).map_or("", |i| args[*i].as_str());
    if word(0) != "wp" {
        return None;
    }
    let n = match (word(2), word(3)) {
        ("config" | "option" | "transient", "set" | "add" | "update") => 5,
        ("user" | "post" | "site", "meta") if matches!(word(4), "add" | "update") => 7,
        _ => return None,
    };
    words.get(n).copied()
}

fn is_secret_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--pass" | "--password" | "--dbpass" | "--admin_password" | "--admin-password"
    )
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn redacts_passwords_in_flags_and_auth() {
        let args = vec![
            "awxops".into(),
            "site".into(),
            "create".into(),
            "example.com".into(),
            "--pass=secret".into(),
            "--user=ops".into(),
        ];
        assert_eq!(
            redact_args(&args),
            vec![
                "awxops",
                "site",
                "create",
                "example.com",
                "--pass=***",
                "--user=ops"
            ]
        );

        let auth = vec![
            "awxops".into(),
            "secure".into(),
            "--auth".into(),
            "ops".into(),
            "hunter2".into(),
        ];
        assert_eq!(
            redact_args(&auth),
            vec!["awxops", "secure", "--auth", "ops", "***"]
        );
    }

    #[test]
    fn redacts_secrets_of_wp_cli_commands() {
        for (cmd, want) in [
            (
                "awxops wp a.com -- config set API_X s3cret --type=constant",
                "awxops wp a.com -- config set API_X *** --type=constant",
            ),
            (
                "awxops wp a.com user update 1 --user_pass=s3cret",
                "awxops wp a.com user update 1 --user_pass=***",
            ),
            (
                "awxops --json wp a.com user meta update 1 key s3cret",
                "awxops --json wp a.com user meta update 1 key ***",
            ),
            (
                "awxops wp a.com option get x",
                "awxops wp a.com option get x",
            ),
            (
                "awxops site update a.com --app-passwords=off",
                "awxops site update a.com --app-passwords=off",
            ),
        ] {
            let args: Vec<String> = cmd.split(' ').map(String::from).collect();
            assert_eq!(redact_args(&args).join(" "), want);
        }
    }

    #[test]
    fn writes_a_redacted_line() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("awxops.log");
        write_cli_action(
            &path,
            &["awxops".into(), "site".into(), "list".into()],
            0,
            None,
        )
        .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("exit=0"));
        assert!(text.contains("cmd=awxops site list"));
    }
}
