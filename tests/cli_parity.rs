use assert_cmd::Command;
use predicates::prelude::*;

fn awxops() -> Command {
    Command::cargo_bin("awxops").unwrap()
}

#[test]
fn cli_help_and_shell_init() {
    awxops().arg("--help").assert().success();
    awxops()
        .arg("shell-init")
        .assert()
        .success()
        .stdout(predicate::str::contains("awxops()"))
        .stdout(predicate::str::contains("wo()"));
}

#[test]
fn wordops_eol_php_exits_2_with_json_error() {
    awxops()
        .args(["stack", "install", "--php74", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"status\": \"error\""))
        .stdout(predicate::str::contains("\"code\": 2"))
        .stdout(predicate::str::contains("\"kind\": \"invalid_arguments\""));

    awxops()
        .args(["site", "create", "example.com", "--wpfc", "--php81", "--json"])
        .assert()
        .code(2);
}

#[test]
fn stack_remove_redis_exits_2() {
    awxops()
        .args(["stack", "remove", "--redis", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"code\": 2"));

    awxops()
        .args(["stack", "purge", "--redis", "--json"])
        .assert()
        .code(2);
}

#[test]
fn wildcard_without_dns_exits_2() {
    awxops()
        .args(["site", "create", "example.com", "--wpfc", "-le=wildcard", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("--dns"));
}

#[test]
fn dry_run_stack_install_outputs_valid_json_plan() {
    let out = awxops()
        .args(["stack", "install", "--dry-run", "--json", "--profile", "1gb"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["data"]["dry_run"], true);
    assert!(v["data"]["plan"].as_array().unwrap().len() >= 5);
}

#[test]
fn dry_run_site_create_wordops_matrix() {
    let invocations: &[&[&str]] = &[
        &["site", "create", "ex1.com", "--wpfc", "-le", "--dry-run", "--json"],
        &["site", "create", "ex2.com", "--wp", "--php84", "--dry-run", "--json"],
        &["site", "create", "ex3.com", "--wpredis", "--woo", "--dry-run", "--json"],
        &["site", "create", "ex4.com", "--html", "--dry-run", "--json"],
        &["site", "create", "ex5.com", "--php", "--pool=shared", "--dry-run", "--json"],
        &["site", "create", "ex6.com", "--proxy=127.0.0.1:3000", "--dry-run", "--json"],
        &["site", "create", "ex7.com", "--alias=ex1.com", "--dry-run", "--json"],
        &["site", "create", "ex8.com", "--wpsubdir", "--hsts", "--dry-run", "--json"],
        &["site", "create", "ex9.com", "--wpsubdomain", "--redis", "--dry-run", "--json"],
    ];
    for args in invocations {
        let out = awxops().args(*args).output().unwrap();
        assert!(
            out.status.success(),
            "failed for {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["data"]["dry_run"], true);
    }
}

#[test]
fn dry_run_self_update_outputs_valid_json_plan() {
    let out = awxops()
        .args(["self-update", "--dry-run", "--json", "--version", "v0.1.2"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["data"]["dry_run"], true);
}

#[test]
fn dry_run_tune_profiles_and_cache_valid() {
    for prof in ["1gb", "2gb", "4gb", "8gb", "16gb"] {
        let out = awxops()
            .args([
                "stack",
                "tune",
                "--profile",
                prof,
                "--cache-valid=1h,20m,10m",
                "--dry-run",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["status"], "ok");
    }
}
