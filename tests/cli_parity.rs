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
        .args([
            "site",
            "create",
            "example.com",
            "--wpfc",
            "--php81",
            "--json",
        ])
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
fn recovery_after_a_break_in_is_planned() {
    let recover = |args: &[&str]| {
        let mut c = Command::cargo_bin("awxops").unwrap();
        c.args(["backup", "recover", "--bucket=my-bucket", "--dry-run"])
            .args(args)
            .assert()
    };
    recover(&["--before=2026-12-12", "--rotate-secrets"])
        .success()
        .stdout(
            predicate::str::contains("from before 2026-12-12 00:00 UTC")
                .and(predicate::str::contains("change the database passwords")),
        );
    recover(&[])
        .success()
        .stdout(predicate::str::contains("change the database passwords").not());
    recover(&["--before=yesterday"]).code(2);
    // Local archives are chosen by file
    Command::cargo_bin("awxops")
        .unwrap()
        .args(["backup", "restore", "a.test", "--before=2026-12-12"])
        .assert()
        .code(2);
}

#[test]
fn independent_copy_is_checked_before_it_starts() {
    let init = |args: &[&str]| {
        let mut c = Command::cargo_bin("awxops").unwrap();
        c.args(["backup", "copy", "init", "--dry-run", "--json"])
            .args(args)
            .args(["--kit-out=/root/kit.txt"]);
        c.assert()
    };
    init(&["--from=server-bucket", "--to=copy-bucket"])
        .success()
        .stdout(predicate::str::contains("can only read"));
    init(&["--from=server-bucket", "--to=/mnt/disk/copy"]).success();
    init(&["--from=server-bucket", "--to=server-bucket"])
        .code(2)
        .stdout(predicate::str::contains("another place"));
    init(&[
        "--from=server-bucket",
        "--to=copy-bucket",
        "--retention=30d",
    ])
    .code(2);
    Command::cargo_bin("awxops")
        .unwrap()
        .args(["backup", "copy", "b2-template"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "<server-bucket>-reader listBuckets,listFiles,readFiles\n",
        ));
}

#[test]
fn backup_create_rejects_s3_and_unknown_dest() {
    awxops()
        .args(["backup", "create", "--dest=s3", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains(
            "Archiving to S3 is not implemented",
        ));

    awxops()
        .args(["backup", "create", "--dest=s3", "--dry-run", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains(
            "Archiving to S3 is not implemented",
        ));

    awxops()
        .args(["backup", "create", "--dest=gcs", "--dry-run", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("Unknown backup destination 'gcs'"));
}

#[test]
fn site_create_and_update_reject_cache_storage_flag() {
    for sub in ["create", "update"] {
        awxops()
            .args([
                "site",
                sub,
                "example.com",
                "--wpfc",
                "--cache-storage=tmpfs",
                "--dry-run",
                "--json",
            ])
            .assert()
            .code(2)
            .stdout(predicate::str::contains("stack tune --cache-storage"));
    }
}

#[test]
fn dry_run_wprocket_renders_rules_and_wpce_wpsc_warn() {
    let out = awxops()
        .args([
            "site",
            "create",
            "rocket-test.com",
            "--wprocket",
            "--user=wpoetsops",
            "--email=ops@rocket-test.com",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let plan = v["data"]["plan"].as_array().unwrap();
    assert!(
        plan.iter().any(|step| {
            step["path"]
                .as_str()
                .is_some_and(|p| p == "/etc/nginx/common/wprocket.conf")
        }),
        "expected /etc/nginx/common/wprocket.conf write step in plan: {plan:?}"
    );

    // Every vhost needs the shared request filter, so a server without it gets it
    let wp_out = awxops()
        .args([
            "site",
            "create",
            "plain-wp-test.com",
            "--wp",
            "--user=wpoetsops",
            "--email=ops@plain-wp-test.com",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(wp_out.status.success());
    let wp_v: serde_json::Value = serde_json::from_slice(&wp_out.stdout).unwrap();
    let wp_plan = wp_v["data"]["plan"].as_array().unwrap();
    assert!(wp_plan.iter().any(|step| {
        step["path"]
            .as_str()
            .is_some_and(|p| p == "/etc/nginx/common/request-guard.conf")
    }));

    for flag in ["--wpce", "--wpsc"] {
        let out = awxops()
            .args([
                "site",
                "create",
                "future-cache.com",
                flag,
                "--user=wpoetsops",
                "--email=ops@future-cache.com",
                "--dry-run",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let warnings = v["warnings"].as_array().unwrap();
        assert!(
            warnings.iter().any(|w| {
                w.as_str()
                    .is_some_and(|s| s.contains("future release") && s.contains(flag))
            }),
            "expected future-release warning for {flag}, got: {warnings:?}"
        );
    }
}

#[test]
fn info_reports_service_memory_php_limits_and_cache_stats() {
    let out = awxops()
        .args(["info", "--json", "--profile", "1gb"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert!(v["data"]["service_memory"].is_array());
    assert!(v["data"].get("php_limits").is_some());
    assert!(v["data"]["cache_stats"]["cache_dir"].is_string());
    assert!(v["data"]["cache_stats"]["hits"].is_number());
    assert!(v["data"]["cache_stats"]["misses"].is_number());

    awxops()
        .args(["info", "--ram", "--profile", "1gb"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Services RAM:"));
}

#[test]
fn dry_run_maintenance_lists_config_backup_before_upgrade() {
    let out = awxops()
        .args(["maintenance", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let plan = v["data"]["plan"].as_array().unwrap();
    assert!(plan.len() >= 2);
    assert!(plan[0]["command"]
        .as_str()
        .is_some_and(|c| c.contains("/var/backups/awxops/pre-upgrade-")));
    assert!(plan[1]["command"]
        .as_str()
        .is_some_and(|c| c.contains("apt-get dist-upgrade")));
}

#[test]
fn dry_run_wp_site_create_lists_permalink_rewrite() {
    let out = awxops()
        .args([
            "site",
            "create",
            "rewrite-test.com",
            "--wpfc",
            "--user=wpoetsops",
            "--email=ops@rewrite-test.com",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let plan = v["data"]["plan"].as_array().unwrap();
    assert!(
        plan.iter().any(|step| {
            step["command"].as_str().is_some_and(|c| {
                c.contains("wp rewrite structure") && c.contains("wp rewrite flush")
            })
        }),
        "expected permalink rewrite step in plan: {plan:?}"
    );
}

#[test]
fn wildcard_without_dns_exits_2() {
    awxops()
        .args([
            "site",
            "create",
            "example.com",
            "--wpfc",
            "-le=wildcard",
            "--json",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("--dns"));
}

#[test]
fn dry_run_stack_install_outputs_valid_json_plan() {
    let out = awxops()
        .args([
            "stack",
            "install",
            "--dry-run",
            "--json",
            "--profile",
            "1gb",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["data"]["dry_run"], true);
    let plan = v["data"]["plan"].as_array().unwrap();
    assert!(plan.len() >= 5);
    assert!(plan.iter().any(|step| {
        step["command"]
            .as_str()
            .is_some_and(|c| c.contains("timedatectl set-timezone Asia/Kolkata"))
    }));
}

#[test]
fn dry_run_site_create_wordops_matrix() {
    let invocations: &[&[&str]] = &[
        &[
            "site",
            "create",
            "ex1.com",
            "--wpfc",
            "--user=wpoetsops",
            "--email=ops@ex1.com",
            "-le",
            "--dry-run",
            "--json",
        ],
        &[
            "site",
            "create",
            "ex2.com",
            "--wp",
            "--php84",
            "--user=wpoetsops",
            "--email=ops@ex2.com",
            "--dry-run",
            "--json",
        ],
        &[
            "site",
            "create",
            "ex3.com",
            "--wpredis",
            "--woo",
            "--user=wpoetsops",
            "--email=ops@ex3.com",
            "--dry-run",
            "--json",
        ],
        &["site", "create", "ex4.com", "--html", "--dry-run", "--json"],
        &[
            "site",
            "create",
            "ex5.com",
            "--php",
            "--pool=shared",
            "--dry-run",
            "--json",
        ],
        &[
            "site",
            "create",
            "ex6.com",
            "--proxy=127.0.0.1:3000",
            "--dry-run",
            "--json",
        ],
        &[
            "site",
            "create",
            "ex7.com",
            "--alias=ex1.com",
            "--dry-run",
            "--json",
        ],
        &[
            "site",
            "create",
            "ex8.com",
            "--wpsubdir",
            "--user=wpoetsops",
            "--email=ops@ex8.com",
            "--hsts",
            "--dry-run",
            "--json",
        ],
        &[
            "site",
            "create",
            "ex9.com",
            "--wpsubdomain",
            "--user=wpoetsops",
            "--email=ops@ex9.com",
            "--redis",
            "--dry-run",
            "--json",
        ],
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
fn dry_run_collection_and_site_create_collection() {
    let out_add = awxops()
        .args([
            "collection",
            "add",
            "agency",
            "--plugins=wordfence,wp-mail-smtp",
            "--themes=kadence",
            "--activate-theme=kadence",
            "--remove-default-plugins",
            "--set-default",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_add.status.success());
    let v_add: serde_json::Value = serde_json::from_slice(&out_add.stdout).unwrap();
    assert_eq!(v_add["status"], "ok");
    assert_eq!(v_add["data"]["dry_run"], true);

    let out_site = awxops()
        .args([
            "site",
            "create",
            "coltest.example.com",
            "--wpfc",
            "--user=wpoetsops",
            "--email=ops@example.com",
            "--collection=https://example.com/agency.toml",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_site.status.success());
    let v_site: serde_json::Value = serde_json::from_slice(&out_site.stdout).unwrap();
    assert!(v_site["data"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["command"]
            .as_str()
            .is_some_and(|c| c.contains("apply WordPress collection"))));

    // --collection on --html must fail with exit 2
    awxops()
        .args([
            "site",
            "create",
            "html.example.com",
            "--html",
            "--collection=agency",
            "--dry-run",
            "--json",
        ])
        .assert()
        .code(2);
}

#[test]
fn dry_run_scoped_stack_install_and_upgrade() {
    let out_composer = awxops()
        .args(["stack", "install", "--composer", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out_composer.status.success());
    let v_comp: serde_json::Value = serde_json::from_slice(&out_composer.stdout).unwrap();
    let plan_comp = v_comp["data"]["plan"].as_array().unwrap();
    assert!(plan_comp.iter().any(|p| p["command"]
        .as_str()
        .is_some_and(|c| c.contains("Composer"))));
    assert!(!plan_comp
        .iter()
        .any(|p| p["path"].as_str().is_some_and(|s| s.contains("nginx.conf"))));

    let out_pra = awxops()
        .args(["stack", "install", "--phpredisadmin", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out_pra.status.success());
    let v_pra: serde_json::Value = serde_json::from_slice(&out_pra.stdout).unwrap();
    assert!(v_pra["data"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["command"]
            .as_str()
            .is_some_and(|c| c.contains("phpredisadmin=true"))));

    let out_upg = awxops()
        .args(["stack", "upgrade", "--nginx", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out_upg.status.success());
    let v_upg: serde_json::Value = serde_json::from_slice(&out_upg.stdout).unwrap();
    assert!(v_upg["data"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["command"]
            .as_str()
            .is_some_and(|c| c.contains("--only-upgrade -y nginx"))));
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

#[test]
fn dry_run_collection_imports_and_admin_caps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("starter.toml");
    std::fs::write(
        &path,
        "imports = [\"https://example.com/one.xml\", \"https://example.com/two.xml\"]\n\
         admin_caps = [\"develop_for_awesomeui\"]\n",
    )
    .unwrap();
    let create = |collection: &std::path::Path| {
        awxops()
            .args([
                "site",
                "create",
                "imports.example.com",
                "--wpfc",
                "--user=wpoetsops",
                "--email=ops@example.com",
                &format!("--collection={}", collection.display()),
                "--dry-run",
                "--json",
            ])
            .output()
            .unwrap()
    };

    let out = create(&path);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let commands: Vec<&str> = v["data"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["command"].as_str())
        .collect();
    let pos = |needle: &str| commands.iter().position(|c| c.contains(needle)).unwrap();
    assert!(pos("develop_for_awesomeui") < pos("one.xml"));
    assert!(pos("one.xml") < pos("two.xml"));

    // Plain-http imports are rejected before the site is created
    std::fs::write(&path, "imports = [\"http://example.com/one.xml\"]\n").unwrap();
    assert_eq!(create(&path).status.code(), Some(2));

    // --with-imports is meaningless without a collection
    awxops()
        .args([
            "site",
            "update",
            "imports.example.com",
            "--with-imports",
            "--dry-run",
            "--json",
        ])
        .assert()
        .code(2);
}

#[test]
fn collection_list_and_show_builtin_default() {
    let list_out = awxops()
        .args(["collection", "list", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_v: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_v["status"], "ok");
    assert!(list_v["data"]["collections"]["default"].is_array());

    let show_out = awxops()
        .args(["collection", "show", "default", "--json"])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let show_v: serde_json::Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_v["status"], "ok");
    assert_eq!(show_v["data"]["plugins"].as_array().unwrap().len(), 9);
    assert_eq!(show_v["data"]["activate_theme"], "monomyth-fse");
}

#[test]
fn wp_site_create_requires_user_email_and_rejects_admin_affix() {
    // Missing --user / --email in non-interactive mode must exit 2
    awxops()
        .args([
            "site",
            "create",
            "missing.example.com",
            "--wpfc",
            "--dry-run",
            "--json",
        ])
        .assert()
        .code(2);

    awxops()
        .args([
            "site",
            "create",
            "missing-email.example.com",
            "--wpfc",
            "--user=wpoetsops",
            "--dry-run",
            "--json",
        ])
        .assert()
        .code(2);

    // Never allow `admin` as exact match, prefix, or suffix
    for bad_user in ["admin", "awxadmin", "admin_ops", "siteAdmin"] {
        awxops()
            .args([
                "site",
                "create",
                "baduser.example.com",
                "--wpfc",
                "--user",
                bad_user,
                "--email=ops@example.com",
                "--dry-run",
                "--json",
            ])
            .assert()
            .code(2);
    }
}

#[test]
fn dry_run_secure_fix_perms_outputs_valid_json_plan() {
    let out = awxops()
        .args([
            "secure",
            "--fix-perms",
            "example.com",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["data"]["dry_run"], true);
    assert!(v["data"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["command"]
            .as_str()
            .is_some_and(|c| c.contains("WP_TEMP_DIR"))));
}

#[test]
fn harden_needs_a_known_site_and_only_a_log_trial() {
    awxops()
        .args(["secure", "--harden", "nope.example", "--dry-run"])
        .assert()
        .failure();
    for bad in [
        &["secure", "--harden", "--waf=off", "--dry-run"][..],
        &["secure", "--waf=log", "--dry-run"][..],
    ] {
        awxops().args(bad).assert().code(2);
    }
}

#[test]
fn dry_run_stack_install_php85_omits_opcache_package() {
    let out = awxops()
        .args(["stack", "install", "--php85", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let plan = v["data"]["plan"].as_array().unwrap();
    assert!(plan.iter().any(|p| p["command"]
        .as_str()
        .is_some_and(|c| c.contains("php8.5-fpm") && !c.contains("php8.5-opcache"))));
}

fn dry_run_commands(args: &[&str]) -> Vec<String> {
    let out = awxops().args(args).output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["data"]["dry_run"], true);
    v["data"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["command"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn wp_passes_flags_through_to_wp_cli() {
    // Flags after the command belong to WP-CLI, even ones awxops also has
    let plan = dry_run_commands(&[
        "--dry-run",
        "--json",
        "wp",
        "example.com",
        "search-replace",
        "a",
        "b",
        "--dry-run",
        "--yes",
        "--format=json",
    ]);
    assert_eq!(plan.len(), 1);
    assert!(plan[0].contains("wp search-replace a b --dry-run --yes --format=json"));

    awxops().args(["wp", "example.com"]).assert().code(2);
}

#[test]
fn dry_run_update_plans() {
    let plan = dry_run_commands(&["update", "example.com", "--dry-run", "--json"]).join("\n");
    assert!(plan.contains("plugins, themes"));
    assert!(!plan.contains("core"));
    assert!(plan.contains("back up example.com"));
    assert!(plan.contains("purge the page cache"));

    let plan = dry_run_commands(&[
        "update",
        "--all-sites",
        "--core",
        "--no-backup",
        "--dry-run",
        "--json",
    ])
    .join("\n");
    assert!(plan.contains("(core) on all WordPress sites"));
    assert!(!plan.contains("back up"));

    let plan = dry_run_commands(&["update", "example.com", "--check", "--dry-run", "--json"]);
    assert_eq!(plan.len(), 1);

    // A target is required, and only one kind of target
    awxops().arg("update").assert().code(2);
    awxops()
        .args(["update", "example.com", "--all-sites"])
        .assert()
        .code(2);
    awxops()
        .args(["update", "example.com", "--keep-backups=0"])
        .assert()
        .code(2);
}

#[test]
fn audit_dry_run_names_its_target() {
    let plan = dry_run_commands(&["secure", "--wp-audit", "example.com", "--dry-run", "--json"]);
    assert_eq!(plan, ["audit example.com (read-only)"]);
    let plan = dry_run_commands(&["monitor", "audit", "--dry-run", "--json"]);
    assert_eq!(plan, ["audit all WordPress sites (read-only)"]);
}

#[test]
fn access_logs_need_a_log_server() {
    let forward = ["--log-forward=logs.example.com:6514", "--log-ca=/ca.pem"];
    let plan = |more: &[&str]| {
        let args = [&["secure", "--dry-run", "--json"], &forward[..], more].concat();
        dry_run_commands(&args).remove(0)
    };
    assert!(plan(&[]).ends_with("access logs stay on this server"));
    assert!(plan(&["--log-access=all"]).ends_with("every site, without query strings"));
    let complete = plan(&["--log-access=all", "--log-queries"]);
    assert!(complete.ends_with("including query strings"));
    for bad in [&["--log-access=all"][..], &["--log-queries"]] {
        let mut cmd = awxops();
        cmd.args(["secure", "--dry-run"]).args(bad);
        cmd.assert().code(2);
    }
}

#[test]
fn the_server_audit_is_planned() {
    let plan = dry_run_commands(&["secure", "--host-audit", "--dry-run", "--json"]);
    assert!(plan[0].starts_with("compare SSH keys"), "{plan:?}");
    let accept = ["--host-audit", "--accept-changes"];
    let plan = dry_run_commands(&[&["secure", "--dry-run", "--json"], &accept[..]].concat());
    assert!(plan[0].starts_with("accept the current SSH keys"));
    for bad in [&["--accept-changes"][..], &["--host-audit", "--wp-audit"]] {
        awxops().arg("secure").args(bad).assert().code(2);
    }
}

#[test]
fn collecting_evidence_is_planned() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("evidence.tar.gz");
    let collect = |more: &[&str]| {
        let mut cmd = awxops();
        cmd.args(["secure", "--dry-run", "--collect-evidence", "example.com"]);
        cmd.arg("--output").arg(&file).args(more);
        cmd.assert()
    };
    collect(&["--since=2026-12-01", "--max-size=500M"])
        .success()
        .stdout(predicate::str::contains("the server and example.com"));
    assert!(!file.exists());
    collect(&["--since=yesterday"]).code(2);
    collect(&["--max-size=big"]).code(2);
    std::fs::write(&file, "").unwrap();
    collect(&[]).code(2);
    for bad in [&["--collect-evidence"][..], &["--output=/x.tar.gz"]] {
        awxops().arg("secure").args(bad).assert().code(2);
    }
}

#[test]
fn folders_are_scanned_for_suspicious_code() {
    let dir = tempfile::tempdir().unwrap();
    let scan = || {
        let mut cmd = awxops();
        cmd.args(["--json", "secure", "--scan-folder"])
            .arg(dir.path());
        cmd.assert()
    };
    std::fs::write(dir.path().join("a.php"), "<?php echo 1;").unwrap();
    scan().success();
    std::fs::write(dir.path().join("b.php"), "<?php eval($_POST['x']);").unwrap();
    scan().code(7).stdout(predicate::str::contains("b.php"));
    awxops()
        .args(["secure", "--scan-folder", "/does/not/exist"])
        .assert()
        .code(5);
    awxops().args(["secure", "--full"]).assert().code(2);
}

#[test]
fn import_from_wordops_stops_before_changing_anything() {
    // Without --ssh it would have to run on the WordOps server itself
    awxops()
        .args(["import", "--from-wordops", "--json"])
        .assert()
        .code(4)
        .stdout(predicate::str::contains("\"kind\": \"preflight_failed\""))
        .stdout(predicate::str::contains("--ssh"));
    awxops().args(["import"]).assert().code(2);

    for bad in [
        vec!["--ssh=-oProxyCommand=x"],
        vec!["--ssh=root@old.example.com", "--php=8.1"],
        vec!["--ssh=root@old.example.com", "--site=../etc"],
        vec!["--site=example.com"],
    ] {
        awxops()
            .args(["import", "--from-wordops", "--dry-run"])
            .args(bad)
            .assert()
            .code(2);
    }
}
