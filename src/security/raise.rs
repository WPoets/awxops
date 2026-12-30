//! `awxops secure --harden`: the protections of new sites for older and imported ones.

use crate::cli::site::SiteMutateFlags;
use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::users::require_root;
use crate::security::policy::SiteSecurity;
use crate::site::wordops::http_status;
use crate::util::output::{OutputContext, PlanStep};
use crate::wp::{is_wordpress, require_wordpress};

struct Plan {
    site: SiteRecord,
    security: SiteSecurity,
    hsts: bool,
    /// `(--flag=old, --flag=new)`
    changes: Vec<(String, String)>,
    /// PHP runs as a user that other sites have too, so its code can't be protected from it
    shares_user: bool,
}

impl Plan {
    fn new(site: SiteRecord, cfg: &AwxConfig, trial: bool) -> Self {
        let own_user = site.linux_user.as_deref().is_some_and(|u| u != "www-data");
        let isolated = site.pool_mode == "isolated" && own_user;
        let security = site.security.raised(&cfg.security, isolated, trial);
        let hsts = cfg.security.hsts && site.ssl_enabled && !site.hsts_enabled;
        let mut changes = site.security.differences(&security);
        if hsts {
            changes.push(("--hsts=off".to_string(), "--hsts=on".to_string()));
        }
        Self {
            security,
            hsts,
            changes,
            shares_user: !isolated,
            site,
        }
    }

    fn describe(&self) -> String {
        let new: Vec<&str> = self.changes.iter().map(|(_, n)| n.as_str()).collect();
        new.join(" ")
    }

    fn undo_command(&self) -> String {
        let old: Vec<&str> = self.changes.iter().map(|(o, _)| o.as_str()).collect();
        format!(
            "sudo awxops site update {} {}",
            self.site.domain,
            old.join(" ")
        )
    }
}

/// Past the page cache, because a cached page would hide that PHP is broken.
fn home_page(site: &SiteRecord) -> Option<u16> {
    let path = format!("/?awxops-check={}", chrono::Utc::now().timestamp_millis());
    http_status(&site.domain, &path, site.ssl_enabled)
}

fn is_fine(status: Option<u16>) -> bool {
    status.is_some_and(|c| (200..400).contains(&c) || c == 401)
}

pub fn handle(
    target: &str,
    trial: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let sites: Vec<SiteRecord> = if target.is_empty() {
        db.list_sites()?.into_iter().filter(is_wordpress).collect()
    } else {
        vec![require_wordpress(&db, target)?]
    };
    let plans: Vec<Plan> = sites
        .into_iter()
        .map(|s| Plan::new(s, &cfg, trial))
        .collect();

    for p in plans.iter().filter(|p| p.shares_user) {
        out.warn(format!(
            "{0}: PHP can still change its code, because it shares a Linux user with other sites. Give it its own first, then run this again: sudo awxops site update {0} --pool=isolated",
            p.site.domain
        ));
    }
    if global.dry_run {
        let steps: Vec<PlanStep> = plans
            .iter()
            .filter(|p| !p.changes.is_empty())
            .map(|p| PlanStep::Run {
                command: format!("awxops site update {} {}", p.site.domain, p.describe()),
            })
            .collect();
        out.print_dry_run(&steps);
        return Ok(());
    }

    let mut results = Vec::new();
    for p in &plans {
        let domain = &p.site.domain;
        results.push(serde_json::json!({
            "domain": domain,
            "changes": p.changes.iter().map(|(_, n)| n).collect::<Vec<_>>(),
            "needs_isolation": p.shares_user,
        }));
        if p.changes.is_empty() {
            out.info(format!("{domain}: nothing to change."));
            continue;
        }
        out.info(format!("{domain}: {}", p.describe()));
        let before = home_page(&p.site);
        let flags = SiteMutateFlags {
            domain: domain.clone(),
            base_security: Some(p.security.clone()),
            hsts: p.hsts.then(|| "on".to_string()),
            ..Default::default()
        };
        let quiet = GlobalOpts {
            json: false,
            ..global.clone()
        };
        crate::site::site_update(flags, &quiet, out)?;

        // Nginx and PHP need a moment to load the new settings
        std::thread::sleep(std::time::Duration::from_secs(2));
        let after = home_page(&p.site);
        if is_fine(before) && !is_fine(after) {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("harden {domain}"),
                detail: format!(
                    "Its home page worked before and now answers {}. No further site was changed. To undo: {}",
                    after.map_or("nothing".to_string(), |c| format!("HTTP {c}")),
                    p.undo_command()
                ),
            });
        }
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({ "sites": results }));
        return Ok(());
    }
    let changed = |flag: &str| {
        plans
            .iter()
            .any(|p| p.changes.iter().any(|(_, n)| n == flag))
    };
    if changed("--readonly-code=on") {
        out.info("WP Admin can no longer install or update plugins and themes. Use `awxops update`, `awxops wp <domain> plugin install …` or `--auto-update`.");
    }
    if changed("--require-2fa=on") {
        out.info("Administrators and editors must set up two-factor login at their next login.");
    }
    if trial {
        out.info("The request filter and the PHP allowlist only log. Look at /var/log/awxops/waf/waf.log for a few days, add exceptions, then run this again without --waf=log.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(pool: &str, user: &str) -> SiteRecord {
        SiteRecord {
            domain: "a.com".to_string(),
            site_type: "wp".to_string(),
            pool_mode: pool.to_string(),
            linux_user: Some(user.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn code_is_only_protected_from_a_user_of_the_sites_own() {
        let cfg = AwxConfig::default();
        let readonly = |s: SiteRecord| {
            let p = Plan::new(s, &cfg, false);
            (p.security.readonly_code, p.shares_user)
        };
        assert_eq!(readonly(site("isolated", "awx_a_com")), (true, false));
        assert_eq!(readonly(site("shared", "www-data")), (false, true));
        // `--pool=isolated` once made only a separate pool
        assert_eq!(readonly(site("isolated", "www-data")), (false, true));
    }

    #[test]
    fn a_plan_can_be_shown_and_undone() {
        let cfg = AwxConfig::default();
        let mut s = site("isolated", "awx_a_com");
        s.ssl_enabled = true;
        let p = Plan::new(s, &cfg, false);
        assert!(p.describe().contains("--waf=block") && p.describe().contains("--hsts=on"));
        let undo = p.undo_command();
        assert!(undo.starts_with("sudo awxops site update a.com --waf=log"));
        assert!(undo.contains("--readonly-code=off") && undo.contains("--hsts=off"));
        assert!(is_fine(Some(200)) && is_fine(Some(401)) && !is_fine(Some(500)) && !is_fine(None));
    }
}
