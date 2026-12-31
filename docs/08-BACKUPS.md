# Off-site Backups: Low Cost, Provably Restorable

This document owns the design of `awxops backup --dest=b2`: what is copied, how it is stored, what it costs, and how it is restored. Every new off-site backup is uploaded to Backblaze B2. Moving older backups to Amazon S3 is designed here but not built. Commands are in [04 §2.5](04-CLI-SPEC.md), config keys in [02 §4.5](02-ARCHITECTURE.md).

> **Status: backups to Backblaze B2 work since v0.2.0, and the independent copy (§3) since v0.2.1.**
>
> Works: setup with safety checks and a recovery kit, a schedule and retention per site, protected pre-update backups, restore of a site or a whole server, an independent copy on another machine, weekly integrity checks, monthly test restores, alerts and heartbeats, a check that media files are in the backup, and a pause of all deleting after suspicious changes or with a wrong clock.
>
> **Try it on a throwaway B2 bucket before you rely on it.** So far it was tested against local folders and a local S3 server only, which can't prove Backblaze's key permissions, versioning or lifecycle rules. The steps are in §8.
>
> `--dest=s3` exits `2`, so nobody believes they have a copy there.

**Reviewed on 2026-12-28 and not worth building now.** The design below still describes these parts, in case that changes:

| Part | Why not | Worth another look when |
| :--- | :--- | :--- |
| Archives in Amazon S3: `aws-template`, `archive enable`, `--archive-storage`, `--retrieval`, receipts | They save cents: 20 GB in B2 costs about $0.07 a month, and 1 TB about $7. In return, code would delete good backups from B2 after copying them. The order in §1 asks for measured costs first | A server stores more than about 500 GB |
| `wordpress_mode = "minimal"` | restic stores the same WordPress, plugin and theme file once for all sites, so there is little left to save. Restores would depend on downloads of old versions | |
| Binary-log shipping | `--every 2h` covers busy shops | A shop can't lose 2 hours of orders |
| Filesystem snapshots | The database is saved before the files, and missing media files are reported | |
| `--isolated` restores | They would run code that may be hacked on a server with other sites. Use `--target` to look at the files and the dump without running anything, or `recover --before` on a fresh server, where WP-Cron stays paused | |
| Refusing hard links to files outside the site | Debian and Ubuntu don't let a site's user create them (`fs.protected_hardlinks = 1`) | |

**Where it differs from the plan below:**
- A backup without some media files still counts as good, because its database and code are. It raises an alert and a note in `backup status` instead, and isn't retried.
- The server doesn't see the independent copy, not even its age, so it can't tell an intruder where that is. The machine that makes the copy reports problems. `backup confirm-copy` ends the warning in `backup status`.
- The copy has one retention for all sites (`--retention`, 180 days by default). Set it to the longest that a site has.
- Files are read as root. Links are stored as links and never followed.
- Policies aren't in a catalog of their own. They are in `awxops.db`, which is part of every server backup.
- A restore first saves the current site as a local archive in `/var/www/<domain>/backups` and keeps it, instead of keeping the old files and database for 24 hours.
- `backup resume [<domain>]` ends a pause after you have checked the backups.
- After `backup recover`, WP-Cron stays paused for each site until `awxops cron resume <domain>`, and the schedule stays off until `sudo systemctl enable --now awxops-backup.timer`.
- `--bucket` also takes an absolute path, such as a mounted disk. It is meant for tests: `awxops` warns that a folder on the same server is not an off-site copy.

**Scope:** Backblaze B2 for initial backups and Amazon S3 for optional long-term archives. Other S3-compatible providers are out of scope for now, because their versioning, lifecycle and pricing rules differ. `--dest=b2` addresses the whole off-site system, including backups already moved to S3 once that is built.

---

## 1. Principles

A backup is worth having only if it survives what killed the original, and is known to restore.

| Threat | Answer |
| :--- | :--- |
| Disk or VPS lost | Off-site copy in B2 from the first backup, plus a recovery kit kept off the server (§6) |
| Bad update or deleted content | Point-in-time snapshots and protected pre-update backups (§4) |
| Server hacked, attacker deletes backups | Versioning, S3 Object Lock, and an independent copy the server cannot access (§3) |
| Server hacked, attacker reads backups | Encrypted backups, with S3 archive decryption keys kept off the server (§3) |
| Backups silently stop | Per-site freshness alerts and external monitoring (§7) |
| Backup runs but can't be restored | Weekly integrity check, monthly test restore of every site, and quarterly server recovery test (§7) |

Cost follows from four rules: store each unique block once, don't store what can be rebuilt, move old data to cheaper storage when that saves money, and don't read cold data back without a reason.

### Recovery objectives

| Objective | Target |
| :--- | :--- |
| Data loss, normal site | The site's configured backup interval; default 24 hours |
| Data loss, WooCommerce | 6 hours by default; busy stores should use 2 hours or the additional database log shipping described in §4 |
| Data loss, independent copy | 24 hours, plus the time needed to complete the daily copy |
| Restore one site from B2 or Glacier Instant Retrieval | Within 4 hours for a site up to 20 GB |
| Restore one site from Deep Archive | Within 12 hours using standard retrieval, or 48 hours using bulk retrieval, plus up to 4 hours to restore the site |
| Rebuild a lost server | Within 8 hours for up to 20 GB, using the latest backups in B2 |

These recovery times assume the administrator has the recovery kit and access to the provider accounts. `backup policy --show` displays the site's expected data-loss limit. The 7-, 15- and 30-day frequencies are intended for sites that rarely change.

### Implementation order

1. Implement B2 backups, per-site scheduling, the independent copy, safe restores, server recovery, retention and monitoring.
2. Verify these with the acceptance tests, including a full server recovery.
3. Add reporting on storage growth and estimated migration savings.
4. Enable S3 migration only after measuring actual costs and verifying archive restores.

Until S3 migration is enabled, retained backups remain in B2.

## 2. Engine: restic

`restic` does the chunking, deduplication, compression (`zstd`) and client-side encryption. Writing that ourselves would put untested code in the one place it hurts most.

- **Installed on `backup init` only**, as `acme.sh` is (02 §4.7): a pinned release, checked against the SHA-256 built into the `awxops` binary, at `/usr/local/lib/awxops/restic`. A mismatch exits `6`.
- **One B2 repository and one B2 bucket per server.** All sites share a repository, so identical files across sites are stored once. A separate bucket keeps each server's key, lifecycle rules and damage separate. Each server also has one S3 archive bucket when S3 archiving is enabled.
- **Streamed, never staged.** Data goes straight to B2, and migrations stream from B2 through the server to S3. A backup needs no free disk space beyond restic's metadata cache (`/var/lib/awxops/restic-cache`).
- **Kept small for 1 GB servers:** `awxops-backup.service` runs with `Nice=19`, `IOSchedulingClass=idle`, `GOMAXPROCS=1`, `GOGC=20`, `MemoryHigh=200M` and `OOMScoreAdjust=800`. Under memory pressure the backup slows down, and it dies before MariaDB or PHP; the next run then picks up what is missing.

### What is backed up

| Data | How |
| :--- | :--- |
| Database, per site | `mariadb-dump`, streamed into restic |
| `/var/www/<domain>/htdocs` and `conf/nginx` | Site-specific files and changes, minus the exclusions below |
| WordPress software inventory | Encrypted manifest recording the exact versions and sources of software omitted from the backup |
| `/etc/awxops` | Config, secrets, certificates and keys |
| `awxops.db` | A consistent copy made with SQLite `VACUUM INTO` |
| Server recovery inventory | MariaDB database users and grants, site users, scheduled site jobs, and DNS records managed by `awxops`; stored encrypted with the server configuration |

**Not backed up**, because it can be rebuilt or is already a backup: `wp-content/cache`, `wp-content/upgrade`, `wp-content/debug.log`, known backup-plugin folders (`updraft`, `ai1wm-backups`, `backwpup-*`), `node_modules`, `.git`, and the site's `tmp/`, `logs/` and `backups/`. `[backup] exclude` adds more. Packages and rendered Nginx/PHP configs are recreated by `stack install` and `sync`.

Before enabling backups, `awxops` shows these exclusions. The administrator must confirm that any custom code in `.git` or other excluded directories exists elsewhere, or add those paths with `[backup] include`. Include paths take precedence over general exclusions. Data stored outside the listed site directories must also be added explicitly.

**Reading site files:** read each site's files as that site's Linux user, or through an equivalent restricted process. Store symbolic links as links and never follow them into other directories. Reject or report hard links to files outside the site. Only the backup coordinator writes to the backup repository.

### Reinstallable WordPress software

Off-site WordPress backups store the data needed to recreate the site. Unchanged WordPress core, plugins, themes and language packs are omitted when `awxops` can verify that the exact installed version can be downloaded again.

| Component | Backup behavior |
| :--- | :--- |
| WordPress core | Omit verified files in `wp-admin`, `wp-includes` and the WordPress root; reinstall the same version and locale |
| Plugins and themes from WordPress.org | Omit verified files and record the slug, exact version and source |
| Plugins and themes from GitHub releases | Omit verified files when a version-specific release is recorded; never record only a `latest` URL |
| Language packs | Omit verified translation files and record their language and source |
| Custom, premium or unknown plugins and themes | Back up completely, unless a reliable source for the exact version and matching package contents are available |
| Child themes, `mu-plugins` and WordPress drop-ins | Back up completely, unless verified as reinstallable by the same rules |
| Database, `wp-config.php`, `.htaccess`, Nginx configuration and uploads | Always back up, subject to the general exclusions above |

**Verification before exclusion**
- Compare installed files with WordPress.org checksums for core and plugins. For themes and GitHub releases, compare them with the exact release package. Cache verified reference packages and checksums in a root-only cache to avoid downloading them for every backup.
- Exclude only individual files whose contents match the reference. Back up modified files and extra files within the component, and record intentionally missing files in the inventory so restoration doesn't recreate them.
- If the source, exact version or checksums cannot be verified, back up that component completely and show a warning. This doesn't make the backup partial.
- Run WordPress inventory and verification commands as the site user, without loading site plugins or themes. Keep the trusted reference cache inaccessible to site users.
- Detect changes to software during the backup by checking versions and file metadata again afterwards. If software changed, retry the backup; don't mark an inconsistent run as successful.
- HTML, PHP and other non-WordPress sites continue to back up their site files as before.

**Inventory**
- Store an encrypted inventory with every successful run, in the same restic repository. It records each omitted component's type, slug, installation path, version, locale, exact download source, reference file hashes, activation state, and missing files.
- Include the inventory in every S3 archive. The inventory must remain available for as long as the backup is retained.
- Don't store license keys or access tokens in download URLs. Premium software that requires credentials is backed up unless its restoration source is reliably available.

**Override:** `wordpress_mode = "minimal"` is the default for off-site backups. Set `wordpress_mode = "full"` globally or for a site to store all WordPress software, while still applying the general exclusions. Existing full backups remain restorable. Local pre-update backups continue to store the complete site so an update can be rolled back without downloading software.

### Order and consistency

For each site, one at a time:
1. **Database first:**
   ```bash
   restic backup --stdin-from-command --stdin-filename db/<slug>.sql --tag site:<slug>,run:<id> -- \
     mariadb-dump --single-transaction --quick --routines --triggers --events --hex-blob --skip-dump-date <db_name>
   ```
   `--stdin-from-command` makes restic drop the snapshot if the dump fails; a plain pipe would save a truncated dump as a success. The dump isn't compressed first, because that would defeat deduplication.
2. **Files second.** An upload that arrives in between is then an extra file, not a database row pointing at nothing.
3. **Check the media files.** Read the list of attachments before the dump, and compare it with the file snapshot. A file that exists on the disk but not in the snapshot raises an alert, at most once a month per site. The usual cause is `wp-content/uploads` being a link to another disk: links aren't followed, so add that folder to `[backup] include`.
4. **Save the inventory and completion record.** Store the WordPress software inventory and an encrypted completion record containing the run ID, site ID, snapshot IDs, file count, sizes and hashes of the database dump and inventory. A run becomes `ok` only after this record is saved.

An attachment that no longer exists on the disk either is only a note in `backup status`.

- `--single-transaction` is only consistent for InnoDB. If a site has other tables, `backup create` and `backup status` name them and point to `awxops db optimize --convert-innodb`.
- A run is `ok` only if the database and file snapshots, consistency checks and completion record succeed. If restic exits `3` (some files unreadable), the snapshot is kept, but the run is `partial`, raises an alert, and doesn't reset the freshness clock.
- One failing site doesn't stop the others. The command exits `6` if any site failed.
- The database and file snapshots of one run share a `run:<id>` tag. Retention, migration and restore treat that run and its completion record as one backup. Sites without a database have only a file snapshot. Every site snapshot also carries a `site-id:<id>` tag with the site's stable identifier.

## 3. Buckets and Access

B2 works without S3. Production deployments also require the independent copy described below. `awxops backup b2-template` prints the B2 bucket settings, lifecycle rules and restricted application-key settings. `awxops backup aws-template` prints a CloudFormation template for the S3 archive bucket. You apply these with your own provider logins, so **awxops never sees admin credentials**.

### Backblaze B2

- Private bucket, one per server. Restic uses the native `b2:` backend.
- B2 keeps previous versions of files. Deleting or overwriting an object hides or replaces it while preserving the old version.
- Lifecycle rules, configured through the B2 native API:
  - Delete hidden and previous versions 30 days after they became hidden or noncurrent.
  - Cancel unfinished large-file uploads after 7 days.
  - No rule hides or deletes current files based on their upload age. `awxops` controls retention.
- **Server application key**, limited to this bucket: `listBuckets`, `listFiles`, `readFiles` and `writeFiles`. It does **not** have `deleteFiles` or permission to change bucket settings. Restic hides files when it cannot permanently delete them.

### Amazon S3 archive bucket

- Public access blocked, TLS-only bucket policy, default SSE-S3 encryption (no KMS charges; archives are also encrypted on the server).
- **Versioning on.** Deleting or overwriting an object keeps the old version.
- **Object Lock enabled** in governance mode for archives and their manifests. Each archive is an independent object, so its lock can cover its own retention period. Lock long-term archives until the site's retention limit, and weekly archives until day 90. Lock manifests for the same period as their archives.
- Archives are uploaded directly to the storage class selected in §4.
- **Lifecycle rules:**

| Rule | Applies to | Why |
| :--- | :--- | :--- |
| Move to Deep Archive after the delay assigned to the prefix (§4) | `archives/gir-to-deep/<group>/` | Moves long-term archives to cheaper storage at about 90 days of age |
| Delete noncurrent versions after 30 days | whole bucket | The undo window, and a limit on what versioning costs |
| Remove expired delete markers | whole bucket | Housekeeping |
| Abort incomplete multipart uploads after 7 days | whole bucket | Otherwise they are billed forever, invisibly |

S3 lifecycle rules never expire current archives; `awxops` deletes them according to each site's retention. Manifests under `manifests/` remain in S3 Standard so backups can be listed without retrieving archived data.

**IAM user for the server**, limited to this bucket:
- **Allowed:** `ListBucket`, `GetBucketLocation`, `GetObject`, `PutObject`, `DeleteObject`, `RestoreObject`, `PutObjectRetention`, `GetObjectRetention`, aborting multipart uploads, and reading the versioning, lifecycle, Object Lock and public-access settings.
- **Not granted:** `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`, or any permission that changes bucket settings.
- A bucket policy denies uploads to `archives/` and `manifests/` unless the object has an Object Lock retention date.

### Independent copy

Versioning alone protects B2 backups for only 30 days after deletion. A separate trusted machine therefore pulls an independent copy every day. This can be an administrator's machine or another server. The destination is a separate provider account, protected by multi-factor authentication.

```bash
awxops backup copy b2-template       # the keys and the bucket to create, in two accounts
# On the trusted machine, with the repository password of the server's recovery kit:
sudo awxops backup copy init --from=<server-bucket> --to=<copy-bucket or /folder> --kit-out=/root/awxops-copy-kit.txt
# On the server:
sudo awxops backup confirm-copy
```

The trusted machine needs Debian or Ubuntu and the `awxops` program, not its stack. It can copy the backups of several servers.

- It uses a key that can **only read** the server's bucket, and refuses any other. The production server has no credentials for the copy and doesn't know where it is.
- `awxops-copy.timer` copies new complete backups once a day and tries again every hour after a failure. `copy run --now` doesn't wait. Backups that the retention rules would delete again are left out.
- The copy is a separate restic repository with its own password, which is in its own recovery kit. restic checks the hash of everything that it copies.
- The copy follows its own retention (`--retention`) and deletes by its own clock, once a week. It **never mirrors deletions**.
- It stops deleting, raises an alert and waits for `backup copy resume` if at least half of a site's backups of the last 30 days disappeared from the server's bucket, a new backup lost more than half of a site's data, a new backup claims to be from the future or from more than a week before the last copy, its clock or one of the buckets looks wrong, or its weekly check fails. Backups with such a time aren't copied, because they could push real ones out of the schedule.
- It raises an alert if nothing was copied for 36 hours, and if the server made no backup for 36 hours. For the machine itself, put the URL of a dead-man's-switch service in `AWXOPS_COPY_HEARTBEAT_URL` in its `/etc/awxops/monitor.env`. Alerts use the channels in its own `/etc/awxops/config.toml`.
- `backup copy restore <domain> --target=<dir>` unpacks one site. `backup recover --from-copy` rebuilds a server from the copy: it only reads the copy, deletes the key and password afterwards, and leaves off-site backups off until you set them up with a new bucket.
- If the copy goes to a folder, use a disk of the trusted machine that the server can't reach.

restic takes only one Backblaze key at a time. The source is therefore read through Backblaze's S3-compatible interface and the copy is written through its own, so that each side has its own key and account.

What it can't prevent: an intruder who stays unnoticed for longer than the retention, because by then only backups from after the break-in are left.

### Protection and secrets

Versioning lets an administrator undo deletions in B2 for 30 days. S3 Object Lock preserves archived versions for their locked period, even if the server creates delete markers. The independent copy protects against loss or compromise of the production server and its primary backup account. The server can still run `forget` and `prune` itself.

- **Object Lock isn't used for the B2 restic repository.** Its retention runs from each object's upload date, while restic keeps reusing old blocks, so locks would expire on exactly the blocks every snapshot depends on unless something kept extending them.
- **EC2 instance roles aren't supported in v1.** Any PHP process can ask the metadata service for the role's credentials. Static keys sit in root-only files instead.
- Protect both provider administrator accounts with multi-factor authentication. Keep administrative credentials and provider audit logs outside the production server.

**Secrets on the server** (all `0600 root:root`, passed through the environment or a file, never as arguments):
- `/etc/awxops/secrets/backup-b2.env`: the B2 application key ID and key
- `/etc/awxops/secrets/backup-s3.env`: the AWS access key, when S3 archiving is enabled
- `/etc/awxops/secrets/backup-repo.key`: the generated restic repository password
- `/etc/awxops/secrets/backup-archive-manifest.key`: the key used to encrypt and authenticate S3 listing manifests

Generate the age identity for S3 archives on the administrator's trusted machine. Store only its **public recipient** on the server, in `/etc/awxops/backup-archive-recipient`. Keep the private identity in the off-server recovery kit. The server can encrypt archives but cannot decrypt them. Restoring or testing an S3 archive requires the administrator to supply the private identity through a protected file; remove any temporary copy afterwards.

Restic needs the B2 repository password to create and read deduplicated backups. A root compromise can therefore expose all B2 backups for that server, including every site sharing the repository. Limit each server's repository to that server, and rotate credentials and encryption keys after a compromise.

### Credential and key rotation

- Rotate cloud credentials at least every 90 days and immediately after suspected compromise. Create and verify the new restricted key before disabling the old one, except during an incident, when the compromised key is disabled first.
- After a compromise, create a new B2 repository and new encryption keys, and generate a new age identity for future S3 archives. Changing a restic password alone doesn't re-encrypt existing data.
- Retain old decryption keys securely off-server for as long as backups encrypted with those keys remain. Write an updated recovery kit and verify that it can restore a backup before retiring the previous kit.

## 4. Schedule, Retention and Migration

`awxops-backup.timer` fires every 15 minutes (`Persistent=true`, `RandomizedDelaySec=2m`) and runs `awxops backup run`, which does whatever is due:

| Job | When |
| :--- | :--- |
| Files and database, per site | The site's configured frequency; default daily |
| Database only, WooCommerce sites (`--woo`) | Every 6 hours, unless the site has an explicit frequency or a global `db_interval_hours` |
| Server configuration and `awxops.db` | Daily, and whenever site or backup configuration changes |
| Independent copy | Daily, pulled by the separate trusted machine |
| Retention, `prune`, then `check` | Weekly |
| Evaluate migration to S3 | Weekly, when S3 archiving is enabled |
| Test restore | Spread throughout each month so every active site is tested monthly |

### Per-site frequency

```bash
awxops backup policy example.com --every 4h --retention 365d
awxops backup policy blog.example.com --every 1d --retention 180d
awxops backup policy example.com --show
```

- Allowed frequencies: `2h`, `4h`, `6h`, `12h`, `1d`, `7d`, `15d`, `30d`. Each scheduled run backs up both files and the database.
- `15d` and `30d` are elapsed intervals of 15 and 30 days. All intervals are measured in UTC.
- A new site takes its first backup when off-site backups are initialized or when the site is created, whichever is later. The next run is scheduled from the previous scheduled time and stored in SQLite.
- After downtime, the scheduler runs one catch-up backup per site and schedules the next one an interval later.
- Changing a site's frequency recalculates its next run from its last successful scheduled backup.
- Manual backups don't change the schedule.
- Backups, migrations and maintenance run one at a time. Scheduled backups take priority. If a site is already running, the scheduler doesn't start an overlapping run; repeated overruns raise an alert.
- An explicit per-site frequency replaces the default WooCommerce database schedule and any global `db_interval_hours`. For sites without an explicit frequency, `db_interval_hours` sets additional database-only backups when it is shorter than the full-backup interval.
- `--reset` returns a site to the global defaults.

The maximum expected data loss is approximately the site's backup interval, plus any time spent queued behind other jobs.

**Busy WooCommerce stores:** optionally enable MariaDB binary-log shipping to B2 every 15 minutes. Encrypt and upload closed binary-log segments, and record the database dump coordinates needed to replay them. Retain these logs for 7 days. Restoring with binary logs replays only the selected site's database changes and requires a test restore to verify the result. This option is disabled by default because it adds storage and operational overhead.

### Pre-update backups

When off-site backups are enabled, `awxops update` creates both the local pre-update backup and a full off-site backup in B2 before changing software. If either backup fails, the update stops unless the administrator explicitly skips backups. The local copy remains complete for fast offline rollback.

Protect the off-site pre-update backup from automatic retention for **30 days**. It follows the site's normal retention afterwards. Manual backups can also be protected for 30 days with `--protect`.

### Retention

Each site has a total retention period of **180 to 365 days**, measured from the time the backup was created. The default is **180 days**.

| Backup age | Default retained backups |
| :--- | :--- |
| 0–2 days | Every successful backup |
| 2–30 days | One per day |
| 30–90 days | One per week |
| 90 days until the site's retention limit | One per month |

- Sites backed up every 7 or 15 days keep every successful backup through day 90, then one per month. Sites backed up every 30 days keep every successful backup until the retention limit.
- `--keep-all` keeps every successful backup for that site until its retention limit. `--keep-all=false` restores the default thinning.
- `awxops` applies retention across B2 and S3 together, per site, using only successful runs. Full backups and database-only backups are thinned separately, so a database-only backup cannot replace a full backup. Each site has a stable identifier, which keeps its backups separate if the same domain is deleted and recreated.
- `awxops` keeps the latest successful run in each UTC day, ISO week or calendar month and deletes expired run IDs explicitly, so a partial run cannot replace a successful one. Partial runs are removed after 30 days.
- Retention uses elapsed time from the current time, including for deleted sites. It doesn't use restic's count-based `--keep-daily N` policies.
- Always keep the latest successful backup of an active site in B2, even if it is older than the retention limit.
- Keep one additional successful backup at or immediately before the retention cutoff, when one exists, until the next newer backup reaches that cutoff. This preserves a restore point covering the full retention period.
- **Deleted sites:** their backups follow the site's last retention policy and then expire. An administrator can explicitly purge them sooner.
- Increasing retention applies to all remaining backups. An administrator extends the corresponding S3 Object Lock periods; until then, `backup status` reports the mismatch. Shortening retention shows the backups that would be deleted and requires confirmation. `--dry-run` shows the effect of any policy change.
- **Privacy:** deleted site data, personal data and old secrets can remain in backups until the retention limit, plus up to 30 days for hidden or noncurrent versions. The independent copy follows the same retention. An administrator-requested purge must cover B2, S3 and the independent copy, including old versions. Show any S3 Object Lock periods that prevent immediate permanent deletion; only an administrator with bypass permission can remove those locked versions early.

### Pausing destructive maintenance

Before retention, pruning or migration deletes anything, check for:
- A drop of more than 50% in a site's file count, file size or database size compared with the previous successful backup.
- Deletion or modification of more than 50% of a site's existing files.
- A failed integrity check or test restore.
- A system clock that moved backwards, differs from Backblaze's by more than 1 hour, or is reported as unsynchronized.
- A reported security incident.

If any check triggers, continue creating new backups where possible, but pause retention deletion, pruning and migration for the affected site, or for the whole server if the problem is global. Alert the administrator. Resume only after an administrator reviews the backups and clears the pause. Record the decision in the audit log.
- Server configuration backups use the global default retention and remain in B2.

```bash
restic prune --max-unused 20% --max-repack-size 500M
```

`--max-unused 20%` tolerates some dead space, because rewriting packs requires reading and uploading data again. After a migration, run `restic prune --max-unused 5% --max-repack-size 500M` to reclaim the migrated data.

### Storage tiers

| Backup age | Location |
| :--- | :--- |
| 0–30 days | Backblaze B2, deduplicated restic repository |
| 30–90 days | S3 Glacier Instant Retrieval if moving saves money; otherwise B2 |
| 90 days until the site's retention limit | S3 Glacier Deep Archive if the migration is cost-effective; otherwise remains in its current location |
| At the site's retention limit | Deleted, subject to the retention exceptions above |

Both S3 tiers are storage classes in the same archive bucket. A site can set `--archive-storage glacier-ir` to keep its S3 archives in Glacier Instant Retrieval for immediate restores, or `--archive-storage none` to keep all its backups in B2. The default is `deep-archive`.

### Deciding whether to move

At 30 days, `awxops` evaluates each site's eligible backups. If a backup's calendar month has not yet ended, evaluation waits until that month ends so `awxops` can determine which backup to retain for that month. Backups that remain in B2 are evaluated again at 90 days and then monthly. Only successful backups selected for continued retention are eligible.

The decision compares the remaining cost until each backup expires:

1. **Cost of staying:** the B2 storage cost of the data that would actually be freed by removing these backups. Data still referenced by any other backup, including another site's backup, remains in B2 and doesn't count as savings.
2. **Cost of moving:** S3 storage for the resulting archives, upload and transition requests, B2 downloads beyond the free allowance, and any server bandwidth charges configured by the administrator.
3. Include minimum billing periods: Glacier Instant Retrieval bills at least 90 days, and Deep Archive bills at least 180 days. Include the 30 days during which hidden B2 versions remain billed, and the effect of B2's free 10 GB allowance.
4. Estimate archive size conservatively before uploading. If the estimated size doesn't save money, leave the backup in B2. If the actual uploaded size makes the move more expensive, keep the B2 copy and remove the new S3 archive; its locked S3 version remains billed until the lock expires, so include this possibility in the estimate.

Evaluate the eligible backups of each site as one group, because removing several backups can free shared data. If the group doesn't save money, leave those backups in B2 until the next weekly evaluation. Move only when the estimated savings are at least `min_migration_savings_percent` (default 10%) of the cost of staying, and greater than zero. If the estimate is unavailable, leave the backups in B2. Record each decision and its estimate for `backup status`.

Deleted sites are evaluated with the same rules; their data is more likely to be freed completely because no newer backups share it.

### Archive format and transfer

Each S3 archive is an independent `tar` archive compressed with `zstd` and encrypted with `age` to the administrator's public recipient. It contains the database dump, saved files and WordPress software inventory from the original run. Its final encrypted entry is an internal manifest containing the site ID, run ID, original backup time, and a list of all included files with their sizes and SHA-256 hashes. The archive contains all site-specific data; restoring it also requires the exact software versions listed in that inventory. Recent backups in B2 can therefore continue to use shared restic data without depending on archived objects. Independent archives also avoid relying on restic's experimental support for Deep Archive.

1. Confirm that the independent copy has a valid receipt for the backup, and record a pending migration in SQLite. If there is no receipt, leave the backup in B2 and retry after the next independent copy.
2. Read the source snapshots and verify them against the backup's completion record. Check that the database dump is complete, the file list is complete, and the WordPress software inventory is present.
3. Stream the selected snapshots into the encrypted archive and upload it to S3 with multipart uploads, using bounded buffers. Calculate hashes while streaming and abort the upload if any source data is missing or differs from the recorded data.
4. Verify the uploaded size and the checksum stored by S3 against the checksum calculated during upload. Record the S3 object version ID and verify its Object Lock period.
5. Upload an encrypted, authenticated listing manifest to `manifests/<site-id>/<run-id>.age`, using `backup-archive-manifest.key`. It records the site, domain, original run ID, original backup time, archive location, S3 object version ID, storage class, size, SHA-256 of the encrypted archive and retention policy. Verify that the manifest exists.
6. Mark the migration complete, then remove the corresponding snapshots from B2 and prune during the next maintenance run.

During restore, verify the encrypted archive against the listing manifest, decrypt it, and compare its internal manifest with the requested site and run and with the extracted contents. Reject mismatched archives or manifests.

If any step fails, keep the B2 copy and retry. After a crash, resume from the recorded state and reconcile with the manifests. A backup present in both locations is listed once. The original backup time remains the basis for all age calculations.

### Moving archives to Deep Archive

S3 lifecycle delays count from the archive's upload time. To transition archives when the original backup is about 90 days old, assign each archive uploaded to Glacier Instant Retrieval to a prefix based on its age at upload:

| Backup age at upload | Prefix | Transition to Deep Archive after upload |
| :--- | :--- | :--- |
| 30–44 days | `archives/gir-to-deep/30/` | 60 days |
| 45–59 days | `archives/gir-to-deep/45/` | 45 days |
| 60–74 days | `archives/gir-to-deep/60/` | 30 days |
| 75–89 days | `archives/gir-to-deep/75/` | 15 days |

- These prefixes contain only archives that will remain after day 90. Weekly archives that expire at day 90 go under `archives/weekly/`, and sites that require immediate restores use `archives/gir/`. Neither prefix transitions to Deep Archive.
- Backups that first move to S3 at or after day 90 are uploaded directly to Deep Archive under `archives/deep/`.
- Glacier Instant Retrieval's 90-day minimum means an early transition to Deep Archive incurs the remaining Glacier Instant Retrieval charge. The initial cost decision includes this charge and compares moving at 30 days, waiting until 90 days, and staying in B2.
- At day 90, `awxops` deletes weekly archives that retention no longer selects. If the site has since enabled `--keep-all`, those archives remain in Glacier Instant Retrieval until their retention limit.
- Changes to a site's archive storage preference apply to future migrations. Existing archives continue through the lifecycle assigned when they were uploaded.
- S3 lifecycle actions are asynchronous. `backup list` reads the actual storage class from S3.

### Locking and retries

Runs share a lock with `awxops update`. Before each run `restic unlock` clears stale locks only. A failed run is retried twice, 30 minutes apart, and then alerts.

## 5. Cost

Prices below are from December 2026, with AWS in `us-east-1`; check them before quoting.

| Storage | Per GB-month | Minimum storage duration |
| :--- | :--- | :--- |
| Backblaze B2 | $0.00695; first 10 GB free per account | None |
| S3 Glacier Instant Retrieval | $0.004 | 90 days |
| S3 Glacier Deep Archive | $0.00099 | 180 days |

B2 downloads are free up to three times the average stored data per month, then $0.01/GB. Most B2 API transactions are free.

**Example: 20 GB repository kept entirely in B2.** Storage is about **$0.07 per month** after the free 10 GB, or $0.14 if the free allowance is already used by other data.

**Example: 100 GB unique to old backups.** The following is the storage cost over the full lifetime, excluding requests and restores:

| Total retention | Keep in B2 | B2 for 30 days, Glacier Instant Retrieval until day 90, then Deep Archive | B2 for 90 days, then Deep Archive |
| :--- | :--- | :--- | :--- |
| 180 days | $4.17 | $2.49 | $2.68 |
| 365 days | $8.46 | $2.80 | $2.99 |

The three-tier calculation includes the remaining 30 days billed for Glacier Instant Retrieval after moving at day 90, and Deep Archive's 180-day minimum. These savings apply only when the archived data can actually be removed from B2. If old backups mostly share data with current backups, keeping them in B2 can be cheaper because each independent S3 archive duplicates that data.

- **Restores:** B2 restores are free within its download allowance. Glacier Instant Retrieval costs $0.03/GB. Deep Archive costs $0.02/GB for standard retrieval or $0.0025/GB for bulk retrieval, plus request charges and temporary storage. Traffic out of AWS is free up to 100 GB a month, then $0.09/GB.
- **Checks are paced by usage.** B2 checks read 1/52 of the data each week. Deep Archive is read only for requested restores and quarterly test restores.
- `awxops backup status` shows size and growth per provider, estimated monthly cost, and the estimated savings of completed and pending migrations.
- Include the independent copy, S3 Object Lock storage and binary logs, when enabled, in the estimated monthly cost. The independent copy adds storage approximately equal to the deduplicated data it retains; its cost is required for protection and isn't removed by migrating a primary backup to S3.

## 6. Setup and Restore

### Setup
```bash
awxops backup b2-template                           # apply with your own Backblaze login
awxops backup init --bucket=<b2-bucket> --kit-out=<path>

# Optional: enable S3 archiving now or later
awxops backup aws-template > awxops-backup.yaml     # deploy with your own AWS login
awxops backup archive enable --bucket=<s3-bucket> --region=<region> --archive-recipient=<public-key> --kit-out=<path>
```
`init` asks for the B2 key (or reads `B2_ACCOUNT_ID` / `B2_ACCOUNT_KEY`). Enabling S3 asks for the AWS key (or reads `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`). Each setup **proves the configuration before trusting it**:
1. The bucket is private, and the required versioning, Object Lock and lifecycle rules are in place.
2. It can write, read and delete a probe object.
3. Permanently deleting that object's old version is **refused**. If it succeeds, the key is too powerful and the command exits `4`.

`init` then creates the repository, runs the first backup and writes the **recovery kit** to a new file with mode `0600`. It never prints secrets to the terminal or logs. The kit contains providers, account identifiers, buckets, regions, repository passwords, key identifiers, restore commands, and instructions for creating new restricted credentials from the administrator's provider accounts. The administrator adds the offline archive private key and independent-copy credentials to the kit on the trusted machine. Provider administrator credentials are never stored on the production server.

**If the server and these keys are both lost, the backups can't be decrypted by anyone.** Setup finishes only once you confirm the kit is stored elsewhere and remove the exported copy from the server. `--kit-out=<path>` is required, including with `--yes`. Enabling S3 or rotating keys produces an updated recovery kit. `backup status` warns until the kit is confirmed.

Configure the independent copy on the trusted machine before putting the server into production.

Per-site policies are stored in SQLite and copied to an encrypted policy catalog in B2 whenever they change. The catalog also retains policies for deleted sites until their backups expire.

### Restore one site
```bash
awxops backup list example.com --dest=b2
awxops backup restore example.com --dest=b2 [--snapshot=<run-id>] [--files | --db] [--target=<dir>] [--retrieval standard|bulk] [--archive-key-file=<path>] [--isolated]
```

The list combines B2 snapshots and S3 manifests and shows each backup's location, storage class and expected restore time.

For Deep Archive, the restore command starts a retrieval and returns a job ID. Standard retrieval usually takes up to 12 hours; bulk retrieval, the default, takes up to 48 hours. The scheduler checks progress and sends a notification when the archive is ready. The user then reruns the same restore command to complete the restore. Temporary retrieved copies are kept for 3 days. An archive being retrieved cannot expire until the restore finishes or is cancelled.

1. Check free disk space, and make a local backup of the current state. If that fails, stop, unless `--force` is given (the site may already be broken).
2. Download and extract files into a private staging directory, and import the dump into a scratch database. Verify archive checksums and decrypt archives before using them. For a minimal WordPress backup, download the exact software versions from the inventory or use a verified fallback copy, verify them against the recorded hashes, apply saved modified and extra files, and remove files recorded as missing. If an exact version is unavailable or fails verification, stop before changing the live site; an administrator can supply the original package.
3. Validate the staged data using the safety rules below. The live site isn't touched yet, so a bad snapshot stops here.
4. Write a persistent restore journal, enable maintenance mode, and stop requests, scheduled jobs and other writes to the site.
5. Preserve the original files and database by renaming them, then switch the staged files and database into place. Restore and validate the site's Nginx configuration. Record each step in the journal before and after performing it.
6. Reset ownership and modes, flush Redis, OPcache and the FastCGI cache, and check that the site answers while it is still unavailable to public traffic.
7. If all checks pass, disable maintenance mode and mark the restore complete. If any check fails, restore both the original files and database, keep the site in maintenance mode if rollback fails, and exit `6`.
8. After a crash or restart, `awxops` reads the journal before starting scheduled backups and rolls back any incomplete restore. Keep the previous files and database for 24 hours after a successful restore, then remove them.

**Restore safety**
- Extract archives as the destination site's user. Reject absolute paths, parent-directory traversal, hard links, device files, and entries that would write through symbolic links. Allow symbolic links only if their resolved targets remain within the restored site.
- Import SQL as a temporary database user restricted to the scratch database. Disable client-side shell commands in the database client. Reject statements that access other databases, create database users, or read or write server files. Review stored triggers, routines and events before enabling them.
- Validate restored Nginx configuration with `nginx -t`, and allow only settings permitted for that site. Restore ownership and permissions according to the destination site's users.
- `--isolated` restores the site on a separate hostname with public access blocked and outbound email and scheduled jobs disabled. Use this mode to inspect backups after a security incident.

`--target` only extracts files and the dump to a directory and changes nothing live. A database restore loses everything written since the snapshot, so it always asks first, or needs `--yes`.

### Rebuild a lost server
On a fresh server, with the recovery kit:
```bash
awxops stack install
awxops backup recover --bucket=<b2-bucket> [--site=<domain>] [--before=<date>] [--rotate-secrets]
```
1. Sign in to the provider accounts as an administrator and create new restricted credentials for the fresh server.
2. Install the same or a compatible version of `awxops` and the pinned restic version recorded in the recovery kit.
3. Select a server configuration backup and show its time alongside the latest successful backup of each site. The administrator confirms the selected recovery points.
4. Restore `/etc/awxops` and `awxops.db`, read the policy catalog and S3 manifests, and run `sync` to recreate users, database grants, scheduled jobs, pools and vhosts. Keep restored sites blocked from public traffic.
5. Restore each site's latest successful backup. If the primary backups are unavailable, use the independent copy: `recover --from-copy --bucket=<copy>`. Reissue certificates if necessary.
6. Check every site, then update DNS to the fresh server and enable public traffic. Reconnect the independent copy and start the backup schedule.

Machine-specific tuning is recomputed, not restored. The old server must be off, or two servers will write to the same repository.

### After a break-in
Don't clean a hacked server: one overlooked file is enough to let the intruder back in. Rebuild it from a backup that is older than the break-in.

1. **Protect the backups.** From a clean machine with admin access, disable the affected B2 keys. Stop the independent copy with `sudo systemctl disable --now awxops-copy.timer` on its machine. Without that timer it neither copies nor deletes anything.
2. **Save the evidence** before you restart, clean or switch off the hacked server: `sudo awxops secure --collect-evidence --output /root/evidence.tar.gz`. It saves processes, connections, changed files and logs, and changes nothing else ([05 §2.6](05-SECURITY-MONITORING.md#26-logs-after-a-break-in)). Copy the archive to another computer and note its SHA-256.
3. **Find the first sign of the break-in**, not the day you noticed it. Look for the oldest unexpected PHP file, unknown administrator, refused `sudo` or blocked injection in the logs. The archive of step 2 has them all; its `changed/` lists show when each file last changed. The provider's audit logs show which backups were changed. If you aren't sure, choose an earlier date: a backup that already holds the back door is worthless. To look into one first, unpack it with `backup restore <domain> --dest=b2 --before=<date> --target=<dir>` and run `sudo awxops secure --scan-folder <dir>`. It finds common webshells, but a clean result proves nothing.
4. In B2, remove the delete or hide markers and any newer object versions that were created during the break-in.
5. **Rebuild on a fresh server**, with new restricted keys and only backups from before that date:
   ```bash
   sudo awxops stack install
   sudo awxops backup recover --bucket=<b2-bucket> --before=2026-12-12 --rotate-secrets
   ```
   If the backups in B2 are gone or can't be trusted, add `--from-copy` and use the independent copy. Sites that were created after that date aren't rebuilt.
6. **Close the hole**: `sudo awxops update --all-sites --core --plugins --themes`, then `sudo awxops secure --vuln-check` and `sudo awxops monitor audit`. The backup still has the old, vulnerable version. Do this before you point DNS at the server.
7. **Replace what awxops can't.** `--rotate-secrets` changes database passwords, salts and administrator passwords, and deletes application passwords. It lists the names of other secrets in `wp-config.php`. API keys of payment, mail and storage plugins are in the database. If the intruder could have been root, also replace SSH keys, DNS and alert keys in `/etc/awxops`, and the TLS certificates.
8. Create a new bucket with a new recovery kit, take fresh backups, and check them with `awxops backup verify`.

Lost with this are the orders, comments and posts since the backup. To copy them by hand, unpack a newer backup with `backup restore <domain> --dest=b2 --target=<dir>` and take only data from it, never PHP files.

**If only one site of a server was hacked**, and it has its own Linux user, `backup restore <domain> --dest=b2 --before=<date>` followed by `secure --rotate-secrets <domain>` is enough, unless there are signs that the intruder became root. When in doubt, rebuild.

## 7. Proof That It Works

| Check | When | Fails if |
| :--- | :--- | :--- |
| `restic check --read-data-subset=<week>/52` | Weekly | The B2 repository structure is damaged, or any of that week's data doesn't match its hash. All B2 data is read once a year. |
| Archive inventory | Weekly | An S3 archive or its manifest is missing, or its version, size or Object Lock period differs from the manifest. This check doesn't retrieve Deep Archive data. |
| Bucket security | Daily | Any bucket becomes public, or versioning, Object Lock, lifecycle rules or access restrictions differ from the required settings. Alert and pause deletion and migration until resolved. |
| Software availability | Monthly, for retained minimal backups | A recorded software version is unavailable. Alert the administrator and save a verified fallback copy in B2 if the same version is still available on the server or in the reference cache. Record fallback copies in an encrypted B2 catalog, retain them while any backup needs them, and use them during restore. |
| Test restore | Monthly, every active site | The newest dump doesn't end in `-- Dump completed`, won't import into a scratch database, or has an empty `wp_options` or `wp_users`; or 20 sampled files don't match their stored hashes |
| Archived test restore | Quarterly, when S3 archives exist | The selected archive fails the same restore checks |
| Independent copy | Daily | The independent machine hasn't verified a copy within 36 hours |
| Full server recovery | Quarterly, on a separate machine | The recovery kit cannot rebuild the server and restore its sites within the recovery objectives |
| Freshness | Every monitor medium loop | A site's last `ok` run is older than its freshness threshold |
| Heartbeat | After each scheduler pass | An outside service stops hearing from the server or from an individual site |

- **A backup only counts after a restore of it was tested.** New sites are tested soon after their first backup. `backup status` and the nightly job name sites without a successful test in the last 45 days.
- **Reminders until everything is done.** `stack install` and, once a week, the nightly job say what is missing: off-site backups, the confirmed recovery kit, the independent copy, or a tested restore. If you back up the server in another way, turn this off with `[backup] remind = false`.
- Freshness threshold: the site's backup interval plus half that interval, with the added grace period limited to between 2 and 12 hours. A daily backup alerts after 36 hours; a 2-hour backup alerts after 4 hours. An explicit `max_age_hours` overrides this calculation for all sites.
- Test restores of minimal WordPress backups also rebuild the omitted software from the inventory and verify that the resulting site is complete.
- The scratch database is owned by a temporary user with rights to nothing else, and is dropped afterwards. The test is skipped, with a warning, if the disk lacks room. Retry skipped tests within 7 days and alert if the site still hasn't been tested.
- Archived test restores run on the trusted machine with the offline archive key. The independent copy is included in the quarterly server recovery test.
- **The heartbeat matters because a dead server can't send an alert.** `heartbeat_url_env` names a variable holding a URL from any dead-man's-switch service. The server heartbeat reports whether the scheduler pass completed successfully or with failures.
- Each site also has a separate external heartbeat. Set its environment variable with `awxops backup policy <domain> --heartbeat-url-env <name>`. Send a success heartbeat only after that site's successful backup. The external service alerts when the site's freshness threshold is exceeded, even if the production server is unavailable.
- Failures use the normal alert channels (05 §2.4) under the category `backup`.

## 8. Acceptance Tests

**What runs today:** `tests/e2e/backups.sh` covers the parts that don't need a real bucket, on a throwaway server and against local folders. It includes the independent copy after an attacker deleted every backup, and a recovery from it. It deletes every site on that server.

**Manual test with a real B2 bucket**, on a throwaway server with two small sites:
1. Run `awxops backup b2-template` and create the bucket and key it describes.
2. Run `awxops backup init --bucket=<bucket> --kit-out=/root/kit.txt`. Then create a second key that also has `deleteFiles`: `init` must refuse it with exit `4`.
3. Run `awxops backup create --dest=b2`, `awxops backup verify` and `awxops backup status`. Each must succeed.
4. Delete a page and an upload, then run `awxops backup restore <domain> --dest=b2`. Both must be back.
5. Copy the kit to another computer, run `awxops backup confirm-kit`, and turn the server off. On a fresh server with a new key, run `awxops stack install` and `awxops backup recover --bucket=<bucket>`. Both sites must be back.
6. On another machine, follow `awxops backup copy b2-template`. `copy init` must refuse the server's own key, because that one can write. Then `awxops backup copy status` must list both sites, and `awxops backup copy restore <domain> --target=/root/look` must unpack one.
7. With your own Backblaze login, check that deleted files are still there as hidden versions, and that the lifecycle rules remove them after 30 days.

**The full list**, including parts that aren't built yet:

Run against real, throwaway B2 and S3 buckets; emulators don't reproduce permissions and versioning faithfully. Use a simulated clock for scheduling and retention tests.
1. A 1 GB server backs up a 5 GB site while serving traffic, with no OOM kill.
2. A second backup with no changes uploads less than 5 MB.
3. Killing `mariadb-dump` mid-dump leaves no database snapshot, and the run is recorded as failed.
4. Killing the backup mid-upload doesn't stop the next run from succeeding.
5. With the server's own key, deleting every object and then removing the delete or hide markers as admin brings back a repository that passes `restic check`, on both providers.
6. `init` and `archive enable` refuse a key that can permanently delete old versions.
7. `backup recover` on an empty server brings back two sites with their policies and the right content, using only the recovery kit and newly created provider credentials.
8. Restoring a corrupted dump or archive leaves the live site unchanged.
9. Two sites with different frequencies each run on their own schedule, including after a restart and missed runs. Unsupported frequencies and retention outside 180–365 days are rejected.
10. A backup remains in B2 when moving it would not save money, including when its data is shared with newer backups.
11. A cost-effective migration uploads a verified archive to Glacier Instant Retrieval at day 30, and the archive transitions to Deep Archive according to §4. A backup first migrated after day 90 goes directly to Deep Archive.
12. Interrupting a migration at any step leaves at least one complete, restorable copy.
13. Archives restore from both S3 storage classes, and a Deep Archive restore leaves the live site unchanged while retrieval is pending.
14. Each site's backups expire according to its own retention, including deleted sites. The latest successful backup of an active site remains in B2.
15. B2-only setup continues to back up and restore when S3 archiving is disabled.
16. A minimal WordPress backup omits verified core, plugin, theme and language files. Restoring it from B2 or S3 reinstalls the exact versions and preserves the database, uploads, configuration, custom software, modified files, extra files and deleted files.
17. If software cannot be verified during backup, that component is backed up completely. If an exact software version is unavailable during restore, the live site remains unchanged.
18. Credentials from the production server cannot read, modify or delete the independent copy, decrypt S3 archives, or bypass S3 Object Lock.
19. After simulating the expiration of the 30-day B2 undo window, the independent copy still restores the site.
20. Deleting or changing a referenced upload during a backup causes a retry or a partial run.
21. Interrupting a restore at every journaled step restores both the original files and database after restart.
22. Restoring an archive containing unsafe paths, symbolic links, SQL statements or Nginx settings is rejected without affecting other sites or the live site.
23. An archive paired with another backup's manifest, or missing the database or files, fails verification.
24. Unusual data loss, a failed integrity check or a clock change pauses destructive maintenance and raises an alert.
25. A pre-update backup is uploaded off-site and remains protected for 30 days. Failure to create it stops the update.
26. An external monitor alerts when one site stops backing up while other sites and the scheduler continue.
27. Changing bucket privacy or lifecycle settings is detected by the daily security check.
28. Setup and recovery commands never print secret keys or write them to logs.
29. A full server recovery on a separate machine, including recovery from the independent copy, meets the recovery objectives in §1.

Run the tests for B2 and the independent copy before enabling the initial implementation. Run the S3-specific tests before enabling S3 migration.
