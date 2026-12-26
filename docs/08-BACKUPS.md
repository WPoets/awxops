# S3 Backups: Low Cost, Provably Restorable

This document owns the design of `awxops backup --dest=s3`: what is copied, how it is stored, what it costs, and how it is restored. Commands are in [04 §2.5](04-CLI-SPEC.md), config keys in [02 §4.5](02-ARCHITECTURE.md).

> **Status: specified, not implemented.** Today only local archives work, and `--dest=s3` writes a local archive that is merely labelled `s3`. Until this spec is built, `--dest=s3` must exit `2` with "S3 backups are not implemented", so nobody believes they have an off-site copy.

**Scope:** Amazon S3 only. Other S3-compatible providers are out of scope for now, because their versioning, lifecycle and pricing rules differ.

---

## 1. Principles

A backup is worth having only if it survives what killed the original, and is known to restore.

| Threat | Answer |
| :--- | :--- |
| Disk or VPS lost | Off-site copy in S3, plus a recovery kit kept off the server (§6) |
| Bad update or deleted content | Point-in-time snapshots (§4) |
| Server hacked, attacker deletes backups | Bucket versioning, and a server key that can't delete old versions (§3) |
| Backups silently stop | Freshness alert and an external heartbeat (§7) |
| Backup runs but can't be restored | Weekly integrity check and monthly test restore (§7) |

Cost follows from four rules: store each unique block once, don't store what can be rebuilt, move old data to a cheaper class, and don't read cold data back without a reason.

## 2. Engine: restic

`restic` does the chunking, deduplication, compression (`zstd`) and client-side encryption. Writing that ourselves would put untested code in the one place it hurts most.

- **Installed on `backup init` only**, as `acme.sh` is (02 §4.7): a pinned release, checked against the SHA-256 built into the `awxops` binary, at `/usr/local/lib/awxops/restic`. A mismatch exits `6`.
- **One repository and one bucket per server.** All sites share a repository, so WordPress core and common plugins are stored once. A separate bucket keeps each server's key, lifecycle rules and damage separate.
- **Streamed, never staged.** Data goes straight to S3, so a backup needs no free disk space beyond restic's metadata cache (`/var/lib/awxops/restic-cache`).
- **Kept small for 1 GB servers:** `awxops-backup.service` runs with `Nice=19`, `IOSchedulingClass=idle`, `GOMAXPROCS=1`, `GOGC=20`, `MemoryHigh=200M` and `OOMScoreAdjust=800`. Under memory pressure the backup slows down, and it dies before MariaDB or PHP; the next run then picks up what is missing.

### What is backed up

| Data | How |
| :--- | :--- |
| Database, per site | `mariadb-dump`, streamed into restic |
| `/var/www/<domain>/htdocs` and `conf/nginx` | Files, minus the exclusions below |
| `/etc/awxops` | Config, secrets, certificates and keys |
| `awxops.db` | A consistent copy made with SQLite `VACUUM INTO` |

**Not backed up**, because it can be rebuilt or is already a backup: `wp-content/cache`, `wp-content/upgrade`, `wp-content/debug.log`, known backup-plugin folders (`updraft`, `ai1wm-backups`, `backwpup-*`), `node_modules`, `.git`, and the site's `tmp/`, `logs/` and `backups/`. `[backup] exclude` adds more. Packages and rendered Nginx/PHP configs are recreated by `stack install` and `sync`.

### Order and consistency

For each site, one at a time:
1. **Database first:**
   ```bash
   restic backup --stdin-from-command --stdin-filename db/<slug>.sql --tag site:<slug>,run:<id> -- \
     mariadb-dump --single-transaction --quick --routines --triggers --events --hex-blob --skip-dump-date <db_name>
   ```
   `--stdin-from-command` makes restic drop the snapshot if the dump fails; a plain pipe would save a truncated dump as a success. The dump isn't compressed first, because that would defeat deduplication.
2. **Files second.** An upload that arrives in between is then an extra file, not a database row pointing at nothing.

- `--single-transaction` is only consistent for InnoDB. If a site has MyISAM tables, the run warns and points to `awxops db optimize --convert-innodb`.
- A run is `ok` only if both snapshots succeed. If restic exits `3` (some files unreadable), the snapshot is kept, but the run is `partial`, raises an alert, and doesn't reset the freshness clock.
- One failing site doesn't stop the others. The command exits `6` if any site failed.

## 3. Bucket and Access

`awxops backup aws-template` prints a CloudFormation template that creates everything below. You run it with your own AWS login, so **awxops never sees admin credentials**.

**Bucket**
- Public access blocked, TLS-only bucket policy, default SSE-S3 encryption (no KMS charges; restic already encrypts).
- **Versioning on.** Deleting or overwriting an object keeps the old version.
- **Lifecycle rules:**

| Rule | Applies to | Why |
| :--- | :--- | :--- |
| Move to Glacier Instant Retrieval after 30 days | `awxops/data/` | Long-lived blocks at about 1/6 of the Standard price, still readable at once |
| Delete noncurrent versions after 30 days | whole bucket | The undo window, and a limit on what versioning costs |
| Remove expired delete markers | whole bucket | Housekeeping |
| Abort incomplete multipart uploads after 7 days | whole bucket | Otherwise they are billed forever, invisibly |

New data starts in Standard on purpose. Glacier Instant Retrieval bills at least 90 days and 128 KB per object, so short-lived blocks would cost more there. S3 lifecycle rules skip objects under 128 KB by default. Glacier Flexible Retrieval and Deep Archive are not used: restores would wait hours, and restic's support for them is experimental.

**IAM user for the server**, limited to this bucket:
- **Allowed:** `ListBucket`, `GetBucketLocation`, `GetObject`, `PutObject`, `DeleteObject`, and reading the versioning, lifecycle and public-access settings.
- **Not granted:** `s3:DeleteObjectVersion`, or any permission that changes bucket settings.

This split is the ransomware protection. A hacked server can hide backups behind delete markers but can't destroy them; for 30 days, someone with admin access can remove the markers and get everything back (§6). It also lets the server run `forget` and `prune` itself, with no second machine.

- **Object Lock isn't used.** Its retention runs from each object's upload date, while restic keeps reusing old blocks, so locks would expire on exactly the blocks every snapshot depends on unless something kept extending them.
- **EC2 instance roles aren't supported in v1.** Any PHP process can ask the metadata service for the role's credentials. Static keys sit in a root-only file instead.

**Secrets on the server** (both `0600 root:root`, passed to restic through its environment or a file, never as arguments):
- `/etc/awxops/secrets/backup-s3.env`: the access key
- `/etc/awxops/secrets/backup-repo.key`: the generated repository password

## 4. Schedule and Retention

`awxops-backup.timer` fires every 6 hours (`Persistent=true`, `RandomizedDelaySec=30m`) and runs `awxops backup run`, which does whatever is due:

| Job | When |
| :--- | :--- |
| Files and database, every site | Daily |
| Database only, WooCommerce sites (`--woo`) | Every 6 hours |
| `forget` + `prune`, then `check` | Weekly |
| Test restore | Monthly |

At worst you lose about 24 hours of changes, or about 6 hours of orders on WooCommerce sites. `db_interval_hours` changes this for every site.

**Retention:** everything for 2 days, then daily for 14 days, weekly for 2 months, monthly for 6 months:
```bash
restic forget --group-by host,paths \
  --keep-within 2d --keep-within-daily 14d --keep-within-weekly 2m --keep-within-monthly 6m
restic prune --max-unused 20% --max-repack-size 500M
```
- **`--keep-within*`, not `--keep-daily N`.** With counts, an attacker could push out good snapshots by adding junk ones.
- **`--max-unused 20%`** tolerates some dead space, because rewriting packs means paid reads of cold data and new uploads.
- **Deleted sites:** `--keep-within` counts back from a group's newest snapshot, so a deleted site's snapshots would never expire. `awxops` removes them itself 30 days after `site delete`.

**Locking and retries:** runs share a lock with `awxops update`. Before each run `restic unlock` clears stale locks only. A failed run is retried twice, 30 minutes apart, and then alerts.

## 5. Cost

Example: one server, 15 GB of sites, a 20 GB repository, `us-east-1`. Prices are from December 2026; check them before quoting.

| Item | Monthly |
| :--- | :--- |
| 19 GB in Glacier Instant Retrieval at $0.004/GB | $0.08 |
| 4 GB in Standard at $0.023/GB (new blocks and the 30-day undo window) | $0.09 |
| Requests and lifecycle transitions | ~$0.02 |
| Weekly checks and test restore (~1.7 GB of cold reads at $0.03/GB) | $0.05 |
| **Total** | **~$0.25** |

The same retention as full nightly archives is about 28 copies of 15 GB: 420 GB, or **~$9.70 a month** in Standard. Nearly all of the saving comes from deduplication; the storage class is a smaller second step.

- **A full restore** of 20 GB costs about $0.60 in retrieval. Traffic out of AWS is free up to 100 GB a month, then $0.09/GB.
- **Checks are paced by price.** Reading 1 GB of cold data costs as much as storing it for 7.5 months, so checks read 1/52 of the data each week, not everything each month.
- `awxops backup status` shows repository size, growth and an estimated monthly cost.

## 6. Setup and Restore

### Setup
```bash
awxops backup aws-template > awxops-backup.yaml     # deploy this with your own AWS login
awxops backup init --bucket=<name> --region=<region>
```
`init` asks for the access key (or reads `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`), then **proves the setup before trusting it**:
1. Versioning, lifecycle rules and the public-access block are in place.
2. It can write, read and delete a probe object.
3. Permanently deleting that object's old version is **refused**. If it succeeds, the key is too powerful and `init` exits `4`.

It then creates the repository, runs the first backup and prints the **recovery kit**: bucket, region, repository password and restore commands. **If the server and this password are both lost, the backups can't be decrypted by anyone.** `init` finishes only once you confirm the kit is stored elsewhere; with `--yes`, `--kit-out=<path>` is required. `backup status` warns until the kit is confirmed.

### Restore one site
```bash
awxops backup list example.com --dest=s3
awxops backup restore example.com --dest=s3 [--snapshot=<run-id>] [--files | --db] [--target=<dir>]
```
1. Check free disk space, and make a local backup of the current state. If that fails, stop, unless `--force` is given (the site may already be broken).
2. Download files next to the live site and import the dump into a scratch database. The live site isn't touched yet, so a bad snapshot stops here.
3. Turn on WordPress maintenance mode, swap `htdocs` by rename, import the dump into the live database, and reset ownership and modes.
4. Flush Redis, OPcache and the FastCGI cache, then check that the site answers. If it doesn't, put the local backup back and exit `6`.

`--target` only extracts files and the dump to a directory and changes nothing live. A database restore loses everything written since the snapshot, so it always asks first, or needs `--yes`.

### Rebuild a lost server
On a fresh server, with the recovery kit:
```bash
awxops stack install
awxops backup recover --bucket=<name> --region=<region> [--site=<domain>]
```
This restores `/etc/awxops` and `awxops.db`, runs `sync` to recreate users, pools and vhosts, restores each site, and then takes over the backup schedule. Machine-specific tuning is recomputed, not restored. The old server must be off, or two servers will write to the same repository.

### After a break-in
Don't restore with the hacked server's key. From a clean machine with admin access: disable that key, remove the delete markers and any newer object versions, create a new key, then run `backup recover` on a fresh server with `--before=<date>` set earlier than the break-in.

## 7. Proof That It Works

| Check | When | Fails if |
| :--- | :--- | :--- |
| `restic check --read-data-subset=<week>/52` | Weekly | The repository structure is damaged, or any of that week's data doesn't match its hash. All data is read once a year. |
| Test restore | Monthly, one site in turn | The newest dump doesn't end in `-- Dump completed`, won't import into a scratch database, or has an empty `wp_options` or `wp_users`; or 20 sampled files don't match their stored hashes |
| Freshness | Every monitor slow loop | A site's last `ok` run is older than `max_age_hours` |
| Heartbeat | After each `ok` run | An outside service stops hearing from the server |

- The scratch database is owned by a temporary user with rights to nothing else, and is dropped afterwards. The test is skipped, with a warning, if the disk lacks room.
- **The heartbeat matters because a dead server can't send an alert.** `heartbeat_url_env` names a variable holding a URL from any dead-man's-switch service.
- Failures use the normal alert channels (05 §2.4) under the category `backup`.

## 8. Acceptance Tests

Run against a real, throwaway S3 bucket; emulators don't reproduce IAM and versioning faithfully.
1. A 1 GB server backs up a 5 GB site while serving traffic, with no OOM kill.
2. A second backup with no changes uploads less than 5 MB.
3. Killing `mariadb-dump` mid-dump leaves no database snapshot, and the run is recorded as failed.
4. Killing the backup mid-upload doesn't stop the next run from succeeding.
5. With the server's own key, deleting every object and then removing the delete markers as admin brings back a repository that passes `restic check`.
6. `init` refuses a key that has `s3:DeleteObjectVersion`.
7. `backup recover` on an empty server brings back two sites that serve the right content, using only the recovery kit.
8. Restoring a corrupted dump leaves the live site unchanged.
9. After lifecycle transition to Glacier Instant Retrieval, `restore`, `check` and `prune` all still work.
