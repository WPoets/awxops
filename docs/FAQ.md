# Frequently Asked Questions

Questions that came up while setting up and running real servers with `awxops`. Answers are for v0.3.0. Replace `example.com` with your own domain. The full guide is in [USAGE.md](USAGE.md).

- [Installing and updating awxops](#installing-and-updating-awxops)
- [Stack, PHP and MariaDB versions](#stack-php-and-mariadb-versions)
- [Sites](#sites)
- [Plugins, themes and collections](#plugins-themes-and-collections)
- [SSL and Cloudflare](#ssl-and-cloudflare)
- [Databases and Redis](#databases-and-redis)
- [Security and monitoring](#security-and-monitoring)
- [Moving from WordOps](#moving-from-wordops)
- [Install errors fixed in newer versions](#install-errors-fixed-in-newer-versions)

---

## Installing and updating awxops

### What does `bash -s -- --stack` mean in the install command?

It passes an option to a script that is piped into `bash`. `-s` tells bash to read the script from the pipe, `--` ends bash's own options, and `--stack` goes to `install.sh`.

With `--stack`, the installer also runs `awxops stack install --yes`, which sets up Nginx, PHP, MariaDB, Redis and the rest without asking for confirmation. Leave it off to install only the `awxops` command.

### How do I update awxops on a server?

```bash
sudo awxops self-update --check   # is there a newer version?
sudo awxops self-update
```

Then read the [changelog](../CHANGELOG.md): some versions ask you to run `sudo awxops sync` or `sudo awxops secure --fix-perms` once. On v0.1.1 or older, run the install command again instead.

---

## Stack, PHP and MariaDB versions

### Why wasn't Composer installed?

It's optional, like Adminer, phpMyAdmin and phpRedisAdmin. Add it with:

```bash
sudo awxops stack install --composer --yes
```

### Can I install or update a single component?

Yes. Only the components you name are changed:

```bash
sudo awxops stack install --php85 --yes
sudo awxops stack upgrade --nginx --yes
sudo awxops stack upgrade --composer --wpcli --yes
```

### How do I check which PHP versions are installed?

```bash
dpkg -l 'php*-fpm'                # every installed version
awxops site info example.com      # the version one site uses
```

`awxops info --php` and `awxops stack status` show only the default version.

### How do I switch a site to another PHP version?

Install the version first if it's missing, then update the site:

```bash
sudo awxops stack install --php85 --yes
sudo awxops site update example.com --php85
```

### Which PHP versions are supported, and why not 8.6?

8.3, 8.4 and 8.5. A new version is added to `awxops` only once the packages and the extensions WordPress sites rely on, such as Redis and Imagick, are ready for it. PHP 8.2 and older are refused.

### Why MariaDB 12.3 and not 13?

`awxops` installs long-term support (LTS) versions, which get security fixes for years. 12.3 is the default and is supported until June 2029. The 13.x releases so far are short-term ones that need replacing every few months.

The version is set by `version` under `[mariadb]` in `/etc/awxops/config.toml`; 11.8 LTS also works. Back up your databases before moving a server to another major version.

---

## Sites

### What is the WordPress login for a new site?

`site create` prints it as `WordPress Admin: <user> / <pass>`. The password isn't stored anywhere, so save it. If you missed it, [reset it](#how-do-i-reset-a-users-password-and-turn-off-2fa).

You choose the username and email with `--user` and `--email`, or when asked. Usernames that start or end with `admin` are refused.

### How do I reset a user's password and turn off 2FA?

```bash
# Find the username
sudo awxops wp example.com user list --fields=ID,user_login,user_email,roles

# Set a new random password and show it
sudo awxops wp example.com user reset-password USERNAME --skip-email --show-password

# Remove this user's 2FA settings, for example after they lost their phone
sudo awxops secure --reset-2fa example.com --user=USERNAME
```

On sites that require two-factor login, administrators and editors are asked to set it up again at their next login. To stop requiring it, run `sudo awxops site update example.com --require-2fa=off`.

### How do I delete a site?

```bash
sudo awxops site delete example.com
```

It lists what will be deleted and asks first; `--yes` skips the question. This deletes the site's files, its database, and the backups in `/var/www/example.com/backups`, so copy anything you need first. Off-site backups stay until their retention ends. Use `--files` or `--db` to delete only one of the two. Either way, `awxops` stops managing the site.

### How do I add constants to `wp-config.php`?

For one site, set them directly. Use `--raw` for numbers and `true`/`false`:

```bash
sudo awxops wp example.com config set WP_MEMORY_LIMIT 256M --type=constant
sudo awxops wp example.com config set WP_DEBUG false --raw --type=constant
```

For every new site, list them under `[wordpress.wp_config]` in `/etc/awxops/config.toml`. For sites that use a collection, list them under `[wp_config]` in its file. Neither changes constants a site already has.

---

## Plugins, themes and collections

### How do I update plugins, themes and WordPress?

With the commands below. WP Admin can't do it on sites created since v0.2.0, so that a hacked plugin can't change the site's code. To get its buttons back, run `sudo awxops site update example.com --readonly-code=off`. To update every night after a backup, use `--auto-update=all`.

```bash
sudo awxops update example.com --check              # list updates
sudo awxops update example.com                      # back up, then update plugins and themes
sudo awxops update example.com --core               # WordPress itself
sudo awxops wp example.com plugin update woocommerce   # one plugin, no backup
```

See [Installing & updating](USAGE.md#34-installing--updating-plugins-themes-and-core).

### Why do a plugin's CSS or JS files return 403 Forbidden?

Nginx isn't allowed to read them. Before v0.1.18, files added by a plugin or theme update could end up readable by PHP but not by Nginx. Update `awxops`, then repair the site once:

```bash
sudo awxops self-update
sudo awxops secure --fix-perms example.com   # leave out the domain to repair every site
```

Later updates then keep the right permissions.

### How do I install the same plugins and theme on every site?

Use a collection, a file that lists plugins, themes and settings:

```bash
sudo awxops site create example.com --wpfc -le --collection=default    # new site
sudo awxops collection apply default example.com                       # existing site
```

`awxops collection show default` shows what the built-in one contains. To use your own list on several servers, put the file at an HTTPS address and add it on each server with `sudo awxops collection add <name> --from <url>`. See [Collections](USAGE.md#33-standardized-plugin--theme-collections-multi-server).

### Can I use a GitHub release link for a plugin?

In a collection, yes: `https://github.com/<owner>/<repo>/releases/latest` installs the newest release, even if it has no zip attached. With `awxops wp <domain> plugin install`, you need the direct link to a zip file.

### How do I load Awesome XP's starter code, or any other XML content?

The `default` collection imports the starter code from [`aw-setup`](https://github.com/WPoets/aw-setup) when it creates a site. For your own content, list WordPress export files under `imports` in your collection.

Existing sites skip imports unless you ask for them:

```bash
sudo awxops collection apply default example.com --with-imports
```

Don't run the old `aw-setup` shell scripts on an `awxops` server. They conflict with its Redis, PHP and permission setup.

### A plugin failed to install with "Resolving timed out". What now?

The server couldn't look up WordPress.org in time. `awxops` retries this automatically, so if it still fails, check the server's DNS with `resolvectl status`. Then apply the collection again: `sudo awxops collection apply default example.com`.

---

## SSL and Cloudflare

### Why does my site redirect in a loop behind Cloudflare?

Cloudflare's SSL mode is probably **Flexible**. It then connects to your server over plain HTTP, the server redirects to HTTPS, and the loop begins.

In Cloudflare, set the SSL/TLS mode to **Full (strict)**. The certificate from `-le` works with it.

### Can I turn SSL off again, or keep using Flexible?

Yes, but Full (strict) is better: with Flexible, traffic between Cloudflare and your server isn't encrypted.

```bash
sudo awxops site update example.com --le=purge    # remove SSL from the server
sudo awxops clean --all example.com
sudo awxops site update example.com -le --hsts    # turn it back on later
```

With Flexible, WordPress also needs a [short snippet in `wp-config.php`](USAGE.md#cloudflare-load-balancers-and-other-proxies), or `/wp-admin/` redirects in a loop.

### What do I need to change if the server is behind a load balancer or another proxy?

For Cloudflare alone, nothing. For anything else, tell Nginx and Fail2Ban about the proxy **before** you send traffic through it. Otherwise Fail2Ban can ban the proxy and take every site offline. Follow [these steps](USAGE.md#cloudflare-load-balancers-and-other-proxies).

---

## Databases and Redis

### Where is the MariaDB root password?

There isn't one. The server's root user logs in without a password:

```bash
sudo mariadb
```

Each site's own database login is in `/etc/awxops/secrets/<site>.toml` and in its `wp-config.php`.

### Is there a web interface for Redis or the database?

Yes. Install the ones you want and set a login:

```bash
sudo awxops stack install --adminer --phpredisadmin --yes
sudo awxops secure --auth USERNAME 'StrongPass!'
```

These tools use plain HTTP on port 22222, so open them through an SSH tunnel instead of over the internet. On your own computer, run:

```bash
ssh -N -L 22222:127.0.0.1:22222 root@SERVER_IP
```

Then open `http://localhost:22222/db/adminer/` or `http://localhost:22222/cache/redis/phpRedisAdmin/`. In Adminer, log in with the site's own database login.

### Which values do Awesome XP's Redis settings take?

| Constant | Value |
| :--- | :--- |
| `REDIS_HOST` | `/run/redis/redis-server.sock`, or `/run/awxops-redis/<site user>/redis.sock` on sites with `--redis-isolation=on` |
| `REDIS_PORT` | `0` |
| `REDIS_DATABASE_GLOBAL_CACHE`, `REDIS_DATABASE_SESSION_CACHE` | The site's own Redis database number |

The `default` collection sets these for you, along with `SITE_URL` and `HOME_URL`. To see a site's number, run `sudo awxops wp example.com config get WP_REDIS_DATABASE`, and for its socket, `… config get WP_REDIS_PATH`.

---

## Security and monitoring

### A site was hacked. What now?

Don't clean it by hand: one overlooked file lets the intruder back in. Rebuild from a backup that is older than the first sign of the break-in, update what let them in, and change all passwords and keys. [After a break-in](08-BACKUPS.md#after-a-break-in) has the steps.

### How is the server secured, and what should I turn on myself?

**On from the start:** a firewall that opens only SSH, HTTP and HTTPS, bans for repeated failed logins, limits on login attempts, blocked `xmlrpc.php`, and a separate Linux user for each site. Sites created since v0.2.0 also get a request filter, required two-factor login, read-only code, and no access to private networks. For older sites, see [USAGE §3.7](USAGE.md#37-security-hardening--monitoring).

**You turn on:**

```bash
sudo awxops secure --ssh                      # SSH login with a key only
sudo awxops secure --wp-admin example.com --user=USERNAME --pass='StrongPass!'   # extra password on WP Admin
sudo awxops secure --wp-audit example.com     # look for changed or suspicious files
```

`secure --ssh` refuses to run if no SSH key is set up. Check that you can log in with your key in a second window before you close the first.

### I changed the SSH port and now the connection is refused. Why?

Before v0.1.14, `awxops` didn't move the port properly on newer Ubuntu versions. Log in through your provider's web console, then run:

```bash
sudo awxops self-update
sudo awxops secure --ssh --sshport=2222
```

Since v0.1.24, `secure --ssh` without `--sshport` keeps the port you chose. With an older version, include `--sshport` every time, or SSH goes back to port 22, which the firewall has closed.

### Does awxops monitor the server and send alerts?

Yes. A small background service watches memory, swap, load, disk, services and certificates. A nightly job audits every WordPress site and looks for vulnerable plugins and missing updates. `awxops monitor status` and `awxops monitor top` show the current state.

To get alerts by Telegram, Slack, Microsoft Teams, email or webhook, [turn on a channel](USAGE.md#37-security-hardening--monitoring) and test it with `sudo awxops monitor test-alert`.

### Why does a plugin or form get 403 Forbidden or 429 Too Many Requests?

- **403:** the request filter may have taken it for an attack. Look for it in `/var/log/awxops/waf/waf.log`, then [make an exception](USAGE.md#37-security-hardening--monitoring).
- **429:** one address sent too many requests, for example a whole office behind one connection. Run `sudo awxops site update example.com --rate-limits=off`.

### Why can't my site reach a server on our private network?

New sites can't connect to private addresses, so that a hacked site can't attack your other servers. Add the address to `egress_allow` under `[security]` in `/etc/awxops/config.toml`, for example `egress_allow = ["10.0.0.5:3306"]`, then run `sudo awxops sync`.

### Can I back up to S3?

Not to Amazon S3, and `--dest=s3` refuses to run. Since v0.2.0, encrypted off-site backups go to Backblaze B2: see [Off-site backups](USAGE.md#off-site-backups-backblaze-b2). They are new and haven't been tested against a real bucket yet, so also keep the backups you have.

`sudo awxops backup create example.com` saves an archive on the server itself, in `/var/www/example.com/backups`. `backup restore` puts back both files and database from it. It asks first; `--yes` skips the question.

---

## Moving from WordOps

### Can I install awxops on my existing WordOps server?

No. Both manage the same Nginx, PHP, MariaDB and Redis setup, so installing one over the other could take your sites down. Set up a new server and copy the sites to it. The WordOps server is only read, so its sites stay live until you switch DNS.

To keep the same machine or IP address, see [Migrating from WordOps](USAGE.md#39-migrating-from-wordops).

### Does the import need an SSH key?

It needs a key or a password. If root can log in to the WordOps server with a password, the import asks for it. If you see `Permission denied`, [set up a key](USAGE.md#step-1-let-the-new-server-log-in-to-the-wordops-server) and add `--ssh-key <path>`.

### Why were my sites skipped with "it uses PHP 8.1, which awxops does not support"?

Nothing is broken, and nothing was copied. Choose a newer version for those sites by adding `--php=8.4`:

```bash
sudo awxops import --from-wordops --ssh root@WORDOPS_IP --php=8.4 --dry-run
```

The import doesn't check that a site works on PHP 8.4, so test each copy before you switch DNS.

### What happens to `REDIS_HOST` and `REDIS_PORT` in `wp-config.php`?

Since v0.1.23 the import changes them to the new server's values. To fix a site copied with an older version, see [Redis settings](USAGE.md#redis-settings-in-wp-configphp).

### Why aren't scheduled tasks running on a copied site?

They are paused so emails and renewals don't go out from both servers. After you switch DNS, run:

```bash
sudo awxops cron resume example.com
```

---

## Install errors fixed in newer versions

If you see one of these, run the [install command](USAGE.md#one-command-install-ubuntu--debian-amd64--arm64) again to get the latest version, then repeat the step that failed.

| Error | Cause | Fixed in |
| :--- | :--- | :--- |
| `sslv3 alert handshake failure` from `raw.githubusercontent.com` | Some networks block that address. Use the `github.com/…/releases/latest/download/install.sh` link. | v0.1.1 |
| `Failed to download GPG key` from `packages.redis.io` | Redis moved its key | v0.1.1 |
| `Unable to locate package php8.5-opcache` | PHP 8.5 includes OPcache, so the package doesn't exist | v0.1.15 |
| `Unable to locate package php8.4-fpm` on Ubuntu 26.04 | The PHP repository had no packages for 26.04 | v0.1.22 |
| `Undefined constant "SITE_URL"` when activating Awesome XP | Its settings were missing from `wp-config.php` | v0.1.7 |
| `WARNING 'allowipv6' not defined` from Fail2Ban | Harmless notice | v0.1.12 |
| `a duplicate default server for 0.0.0.0:80` during `import --from-wordops` | The import was run on the WordOps server. [Use a new server](#can-i-install-awxops-on-my-existing-wordops-server). | v0.1.21 stops with a clear message |
