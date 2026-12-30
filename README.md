<p align="center"><img src="assets/brand/banner-1544x500.jpg" alt="Threatfeed" width="772"></p>

# Threatfeed WP

A WordPress firewall that enforces a shared Threatfeed blocklist and acts as a
fail2ban-style sensor for the site it runs on. Attacks detected here are reported
back, and once two sites agree about an address it reaches the shared feed, so a
detection on one site protects the rest.

Two halves, which are useful independently:

- **Enforcement.** A synced blocklist of high-confidence addresses is checked
  with one indexed range query per request, plus a cached live lookup for the
  handful of requests where a round trip is worth it (logins, XML-RPC, REST
  writes).
- **Detection.** Five jails watch for failed logins, XML-RPC amplification, probe
  scanning, username enumeration and REST authentication abuse. A jail that
  passes its threshold bans the address locally and reports it upstream. A
  sixth, the request rate limit, is off by default and bans locally only.

Around those two:

- **Counting.** Every request the firewall turns away is counted. The Overview
  screen and a dashboard widget show the totals, a weekly email can summarise
  them, and the Threatfeed server is told which listed addresses came back.
  See [What was blocked](docs/firewall.md#what-was-blocked).
- **Login hardening.** Two-factor codes for any account, an optional Turnstile
  challenge, and login messages that do not confirm which usernames exist. See
  [Login hardening](docs/login-security.md).
- **Known vulnerabilities.** A daily check of the installed WordPress, plugin
  and theme versions against published advisories. See
  [Known vulnerabilities](docs/vulnerabilities.md).
- **Country rule.** Optional: turn chosen countries away, or let only chosen
  countries in. For the login paths only or the whole site, with
  the country taken from Cloudflare, your web server or the Threatfeed server.
  See [Country rule](docs/country-rule.md).

## Screenshots

| | |
|---|---|
| ![Overview tab](docs/images/overview.png) **Overview.** What was blocked, a 30-day chart and anything that needs attention. | ![Activity tab](docs/images/activity.png) **Activity.** Every decision, with the address, the reason and the path. |
| ![Banned addresses](docs/images/firewall-bans.png) **Firewall.** Test or block an address, and see the addresses this site has banned. | ![Country rule settings](docs/images/country-rule.png) **Country rule.** A block list and an allow list, with a picker that finds countries as you type. |

Every setting has an "i" that says what it does, what is recommended and the default:

![Help panel beside a setting](docs/images/help-panel.png)

The addresses in these pictures are sample data from ranges reserved for documentation.

## What this is not

It is worth being clear about the gaps, because the name "firewall" invites
assumptions:

- **Not a malware scanner.** Nothing here reads your files or looks for
  injected code. If the site is already compromised this plugin will not find it.
- **Not a signature WAF.** There is no request-body inspection, no SQL injection
  or XSS rule set, no virtual patching of vulnerable plugins. Decisions are made
  about *addresses*, never about the contents of a request.
- **Not a password policy or a login page renamer.** It offers two-factor codes
  and a challenge on the login form; it does not judge passwords or hide
  `wp-login.php`.
- **Not a file integrity monitor, not a backup tool, and not a substitute for
  keeping WordPress, plugins and themes updated.** It tells you when an installed
  version has a published vulnerability. It does not patch it, and it knows
  nothing about a vulnerability nobody has published.

## Requirements

- WordPress 5.8 or later
- PHP 7.4 or later
- MySQL or MariaDB at whatever version your WordPress supports; the blocklist
  uses a `VARBINARY(16)` composite index, which needs nothing unusual
- A Threatfeed instance and a client API key
- WP-CLI, and a real cron entry. See [Cron](docs/operations.md#cron-wp-cron-is-not-enough) — this
  is not optional on a low-traffic site.

## Install

1. Download `threatfeed-wp.zip` from the
   [latest release](https://github.com/Marzlio/threatfeed-for-wp/releases/latest).
   In wp-admin go to **Plugins → Add New → Upload Plugin** and choose that zip.
   Do not use GitHub's **Code → Download ZIP**: that unpacks with the wrong
   folder name, and WordPress will not apply later updates to it.
2. Connect it to your Threatfeed server, in one of two ways.

   **In the settings screen.** After activating (step 3), go to **Threatfeed →
   Settings**, enter the server address and the key for this site under
   *Connection* and press *Save and test*. The key is stored encrypted with the
   secret keys in `wp-config.php` and is not shown again.

   **In `wp-config.php`** (the stronger choice where you can edit the file, and
   it overrides the screen). Copy the defines you need from
   [`wp-config.sample.php`](wp-config.sample.php), above the
   `/* That's all, stop editing! */` line. At minimum:

   ```php
   define( 'TFWP_API_URL', 'https://threatfeed.example.com' );
   define( 'TFWP_API_KEY', 'your-client-api-key' );
   ```

   See [Configuration](docs/configuration.md#connection-on-the-settings-screen).

3. Activate the plugin. Activation creates the tables, schedules the cron events
   and puts **your current address on the allowlist**, so that the person doing
   the installing cannot be the first person locked out.
4. Go to **Threatfeed → Settings** and confirm the mode is `monitor`. It is the
   default, and it should stay that way until you have done the
   [rollout](docs/getting-started.md).
5. If the site is behind a CDN, a load balancer or any reverse proxy, configure
   [trusted proxies](docs/proxies.md#trusted-proxies-read-this-one) now. Nothing else in this
   plugin works correctly until that is right.
6. Populate the blocklist:

   ```sh
   wp tfwp sync --force
   wp tfwp status
   ```

Later versions appear on the Plugins screen the same way wordpress.org plugins
do. Turn on **Enable auto-updates** there if you want them applied without a
click. Updates come from GitHub Releases, not from wordpress.org. The optional
must-use loader is a separate file and is not updated with the plugin.

## Documentation

Once the plugin is active, the same guides are in wp-admin under
**Threatfeed → Documentation**.

The guides are in [`docs/`](docs/README.md).

| Guide | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Rolling out in monitor mode, then enforcing, and what to switch on next |
| [Configuration reference](docs/configuration.md) | Every `wp-config.php` constant and every field on the Settings screen, with its default and recommended value |
| [Visitor addresses and trusted proxies](docs/proxies.md) | Cloudflare, nginx and other proxies; getting the real visitor address; IPv6 |
| [The firewall](docs/firewall.md) | How a request is judged, block counts, the kill switch, the must-use loader |
| [Jails](docs/jails.md) | The six detectors, their thresholds, bans, and the rate limit |
| [Country rule](docs/country-rule.md) | Blocking by country with Cloudflare, your web server or the Threatfeed server |
| [Country codes](docs/country-codes.md) | All 250 two-letter codes the country rule accepts, by name and by code |
| [Login security](docs/login-security.md) | Two-factor codes, the login challenge, login messages |
| [Known vulnerabilities](docs/vulnerabilities.md) | The daily check of installed versions |
| [Admin screens](docs/admin-screens.md) | What each tab shows and does |
| [Running it](docs/operations.md) | Heartbeat, cron, multisite, updates and WP-CLI |
| [Edge export](docs/edge-export.md) | Pushing the blocklist to nginx or Cloudflare |
| [What it stores and what it sends](docs/data-and-privacy.md) | Tables, options, and everything that leaves the site |
| [Troubleshooting](docs/troubleshooting.md) | Symptoms and what to check |

Changes in each version are in [CHANGELOG.md](CHANGELOG.md).

The guides are kept in step with the code by the tests. Every setting's help
text, default and recommended value lives in `includes/class-tfwp-help.php`, and
the country list in `includes/class-tfwp-countries.php`. `tests/test-help.php`
fails when `docs/configuration.md` or `docs/country-codes.md` says something
different, or when a field is added to the Settings screen without help.

## Development

The code follows the [WordPress coding standards](https://developer.wordpress.org/coding-standards/wordpress-coding-standards/php/)
(the `WordPress-Extra` ruleset) and is checked for PHP 7.4+ compatibility. The
ruleset is `phpcs.xml.dist`, and CI runs it with the unit tests on every push.

```sh
composer global require wp-coding-standards/wpcs:^3 phpcompatibility/phpcompatibility-wp:^2
phpcs          # report
phpcbf         # fix what can be fixed automatically
for t in tests/test-*.php; do php "$t"; done
```

Two WordPress.org directory rules are not met on purpose, because the plugin is
distributed from GitHub Releases rather than the directory: it carries its own
updater, and its name contains "WP". Admin screen text is English. Menus, headings
and buttons can be translated; the longer explanations cannot yet.
