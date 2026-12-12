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

- **Counting.** Every request the firewall turns away is counted. The status
  screen and a dashboard widget show the totals, a weekly email can summarise
  them, and the Threatfeed server is told which listed addresses came back.
  See [What was blocked](#what-was-blocked).
- **Login hardening.** Two-factor codes for any account, an optional Turnstile
  challenge, and login messages that do not confirm which usernames exist. See
  [Login hardening](#login-hardening).
- **Known vulnerabilities.** A daily check of the installed WordPress, plugin
  and theme versions against published advisories. See
  [Known vulnerabilities](#known-vulnerabilities).
- **Country rule.** Optional, for the login paths only or the whole site. See
  [Country rule and rate limit](#country-rule-and-rate-limit).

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
- WP-CLI, and a real cron entry. See [Cron](#cron-wp-cron-is-not-enough) — this
  is not optional on a low-traffic site.

## Install

1. Download `threatfeed-wp.zip` from the
   [latest release](https://github.com/Marzlio/threatfeed-for-wp/releases/latest).
   In wp-admin go to **Plugins → Add New → Upload Plugin** and choose that zip.
   Do not use GitHub's **Code → Download ZIP**: that unpacks with the wrong
   folder name, and WordPress will not apply later updates to it.
2. Copy the defines you need from [`wp-config.sample.php`](wp-config.sample.php)
   into `wp-config.php`, above the `/* That's all, stop editing! */` line.
   At minimum set the two required credentials:

   ```php
   define( 'TFWP_API_URL', 'https://threatfeed.example.com' );
   define( 'TFWP_API_KEY', 'your-client-api-key' );
   ```

3. Activate the plugin. Activation creates the tables, schedules the cron events
   and puts **your current address on the allowlist**, so that the person doing
   the installing cannot be the first person locked out.
4. Go to **Threatfeed → Settings** and confirm the mode is `monitor`. It is the
   default, and it should stay that way until you have done the
   [rollout](#rollout-monitor-then-enforce).
5. If the site is behind a CDN, a load balancer or any reverse proxy, configure
   [trusted proxies](#trusted-proxies-read-this-one) now. Nothing else in this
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

## wp-config.php constants

Configuration that decides *where the plugin talks* or *whether it enforces*
lives in `wp-config.php` rather than in the options table. A database compromise
is the common WordPress outcome, and if the API URL and key were options an
attacker could repoint the plugin at their own server and have it block whoever
they liked.

| Constant | Required | Value | What it does |
| --- | --- | --- | --- |
| `TFWP_API_URL` | yes | string | Base URL of the Threatfeed API, no trailing slash. Must start with `https://`. Nothing works without it. |
| `TFWP_ALLOW_HTTP_API` | no | truthy | Allows a plain `http://` API URL. Only for a private link, such as a Threatfeed container on the same Docker network: over http the API key and the blocklist travel unencrypted. |
| `TFWP_API_KEY` | yes | string | Client API key. Never stored in the database. |
| `TFWP_MODE` | no | `'monitor'` or `'enforce'` | Pins the mode and overrides the admin setting. Anything else is read as `monitor`. Lets you drop a site back to monitoring by editing one file, with no database access. |
| `TFWP_DISABLE` | no | truthy | Kill switch. Halts enforcement, jail recording, reporting and syncing. |
| `TFWP_DISABLE_UPDATES` | no | truthy | Stops the plugin checking GitHub Releases for updates. |
| `TFWP_TRUSTED_PROXIES` | no | comma-separated string or array of addresses/CIDRs | Peers permitted to declare the client address. Empty means the socket peer *is* the client. |
| `TFWP_CLIENT_IP_HEADER` | no | header name | The forwarded header to read, consulted only when the peer is a trusted proxy. `-` and case are normalised, so `CF-Connecting-IP` and `HTTP_CF_CONNECTING_IP` both work. |
| `TFWP_ALLOWLIST` | no | comma-separated string or array of addresses/CIDRs | Addresses that are never blocked, merged with the list in the admin screen and not editable from it. |
| `TFWP_REPORT_ALERT_TO` | no | email, or comma-separated list | After a report flush, mail a digest of accepted / rejected / failed IPs. Off unless set. Uses `wp_mail()`; a jail trip alone does not send mail. |
| `TFWP_EXPORT_NGINX_PATH` | no | absolute path | Where the nginx `deny` include is written. This is the only way to set it: the path is no longer a setting, so a database write cannot choose where the plugin creates a file. Without it the file goes to the plugin's folder under uploads. |
| `TFWP_DATA_DIR` | no | absolute path | Directory for the feed download while it is imported. By default the system temp directory is used, outside the web root. Set this if PHP cannot write there. |
| `TFWP_CF_API_TOKEN` | no | string | Cloudflare API token with rules-list write permission. Required for the Cloudflare export target. |
| `TFWP_CF_ACCOUNT_ID` | no | string | Cloudflare account id. Required for the Cloudflare export target. |
| `TFWP_CF_LIST_ID` | no | string | Id of an existing Cloudflare IP list. Required for the Cloudflare export target. |
| `TFWP_PLUGIN_DIR` | no | absolute path | Only for the [must-use loader](#must-use-loader-optional), when the plugin does not live in `wp-content/plugins/threatfeed-wp`. |
| `TFWP_COUNTRY_HEADER` | no | header or server variable name | Where your CDN or web server states the visitor's country as a two-letter code, for example `CF-IPCountry`. Only name a header your front end overwrites on every request: it is believed as stated. |
| `TFWP_TURNSTILE_SITE_KEY` | no | string | Cloudflare Turnstile site key. With the secret, makes the login challenge available. |
| `TFWP_TURNSTILE_SECRET` | no | string | Cloudflare Turnstile secret key. |
| `TFWP_DISABLE_2FA` | no | truthy | Stops asking for two-factor codes. The way back in when an authenticator is lost and no backup code is left. |
| `TFWP_2FA_KEY` | no | long random string | Key the two-factor secrets are encrypted with. By default it is derived from the site's salts, so changing the salts means everyone enrols again; set this to keep the two independent. |

Everything else — mode (unless pinned), confidence floor, sync interval, lookup
TTLs, reporting, the allowlist, per-jail thresholds and the export configuration
— is in the admin screens and in the `tfwp_settings` option.

## Trusted proxies (read this one)

This is the highest-risk piece of configuration in the plugin, and it fails in
**both** directions.

The rule is the one Caddy and nginx use server-side: a forwarded header is
trusted only when the socket peer (`REMOTE_ADDR`) is itself a declared proxy.
With no proxies declared, `REMOTE_ADDR` is the client and any forwarded header is
treated as an unverifiable claim, which is the only safe default.

### If you trust too much

Reading a forwarded header without checking the peer lets **any** visitor claim
any address. That is two problems, not one:

- An attacker sets the header to something else and every jail counts their
  attempts against an innocent address, so they are never banned.
- The innocent address is then banned locally *and reported upstream*, which is
  how you end up nominating your own customers, or `8.8.8.8`, to a shared feed.

The plugin will not do this unless you tell it to: `TFWP_CLIENT_IP_HEADER` alone
does nothing, because the header is only read for a peer inside
`TFWP_TRUSTED_PROXIES`. Never put `0.0.0.0/0` in that list.

### If you trust too little

Behind a CDN or a load balancer, every request arrives from the same handful of
edge addresses. Without a trusted-proxy configuration, every visitor resolves to
the edge, so:

- All traffic is counted against one address, thresholds are reached in seconds,
  and the first jail trip bans **the edge itself**. In enforce mode that takes
  the whole site off the internet for everybody.
- Where the proxy is local (nginx on `127.0.0.1`, or a container network on
  `10.0.0.0/8`), the resolved address is private instead. The jails refuse to act
  on a non-public address, so nothing is banned — but nothing is *ever* banned,
  and the plugin looks healthy while every jail is useless. The symptom is
  `jail_skipped_private` in the decision log.

### Worked example: behind Cloudflare

Cloudflare terminates the connection, so `REMOTE_ADDR` is a Cloudflare address
and the real client is in `CF-Connecting-IP`.

```php
// Keep this list current: https://www.cloudflare.com/ips/
define( 'TFWP_TRUSTED_PROXIES', '173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32' );
define( 'TFWP_CLIENT_IP_HEADER', 'CF-Connecting-IP' );
```

If your origin also sits behind a local nginx or a container proxy, add that too,
because the peer the plugin actually sees is the *last* hop:

```php
// The local proxy first, then every Cloudflare range as above.
define(
	'TFWP_TRUSTED_PROXIES',
	'127.0.0.1,10.0.0.0/8,173.245.48.0/20,103.21.244.0/22' // ...and the rest
);
define( 'TFWP_CLIENT_IP_HEADER', 'X-Forwarded-For' );
```

With `X-Forwarded-For` the chain is walked right to left, discarding hops that
are themselves trusted; the first address that is not one of yours is the client.
Prefer `CF-Connecting-IP` when Cloudflare is the only proxy: it carries exactly
one address and cannot be extended by the visitor.

### Worked example: not behind a proxy

A site served directly by Apache, nginx or LiteSpeed on the same host needs
**nothing at all**. Do not set either constant:

```php
// No TFWP_TRUSTED_PROXIES, no TFWP_CLIENT_IP_HEADER.
// REMOTE_ADDR is the client, which is the truth in this arrangement.
```

If nginx proxies to PHP-FPM on the same host, that is still not a proxy for these
purposes — `REMOTE_ADDR` is already the real client, because FastCGI passes it
through. You only need the constants when something *terminates the connection*
on the client's behalf.

### Confirming it is right

The plugin records the address it resolved for every decision it makes, so
monitor mode is how you verify this before it can hurt anyone:

1. Leave the site in monitor mode.
2. From a phone on mobile data (a different public address from your office),
   fail a login two or three times.
3. Open **Threatfeed → Status** and look at the decision log. The `Address`
   column should show your phone's public address.

If it shows your CDN's address, or a `10.x`/`172.16.x`/`192.168.x`/`127.0.0.1`
address, the configuration is wrong. Fix it before enforcing.

### Your web server may have already rewritten the address

Everything above assumes `REMOTE_ADDR` is the address your server actually
accepted the connection from. On some hosts it is not, because the web server
rewrote it from a proxy header before PHP started. Apache does this with
`mod_remoteip` (and the older `mod_cloudflare`); nginx does it with the
`realip` module.

This is not something the plugin can detect or undo. By the time any PHP runs,
the substitution has already happened and looks identical to a genuine peer
address. Leaving `TFWP_TRUSTED_PROXIES` unset does not protect you here — it
only stops the plugin from reading headers itself.

The consequence depends on whether the rewrite is configured correctly. Done
properly, with the module trusting only your real CDN ranges, it is fine and
you can leave both `TFWP_TRUSTED_PROXIES` and `TFWP_CLIENT_IP_HEADER` unset:
the server hands PHP the true client address and the plugin uses it. Done
carelessly — a module trusting all private ranges, or trusting
`X-Forwarded-For` from anywhere — any visitor can set that header and choose
which address gets banned.

To find out which you have, check whether an obviously forged header changes
what the plugin sees:

```bash
# From a machine that is not behind your CDN.
curl -s -H 'X-Forwarded-For: 203.0.113.1' https://example.com/ -o /dev/null

# Then, on the server, look at the address the plugin resolved.
wp tfwp status
```

If `203.0.113.1` appears in the decision log for that request, your web server
is trusting forwarded headers from arbitrary clients. Fix that in the server
configuration, not here — restrict `RemoteIPTrustedProxy` (Apache) or
`set_real_ip_from` (nginx) to your CDN's ranges. Until it is fixed, enforcement
is unsafe on that host, because an attacker can pick who gets blocked.

## IPv6 visitors are counted by /64

An IPv6 customer is given at least a /64, and can use a different address in it
for every request. Counting single IPv6 addresses would mean no jail ever
reaches its threshold and no ban ever holds. So for IPv6 the plugin counts,
bans and reports the /64: six failed logins from six addresses in one /64 are
six failed logins from one visitor, and the ban covers the whole /64. Bans are
shown with their prefix, for example `2a01:4f8:aa:bb::/64`, and unbanning any
address in the network lifts it. IPv4 is unchanged.

To group more widely or not at all:

```php
add_filter( 'tfwp_ipv6_prefix', function () { return 56; } );  // 128 turns grouping off
```

The Threatfeed server records IPv6 offenders as /64 networks. With the default, or with
128, reports are sent as before. With a prefix wider than 64, such as the 56 above, IPv6
bans still work on your site but are not reported, because a /56 does not say which /64
the offender was in. IPv4 reports are unaffected.

## Heartbeat

Every fifteen minutes the plugin tells the Threatfeed server it is alive and how
it is doing: version, mode, blocklist size, when it last synced, how many
reports are queued, and whether anything is paused. Without it the server only
hears from a site when there is a feed to pull or an attacker to report, so a
site that has quietly stopped working looks like a site having a quiet day.

What is sent is a small set of numbers and flags plus the site's hostname.
Nothing about visitors, users or content. To see exactly what would go out:

```sh
wp tfwp heartbeat --show
```

`wp tfwp heartbeat` sends one now. The kill switch stops it along with
everything else. A Threatfeed server that predates heartbeats is detected once
and left alone for a day. To switch it off:

```php
add_filter( 'tfwp_heartbeat_enabled', '__return_false' );
```

## What was blocked

Every request the firewall turns away, or in monitor mode would have, is
counted: per day and per reason (shared blocklist, live lookup, local ban,
country rule, rate limit), and per address. **Threatfeed → Status** opens with
the totals, a 30-day chart and the addresses that came back most; the same
figures are on the WordPress dashboard. `wp tfwp blocks` prints them.

Daily totals are kept for 400 days and per-address counts for 30.

**Sent to the server.** For addresses that were blocked *because Threatfeed
listed them*, the address and the number of requests are sent with the
heartbeat. That tells the server its list is being hit, which nothing else can.
These are counts, not accusations: they never add an address to a feed, never
raise its confidence and never enter the approval queue. Bans your own jails
made, the country rule and the rate limit are not sent this way. Switch it off
under Threatfeed → Settings (*Report blocked requests*); the counting on the
site carries on.

**Weekly email.** Off by default. Threatfeed → Settings → *Summary email and
history* sends the week's totals, the busiest addresses and any known vulnerabilities to
the site's admin address or the recipients you list. `wp tfwp summary` prints
it, `--send` sends it now.

## Login hardening

**Two-factor codes.** Any user can switch it on for their own account under
Users → Profile: scan the code with an authenticator app, confirm with one
code, keep the ten backup codes. From then on the login form asks for a code.
Standard TOTP, so any authenticator works. Secrets are encrypted in the
database and backup codes are stored as hashes.

- Application passwords are not asked for a code; that is what they are for.
  XML-RPC and REST logins with the account's real password are refused for an
  enrolled user, with a message saying to use an application password.
- Ten wrong codes lock the second step for that account for fifteen minutes.
- Lost authenticator: `wp tfwp twofactor disable <user>`, or
  `define( 'TFWP_DISABLE_2FA', true );` in `wp-config.php` to get in and fix it.
- The kill switch stops the code being asked for, like everything else.

**Login challenge.** With `TFWP_TURNSTILE_SITE_KEY` and `TFWP_TURNSTILE_SECRET`
set, Threatfeed → Settings → *Login protection* can put a Cloudflare Turnstile challenge on the login
form. If Cloudflare cannot be reached the login is allowed: an outage must not
lock everyone out.

**Messages.** By default a failed login says the same thing whether the
username exists or not, shows how many attempts are left before the address is
banned, and a banned visitor is told for how long.

## Known vulnerabilities

Once a day, and shortly after anything is installed or updated, the plugin
sends the names and versions of WordPress, the installed plugins and the
installed themes to your Threatfeed server, which answers with the published
vulnerabilities that affect those versions. Findings appear on the status
screen, the dashboard widget and as an admin notice, with the version that
fixes each one where there is one. An email on new findings is optional.

Plugins and themes that declare an update source other than wordpress.org are
left out, so private code is not named to anyone. The server asks the public
WPVulnerability database and caches the answers; your sites never contact it
directly. `wp tfwp vulnerabilities --check` asks now. Switch the whole thing off
under Threatfeed → Settings.

## Country rule and rate limit

**Country rule.** Threatfeed → Settings → *Country rule* takes a list of two-letter codes and a
scope: the login paths only (the default) or the whole site. The country comes
from `TFWP_COUNTRY_HEADER` if you have a CDN or web server that states it,
otherwise from the Threatfeed server's answer to a live lookup, which only
happens on the login paths. So "whole site" needs the header. A visitor whose
country is unknown is let through, and the screen refuses to save a list that
contains the country you are connecting from.

**Rate limit.** A sixth jail, off by default: more than 240 requests a minute
from one address that is not signed in is banned for ten minutes. Search engine
crawlers that prove who they are by reverse DNS are exempt. These bans are
local and are not reported upstream: speed alone is not evidence of an attack.

## Rollout: monitor then enforce

Monitor mode is the default and reaches exactly the same decisions as enforce
mode — it just does not act on them. Use it.

1. **Sync and confirm the blocklist exists.** `wp tfwp status` should show a
   blocklist row count in the hundreds of thousands and a `sync_last_status` of
   `ok`.
2. **Run in monitor mode for at least a few days**, longer if the site has weekly
   traffic patterns or a scheduled integration that only runs monthly.
3. **Read the decision log.** `would-block` entries are requests enforcement
   would have turned away, and `jail_would_ban` entries are jail trips that would
   have become bans. Check every one you do not recognise. Uptime monitors,
   payment gateway callbacks, staging servers and office VPNs all show up here,
   and all of them belong on the allowlist rather than in the blocklist.
4. **Verify addresses resolve correctly** — see the section above. This is the
   step people skip.
5. **Allowlist what needs it.**

   ```sh
   wp tfwp allowlist add 203.0.113.0/24
   wp tfwp allowlist list
   ```

6. **Spot-check the tester** on an address the log says would be blocked:

   ```sh
   wp tfwp check 203.0.113.10
   ```

7. **Switch to enforce** in the settings screen, or pin it in `wp-config.php`
   with `define( 'TFWP_MODE', 'enforce' );`.
8. **Watch the log again for a day.** `block` and `jail_ban` entries are now real.
   If a jail turns out to be noisy on this site, set it to "monitor only" on its
   own rather than dropping the whole site back to monitoring.

Two things stay true in monitor mode and surprise people:

- **The bans table stays completely empty.** The firewall reads that table
  directly, so a row in it *is* a block; monitor mode therefore writes none.
  An empty ban list on a monitoring site is correct, not broken.
- **Reporting still happens.** Detection is independent of enforcement, because a
  site that is only watching is still a useful sensor, and corroboration from
  several sites is what promotes an address to the shared feed.

## Cron: WP-Cron is not enough

WP-Cron is not a scheduler. It runs on page views: WordPress checks for due
events when somebody visits the site, and if nobody visits, nothing is due and
nothing runs. On a low-traffic site that means:

- the blocklist sync — the only thing that keeps enforcement current — can be a
  day late or never run at all;
- the report flush never fires, so attacks this site saw are never corroborated
  for the others, which is the entire point of the shared feed;
- the cleanup never fires, so the events table grows without bound;
- and on a *busy* site the opposite problem applies: an unlucky visitor pays for
  a 6MB feed download inside their page load.

**The plugin covers for a dead scheduler, up to a point.** When one of its own
events is more than twenty minutes late it concludes nothing is running the
schedule and does the work itself on the next request that reaches PHP: after
the response has been sent where the server allows it (PHP-FPM), otherwise in a
request the site makes to itself, so no visitor waits for it. It tries at most
once every five minutes, and the status screen and the heartbeat both say when
this is happening. It still needs a visit to arrive, and a page cache that
answers without running PHP hides visits from it, so it is a safety net and not
a replacement. `add_filter( 'tfwp_cron_rescue', '__return_false' );` turns it
off.

Replace WP-Cron with a real cron entry. Disable it in `wp-config.php`:

```php
define( 'DISABLE_WP_CRON', true );
```

Then either drive the whole WordPress event queue once a minute:

```cron
* * * * * cd /var/www/example.com && /usr/local/bin/wp cron event run --due-now --quiet >/dev/null 2>&1
```

or schedule this plugin's work explicitly, which is easier to reason about and
lets you put the sync at a quiet time:

```cron
17 4 * * *    cd /var/www/example.com && /usr/local/bin/wp tfwp sync --quiet
*/5 * * * *   cd /var/www/example.com && /usr/local/bin/wp tfwp report-flush --quiet
*/15 * * * *  cd /var/www/example.com && /usr/local/bin/wp tfwp heartbeat --quiet
30 4 * * *    cd /var/www/example.com && /usr/local/bin/wp tfwp export --quiet
```

Notes that matter:

- **Run it as the web server user** (`www-data`, `nginx`, the site's own user),
  not as root. The sync and the export write files, and files owned by root will
  break the next run made by PHP.
- Only one sync, one report flush and one export run at a time. A second one
  started while the first is running says so and exits; that is not an error.
- `wp tfwp sync` without `--force` sends the stored ETag, so an unchanged feed
  costs a 304 and nothing else. Hourly is cheap. Use `--force` only to rebuild.
- WP-CLI commands are never treated as visitor traffic, so a banned address in
  the table can never stop the site's own maintenance work.
- If you drive the event queue with `wp cron event run`, the sync interval comes
  from the settings screen. If you schedule `wp tfwp sync` directly, the crontab
  is the schedule and the setting only affects the WP-Cron fallback.

## Multisite

The plugin can be activated for one site of a network or for the whole network.
Either way each site is its own installation: its own blocklist tables, bans,
allowlist, settings, schedule and status screen. A ban on one site is not a ban
on another.

- Network activation sets up every existing site (the first 200 at once, the
  rest on their first request) and every site created afterwards. Deleting a
  site drops its tables.
- The `wp-config.php` constants, including the API key and the kill switch,
  apply to every site.
- Each site syncs its own copy of the blocklist. On a large network that is a
  lot of rows; the [edge export](#edge-export-optional) from one site is the
  better way to protect all of them.
- Sites of a subdirectory network report as `example.com/site`, so the server
  can tell them apart.
- User accounts belong to the network, and so does two-factor enrolment.
- With WP-CLI, pass `--url=` to choose the site.

## Must-use loader (optional)

```sh
cp wp-content/plugins/threatfeed-wp/mu-plugin/tfwp-loader.php wp-content/mu-plugins/
```

Without it the firewall runs on `plugins_loaded` at priority 1, which is early
enough for almost everything. With it, the block decision happens before any
other plugin's code executes at all.

What that buys you: when the thing being attacked is another plugin — an
unauthenticated endpoint registered on `init`, a vulnerability that fires during
plugin load — a blocked request never reaches the vulnerable code. It also makes
a blocked request measurably cheaper, since nothing else has loaded yet.

What it costs: a must-use plugin cannot be deactivated from the admin screens, so
removing it means filesystem access. The loader is written defensively for that
reason — it assumes nothing about the plugin directory existing, the files being
complete or the database being reachable, and swallows any error rather than
risk a fatal on a site that cannot then be fixed from wp-admin.

Deactivating the plugin on the Plugins screen switches the loader off too, so
deactivation remains a real way to rule the plugin out. (That check applies to
the copy in `wp-content/plugins/threatfeed-wp`. A copy kept elsewhere is never
"activated", so there the loader always runs it.)

If the plugin does not live at `wp-content/plugins/threatfeed-wp`, tell the
loader where it is:

```php
define( 'TFWP_PLUGIN_DIR', '/var/www/example.com/private/threatfeed-wp' );
```

## The kill switch

Two independent switches, neither of which needs the admin screens or a working
database:

```php
// wp-config.php, for when you can edit that
define( 'TFWP_DISABLE', true );
```

```sh
# or, for when you only have FTP: create an empty file at
# wp-content/threatfeed-wp-disabled
wp tfwp disable    # creates it
wp tfwp enable     # removes it
```

Either one halts everything: no request is blocked, no jail records a hit, no
report is queued or sent, no sync runs, no heartbeat is sent and nothing is
exported to the edge. That is deliberate: a site with the kill switch on should
not still be pulling 6MB an hour.

Two things it cannot do. It cannot take back a list already pushed to nginx or
Cloudflare, which keep denying it until you remove it there. And because the
heartbeat stops, the Threatfeed server shows the site as silent.

The exact path is shown by `wp tfwp status` and on the status screen, because
`WP_CONTENT_DIR` is not always where you would guess.

## Edge export (optional)

PHP blocking works, but it costs a full WordPress bootstrap to turn a request
away. The exporter pushes the same blocklist out to the edge, where a drop is
free. It is off by default, runs only from cron and WP-CLI, and never touches a
visitor request.

Both targets convert each stored range back into the *tightest* set of CIDRs
covering exactly that range. Rounding out to a wider block would deny innocent
addresses with no application-level appeal, which is the worst failure this
feature can have. Blocks broader than the configured minimum prefix (`/8` for
IPv4 by default) are dropped rather than emitted.

### nginx

1. Enable the `nginx` target in **Threatfeed → Settings**.
2. Choose a path **outside the document root**. The default is under
   `wp-content/uploads/threatfeed-wp/`, which is web-served; the plugin drops an
   Apache-style deny file there, which does nothing on nginx. Set the path in
   `wp-config.php`. This is the only place it can be set: it is not a setting on
   the admin screen, so that nobody who can write the database can choose where
   the plugin creates files.

   ```php
   define( 'TFWP_EXPORT_NGINX_PATH', '/etc/nginx/conf.d/tfwp-deny.conf' );
   ```

   The directory has to be writable by the user running the export.
3. Add the include to an `http` or `server` block — this is not automated, and
   the export does nothing until you do it:

   ```nginx
   server {
       # ...
       include /etc/nginx/conf.d/tfwp-deny.conf;
   }
   ```

4. Test and reload:

   ```sh
   nginx -t && systemctl reload nginx
   ```

**nginx only re-reads its configuration on reload.** Rewriting the include
changes nothing on its own, so a scheduled export needs a matching scheduled
reload or the edge list goes stale within a day. The export runs as the web
server user and the reload needs root, so they are usually two entries:

```cron
# as www-data
30 4 * * * cd /var/www/example.com && /usr/local/bin/wp tfwp export --target=nginx --quiet

# as root
40 4 * * * /usr/sbin/nginx -t && /bin/systemctl reload nginx
```

The file is written to a temporary name in the same directory and renamed into
place, so nginx never parses a half-written include: a rename on one filesystem
is atomic, and a truncated include is a syntax error that would make your next
reload fail.

### Cloudflare

The list and any rule referencing it must **already exist** in Cloudflare; the
export only ever replaces the list's items.

```php
define( 'TFWP_CF_API_TOKEN', '...' );   // rules-list write permission
define( 'TFWP_CF_ACCOUNT_ID', '...' );
define( 'TFWP_CF_LIST_ID', '...' );
```

Then enable the `cloudflare` target. Points to know:

- The free-plan ceiling is 10,000 items, and Cloudflare rejects an over-limit
  bulk replace **outright** rather than truncating it, so the cap is enforced
  locally. When the blocklist does not fit, the broadest blocks are kept, because
  a slot spent on a `/24` denies 256 times what a slot spent on one host does.
- The replace is asynchronous. A successful export means *accepted*, not *live*,
  and the receipt is an operation id:

  ```sh
  wp tfwp export-status --target=cloudflare
  ```

- The export refuses to replace the list with an empty set, since an empty result
  almost always means the blocklist has not synced yet rather than that there is
  nothing to block.

Always dry-run first — it produces the counts and a preview without writing or
calling anything:

```sh
wp tfwp export --dry-run
```

## WP-CLI

```
wp tfwp sync [--force] [--accept-smaller]           Download the feed and rebuild the blocklist
wp tfwp status [--format=]                          Everything: mode, kill switch, sync, jails, queue, export
wp tfwp heartbeat [--show]                          Check in with the server now, or print what would be sent
wp tfwp lookup <ip> [--format=]                     Ask the API about an address; says cache or api
wp tfwp check <ip> [--format=]                      Would this visitor be blocked, and why (no side effects)
wp tfwp bans [--limit=] [--format=]                 Recent bans, newest first, lapsed ones included
wp tfwp ban <ip> [--days=] [--reason=]              Ban an address now (403s even in monitor mode)
wp tfwp unban <ip>                                  Lift a ban and clear its hits and strikes
wp tfwp allowlist list|add|remove [<ip>]            Read or edit the never-blocked list
wp tfwp report-flush [--limit=]                     Send the queued reports now
wp tfwp export [--target=] [--dry-run]              Push the blocklist to the edge
wp tfwp export-status [--target=] [--format=]       Outcome of the last export run
wp tfwp blocks [--flush]                            What was turned away; --flush sends the counts now
wp tfwp summary [--send]                            The weekly summary, printed or emailed
wp tfwp vulnerabilities [--check] [--show]          Known vulnerabilities in what is installed
wp tfwp twofactor status | disable <user>           Who uses two-factor; switch it off for one account
wp tfwp disable | wp tfwp enable                    Create or remove the kill-switch file
```

`--format` accepts `table`, `json`, `csv` and `yaml`. `sync`, `report-flush` and
`export` exit non-zero on failure, so cron will tell you. The status screen
Reporting table can send, block or unblock a queued address without WP-CLI.

## Admin screens

**Threatfeed → Status** shows the mode, the kill switch, sync state, blocklist
size, per-jail activity for the last 24 hours, recent bans with an unban button,
the report queue, export state, whether the server is hearing the site's
heartbeat, and the decision log. It also has buttons worth knowing about:
*Sync now*, which starts the sync in the background and returns at once (reload
to see the result); *Accept smaller feed*, which appears when a sync was refused
for being less than half the stored size; *Export (dry run)*, counts and a
preview, writing nothing; and an address tester that answers "would this visitor
be blocked, and why".

**Threatfeed → Settings** has the monitor/enforce toggle, the confidence floor,
the sync interval, lookup and reporting switches with their cache TTLs, the
allowlist editor, the block message, per-jail thresholds and windows, and the
export configuration.

Both screens are `manage_options` only, every write checks the capability and a
nonce, and logged-in administrators are never blocked or jailed regardless of
what any list says. The decision log records the path of a request, never its
query string.

## What it stores

Tables (all prefixed with your `$table_prefix`):

| Table | Contents |
| --- | --- |
| `tfwp_blocklist` | Synced ranges as `VARBINARY(16)` start/end pairs |
| `tfwp_blocklist_import` | Staging table; exists only during an import |
| `tfwp_events` | One row per detected hit, pruned after 7 days (a setting, 1 to 90) |
| `tfwp_bans` | One row per banned address, with expiry. Empty in monitor mode |
| `tfwp_report_queue` | Deduplicated pending reports |
| `tfwp_log` | The decision log. One row per decision, the same decision about the same address at most once a minute, pruned daily to 5,000 rows (a setting) |
| `tfwp_block_days` | Requests turned away per day and reason, kept 400 days |
| `tfwp_block_ips` | Requests turned away per address, kept 30 days |
| `tfwp_rate` | Short-lived request counters for the rate limit |

User meta `tfwp_2fa_*` holds each enrolled user's encrypted two-factor secret
and hashed backup codes. Uninstalling removes it.

For IPv6 the events and bans tables hold the /64, not the single address.

Options: `tfwp_settings`, `tfwp_sync_state`, `tfwp_report_state`,
`tfwp_heartbeat_state`, `tfwp_report_pending_batch` (a batch sent but not yet
acknowledged), `tfwp_db_version`, `tfwp_cleanup_at`, and `tfwp_lock_*` rows while
a sync, report flush or export is running. `tfwp_decision_log` is the old log,
kept only until the table exists. Lookup verdicts, circuit-breaker state and jail
bookkeeping are transients.

The feed is downloaded to a private folder in the system temp directory while it
is imported (`TFWP_DATA_DIR` to choose another), and deleted afterwards. Only the
nginx export, if you use it without `TFWP_EXPORT_NGINX_PATH`, is written under
`wp-content/uploads/threatfeed-wp/`.

Deactivating the plugin stops the scheduled work and keeps every row, because
deactivation is how people test whether a plugin is the cause of something. It
also stops the must-use loader enforcing. Uninstalling drops the tables, the
options, the locks, the plugin's transients and the downloaded files. It does not
flush the rest of the site's object cache.

## Troubleshooting

### Everyone is being blocked, or nobody is being blocked

Both are almost always the same cause: **the trusted-proxy configuration is
wrong**, so the plugin is not resolving the address it thinks it is. Read
[Trusted proxies](#trusted-proxies-read-this-one) — the failure directions are
described there in full. Quickly:

- **Everyone blocked, one address in the bans table that is your CDN or load
  balancer.** All traffic was counted as one visitor. Declare the proxy in
  `TFWP_TRUSTED_PROXIES` and name the forwarded header in
  `TFWP_CLIENT_IP_HEADER`. Then `wp tfwp unban <that address>`.
- **Nobody blocked, and the decision log contains `jail_skipped_private`.** This
  is the specific signal that the plugin is resolving visitors to private
  addresses — the jails reached their thresholds and refused to act, because
  banning a private address means banning your own infrastructure. While the log
  shows this, *every jail on the site is silently useless*, and the status screen
  raises it as an admin notice for that reason. Add the local proxy
  (`127.0.0.1`, your container network) to `TFWP_TRUSTED_PROXIES` and set
  `TFWP_CLIENT_IP_HEADER` to the header it sends.
- **Nobody blocked, and no `jail_skipped_private`.** Check the mode: monitor mode
  blocks nothing by design. `wp tfwp status` says which mode you are in.
- **The settings look right and it still resolves the wrong address.** Your web
  server may be rewriting `REMOTE_ADDR` from proxy headers before PHP runs, which
  no plugin setting can override. See
  [Your web server may have already rewritten the address](#your-web-server-may-have-already-rewritten-the-address).

### I have locked myself out

Create `wp-content/threatfeed-wp-disabled` over FTP, or add
`define( 'TFWP_DISABLE', true );` to `wp-config.php`. Either takes effect
immediately with no database access. Then get back in, allowlist your address,
and work out what happened from the decision log before switching enforcement
back on.

### The bans list is empty

If the site is in monitor mode, an empty list is usually correct: jail trips do
not write ban rows. Look for `jail_would_ban` in the decision log to see what
enforcement would have banned. A manual Block (`wp tfwp ban`, or the Block
button on the status screen) still writes a row and 403s that address.

### The blocklist has no rows

Run `wp tfwp status` and read `sync_last_status`:

- `never run` — nothing has driven the cron. See
  [Cron](#cron-wp-cron-is-not-enough), then `wp tfwp sync --force`.
- `error` — `sync_last_error` says why. A missing `TFWP_API_URL` or
  `TFWP_API_KEY`, an HTTP 401 (bad key), or a timeout on a slow host.
- `ok` with a low row count — the confidence floor may be too high for your
  feed. Lower it in the settings and force a sync.

Every download is checked against the entry count the server sends at the end of
the feed, so a download that was cut off is rejected and the previous list is
kept. `sync_download_verified` in `wp tfwp status` says whether the last import
was checked that way (an older Threatfeed server sends no count).

The import also refuses to swap in a list less than half the size of the one it
already has. That message names both numbers and says whether the download was
complete. If the shrink is genuine, press **Accept smaller feed** on the Status
page or run `wp tfwp sync --accept-smaller`. Changing the confidence floor in the
settings is recognised as a deliberate change and is not refused.

### Syncs stopped happening and lookups return "unknown"

Repeated API failures open a circuit breaker per operation (feed, lookup,
report), so an outage costs one timeout every few minutes instead of one per
request. The Status page and `wp tfwp status` show which are paused, for how
long, and the error that caused it. It clears itself, and **Sync now** or
`wp tfwp sync` tries straight away regardless. Every API failure fails *open*:
an unreachable Threatfeed never blocks a visitor.

What the common errors mean:

- *"rejected the API key (HTTP 401)"*: `TFWP_API_KEY` is wrong.
- *"refused this key (HTTP 403)"*: the key is inactive, or the client is not
  allowed the `bad_ip_list` feed. Fix it in the Threatfeed admin portal.
- *"rate limiting this site (HTTP 429)"*: the plugin waits as long as the server
  asked and tries again. Several sites sharing one key, or one site behind
  several outgoing addresses, can also hit the server's session limit; give each
  site its own key.
- *"answered with a redirect"*: `TFWP_API_URL` is not the final address.
- *"must start with https://"*: plain http is refused; see
  `TFWP_ALLOW_HTTP_API`.

If the blocklist has not synced for a day, every admin page says so, with the
number of failed attempts and the last error.

### The sync says the download was cut off, or the counts do not match

The server sends the number of entries at the end of the feed, and the plugin
refuses a download that stops before it or disagrees with it. The previous list
stays in place. It is nearly always a proxy or a timeout between the site and
the API; the next sync tries again.

### Live lookups never seem to happen

By design. A lookup is only attempted for requests where a round trip is worth
it: a POST to `wp-login.php`, XML-RPC, or a REST write. Ordinary page views never
trigger one, and a cached verdict — of either kind — skips it too.

### The export wrote the file but nothing is blocked at the edge

Either the `include` line is missing from your nginx configuration, or nginx has
not been reloaded since the file was written. Check both; `nginx -T` will show
you whether the deny lines are actually in the running configuration.

### The Cloudflare export fails

- *"not configured"* — one of the three `TFWP_CF_*` constants is missing.
  `wp tfwp export-status --target=cloudflare` names the ones it cannot see.
- *HTTP 404* — the list id does not exist, or the token cannot see that account.
- *HTTP 403* — the token lacks rules-list write permission.
- Over the plan limit — lower the Cloudflare entry cap in the settings.

### Reports are queued but never sent

Check that reporting is enabled and the credentials are set
(`wp tfwp status`), then `wp tfwp report-flush` and read the error.

Reports are kept through an outage, a throttle or a rejected key, and sent once
the cause is fixed. A report is removed only when the server acknowledges it, or
when the server refuses it as invalid five times, or when it has waited a week.
A batch that was sent without an answer coming back is sent again unchanged,
with the same batch id, so the server counts it once.

### An attacker I banned is not blocked on my other sites

A report is a claim, not a block. It waits for a second site to report the same
address or for staff to approve it in the Threatfeed admin portal. Once approved
it is on the list this plugin pulls, and each site blocks it after its next
sync. An address that only another kind of sensor reported (a honeypot, for
example) may be below the confidence floor in the settings; lower the floor to
include those.

### The server does not show this site as healthy

The plugin checks in every fifteen minutes through WP-Cron. On a site with few
visitors that may not run; add `wp tfwp heartbeat` to a real cron entry. The
kill switch stops the heartbeat, and so does a server that predates it
(`wp tfwp heartbeat` says which).
