# Configuration reference

![The i button beside a setting opens what it does, the recommended value and the default](images/help-panel.png)

Two places hold configuration. `wp-config.php` holds anything that decides who the plugin trusts or where it sends data, so that a database compromise cannot change it. The Settings screen holds everything else.

## wp-config.php constants

Configuration that decides *where the plugin talks* or *whether it enforces*
lives in `wp-config.php` rather than in the options table. A database compromise
is the common WordPress outcome, and if the API URL and key were plain options an
attacker could repoint the plugin at their own server and have it block whoever
they liked.

The server address and the API key are the two exceptions: they may be entered
on the settings screen instead, for sites whose owners cannot edit
`wp-config.php`. See [Connection on the settings screen](#connection-on-the-settings-screen)
for how they are protected there. A constant always overrides the screen.

| Constant | Required | Value | What it does |
| --- | --- | --- | --- |
| `TFWP_API_URL` | yes, here or on the settings screen | string | Base URL of the Threatfeed API, no trailing slash. Must start with `https://`. Nothing works without it. |
| `TFWP_ALLOW_HTTP_API` | no | truthy | Allows a plain `http://` API URL. Only for a private link, such as a Threatfeed container on the same Docker network: over http the API key and the blocklist travel unencrypted. |
| `TFWP_API_KEY` | yes, here or on the settings screen | string | Client API key, one per site. Defined here it is never stored in the database. |
| `TFWP_DIAGNOSTICS_KEYS` | no | array | Optional health-report keys. Map the exact HTTPS API base URL to each site identifier and a separate 64-character hexadecimal key. Never the client API key. Polling stays off until an administrator enables it. See [Optional health report](operations.md#optional-health-report). |
| `TFWP_MODE` | no | `'monitor'` or `'enforce'` | Pins the mode and overrides the admin setting. Anything else is read as `monitor`. Lets you drop a site back to monitoring by editing one file, with no database access. |
| `TFWP_DISABLE` | no | truthy | Kill switch. Halts enforcement, jail recording, reporting, syncing, the heartbeat and optional health-report sharing. |
| `TFWP_DISABLE_UPDATES` | no | truthy | Stops the plugin checking GitHub Releases for updates. |
| `TFWP_RELEASE_CHANNEL` | no | `full` or `prerelease` | Pins the release channel and overrides the admin setting. `full` is the latest stable GitHub release. `prerelease` also sees candidate versions. Auto-updates stay a separate switch. |
| `TFWP_UPDATE_PUBLIC_KEY` | no | base64 Ed25519 public key | When set, an update is installed only if the release carries a matching signature. See [Operations](operations.md). |
| `TFWP_TRUSTED_PROXIES` | no | comma-separated string or array of addresses/CIDRs | Peers permitted to declare the client address. Empty means the socket peer *is* the client. |
| `TFWP_CLIENT_IP_HEADER` | no | header name | The forwarded header to read, consulted only when the peer is a trusted proxy. `-` and case are normalised, so `CF-Connecting-IP` and `HTTP_CF_CONNECTING_IP` both work. |
| `TFWP_ALLOWLIST` | no | comma-separated string or array of addresses/CIDRs | Addresses that are never blocked, merged with the list in the admin screen and not editable from it. |
| `TFWP_REPORT_ALERT_TO` | no | email, or comma-separated list | After a report flush, mail a digest of accepted / rejected / failed IPs. Off unless set. Uses `wp_mail()`; a jail trip alone does not send mail. |
| `TFWP_EXPORT_NGINX_PATH` | no | absolute path | Where the nginx `deny` include is written. This is the only way to set it: the path is no longer a setting, so a database write cannot choose where the plugin creates a file. Without it the file goes to the plugin's folder under uploads. |
| `TFWP_DATA_DIR` | no | absolute path | Directory for the feed download while it is imported. By default the system temp directory is used, outside the web root. Set this if PHP cannot write there. |
| `TFWP_CF_API_TOKEN` | no | string | Cloudflare API token with rules-list write permission. Required for the Cloudflare export target. |
| `TFWP_CF_ACCOUNT_ID` | no | string | Cloudflare account id. Required for the Cloudflare export target. |
| `TFWP_CF_LIST_ID` | no | string | Id of an existing Cloudflare IP list. Required for the Cloudflare export target. |
| `TFWP_PLUGIN_DIR` | no | absolute path | Only for the [must-use loader](firewall.md#must-use-loader-optional), when the plugin does not live in `wp-content/plugins/threatfeed-wp`. |
| `TFWP_COUNTRY_HEADER` | no | header or server variable name | Where your CDN or web server states the visitor's country as a two-letter code, for example `CF-IPCountry`. Optional: the same choice can be made on the Settings screen, and this constant overrides it. See [Country rule](country-rule.md). Only name a header your front end overwrites on every request. It is read only on requests from a `TFWP_TRUSTED_PROXIES` address, unless `TFWP_COUNTRY_HEADER_TRUSTED` is set. |
| `TFWP_COUNTRY_HEADER_TRUSTED` | no | truthy | Believe the country header from any connecting address. Only for a site where the web server itself sets the header and overwrites whatever the visitor sent. Otherwise declare `TFWP_TRUSTED_PROXIES`. |
| `TFWP_TURNSTILE_SITE_KEY` | no | string | Cloudflare Turnstile site key. With the secret, makes the login challenge available. |
| `TFWP_TURNSTILE_SECRET` | no | string | Cloudflare Turnstile secret key. |
| `TFWP_DISABLE_2FA` | no | truthy | Stops asking for two-factor codes. The way back in when an authenticator is lost and no backup code is left. |
| `TFWP_2FA_KEY` | no | long random string | Key the two-factor secrets are encrypted with. By default it is derived from the site's salts, so changing the salts means everyone enrols again; set this to keep the two independent. |

Everything else — mode (unless pinned), confidence floor, sync interval, lookup
TTLs, reporting, the allowlist, per-jail thresholds and the export configuration
— is in the admin screens and in the `tfwp_settings` option.

## The Settings screen

**Threatfeed → Settings**. One *Save settings* button applies to every section.
Where a `wp-config.php` constant covers the same thing, the constant wins and
the screen says so.

Every setting has a small **i** beside its name. Click it, or rest the pointer
on it, and a panel says what the setting does, the value we recommend and why,
the value it starts with, and which guide says more. The tables below hold the
same information in one place.

### Recommended settings at a glance

For a site that has just been set up, these are the only settings worth
changing from their defaults:

1. **Mode**: leave on Monitor for a few days, then switch to Enforce.
2. **Weekly summary email** and **Email me about new vulnerabilities**: switch
   both on, and put a mailbox somebody reads in **Send emails to**.
3. **Two-factor authentication**: every administrator enrols in their profile.
4. **Challenge on the login form**: switch on once the Turnstile keys are in
   `wp-config.php`.
5. **Country rule**: optional. Either put a few countries on the block list, or,
   if all your users are in known countries, put those on the allow list and
   choose it under **List in use**. Leave **Applies to** on the login paths.

Everything else is best left as it is until the activity log gives you a reason
to change it.

### Sharing preset

Above the form, **Sharing preset** changes several settings in one step. Nothing
applies a preset on its own: installing or updating leaves your settings as they
are, and a new installation behaves like **Full**.

| Preset | Detectors | Live lookups, attacker reports, sightings, software check |
|---|---|---|
| Feed only | Off | Off |
| Local observation | On (the request-rate limit stays as you set it) | Off |
| Full | On (the request-rate limit stays as you set it) | On |

The heartbeat is sent in all three. Mode, country rule, allowlist, jail
thresholds, health reports and daily totals are not touched. Without live
lookups a country rule that uses the Threatfeed server learns no countries.
Applying a preset that does not send also drops the sightings not yet sent.
Reports already queued stay on this site and expire after a week unless you
switch reporting back on first.

### Enforcement

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Mode | Monitor | Monitor first, then Enforce | Monitor reaches every decision and records it in the activity log, but turns nobody away. Enforce answers a matching request with a 403 page. Leave a new site in Monitor for a few days. Switch to Enforce once the activity log shows only addresses you would want blocked. |
| Block message | Access denied. | Access denied. | The plain text shown on the 403 page a blocked visitor sees. Keep it short and do not say why. A reason tells an attacker which rule to work round. |
| Minimum confidence | 90 | 90 | Every address on the feed has a confidence from 0 to 100. Only addresses at or above this number are downloaded and blocked. Lower numbers block more attackers and more innocent visitors, and make the download much larger. Go below 90 only if you have checked the result in Monitor mode. |
| Sync interval | Hourly | Hourly | How often the blocklist is downloaded from the Threatfeed server. Use every 15 minutes while a site is under attack. Daily leaves newly listed addresses unblocked for too long. |
| Release channel | Full release | Full release | Which GitHub releases this site is offered. Full release is the latest stable version. Pre-release also sees candidate versions. Most sites should stay on full releases. Use pre-release only on a site that is meant to try a candidate before it is published as stable. Auto-updates are a separate switch on the Plugins screen. |

`TFWP_MODE` in `wp-config.php` overrides the mode. The sync interval can be
every 15 minutes, hourly, every 6 hours or daily; changing it rebuilds the
scheduled event.

### Live lookups and reporting

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Live lookups | On | On | Asks the server about an address the downloaded list does not cover. Only done for logins, XML-RPC and REST writes, never for page views. Without it a login from an address listed below your confidence floor is not checked, and a country rule that uses the Threatfeed server learns nothing. |
| Cache a listed verdict for | 43200 | 43200 (12 hours) | How many seconds a "this address is listed" answer is remembered before the server is asked again. An address that is attacking usually keeps attacking, so a long cache costs little and saves many requests. |
| Cache a clean verdict for | 7200 | 7200 (2 hours) | How many seconds a "this address is not listed" answer is remembered. Longer means an address listed after it was checked is missed for longer. Shorter means more requests to the server. |
| Report attackers upstream | On | On | Sends the addresses the jails ban on this site to the Threatfeed server, batched every few minutes. This is what makes a detection here protect your other sites. Switched off, this site is still protected but contributes nothing. |
| Report blocked requests | On | On | Every fifteen minutes, tells the server which listed addresses this site turned away and how many times. Addresses and counts only. It shows the server which listed addresses are still active. Needs "Report attackers upstream" to be on. |
| Watch excluded countries | On | On | Downloads the listed addresses your Threatfeed server leaves out of the blocklist because of their country, and counts their visits. They are never blocked for being listed. You see who from those countries still visits, without turning anyone away. |

### Summary email and history

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Weekly summary email | Off | On | One email a week: how many requests were blocked, from how many addresses, and anything that needs attention. Switch it on for any site you do not open the Overview of every week. It is how a stalled sync gets noticed. |
| Check for known vulnerabilities | On | On | Once a day, asks the server whether the installed WordPress version, plugins or themes have a published vulnerability. Sends the hostname and the name and version of each plugin and theme, commercial ones included, and for those with an update waiting the display name and new version. An outdated plugin is the usual way a WordPress site is broken into. |
| Leave out of the check | None | Only ones whose names must stay here | Folder names of plugins and themes that are neither sent to the server nor checked, one per line. A vulnerability in a plugin on this list is never reported to you. |
| Only send approved software | Off | On if the names of private software should stay here | Limits the vulnerability check to WordPress, plugins and themes hosted on wordpress.org and those you approve by folder name. What is not approved is not sent, and no vulnerability in it is reported to you. |
| Approved for the check | None | Only what you want checked | Folder names sent even though they are not on wordpress.org, one per line. Used only with the setting above. |
| Email me about new vulnerabilities | Off | On | Sends one email when something installed is found to have a known vulnerability. Otherwise a finding waits until somebody opens the Overview. |
| Send emails to | Site administrator address | A mailbox somebody reads | Who receives the weekly summary and the vulnerability email. Addresses separated by commas. Left empty, the emails go to the site administrator address, which on many sites nobody reads. |
| Activity log size | 5000 | 5000 | How many rows the activity log keeps before the oldest are removed. Daily totals are kept for over a year whatever this is. Raise it, to 20000 for example, if the log on a busy site covers less than a day. |
| Keep jail hits for | 7 days | 7 days | How many days of jail hits the admin screens can show. The jails themselves only look at the last few minutes. It only changes how far back you can look. Longer makes the table larger. |

The daily check is described in [Known vulnerabilities](vulnerabilities.md).

### Allowlist

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Never blocked | Your address at activation, unless it may be a proxy | Your fixed addresses only | Addresses and ranges that pass every check, whatever the blocklist, the jails or the country rule say. One address or CIDR per line. Add the office address you manage the site from and services that must always get through, such as an uptime monitor. Keep it short: an address on this list skips every check. |

Checked before everything else, including on `wp-login.php`. Addresses in
`TFWP_ALLOWLIST` are added to this list and cannot be edited on the screen.

### Login protection

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Two-factor authentication | Off until a user enrols | On for every administrator | A six-digit code from an authenticator app, asked for after the password. Each user switches it on for their own account in their profile. A stolen or guessed password is then not enough to sign in. Editors and shop managers should have it too. |
| One message for a wrong login | On | On | Says "The username or password is incorrect" whichever of the two was wrong. WordPress otherwise confirms which usernames exist, which is half of what an attacker needs. |
| Warn before a lockout | On | On | After a failed login, says how many attempts are left, and tells a locked-out visitor how long to wait. It saves real users from locking themselves out and from asking you why they cannot sign in. |
| Challenge on the login form | Off | On, once the keys are set | Adds Cloudflare Turnstile to the login, registration and lost-password forms. Needs the two Turnstile keys in wp-config.php. It stops automated login attempts that come from thousands of addresses, which no per-address limit can catch. If Cloudflare cannot be reached, the form still works. |
| Turn off XML-RPC | Off | On, if nothing uses XML-RPC | Refuses every XML-RPC method that needs a login, using the WordPress xmlrpc_enabled filter. Jetpack, the WordPress mobile apps and some publishing tools then stop working; pingbacks are still answered. Switch it on if nothing you use connects over XML-RPC: it closes a second way to guess passwords. Check Jetpack and your publishing tools first. |
| Close username listings | Off | On, if visitors need no author list | Answers a signed-out request for ?author=N with "not found" and refuses signed-out visitors the REST users listing. Switch it on if the site does not list its authors to visitors. A theme or block that reads the users listing stops showing them, and with plain permalinks the author pages stop working for signed-out visitors. |

Two-factor codes have no switch here: each user turns them on in their own
profile. The challenge does nothing until `TFWP_TURNSTILE_SITE_KEY` and
`TFWP_TURNSTILE_SECRET` are set. See [Login security](login-security.md).

### Country rule

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| List in use | Block list | Block list | Which of the two country lists the rule uses. With the block list, the countries on it are turned away and everyone else is let in. With the allow list, only the countries on it are let in and every other country is turned away. Both lists are kept; only one is used. Choose the allow list when every user is in a few known countries: it stops attacks from everywhere else at once, but anyone travelling is refused until their country is added. |
| Block list | Empty | Only countries nobody signs in from | The countries that are turned away while the block list is in use. Start typing a name or a two-letter code to find a country. Empty means nobody is turned away. List a country only when you are sure no user, customer or colleague connects from it, including when travelling. Your own country is refused when you save. |
| Allow list | Empty | Every country your users are in | The only countries that are let in while the allow list is in use. Start typing a name or a two-letter code to find a country. Empty means the rule is off, never that nobody is let in. Include everywhere your users, customers and colleagues connect from, including when travelling. Your own country is added when you save. |
| Country not known | Off | Off | Turns away a visitor whose country is not known. Only applies while the allow list is in use, and needs Cloudflare or your web server as the source, with your proxy listed if the country comes in a header. Switched on, nobody gets in without a stated country, which is the strictest rule. It also means that if the country stops arriving, every visitor is refused until you fix it or use the kill switch. |
| Where the country comes from | Threatfeed server | Cloudflare if the site is behind it | What tells the plugin which country a visitor is in: the Threatfeed server, Cloudflare, or a GeoIP module on your web server. Choose Cloudflare or your web server only when it reads "Seen on this request". A header is only believed from a proxy listed in TFWP_TRUSTED_PROXIES. Otherwise keep Threatfeed server, which needs no setup. |
| Applies to | Logins, XML-RPC and REST writes only | Logins, XML-RPC and REST writes only | Whether the country rule covers only logins, XML-RPC and REST writes, or every request to the site. That stops login attacks and still lets people in those countries read the site. Every request also turns away readers and customers there, and needs Cloudflare or your web server as the source. |
| Comments and contact forms | Off | Off | While Applies to is the login paths, also applies the country rule to comment and trackback posts and to the submissions of common contact-form plugins. Switch it on when spam or abuse through forms comes from countries you already turn away. With the Threatfeed server as the source it asks the server about each address that posts, which also blocks a listed one. |

The **Block list** and the **Allow list** are kept separately, and **List in
use** decides which one the rule uses. Switching between them changes nothing
in either list. Each list is a picker. Type a letter and it lists the
countries whose name or code starts with it; type more to narrow the list, or
type a two-letter code. Choose a country with the mouse or with the arrow keys
and Enter, and it is added as a tag you can remove again. Pasting a list such
as `CN, RU, KP` adds them all. Every code is on the
[Country codes](country-codes.md) page.

Under **Where the country comes from**, each option shows whether the current
request carries a country from that source. *My web server* has one more field,
**Variable or header name** (default `TF_COUNTRY`): the server variable or
header that holds the country. `TFWP_COUNTRY_HEADER` overrides the choice.

The full guide is [Country rule](country-rule.md).

### Crawler rule

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Turn away | Nothing ticked | Nothing ticked | Turns away crawlers that name themselves, in three groups: SEO and marketing crawlers, AI crawlers, and search engines other than Google, Bing and DuckDuckGo. Each group is ticked on its own. Tick a group only when those crawlers cost the site more than they bring. SEO and AI crawlers are safe to turn away on most sites. Tick other search engines only if nobody finds the site through them. |

Three tick boxes: **SEO and marketing crawlers**, **AI crawlers** and **Other
search engines**. See [The firewall](firewall.md#crawler-rule) for which
crawlers are in each and what the rule cannot catch.

### Jails

One row per jail, with these columns:

| Column | Default | Recommended | What it does |
|---|---|---|---|
| Enabled | On, except Request rate | On, except Request rate | Switches one detector on or off. A jail that is off counts nothing and bans nobody. Leave Request rate off until you have watched it in "Monitor only" and set its threshold above your busiest real visitor. |
| Monitor only | Off | Off | This one jail records what it would have banned and bans nobody, while the rest of the site enforces. Tick it for a jail that is banning real visitors on this site, while you adjust its threshold. |
| Threshold | Varies by jail | Keep the default | The weighted number of hits from one address, inside the window, that gets it banned. Lower is stricter and bans more real visitors who mistype a password. Raise it for a jail that bans people it should not. |
| Window (s) | Varies by jail | Keep the default | The number of seconds over which hits are added up. Older hits no longer count. A longer window catches slow attacks and is harder on real users who try again later. |
| Ban (s) | Varies by jail | Keep the default | How many seconds an address is banned for the first time it passes the threshold. Repeat offenders get longer bans through the escalation factor, so the first ban can stay short. |
| Maximum ban (s) | 604800, Request rate 86400 | 604800 (7 days) | The longest a ban can grow to, however many times the address comes back. Addresses change hands, so a ban that never ends eventually blocks somebody innocent. |
| Escalation factor | 4 | 4 | Each time an address is banned again, its ban is multiplied by this number, up to the maximum. With a one-hour first ban that gives 1 hour, 4 hours, 16 hours and so on. Set 1 to give the same ban every time. |

The defaults for each jail and what each one counts are in [Jails](jails.md).

### Edge export

| Setting | Default | Recommended | What it does |
|---|---|---|---|
| Targets | None | None | Also writes the blocklist to an nginx include file, a Cloudflare IP list, or both, so listed addresses are refused before WordPress runs. Switch a target on only if the site is attacked in volume and you manage the nginx server or the Cloudflare account. Each one needs setup outside WordPress first. |
| nginx include path | Under uploads | A path outside the web root | The file the nginx target writes. It is shown here and set with TFWP_EXPORT_NGINX_PATH in wp-config.php. The default is under uploads, which the web server will serve to anyone who asks for it. |
| nginx entry cap | 250000 | 250000 | The most entries written to the nginx file. Anything beyond it is counted as skipped. nginx handles a list this size without trouble. Lower it only if reloads become slow. |
| Cloudflare entry cap | 10000 | 10000 | The most entries sent to the Cloudflare list. Cloudflare rejects a list over your plan limit outright, so this must not be above the limit. It is 10,000 on a free plan. |
| Shortest IPv4 prefix | 8 | 8 | Ranges broader than this are never sent to nginx or Cloudflare. A smaller number means a larger range. It stops one bad feed row from blocking a huge part of the internet at the edge, where there is no appeal. A higher number is a stricter guard. |
| Shortest IPv6 prefix | 32 | 32 | The same guard for IPv6 ranges. A /32 is one provider's whole allocation. Nothing broader should ever be blocked in one row. |

The nginx include path is shown but not editable: where the plugin writes files
is decided by `TFWP_EXPORT_NGINX_PATH` in `wp-config.php`. See
[Edge export](edge-export.md).

## Connection on the settings screen

**Threatfeed → Settings → Connection** takes the server address and the API
key for sites that do not define them in `wp-config.php`. *Save and test* stores
them and asks the server whether it accepts the key.

- **`wp-config.php` wins.** If `TFWP_API_URL` or `TFWP_API_KEY` is defined, that
  field is locked on the screen and the constant is used.
- **The key is write-only.** After saving, the screen shows only its last four
  characters. To change it, paste a new one; an empty field keeps the saved key.
- **What is saved is sealed.** The address and key are encrypted together
  (AES-256-GCM) under a key made from the secret keys in `wp-config.php`
  (`AUTH_KEY` and the others). Someone who can read or write the database but
  not that file can neither read the key nor substitute their own server: a
  value they write does not open, and the plugin then reports that it is not
  connected instead of using it.
- **Changing the secret keys disconnects the site.** Rotating the WordPress
  secret keys makes the saved value unreadable. The screen says so; enter the
  address and key again.
- **A site with no secret keys in `wp-config.php`** keeps the sealing key in the
  database. The saved key is then only hidden from a casual read, and the
  screen says so. Define the secret keys, or the two constants, to close that.
- **The same address rules apply**: `https://` only unless `TFWP_ALLOW_HTTP_API`
  is set, no username, password or query string.
- **PHP needs OpenSSL with AES-256-GCM.** Without it the form is not offered
  and the constants are the only way.
- ***Remove saved connection*** deletes what was saved. Uninstalling the plugin
  does the same.

The diagnostics file reports where the address and key come from
(`wp-config.php` or the settings screen) and how the saved value is sealed. It
never contains either value.
