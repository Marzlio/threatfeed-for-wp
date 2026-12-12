# Configuration reference

Two places hold configuration. `wp-config.php` holds anything that decides who the plugin trusts or where it sends data, so that a database compromise cannot change it. The Settings screen holds everything else.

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
| `TFWP_PLUGIN_DIR` | no | absolute path | Only for the [must-use loader](firewall.md#must-use-loader-optional), when the plugin does not live in `wp-content/plugins/threatfeed-wp`. |
| `TFWP_COUNTRY_HEADER` | no | header or server variable name | Where your CDN or web server states the visitor's country as a two-letter code, for example `CF-IPCountry`. Optional: the same choice can be made on the Settings screen, and this constant overrides it. See [Country rule](country-rule.md). Only name a header your front end overwrites on every request: it is believed as stated. |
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

### Enforcement

| Setting | Default | What it does |
|---|---|---|
| Mode | Monitor | *Monitor* records what would have happened and blocks nothing. *Enforce* turns matching requests away with a 403. `TFWP_MODE` overrides it. |
| Block message | Access denied. | Plain text shown on the 403 page. |
| Minimum confidence | 90 | The confidence floor requested from the feed. Lower means a much larger download and a broader blocklist. |
| Sync interval | Hourly | Every 15 minutes, hourly, every 6 hours or daily. Changing it rebuilds the scheduled event. |

### Live lookups and reporting

| Setting | Default | What it does |
|---|---|---|
| Live lookups | On | Ask the server about an address the synced list does not cover. Only for logins, XML-RPC and REST writes, never for page views. |
| Cache a listed verdict for | 43200 s | How long a "listed" answer is kept. Long, because an attacking address usually keeps attacking. |
| Cache a clean verdict for | 7200 s | How long a "clean" answer is kept. Short, so an address listed later is not missed for long. |
| Report attackers upstream | On | Send addresses the jails ban to the server, batched every few minutes. This is what makes a detection here protect other sites. |
| Report blocked requests | On | Every fifteen minutes, tell the server which listed addresses were turned away and how often. Needs the setting above. |

### Summary email and history

| Setting | Default | What it does |
|---|---|---|
| Weekly summary email | Off | Once a week: requests blocked, from how many addresses, and anything needing attention. |
| Check for known vulnerabilities | On | The daily check described in [Known vulnerabilities](vulnerabilities.md). |
| Email me about new vulnerabilities | Off | One email when something installed gains a known vulnerability. |
| Send emails to | site admin address | Addresses separated by commas, used by both emails. |
| Decision log size | 5000 | Rows kept in the activity log. Daily totals are kept for over a year regardless. |
| Keep jail hits for | 7 days | How far back the status screen can show jail hits. The jails themselves only look at the last few minutes. |

### Allowlist

One address or CIDR per line. Checked before everything else, including on
`wp-login.php`. Your own address is added when the plugin is activated.

### Login protection

| Setting | Default | What it does |
|---|---|---|
| One message for a wrong login | On | Say "The username or password is incorrect" whichever was wrong, so the form does not confirm which usernames exist. |
| Warn before a lockout | On | After a failed login, say how many attempts are left, and tell a locked-out visitor how long to wait. |
| Challenge on the login form | Off | Cloudflare Turnstile on the login, registration and lost-password forms. Does nothing until `TFWP_TURNSTILE_SITE_KEY` and `TFWP_TURNSTILE_SECRET` are set. |

Two-factor codes have no setting here: each user switches them on in their own
profile. See [Login security](login-security.md).

### Country rule

| Setting | Default | What it does |
|---|---|---|
| Turn away these countries | empty | Two-letter codes separated by commas. Empty switches the rule off. Your own country is refused. |
| Where the country comes from | Threatfeed server | *Threatfeed server*, *Cloudflare* or *My web server*. Each option shows whether the current request carries a country from that source. `TFWP_COUNTRY_HEADER` overrides it. |
| Variable or header name | TF_COUNTRY | For *My web server*: the server variable or header that holds the country. |
| Applies to | Logins, XML-RPC and REST writes only | Or every request, which needs Cloudflare or the web server as the source. |

The full guide is [Country rule](country-rule.md).

### Jails

One row per jail: enabled, monitor only, threshold, window, ban length, maximum
ban and escalation factor. The defaults and what each jail counts are in
[Jails](jails.md).

### Edge export

| Setting | Default | What it does |
|---|---|---|
| Targets | none | nginx deny include, Cloudflare IP list, or both. |
| nginx entry cap | 250000 | Entries written before the rest are counted as skipped. |
| Cloudflare entry cap | 10000 | Cloudflare rejects a list over your plan limit outright, so this cannot usefully exceed 10,000 on a free plan. |
| Shortest IPv4 prefix | 8 | Blocks broader than this are never sent to the edge. |
| Shortest IPv6 prefix | 32 | As above, for IPv6. |

The nginx include path is shown but not editable: where the plugin writes files
is decided by `TFWP_EXPORT_NGINX_PATH` in `wp-config.php`. See
[Edge export](edge-export.md).
