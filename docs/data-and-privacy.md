# What it stores and what it sends

What the plugin keeps in the site's database, and what leaves the site.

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

## What leaves the site

Everything below goes to your own Threatfeed server unless it says otherwise.
The kill switch stops all of it.

| What | When | What is in it | Switch |
|---|---|---|---|
| Blocklist download | On the sync schedule | The site's client token. Nothing about visitors. | Cannot be off while the plugin is in use |
| Live lookup | A login, XML-RPC call or REST write from an address not already known | That visitor's address | Settings → Live lookups |
| Attacker report | When a jail bans an address, or you block one by hand | The address, the kind of attack, a short reason and the jail's evidence | Settings → Report attackers upstream |
| Block counts | Every fifteen minutes, with the heartbeat | Listed addresses this site turned away, and how many requests each made | Settings → Report blocked requests |
| Heartbeat | Every fifteen minutes | Version, mode, counters, flags and the site's hostname. See [Heartbeat](operations.md#heartbeat). | The `tfwp_heartbeat_enabled` filter |
| Vulnerability check | Daily, and after an install or update | Names and versions of WordPress and of plugins and themes that come from wordpress.org | Settings → Check for known vulnerabilities |

Two things go to other services:

- **GitHub**, when WordPress checks for updates: a request for the latest
  release. It carries the plugin version in the user agent and nothing about the
  site. `TFWP_DISABLE_UPDATES` stops it.
- **Cloudflare**, only if you switch on the login challenge: the visitor's
  browser loads Turnstile, and the site asks Cloudflare whether the challenge was
  passed.

Never sent: passwords, page contents, the paths visitors requested, or anything
about visitors who were let through.
