# What it stores and what it sends

See [optional private UTC summaries](daily-reporting.md) for the separate daily reporting consent.

What the plugin keeps in the site's database, and what leaves the site.

## What it stores

Tables (all prefixed with your `$table_prefix`):

| Table | Contents |
| --- | --- |
| `tfwp_blocklist` | Synced ranges as `VARBINARY(16)` start/end pairs |
| `tfwp_blocklist_import` | Staging table; exists only during an import |
| `tfwp_events` | One row per detected hit, pruned after 7 days (a setting, 1 to 90) |
| `tfwp_bans` | One row per banned address, with expiry. Empty in monitor mode |
| `tfwp_report_queue` | Deduplicated reports with a random local observation ID in the evidence JSON. The ID changes on every queue write and stays off the wire. |
| `tfwp_log` | The decision log. One row per decision, the same decision about the same address at most once a minute, pruned daily to 5,000 rows (a setting) |
| `tfwp_block_days` | Requests turned away per day and reason, kept 400 days |
| `tfwp_block_ips` | Requests turned away per address, kept 30 days |
| `tfwp_rate` | Short-lived request counters for the rate limit |

User meta `tfwp_2fa_*` holds each enrolled user's encrypted two-factor secret
and hashed backup codes. Uninstalling removes it.

For IPv6 the events and bans tables hold the /64, not the single address.

A failed login records only whether the username exists, never what was typed:
people type passwords into that box. Expired bans are kept for seven days.

Options: `tfwp_settings`, `tfwp_sync_state`, `tfwp_report_state`,
`tfwp_heartbeat_state`, `tfwp_report_pending_batch` (the outstanding request,
original queue values including any local observation ID, snapshot version,
and whether to mark it sent or remove it, plus the
receipt ID, status, version and counts once acknowledged, kept until the
queue update finishes), `tfwp_diagnostic_state`
(optional health-report polling, the current request id and the last 20 local
activity lines of time, action and status), `tfwp_db_version`, `tfwp_cleanup_at`,
and `tfwp_lock_*` rows while a sync, report flush, export or health-report send
is running. `tfwp_decision_log` is the old log, kept only until the table exists.
The report pause and failure counters share `tfwp_report_state` with the
last outcome. They expire logically after an hour and can remain there
until the next update. Other circuit breakers, lookup verdicts and jail
bookkeeping use transients. The plugin checks the saved settings and
sealed connection in the database when updating the queue. It keeps the
comparison values local.

The feed is downloaded to a private folder in the system temp directory while it
is imported (`TFWP_DATA_DIR` to choose another), and deleted afterwards. After a
successful import a per-site copy may be kept in that same private folder so a
later poll can apply a delta. The copy is not written under
`wp-content/uploads/`. If no private folder is writable, no copy is kept. Only
the nginx export, if you use it without `TFWP_EXPORT_NGINX_PATH`, is written
under `wp-content/uploads/threatfeed-wp/`.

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
| Blocklist download | On the sync schedule | The site's client token, in a header. Nothing about visitors. A full download also asks for a delta cursor. A delta request also sends the cursor of the feed this site already holds. | Cannot be off while the plugin is in use |
| Live lookup | A login, XML-RPC call or REST write from an address not already known | That visitor's address | Settings → Live lookups |
| Attacker report | When a reporting detector crosses its threshold, even in monitor mode | Site identifier, address or prefix, category and numeric evidence. Manual bans stay local. | Settings → Report attackers upstream |
| Block counts | Every fifteen minutes, with the heartbeat | Listed address matches and counts, including monitor-mode matches | Settings → Report blocked requests |
| Heartbeat | Every fifteen minutes | Version, mode, counters, flags, the site's hostname, the server's own address, whether trusted proxies are declared, their ranges and the forwarded header they are read from. No visitor address. On a Linux host whose uptime can be read from `/proc/uptime` or `/proc/stat`, also whole seconds of host uptime and the scope `host`. Both uptime fields are omitted when no reliable value exists. For compatibility the plugin targets at most 40 status fields and 4096 bytes of that map. See [Heartbeat](operations.md#heartbeat). | The `tfwp_heartbeat_enabled` filter. No separate uptime setting. |
| Health report | Only after an administrator approves the displayed JSON | Site identifier, plugin kind, blocklist size, sync failure count, report queue size, and whether the sync is stale or verified. No addresses. | `TFWP_DIAGNOSTICS_KEYS` plus the Diagnostics buttons. Polling starts off. See [Optional health report](operations.md#optional-health-report). |
| Vulnerability check | Daily, and after an install or update | The site's hostname, and the names and versions of WordPress and of every installed plugin and theme, commercial and private ones included, except those that update from somewhere else or are excluded | Settings → Check for known vulnerabilities, and Leave out of the check |

Two things go to other services:

- **GitHub**, when WordPress checks for updates: a request for the latest full
  release, or for the recent releases list when this site is on the pre-release
  channel. It carries the plugin version in the user agent and nothing about the
  site. `TFWP_DISABLE_UPDATES` stops it.
- **Cloudflare**, only if you switch on the login challenge: the visitor's
  browser loads Turnstile, and the site asks Cloudflare whether the challenge was
  passed.

Never sent: passwords, page contents, the paths visitors requested, or anything
about visitors who were let through.
