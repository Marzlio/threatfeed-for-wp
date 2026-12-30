# Troubleshooting

## Everyone is being blocked, or nobody is being blocked

Both are almost always the same cause: **the trusted-proxy configuration is
wrong**, so the plugin is not resolving the address it thinks it is. Read
[Trusted proxies](proxies.md#trusted-proxies-read-this-one) — the failure directions are
described there in full. Quickly:

- **Everyone blocked, one address in the bans table that is your CDN or load
  balancer.** All traffic was counted as one visitor. Declare the proxy in
  `TFWP_TRUSTED_PROXIES` and name the forwarded header in
  `TFWP_CLIENT_IP_HEADER`. Then `wp tfwp unban <that address>`.
- **Nobody blocked, and the decision log contains `jail_skipped_private`.** This
  is the specific signal that the plugin is resolving visitors to private
  addresses — the jails reached their thresholds and refused to act, because
  banning a private address means banning your own infrastructure. While the log
  shows this, *every jail on the site is silently useless*, and the Overview
  raises it as an admin notice for that reason. Add the local proxy
  (`127.0.0.1`, your container network) to `TFWP_TRUSTED_PROXIES` and set
  `TFWP_CLIENT_IP_HEADER` to the header it sends.
- **Nobody blocked, and no `jail_skipped_private`.** Check the mode: monitor mode
  blocks nothing by design. `wp tfwp status` says which mode you are in.
- **The settings look right and it still resolves the wrong address.** Your web
  server may be rewriting `REMOTE_ADDR` from proxy headers before PHP runs, which
  no plugin setting can override. See
  [Your web server may have already rewritten the address](proxies.md#your-web-server-may-have-already-rewritten-the-address).

## I have locked myself out

Create `wp-content/threatfeed-wp-disabled` over FTP, or add
`define( 'TFWP_DISABLE', true );` to `wp-config.php`. Either takes effect
immediately with no database access. Then get back in, allowlist your address,
and work out what happened from the decision log before switching enforcement
back on.

## The bans list is empty

If the site is in monitor mode, an empty list is usually correct: jail trips do
not write ban rows. Look for `jail_would_ban` in the decision log to see what
enforcement would have banned. A manual Block (`wp tfwp ban`, or the Block
button on the Firewall tab) still writes a row and 403s that address.

## The blocklist has no rows

Run `wp tfwp status` and read `sync_last_status`:

- `never run` — nothing has driven the cron. See
  [Cron](operations.md#cron-wp-cron-is-not-enough), then `wp tfwp sync --force`.
- `error` — `sync_last_error` says why. A missing server address or API key
  (set them under Threatfeed → Settings → Connection, or as `TFWP_API_URL` and
  `TFWP_API_KEY`), an HTTP 401 (bad key), or a timeout on a slow host.
- `ok` with a low row count — the confidence floor may be too high for your
  feed. Lower it in the settings and force a sync.

Every download is checked against the entry count the server sends at the end of
the feed, so a download that was cut off is rejected and the previous list is
kept. `sync_download_verified` in `wp tfwp status` says whether the last import
was checked that way (an older Threatfeed server sends no count).

The import also refuses to swap in a list less than half the size of the one it
already has. That message names both numbers and says whether the download was
complete. If the shrink is genuine, press **Accept smaller feed** under **Sync and
reporting** or run `wp tfwp sync --accept-smaller`. Changing the confidence floor in the
settings is recognised as a deliberate change and is not refused.

## Syncs stopped happening and lookups return "unknown"

Repeated API failures open a circuit breaker per operation (feed, lookup,
report), so an outage costs one timeout every few minutes instead of one per
request. **Sync and reporting** and `wp tfwp status` show which are paused, for how
long, and the error that caused it. It clears itself, and **Sync now** or
`wp tfwp sync` tries straight away regardless. Every API failure fails *open*:
an unreachable Threatfeed never blocks a visitor.

A report retry checks the saved pause after taking the queue lock. If it cannot
read the saved status, it leaves the pending request in place. Check database
availability before retrying. The pending request keeps its original ID.

What the common errors mean:

- *"rejected the API key (HTTP 401)"*: the key is wrong. Paste it again under
  Settings → Connection, or correct `TFWP_API_KEY`.
- *"can no longer be read"*: the address and key were saved on the settings
  screen and the secret keys in `wp-config.php` have since changed. Enter them
  again.
- *"refused this key (HTTP 403)"*: the key is inactive, or the client is not
  allowed the `bad_ip_list` feed. Fix it in the Threatfeed admin portal.
- *"rate limiting this site (HTTP 429)"*: the plugin honors the requested
  retry delay up to 24 hours. Several sites sharing one key, or one site behind
  several outgoing addresses, can also hit the server's session limit; give each
  site its own key.
- *"answered with a redirect"*: the server address is not the final address.
- *"must start with https://"*: plain http is refused; see
  `TFWP_ALLOW_HTTP_API`.

If the blocklist has not synced for a day, every admin page says so, with the
number of failed attempts and the last error.

## The sync says the download was cut off, or the counts do not match

The server sends the number of entries at the end of the feed, and the plugin
refuses a download that stops before it or disagrees with it. The previous list
stays in place. It is nearly always a proxy or a timeout between the site and
the API; the next sync tries again.

## Live lookups never seem to happen

By design. A lookup is only attempted for requests where a round trip is worth
it: a POST to `wp-login.php`, XML-RPC, or a REST write. Ordinary page views never
trigger one, and a cached verdict — of either kind — skips it too.

## The export wrote the file but nothing is blocked at the edge

Either the `include` line is missing from your nginx configuration, or nginx has
not been reloaded since the file was written. Check both; `nginx -T` will show
you whether the deny lines are actually in the running configuration.

## The Cloudflare export fails

- *"not configured"* — one of the three `TFWP_CF_*` constants is missing.
  `wp tfwp export-status --target=cloudflare` names the ones it cannot see.
- *HTTP 404* — the list id does not exist, or the token cannot see that account.
- *HTTP 403* — the token lacks rules-list write permission.
- Over the plan limit — lower the Cloudflare entry cap in the settings.

## Reports are queued but never sent

Check that reporting is enabled and the credentials are set
(`wp tfwp status`), then `wp tfwp report-flush` and read the error.

Reports are kept through an outage, a throttle or a rejected key, and sent once
the cause is fixed. A report is removed only when the server acknowledges it, or
when the server refuses it as invalid five times, or when it has waited a week.
If the reply is lost or the worker changes during a request, more than one
HTTP request can carry the same batch ID and payload. Within the receipt
window the server uses that ID to return the original result. A second
transport attempt does not mean a second local penalty or a second server
record. Once HTTP or mail has been handed to WordPress, the plugin cannot
recall it.

If the plugin cannot read the queue or pending report batch, check the
WordPress database connection, options table and report queue table. The
plugin keeps the pending batch ID on a failed read. If it cannot confirm
removal of a completed batch, it withholds the success notice and alert.
After the database recovers, let the next scheduled flush retry.

The plugin saves a definitive refusal (HTTP 400, 413 or 422) before it
updates the queue. A local retry uses that saved result without sending the
batch again. Each refusal counts once against an unchanged observation.
Older snapshots without an attempt count receive no new penalty. A newer
observation keeps the row's previous count and can leave in its own batch.
If two flushes overlap, the database checks which worker owns the queue
when applying each update. The same check protects the pending request,
status and report pause. If a flush cannot verify ownership or the saved
settings, retry from a fresh request. If the error persists, check the
options cache, the database connection and the clocks on both servers.
A configuration constant changed in a file only takes effect in a new
PHP request. Let existing requests finish before changing such credentials.

A failed queue read appears in report status. An empty manual selection
cannot confirm recovery for a scheduled flush. When a local hold clears
after a key change, the plugin clears the hold without recording a new
successful submission. A failed status write can leave the earlier status
visible even after the queue changed. Check the queue before retrying.

If the credentials change while a saved refusal still needs a local update,
the plugin holds the affected observations for reconciliation. Once the old
observations have changed or their attempts have been recorded, the old
refusal can close without sending an alert to the new recipient.

If the server acknowledged a batch but the local update was incomplete,
let the next flush finish that update. Once a valid receipt is saved, this
step sends nothing. The following flush can send newer observations.
Manual reports still get a sent marker when a scheduled flush finishes them.
Even an identical observation in the same second gets a fresh local ID.
After a key change, a saved receipt can close locally once the plugin verifies
that no unchanged rows still need processing. It skips the old batch alert.
An unconfirmed request still requires the original destination and credentials.

If a saved snapshot predates observation IDs, an identical queued row may
represent another observation. The plugin leaves that row in place for
reconciliation. The same applies after a key change if the original rows
still await a local update.

If the receipt window expired, the saved receipt cannot be verified, or the
saved payload is missing, pause manual retries. Missing payloads can occur
after upgrading from 0.2.11 or 0.3.0-rc.1 with a
send still awaiting a reply. Those versions saved the batch ID and row IDs
without the original payload.

Back up the database and ask the Threatfeed operator to check the receipt
for that batch before resending or discarding anything. Do not delete the
pending option to force a new ID. Resolve this promptly. The retry window
is 48 hours from the first attempt and normal queue cleanup still applies.

## The server does not show this site as healthy

The plugin checks in every fifteen minutes through WP-Cron. On a site with few
visitors that may not run; add `wp tfwp heartbeat` to a real cron entry. The
kill switch stops the heartbeat, and so does a server that predates it
(`wp tfwp heartbeat` says which).

Host uptime is optional. A Windows site, a host that hides both `/proc/uptime`
and `/proc/stat`, or a value the plugin will not send, still checks in. The
absence of `uptime_seconds` is not a failed heartbeat. `wp tfwp heartbeat --show`
prints the body that would be sent, including those two fields only when both
are present. A failed send is tried once more.

## Health-report sharing says unavailable

The heartbeat and the downloadable diagnostics file keep working. Sharing needs
its own key: `TFWP_DIAGNOSTICS_KEYS` in `wp-config.php`, an HTTPS API address,
and the site identifier exactly as Diagnostics shows it. The client API key is
not accepted in that map. Polling starts off. A server without the endpoint is
left alone for a day after one try. Stop polling to discard a pending request.
See [Optional health report](operations.md#optional-health-report).

## Plugin updates do not appear

Updates come from the public GitHub Releases, not from this site's database and
not from wordpress.org. The default channel is the latest full release, so a
GitHub prerelease stays hidden until Settings → Release channel is set to
Pre-release, or `TFWP_RELEASE_CHANNEL` is `prerelease` in `wp-config.php`.
Threatfeed → Diagnostics → *Check for an update* skips the 12-hour cache and
does not install anything. If GitHub cannot be reached, the last known release
stays on screen. `define( 'TFWP_DISABLE_UPDATES', true );` stops the check. A
site whose WP-Cron never runs does not install automatic updates until an
administrator does. Auto-updates are a separate switch from the release
channel. See [Updates](operations.md#updates).

## An attacker I banned is not blocked on my other sites

A report is a claim, not a block. It waits for a second site to report the same
address or for staff to approve it in the Threatfeed admin portal. Once approved
it is on the list this plugin pulls, and each site blocks it after its next
sync. An address that only another kind of sensor reported (a honeypot, for
example) may be below the confidence floor in the settings; lower the floor to
include those.
