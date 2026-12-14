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
  shows this, *every jail on the site is silently useless*, and the status screen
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
button on the status screen) still writes a row and 403s that address.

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
complete. If the shrink is genuine, press **Accept smaller feed** on the Status
page or run `wp tfwp sync --accept-smaller`. Changing the confidence floor in the
settings is recognised as a deliberate change and is not refused.

## Syncs stopped happening and lookups return "unknown"

Repeated API failures open a circuit breaker per operation (feed, lookup,
report), so an outage costs one timeout every few minutes instead of one per
request. The Status page and `wp tfwp status` show which are paused, for how
long, and the error that caused it. It clears itself, and **Sync now** or
`wp tfwp sync` tries straight away regardless. Every API failure fails *open*:
an unreachable Threatfeed never blocks a visitor.

What the common errors mean:

- *"rejected the API key (HTTP 401)"*: the key is wrong. Paste it again under
  Settings → Connection, or correct `TFWP_API_KEY`.
- *"can no longer be read"*: the address and key were saved on the settings
  screen and the secret keys in `wp-config.php` have since changed. Enter them
  again.
- *"refused this key (HTTP 403)"*: the key is inactive, or the client is not
  allowed the `bad_ip_list` feed. Fix it in the Threatfeed admin portal.
- *"rate limiting this site (HTTP 429)"*: the plugin waits as long as the server
  asked and tries again. Several sites sharing one key, or one site behind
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
A batch that was sent without an answer coming back is sent again unchanged,
with the same batch id, so the server counts it once.

## An attacker I banned is not blocked on my other sites

A report is a claim, not a block. It waits for a second site to report the same
address or for staff to approve it in the Threatfeed admin portal. Once approved
it is on the list this plugin pulls, and each site blocks it after its next
sync. An address that only another kind of sensor reported (a honeypot, for
example) may be below the confidence floor in the settings; lower the floor to
include those.

## The server does not show this site as healthy

The plugin checks in every fifteen minutes through WP-Cron. On a site with few
visitors that may not run; add `wp tfwp heartbeat` to a real cron entry. The
kill switch stops the heartbeat, and so does a server that predates it
(`wp tfwp heartbeat` says which).
