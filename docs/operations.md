# Running it: heartbeat, cron, multisite, updates and WP-CLI

The parts that keep the plugin working in the background, and the commands for driving it from a shell.

## Heartbeat

Every fifteen minutes the plugin tells the Threatfeed server it is alive and how
it is doing: version, mode, blocklist size, when it last synced, how many
reports are queued, how often the jails struck and banned in the last seven
days, and whether anything is paused. Without it the server only
hears from a site when there is a feed to pull or an attacker to report, so a
site that has quietly stopped working looks like a site having a quiet day.

What is sent is a small set of numbers and flags, plus what identifies the site
so the server can tell it apart and not block it: the hostname, the server's own
address, whether trusted proxies are declared, their ranges and the forwarded
header. It also carries the protection settings in force: the country rule (off,
block or allow), where it applies and its country codes, the crawler groups
turned away, the request-rate limit, whether the login challenge is on, the
release channel and whether this plugin auto-updates. Setting values only.
The last sync
and report errors are sent as a fixed code (`auth`, `rate_limited`,
`server_error`, `http_error`, `dns`, `connect`, `timeout`, `tls`, `network`,
`paused`, `feed_invalid`, `storage`, `bad_response`, `config`, `local`, `held`
or `other`); the full message stays in this site's diagnostics file and screens.
Nothing about visitors, users or content. On Linux, when host uptime can
be read, two more fields are included: `uptime_seconds`, the whole seconds the
host has been up (0 to 2147483647), and `uptime_scope` set to `host`. That is
the machine's uptime, not how long the PHP request has been running. The first
source is `/proc/uptime`. If that file is hidden or unreadable, the plugin uses
`btime` from `/proc/stat` when that yields a reliable value. If neither source
works, the value is unusable, or the two fields would make the status larger
than the server keeps, both are left out and the rest of the check-in is
unchanged. There is no separate setting for them.

The plugin sends at most 42 fields and 4096 bytes. The server keeps 48 fields
and the same number of bytes; update the server before the plugin, because an
older one drops what is over its limit. Inspect the payload locally before
sending it.

```sh
wp tfwp heartbeat --show
```

Each attempt is allowed 10 seconds, of which connecting (DNS, TCP and TLS) may
take 8. When WordPress uses cURL, the first attempt is sent over IPv4. If it
cannot resolve or connect, the retry lets cURL choose the address, so an
IPv6-only route still works. To skip the IPv4 attempt altogether:

```php
add_filter( 'tfwp_heartbeat_ipv4', '__return_false' );
```

The `tfwp_heartbeat_timeout` and `tfwp_heartbeat_connect_timeout` filters change
the two limits. The diagnostics file lists the last 32 attempts, each with its
outcome, whether it was the retry, the cURL error number, milliseconds taken,
both limits, the address family and the size of what was sent. A failure is
described by its HTTP status or cURL error number; the transport's own text is
not kept.

`wp tfwp heartbeat` sends one now. A failed attempt is retried once, still off
the request path. The kill switch stops it along with everything else. A
Threatfeed server that predates heartbeats is detected once and left alone for
a day; that answer is not retried. To switch it off:

```php
add_filter( 'tfwp_heartbeat_enabled', '__return_false' );
```

The watch list is fetched by the same sync as the blocklist, after it, with its
own failure back-off. *Threatfeed → Sync and reporting* shows its size, when it
was last confirmed and any error. Requests from it travel with the sightings
below, in batches of their own.

Sightings of blocked requests have their own fifteen-minute event,
`tfwp_blocks_flush`, so switching the heartbeat off does not stop them. Their own
switch is Settings → Report blocked requests, and the kill switch stops both.

## Diagnostics file

Threatfeed → Diagnostics → *Download diagnostics* gives you one text
file to send to whoever supports the site. It needs no shell access, which is
the point: on most hosting the plugin's own tables cannot be looked at any
other way.

The file holds versions, sync and report state, jail strikes and bans per day,
firewall blocks per day for thirty days, the scheduled tasks and when each is
next due, the size of each table, and how the plugin is set up: every setting,
each jail's thresholds, and which `wp-config.php` constants are set. It holds
counts, settings and timings only:

- no API key or secret, and for a `wp-config.php` constant only whether it is
  set, never its value (the mode is the one exception: `monitor` or
  `enforce`);
- the country codes on the country rule, but for the allowlist and the email
  recipients only how many entries there are;
- no username, email address or request path;
- the site's hostname, server address and proxy setup, in a section of their
  own; elsewhere any address in a stored error message is replaced with
  `<url>` or `<host>`;
- attacker addresses cut down to their network, for example `203.0.x.x`.

Nothing is sent anywhere. The file goes to the browser of the administrator who
asked for it. Jail strikes are only kept for the number of days set under
Settings → Keep jail hits for, so the per-day strike table goes back that far
and no further. From a shell, `wp tfwp diagnostics` prints the same text.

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
once every five minutes, and the Overview and the check-in both say when
this is happening. It still needs a visit to arrive, and a page cache that
answers without running PHP hides visits from it, so it is a safety net and not
a replacement. `add_filter( 'tfwp_cron_rescue', '__return_false' );` turns it
off.

The Overview lists each of the plugin's tasks that is more than twenty minutes
overdue, so late work shows without opening the diagnostics file.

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
*/15 * * * *  cd /var/www/example.com && /usr/local/bin/wp tfwp blocks --flush --quiet
30 4 * * *    cd /var/www/example.com && /usr/local/bin/wp tfwp export --quiet
```

Notes that matter:

- **Run it as the web server user** (`www-data`, `nginx`, the site's own user),
  not as root. The sync and the export write files, and files owned by root will
  break the next run made by PHP.
- Only one sync, one report flush and one export run at a time. A second one
  started while the first is running says so and exits; that is not an error.
- `wp tfwp sync` without `--force` sends the stored ETag, so an unchanged feed
  costs a 304 and nothing else. When the server offers a cursor and this site
  still holds a verified private feed copy, the next poll asks for a delta.
  An older server still gets the full download. Hourly is cheap. Use `--force`
  only to rebuild. See [Blocklist delta](#blocklist-delta).
- WP-CLI commands are never treated as visitor traffic, so a banned address in
  the table can never stop the site's own maintenance work.
- If you drive the event queue with `wp cron event run`, the sync interval comes
  from the settings screen. If you schedule `wp tfwp sync` directly, the crontab
  is the schedule and the setting only affects the WP-Cron fallback.

### The daily clean-up

Old hits, lapsed bans, reports and blocked-address counts are removed once a
day, in batches. Before it starts, the clean-up books itself again 15 minutes
later, and cancels that only when every part has finished. A run that is cut
short, or has more rows than one run takes, is therefore resumed rather than
left for a day. *Last cleanup* in the diagnostics file is the last run that
finished.

## Multisite

The plugin can be activated for one site of a network or for the whole network.
Either way each site is its own installation: its own blocklist tables, bans,
allowlist, settings, schedule and admin screens. A ban on one site is not a ban
on another.

- Network activation sets up every existing site (the first 200 at once, the
  rest on their first request) and every site created afterwards. Deleting a
  site drops its tables.
- The `wp-config.php` constants, including the API key and the kill switch,
  apply to every site.
- Each site syncs its own copy of the blocklist. On a large network that is a
  lot of rows; the [edge export](edge-export.md) from one site is the
  better way to protect all of them.
- Sites of a subdirectory network report as `example.com/site`, so the server
  can tell them apart.
- User accounts belong to the network, and so does two-factor enrolment.
- With WP-CLI, pass `--url=` to choose the site.

## WP-CLI

```
wp tfwp sync [--force] [--accept-smaller]           Download the feed and rebuild the blocklist
wp tfwp status [--format=]                          Everything: mode, kill switch, sync, jails, queue, export
wp tfwp heartbeat [--show]                          Check in with the server now, or print what would be sent
wp tfwp diagnostics                                 Print the diagnostics file (counts and settings, nothing private)
wp tfwp lookup <ip> [--format=]                     Ask the API about an address; says cache or api
wp tfwp check <ip> [--format=]                      Would this visitor be blocked, and why (no side effects)
wp tfwp bans [--limit=] [--format=]                 Recent bans, newest first, lapsed ones included
wp tfwp ban <ip> [--days=] [--reason=]              Ban an address now (403s even in monitor mode)
wp tfwp unban <ip>                                  Lift a ban and clear its hits and strikes
wp tfwp allowlist list|add|remove [<ip>]            Read or edit the never-blocked list
wp tfwp report-flush [--limit=]                     Send the queued reports now
wp tfwp report-retry-batch                          Queue held reports again as a new batch
wp tfwp report-discard-batch [--yes]                Delete held reports without sending them
wp tfwp export [--target=] [--dry-run]              Push the blocklist to the edge
wp tfwp export-status [--target=] [--format=]       Outcome of the last export run
wp tfwp blocks [--flush]                            What was turned away; --flush sends the counts now
wp tfwp summary [--send]                            The weekly summary, printed or emailed
wp tfwp vulnerabilities [--check] [--show]          Known vulnerabilities in what is installed
wp tfwp twofactor status | disable <user>           Who uses two-factor; switch it off for one account
wp tfwp disable | wp tfwp enable                    Create or remove the kill-switch file
```

`--format` accepts `table`, `json`, `csv` and `yaml`. `sync`, `report-flush` and
`export` exit non-zero on failure, so cron will tell you. The reporting table
under *Sync and reporting* can send, ban or unban a queued address without
WP-CLI.

A batch of reports is held when sending it again could count it twice, for
example after 48 hours without a receipt. Newer reports carry on. Look at the
reason, then send the held reports as new or discard them.

Reports still queued when the server address or API key changes are listed as
held too. They were collected for the other connection and are never sent to the
new one: discard them, or restore the old connection to send them. Like any
queued report they are dropped after 7 days.

## Optional health report

Threatfeed → Diagnostics → *Share a health report* can send one small
JSON document after an administrator approves the exact body. It is separate
from the heartbeat. Polling starts off. Hourly polling, once enabled, sends
only the site identifier and the plugin kind, and each requested upload still
needs approval. The body is blocklist size, sync failures, report queue size,
and whether the sync is stale or verified. No visitor address is in it.

It needs a separate 64-character hexadecimal key in `TFWP_DIAGNOSTICS_KEYS`,
mapped to the exact HTTPS API address and the site identifier shown on that
screen. Never reuse the client API key. Unsupported endpoints are left alone
for a day. The kill switch stops it. Removing the key and revoking it in the
portal ends it. The downloadable diagnostics file is a different thing and
stays on this site.

## Updates

The plugin is not on wordpress.org. Sites install and update from the releases
of the public repository, [threatfeed-for-wp](https://github.com/Marzlio/threatfeed-for-wp),
through WordPress's normal update machinery. This private tree is where the
plugin is developed. It is not the update source, and promoting a build into
the public repository is a separate step that is not part of an ordinary update.

- **Checking.** Whenever WordPress checks for plugin updates (about twice a day,
  and when you open the Plugins or Updates screen), the plugin asks GitHub for
  the release this site's channel allows and compares versions. A newer one
  appears as an ordinary "update available" notice.
- **Channel.** Settings → Release channel defaults to **Full release**, which
  is GitHub's latest non-prerelease. **Pre-release** lets that site see the
  newest GitHub release, including a candidate. The saved channel is stored
  separately from `TFWP_RELEASE_CHANNEL`, so removing the constant returns the
  site to the saved value. On multisite the channel is one network-wide
  setting that only a network administrator can change. Leave most sites on
  full release.
- **Installing.** Click *update now*, or use the standard *Enable auto-updates*
  link on the Plugins screen to have WordPress install new versions by itself.
  Auto-updates are off until you enable them, and they stay independent of the
  release channel.
- **What is installed.** The `threatfeed-wp.zip` attached to the release, never
  GitHub's automatic source archive. It is compared with the
  `threatfeed-wp.zip.sha256` published beside it, and a download that does not
  match, or a release without that file, is not installed.
- **Where it may come from.** Only
  `https://github.com/Marzlio/threatfeed-for-wp/releases/download/<tag>/threatfeed-wp.zip`,
  with no other host, path, query or credentials. GitHub answers with a
  redirect; each one is followed only to
  `release-assets.githubusercontent.com` or `objects.githubusercontent.com`,
  under `/github-production-release-asset`. If GitHub moves its downloads, or
  the repository is renamed, updates are refused until a newer copy of the
  plugin is uploaded by hand.
- **No unchecked updates.** *Update now*, bulk updates, auto-updates and
  `wp plugin update` all go through the same check, and an update that has not
  passed it is refused. The update screen says why, and Threatfeed → Activity
  records it as `update_refused`. The installed copy stays as it was.
- **What is not checked.** A zip you upload under Plugins → Add New, or an
  address you give `wp plugin install` yourself, is your own choice and is
  installed without a checksum: there is none to compare an uploaded file with.
  The check is part of this plugin, so it does not run while the plugin is
  deactivated or skipped with `wp --skip-plugins`.
- **Signing.** A checksum catches a damaged or swapped download, not someone who
  can publish releases. For that, make an Ed25519 key offline
  (`openssl genpkey -algorithm ed25519 -out release.pem`), put the public key
  (`openssl pkey -in release.pem -pubout -outform DER | tail -c 32 | base64`)
  in `TFWP_Updater::SIGNING_KEY` or the `TFWP_UPDATE_PUBLIC_KEY` constant, and
  for each release upload
  `openssl pkeyutl -sign -rawin -inkey release.pem -in threatfeed-wp.zip.sha256 | base64 -w0 > threatfeed-wp.zip.sig`
  beside the zip. No key is configured by default, and the private key belongs
  nowhere near the repository.
- **View details.** The popup on the Plugins screen shows the release notes for
  the version on offer, taken from `CHANGELOG.md`.
- **Checking by hand.** Threatfeed → Diagnostics → *Check for an
  update* skips the 12-hour cache. It does not install anything. If GitHub
  cannot be reached, the panel says so and keeps showing the last release it
  knew about.
- **Opting out.** `define( 'TFWP_DISABLE_UPDATES', true );` in `wp-config.php`
  stops the plugin looking for updates. If WordPress still holds an earlier
  offer and someone installs it, it is checked all the same.

On a site where WP-Cron is not running, WordPress's own automatic update run
does not fire either. The plugin's cron fallback covers its own tasks, not
WordPress's, so such a site updates only when an administrator clicks.

## Blocklist delta

A changed feed used to mean downloading the whole list again, about 6 MB and
400,000 lines. An unchanged feed is still a 304 from the stored ETag. A 0.3.1
server that sends none of the new headers keeps working that way.

Full sync and recovery downloads send `X-Feed-Want-Delta: 1`. A 0.3.2 server
then also sends `X-Feed-Contract: threatfeed.feed.delta.v1`,
`X-Feed-Generation`, `X-Feed-Cursor`, `X-Feed-Delta` and
`X-Feed-Membership-Hash` on the full feed. After a verified download the
plugin stores the ETag, generation, cursor and membership hash. An opted-in
200 without a cursor still installs the new body, stores its ETag, and clears
the old cursor and hash. An opted-in 304 without a cursor keeps the local
list. The next poll uses the full feed until a cursor arrives. The next poll with a cursor is
`GET /api/client/feed/{feed_type}/delta?since=<cursor>` with the same
`min_confidence` and `trailer` as the full download. The client key stays in
the Authorization header. The cursor is encoded with `rawurlencode()`.
`?token=` is not used.

The JSON body uses contract `threatfeed.feed.delta.v1` and one of three modes:

- **unchanged.** Keep the local list after the local membership hash matches.
  `entry_count` may be null. The imported row count is not compared, because
  over-broad CIDRs and unparsable values are skipped on import. Store the new
  `etag`, `cursor` and membership hash in both sync state and the cache
  metadata, keeping the verified content hash.
- **delta.** Apply `removed` then `added` to the private feed copy. Confirm
  the local count equals `entry_count` when that value is present, and confirm
  the membership hash. Only then import the result and store `etag`, `cursor`
  and `generation`. If the count or hash does not match, the patched list is
  discarded and the full feed is downloaded. A removed entry this site does
  not hold, or an added entry it already holds, is refused.
- **full.** Download `GET /api/client/feed/{feed_type}` without
  `If-None-Match`, still sending `X-Feed-Want-Delta: 1`. Do not apply
  `added` or `removed`. Do not store the JSON ETag as a validator.

The membership hash trims each line, drops blank and `#` lines, removes
duplicates, sorts bytewise, ends every line with a newline, and is the
SHA-256 lowercase hex of that text. The sort is done in fixed-size chunks
on disk so a large feed does not have to fit in memory. If those temporary
files cannot be written, the previous list is kept. A change to the client's stored country
or AbuseIPDB filters is not a cursor mismatch; those filters are not bound
to the cursor. The server returns a normal delta or `unchanged` for the new
list. A cold opted-in download may wait for the first byte until the origin
cache is built; the feed timeout covers that wait.

If the delta request fails or the JSON is unusable, the plugin falls back to
the full feed in the same run, except after 401, 403, 429, 503 or an open
circuit breaker. That includes 410, 413, 414, 500, truncation and timeouts.
A delta 429 or 503 backs off, following `Retry-After` when it is sent, and
keeps the current list and cursor. A recovery full download omits
`If-None-Match` so a 304 cannot leave the site on a stale list. `mode=full`
does not store the returned ETag as a validator.

A list already in place is changed only where the new one differs, in one
transaction. A first import, a change to more than half the list or 50,000
ranges, or a table that is not InnoDB, builds a new table and swaps it in.

The membership hash of a full download is checked before the live table is
changed. A mismatch keeps the previous table, ETag, cursor and cache. A 0.3.1
server that sends no membership hash is imported without building that hash.

A 304 with no usable private cache is not treated as a hash mismatch. When no
private cache can be kept, the stored ETag is enough, and a stored membership
hash is compared when one exists. If a cache is possible but missing, one
recovery download is allowed.

The feed copy is kept only in a private directory, one file per site, with the
ETag, confidence floor and a content hash stored beside it. Those are checked
before the copy is used. If no private directory is writable, the plugin does
not keep a cache under `wp-content/uploads` and downloads the full feed
instead. The copy is removed on uninstall.
