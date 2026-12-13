# Running it: heartbeat, cron, multisite, updates and WP-CLI

The parts that keep the plugin working in the background, and the commands for driving it from a shell.

## Heartbeat

Every fifteen minutes the plugin tells the Threatfeed server it is alive and how
it is doing: version, mode, blocklist size, when it last synced, how many
reports are queued, how often the jails struck and banned in the last seven
days, and whether anything is paused. Without it the server only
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

## Diagnostics file

Threatfeed → Status → Diagnostics → *Download diagnostics* gives you one text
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
- not the site's name or address, and any address in a stored error message is
  replaced with `<url>` or `<host>`;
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

## Updates

The plugin is not on wordpress.org. It updates from the releases of the public
GitHub repository, through WordPress's normal update machinery.

- **Checking.** Whenever WordPress checks for plugin updates (about twice a day,
  and when you open the Plugins or Updates screen), the plugin asks GitHub for
  the latest release and compares versions. A newer one appears as an ordinary
  "update available" notice.
- **Installing.** Click *update now*, or use the standard *Enable auto-updates*
  link on the Plugins screen to have WordPress install new versions by itself.
  Auto-updates are off until you enable them.
- **What is installed.** The `threatfeed-wp.zip` attached to the release, never
  GitHub's automatic source archive.
- **View details.** The popup on the Plugins screen shows the release notes for
  the version on offer, taken from `CHANGELOG.md`.
- **Checking by hand.** Threatfeed → Status → Diagnostics → *Check for an
  update* skips the 12-hour cache. It does not install anything. If GitHub
  cannot be reached, the panel says so and keeps showing the last release it
  knew about.
- **Opting out.** `define( 'TFWP_DISABLE_UPDATES', true );` in `wp-config.php`
  stops the plugin contacting GitHub at all.

On a site where WP-Cron is not running, WordPress's own automatic update run
does not fire either. The plugin's cron fallback covers its own tasks, not
WordPress's, so such a site updates only when an administrator clicks.

The download is trusted because it comes from the release over HTTPS. The
plugin does not verify a signature or checksum on the zip.
