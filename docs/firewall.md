# The firewall

![The Firewall tab: tools to test or block an address, and the addresses banned by this site](images/firewall-bans.png)

The firewall decides, for each request, whether the address it came from should
be turned away. It answers with a 403 and the block message; in monitor mode it
records the decision and lets the request through.

## How a request is judged

In this order, stopping at the first that applies:

1. **Never blocked.** WP-CLI and cron runs, addresses on the allowlist and
   signed-in administrators are let through whatever any list says.
2. **Banned by this site.** An address a jail banned, or one you blocked by
   hand. See [Jails](jails.md).
3. **On the synced blocklist.** The high-confidence part of your Threatfeed
   feed, downloaded on a schedule and checked with one indexed query.
4. **Live lookup.** For logins, XML-RPC calls and REST writes only, the
   Threatfeed server is asked about an address the synced list does not cover.
   The answer is cached, so a returning address costs nothing, and a cached
   "listed" answer blocks that address on any request.
5. **Country rule.** If you have set one. See [Country rule](country-rule.md).

The reason for a block is recorded in the activity log and counted under one of
five headings: shared blocklist, live lookup, local ban, country rule, rate
limit.

The firewall makes decisions about *addresses*, never about the contents of a
request. It is not a signature WAF and does not inspect request bodies.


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
