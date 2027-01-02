=== Threatfeed WP ===
Tags: security, firewall, blocklist, two-factor, login security
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.3.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Monitor or enforce your Threatfeed blocklist and report local attack observations for review.

== Description ==

Threatfeed WP connects a WordPress site to a Threatfeed server that you run. It has two halves, which are useful independently.

* **Enforcement.** A synced blocklist of high-confidence addresses is checked on every request, with a cached live lookup for logins, XML-RPC calls and REST writes.
* **Detection.** Six jails watch for failed logins, XML-RPC abuse, probe scanning, username enumeration, REST authentication abuse and request floods. Five detectors can report threshold crossings even in monitor mode. The optional request-rate detector stays local. Automatic bans require enforcement.

Around those two:

* Counts of everything the firewall turned away, with a 30-day chart and a dashboard widget.
* Two-factor login codes for any account, an optional login challenge, and login messages that do not confirm which usernames exist.
* A daily check of the installed WordPress, plugin and theme versions against published vulnerabilities.
* An optional country rule, for the login paths or the whole site: turn chosen countries away, or let only chosen countries in.
* An optional export of the blocklist to nginx or Cloudflare.

The plugin starts in monitor mode, where it records what automatic protection would have blocked. Explicit local manual bans still apply. Signed-in administrators and the allowlist are never blocked.

A Threatfeed server and a client API key are required. The plugin does nothing useful without them.

Every guide is available inside wp-admin under Threatfeed → Documentation, and in the `docs` folder of the plugin.

== Installation ==

1. Upload the `threatfeed-wp` folder to `wp-content/plugins/`, or upload the zip under Plugins → Add New → Upload Plugin.
2. Activate the plugin. Your current address is put on the allowlist.
3. Go to Threatfeed → Settings and enter your server address and the client key for this site under Connection, then press Save and test. If you can edit `wp-config.php`, defining them there instead is the stronger choice, and overrides the screen:

`define( 'TFWP_API_URL', 'https://threatfeed.example.com' );`
`define( 'TFWP_API_KEY', 'your-client-api-key' );`

4. If the site is behind Cloudflare, a load balancer or another proxy, set the trusted proxies before anything else. See the "Visitor addresses and proxies" guide.
5. Leave the mode on Monitor, read the activity log for a few days, then switch to Enforce under Threatfeed → Settings.

== Frequently Asked Questions ==

= Where is the documentation? =

In wp-admin under Threatfeed → Documentation. Each tab and the Settings screen also link to the guide that explains them. The guides ship with the plugin, so they match the version you run.

= How do I switch everything off quickly? =

Run `wp tfwp disable`, or create an empty file named `threatfeed-wp-disabled` in `wp-content`, or add `define( 'TFWP_DISABLE', true );` to `wp-config.php`.

= Can it lock me out? =

Signed-in administrators and allowlisted addresses are never blocked, your own address is allowlisted on activation, and the country rule never turns away the country you are connecting from. If it still happens, use the kill switch above.

= How does it update? =

From the GitHub Releases of the plugin's repository, through the normal Plugins screen. Automatic updates use the standard WordPress per-plugin switch and are off until you turn them on. `define( 'TFWP_DISABLE_UPDATES', true );` stops the check.

= Is it translated? =

Not yet. The admin screens are in English.

== External services ==

Daily UTC totals are a separate opt-in. They stay off by default and are a restricted private preview for provisioned sites only. They do not activate community reporting. See docs/daily-reporting.md.

This plugin sends data to services outside the site. The full list, with what is sent and the setting that controls each item, is in the "What it stores and what it sends" guide.

= Your Threatfeed server =

The server whose address you enter under Connection or in `TFWP_API_URL`, which you or your provider run. The plugin cannot work without it.

* Blocklist download, on the sync schedule: the site's client key.
* Watch list download, on the same schedule: the site's client key.
* Live lookup, for a login, XML-RPC call or REST write from an unknown address: that visitor's IP address.
* Attacker reports include the site identifier, address or prefix, category and structured detector evidence. They can be sent in monitor mode. Manual bans stay local.
* Block counts and heartbeat, every fifteen minutes: listed address matches (including monitor mode, and visits from watched addresses that were not blocked) with their request counts, the plugin version, mode, counters, the site's hostname, the server's own address and proxy setup, and the protection settings (country rule and its country codes, crawler groups, request-rate limit, login challenge, release channel and auto-update). The heartbeat also carries the size of the watch list and when it was last confirmed. The plugin sends at most 42 status fields and 4096 bytes of the status map. No visitor, user or page content is included.
* Optional health report, only after an administrator approves the displayed JSON: site identifier, plugin kind, blocklist size, sync counters and queue size. It needs a separate diagnostics key. Polling starts off.
* Vulnerability check, daily: the site's hostname and the names and versions of WordPress and of every installed plugin and theme, commercial and private ones included, except those that update from somewhere other than wordpress.org or that you exclude. Where WordPress already knows of an update for one of these, its display name and the new version are sent too.

Terms and privacy are those of whoever operates that server.

= GitHub =

When WordPress checks for plugin updates, the plugin asks the GitHub API for the latest release of its repository. The request carries the plugin version and nothing about the site or its visitors. `TFWP_DISABLE_UPDATES` stops it. [GitHub terms of service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), [GitHub privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

= Cloudflare Turnstile =

Only if you switch on the login challenge. The visitor's browser loads the Turnstile script from Cloudflare on the login, registration and lost-password forms, and the site sends the visitor's response token and IP address to Cloudflare to confirm the challenge was passed. [Cloudflare terms](https://www.cloudflare.com/website-terms/), [Cloudflare privacy policy](https://www.cloudflare.com/privacypolicy/).

= Cloudflare API =

Only if you configure the Cloudflare edge export. The blocklist addresses are sent to an IP list in your own Cloudflare account, using the API token you set in `wp-config.php`.

== Optional diagnostic sharing ==

Obtain a separate 64-character hexadecimal diagnostics key for each site from the portal.
In wp-config.php before WordPress loads, map the exact HTTPS API base URL and site identifier shown on Diagnostics.
Use a protected environment variable for each key. Never reuse the client API key.

`define( 'TFWP_DIAGNOSTICS_KEYS', array( 'https://api.example.org' => array( 'example.org' => getenv( 'SITE_DIAGNOSTICS_KEY' ) ) ) );`

For subdirectory networks use the displayed identifier including its path. Use a distinct variable for every site.
Diagnostics offers one-time sending and optional hourly requests. Polling shares the instance and kind.
Each upload requires a local administrator to approve the displayed JSON. If values change, review again.
The last 20 activity entries contain only UTC time, action and status. Clear them on Diagnostics.
Stop polling to discard pending requests. Remove the key and revoke it in the portal to end enrollment.
Unsupported endpoints back off for a day. Existing heartbeat, protection and local downloads remain independent.

== Changelog ==

= 0.3.5 =
Listed visitors from countries your server excludes from blocking are now counted and shown as "Seen from excluded countries (not blocked)". They are never blocked for being listed. It is on by default once the server offers the list, and can be switched off under Settings.

= 0.3.4 =
The blocklist sync now writes only the addresses that changed instead of replacing its whole table.

= 0.3.2 =
Sites stay on the latest full release unless pre-release is enabled. Auto-updates stay a separate switch. The heartbeat can report host uptime when `/proc/uptime` is hidden, and a failed check-in is tried once more. A changed blocklist can be fetched as a delta when the server offers one.

= 0.3.1 =
A country header is now read only from a declared trusted proxy. The kill switch no longer switches two-factor codes off, and disabling two-factor takes a current code. The heartbeat includes the site's hostname, server address and proxy setup, never visitor addresses. Blocklist lookups are faster, a stuck report batch no longer stops newer reports, and updates must match their published checksum. See CHANGELOG.md for the full list.

= 0.3.0 =
Daily UTC totals are a separate opt-in for provisioned sites. They stay off until an administrator enables them, and they do not activate community reporting.

Optional site-bound health reports, with a preview, manual submission, local approval and hourly polling that stays off until you turn it on. Local history stays bounded. The status screen separates feed sync, reporting, heartbeat and optional diagnostics. Free-text reasons and request details stay on this site.

Report retries keep their original batch and need a matching receipt. A failed database read no longer clears a pending report. The plugin saves the matching receipt before it updates the queue, so an interrupted update can finish locally without sending the batch again. When the server asks the site to wait, delays of up to 24 hours are honored. If the report queue cannot be read, status and heartbeat say it is unavailable instead of showing zero.

Queued reports with no saved payload need review before upgrading. Wait for pending batches to close before any downgrade. Protection settings stay as they are.

= 0.3.0-rc.3 =
Overlapping report jobs preserve pending requests and confirmed receipts. Server retry delays of up to 24 hours are honored. Protection settings stay unchanged.

= 0.3.0-rc.2 =
Report retries retain their original batch and require a matching receipt. Queued reports with no saved payload need review before upgrading. Free-text reasons and request details stay local. The status screen separates feed sync, reporting, heartbeat and optional diagnostics. On Linux, the heartbeat may include the host's uptime in whole seconds and the scope host. Both fields are left out when that cannot be read. Protection settings are unchanged.

= 0.3.0-rc.1 =
Optional site-bound diagnostic sharing with exact preview and local approval. Polling starts disabled. Existing settings are preserved.

= 0.2.11 =
Optional site-labelled diagnostics with local support ID, heartbeat history, import performance, range counts and health summaries. The standard download omits the domain and support ID.

= 0.2.10 =
Download diagnostics now includes up to 32 recent feed checks and 32 report batches. History starts after updating and stays on this site.

= 0.2.9 =
* Added: connect from the settings screen. Enter the server address and API key under Threatfeed → Settings → Connection; wp-config.php is no longer required and still overrides the screen.
* Added: the saved key is stored encrypted and never shown again.
* Added: the diagnostics file says where the address and key come from.

= 0.2.8 =
* Added: a crawler rule. Turn away SEO and marketing crawlers, AI crawlers, or search engines other than Google, Bing and DuckDuckGo. Off until a group is ticked.
* Added: the diagnostics file lists every setting, each jail's thresholds and which wp-config.php constants are set.

= 0.2.7 =
* Added: Download diagnostics on the Diagnostics tab. One text file of counts, settings and timings for support, with no key, username, request path or site address in it.
* Added: the heartbeat carries jail strikes, bans and queued reports for the last seven days.

= 0.2.6 =
* Added: screenshots in the guides and a Screenshots tab in "View details".

= 0.2.5 =
* Added: an About tab with what the plugin does, who makes it, the version, links and the licence.
* Changed: the Threatfeed shield and wordmark replace the generic shield icon.

= 0.2.4 =
* Fixed: the "Check for an update" button left the update panel reading "Not checked yet".
* Fixed: a failed check against GitHub no longer hides an update already on offer.

= 0.2.3 =
* New: an allow list for the country rule, kept separately from the block list. With it in use, only the listed countries are let in.
* New: optionally turn away visitors whose country is not known.

= 0.2.2 =
* New: country picker on the Settings screen. Type a country name or code and choose from the list.
* New: an "i" beside every setting with what it does, the recommended value and the default.
* New: Country codes guide listing all 250 codes.
* Changed: the configuration reference shows the recommended value of every setting.
* Changed: a two-letter entry that is not a country code is refused when saving.

= 0.2.1 =
* Redesigned admin screens, with the status page split into tabs.
* Documentation readable inside wp-admin.
* The country rule can take the country from the Threatfeed server, Cloudflare or your own web server.
* Activity log filter, search and paging.
* Code checked against the WordPress coding standards.

= 0.2.0 =
* Block counts and chart, two-factor login codes, known-vulnerability check, country rule, rate limit, login challenge, weekly summary email and multisite support.

The full notes for every version are in CHANGELOG.md and under Threatfeed → Documentation → Changelog.

== Upgrade Notice ==

= 0.3.5 =
Protection settings are unchanged. Update your Threatfeed server first if you run your own. If you use the optional must-use loader, copy `mu-plugin/tfwp-loader.php` again. If your crontab runs the plugin commands one by one, add the new blocked-request sightings command (see CHANGELOG.md).

= 0.3.2 =
Release channel stays on the latest full release unless you opt in to pre-release. Auto-updates are unchanged. Nothing else needs doing after updating.

= 0.3.1 =
If you use a country header, list your proxy in TFWP_TRUSTED_PROXIES or the header is ignored. The kill switch no longer switches two-factor codes off. The heartbeat now identifies this site by hostname and server address.

= 0.3.0 =
Check pending reports before upgrading. Older batches without a saved request still require review. If the report queue cannot be read, it is shown as unavailable rather than zero. Wait for pending batches to close before any downgrade. Protection settings stay unchanged. Daily UTC totals stay off unless this site was provisioned and an administrator enables them.

= 0.3.0-rc.3 =
Check pending reports before upgrading. Older batches without a saved request still require review. Wait for pending batches to close before any downgrade.

= 0.3.0-rc.2 =
Report retries retain their original batch and require a matching receipt. Queued reports with no saved payload need review before upgrading. Free-text reasons and request details stay local. The status screen separates feed sync, reporting, heartbeat and optional diagnostics. On Linux, the heartbeat may include the host's uptime in whole seconds and the scope host. Both fields are left out when that cannot be read. Protection settings are unchanged.

= 0.3.0-rc.1 =
Optional site-bound diagnostic sharing with exact preview and local approval. Polling starts disabled. Existing settings are preserved.

= 0.2.11 =
Optional site-labelled diagnostics with local support ID, heartbeat history, import performance, range counts and health summaries. The standard download omits the domain and support ID.

= 0.2.10 =
Download diagnostics now includes up to 32 recent feed checks and 32 report batches. History starts after updating and stays on this site.

= 0.2.9 =
The server address and API key can now be entered in the settings screen. Nothing to do after updating.

= 0.2.8 =
Adds an optional crawler rule and a fuller diagnostics file. Nothing to do after updating.

= 0.2.7 =
Adds a diagnostics file you can download for support. Nothing to do after updating.

= 0.2.6 =

Adds screenshots to the guides. Nothing to do after updating.

= 0.2.5 =

Adds an About tab and the Threatfeed logo. Nothing to do after updating.

= 0.2.4 =

Fixes the update check on the Diagnostics tab. Nothing to do after updating.

= 0.2.3 =

The country rule can now let only chosen countries in. Nothing to do after updating.

= 0.2.2 =

Country picker and help beside every setting. Nothing to do after updating.

= 0.2.1 =
Nothing to do after updating. Existing settings keep working.
