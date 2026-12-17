=== Threatfeed WP ===
Tags: security, firewall, blocklist, two-factor, login security
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.2.11
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A firewall that enforces your Threatfeed blocklist and reports attackers, so a detection on one site protects the rest.

== Description ==

Threatfeed WP connects a WordPress site to a Threatfeed server that you run. It has two halves, which are useful independently.

* **Enforcement.** A synced blocklist of high-confidence addresses is checked on every request, with a cached live lookup for logins, XML-RPC calls and REST writes.
* **Detection.** Six jails watch for failed logins, XML-RPC abuse, probe scanning, username enumeration, REST authentication abuse and request floods. A jail that passes its threshold bans the address on this site and reports it to your Threatfeed server.

Around those two:

* Counts of everything the firewall turned away, with a 30-day chart and a dashboard widget.
* Two-factor login codes for any account, an optional login challenge, and login messages that do not confirm which usernames exist.
* A daily check of the installed WordPress, plugin and theme versions against published vulnerabilities.
* An optional country rule, for the login paths or the whole site: turn chosen countries away, or let only chosen countries in.
* An optional export of the blocklist to nginx or Cloudflare.

The plugin starts in monitor mode, where it records what it would have blocked and blocks nothing. Signed-in administrators and the allowlist are never blocked.

A Threatfeed server and a client API key are required. The plugin does nothing useful without them.

Every guide is available inside wp-admin under Threatfeed → Status → Documentation, and in the `docs` folder of the plugin.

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

In wp-admin under Threatfeed → Status → Documentation. Each tab and the Settings screen also link to the guide that explains them. The guides ship with the plugin, so they match the version you run.

= How do I switch everything off quickly? =

Run `wp tfwp disable`, or create an empty file named `threatfeed-wp-disabled` in `wp-content`, or add `define( 'TFWP_DISABLE', true );` to `wp-config.php`.

= Can it lock me out? =

Signed-in administrators and allowlisted addresses are never blocked, your own address is allowlisted on activation, and the country rule never turns away the country you are connecting from. If it still happens, use the kill switch above.

= How does it update? =

From the GitHub Releases of the plugin's repository, through the normal Plugins screen. Automatic updates use the standard WordPress per-plugin switch and are off until you turn them on. `define( 'TFWP_DISABLE_UPDATES', true );` stops the check.

= Is it translated? =

Not yet. The admin screens are in English.

== External services ==

This plugin sends data to services outside the site. The full list, with what is sent and the setting that controls each item, is in the "What it stores and what it sends" guide.

= Your Threatfeed server =

The server whose address you enter under Connection or in `TFWP_API_URL`, which you or your provider run. The plugin cannot work without it.

* Blocklist download, on the sync schedule: the site's client key.
* Live lookup, for a login, XML-RPC call or REST write from an unknown address: that visitor's IP address.
* Attacker reports, when a jail bans an address or you block one by hand: the IP address, the kind of attack and a short reason.
* Block counts and heartbeat, every fifteen minutes: listed addresses that were turned away with their request counts, the plugin version, mode, counters and the site's hostname.
* Vulnerability check, daily: the names and versions of WordPress and of the installed plugins and themes that come from wordpress.org.

Terms and privacy are those of whoever operates that server.

= GitHub =

When WordPress checks for plugin updates, the plugin asks the GitHub API for the latest release of its repository. The request carries the plugin version and nothing about the site or its visitors. `TFWP_DISABLE_UPDATES` stops it. [GitHub terms of service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), [GitHub privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

= Cloudflare Turnstile =

Only if you switch on the login challenge. The visitor's browser loads the Turnstile script from Cloudflare on the login, registration and lost-password forms, and the site sends the visitor's response token and IP address to Cloudflare to confirm the challenge was passed. [Cloudflare terms](https://www.cloudflare.com/website-terms/), [Cloudflare privacy policy](https://www.cloudflare.com/privacypolicy/).

= Cloudflare API =

Only if you configure the Cloudflare edge export. The blocklist addresses are sent to an IP list in your own Cloudflare account, using the API token you set in `wp-config.php`.

== Changelog ==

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

The full notes for every version are in CHANGELOG.md and under Threatfeed → Status → Documentation → Changelog.

== Upgrade Notice ==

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
