# Changelog

Each `## <version>` section below becomes the notes of that GitHub release, and
those notes are what a site shows under "View details" before it updates. Keep
the entries short and written for a site owner: what changes for them, and what
stays off until they switch it on.

## Unreleased

## 0.3.5

Protection settings stay as they are. Updates of this plugin are now checked before they are installed, less detail about requests is kept and sent, and the screens say more about what is running late or unchecked. New options are off until you switch them on, with one exception: visitors from countries your Threatfeed server excludes from blocking are now counted (never blocked), which you can untick under Settings.

- 0.3.5, **seen from excluded countries, not blocked**: if your Threatfeed server excludes some countries from your blocklist, this site now still recognises listed visitors from them and counts their visits, without ever blocking them for being listed. The count appears beside the blocked figures. It needs a server that offers the watch list; with an older server nothing changes.
- The counts for those visitors are sent to your server with the blocked-request counts, and hold the same things: the address, how many requests and when. Switching off attacker or blocked-request reporting stops this too.
- New, **on by default**: Settings → **Watch excluded countries**. Untick it to stop downloading and counting.
- The check-in has two more fields: how big the watch list is and when it was last confirmed. Update your Threatfeed server first, so that it keeps them all.
- 0.3.4: the blocklist sync now writes only what changed. A list that is already in place has the differing ranges deleted and added in one transaction, so most syncs write a few rows instead of the whole table. A first import, or a change of more than half the list, still replaces it in one step.
- The activity log no longer records request paths. An entry for a turned-away request says what kind it was, such as sign-in page or XML-RPC. Older entries keep their paths until pruned or cleared.
- Reports still queued when you change the server address or API key are no longer sent to the new server. They are listed as held, where you can discard them.
- Security: an update of this plugin is now installed only after it has been checked. It must be a release of the plugin's own repository on GitHub and match the published checksum. Before this, an update address pointing anywhere else was installed without any check. A refused update leaves the installed copy as it was, says why on the update screen and is recorded under Activity. Uploading a zip yourself works as before.
- The optional must-use loader now skips a half-copied plugin instead of risking a fatal error. Copy `mu-plugin/tfwp-loader.php` again to get this; it is not updated with the plugin.
- A site that changes how long unsent reports are kept (the `tfwp_report_max_age` filter) now has that honoured by every clean-up. The default stays 7 days.
- An interrupted or unfinished daily clean-up is tried again about 15 minutes later, and "Last cleanup" only moves on when all of it has run.
- The daily clean-up of blocked-address counts no longer stops at 20,000 rows, so the table cannot keep growing on a busy site.
- Internal tidy-up: removed an unused jail constant. How long hits are kept is unchanged and still set under Settings.
- The activity log names who acted on ban, unban, two-factor and failed scheduled-task entries ("system" when nobody did), and now records new backup codes.
- New, off until you switch it on: **Close username listings** refuses signed-out visitors `?author=N` and the REST users listing, instead of only counting them.
- New, off until you switch it on: **Turn off XML-RPC**. The Firewall and Login security tabs now say when XML-RPC is enabled.
- New, off until you switch it on: the country rule can also cover comments and the common contact-form plugins while it applies to the login paths.
- While the site enforces, the request that makes a jail ban an address is now refused too, not only the next one. Monitor mode still refuses nothing.
- The Overview now names each scheduled task that is running late, and by how long.
- The two-factor marker is green only when every administrator is enrolled; otherwise it shows how many are.
- The vulnerabilities screen now says how many plugins and themes were not checked, and why. The count stays on your site.
- New, off unless you tick it: Only send approved software. The vulnerability check then sends wordpress.org plugins and themes and the ones you approve; other private or commercial names stay on your site.
- The heartbeat reports sync and report errors as short fixed codes instead of the error message. The message stays on your site.
- Sightings of blocked requests now have their own fifteen-minute schedule, so switching the heartbeat off does not stop them. If your crontab runs the plugin's commands one by one, add `wp tfwp blocks --flush`.
- If you change the server address or API key, sightings of blocked requests that were not sent yet are discarded instead of going to the new server. You can also discard them from Sync and reporting.
- Settings has a new Sharing preset: Feed only, Local observation (detect and ban here, send no reports) or Full. Nothing changes until you apply one; new installations behave as before.
- Bans, jail hits and report alert mails now say what kind of thing happened (a probe for configuration files, a refused write) without the requested path, route, user ID, method or full address. Entries already stored age out as before.
- The heartbeat now also tells your Threatfeed server how protection is set on this site: the country rule and its countries, the crawler groups turned away, the request-rate limit, the login challenge, the release channel and whether the plugin auto-updates. Setting values only, with no keys, user names or visitor data. Nothing on the site changes.
- The daily vulnerability check also lists which of the plugins and themes it already reports, and WordPress itself, have an update waiting, with their display names and both version numbers. It uses what WordPress already knows and starts no update check of its own. Plugins and themes left out of the check stay left out, and switching the check off stops this too.
- The heartbeat waits longer before giving up (10 seconds, 8 to connect) and tries IPv4 first. If that cannot connect, the retry may use IPv6.
- The diagnostics file says more about each heartbeat attempt: the error number, how long it took and how much was sent. A failed check-in is described by its error number or HTTP status only.

## 0.3.2

Protection settings stay as they are. Four things behave differently:

- Sites stay on the latest full release unless Release channel is set to Pre-release. Auto-updates remain a separate switch.
- The heartbeat can still report host uptime when `/proc/uptime` is hidden, using `/proc/stat` when that is reliable. Nothing about visitors is sent.
- A failed heartbeat is tried once more. A server with no heartbeat endpoint is still left alone.
- When the Threatfeed server offers a blocklist delta, only the changes are downloaded. Older servers still send the full list.

## 0.3.1

Protection settings stay as they are. Three things behave differently, so check them after updating:

- A country stated in a header is now read only on requests from a proxy listed in `TFWP_TRUSTED_PROXIES`. If your web server sets that header itself, define `TFWP_COUNTRY_HEADER_TRUSTED` instead. The plugin warns you when the header is being ignored.
- The kill switch no longer switches two-factor codes off. `TFWP_DISABLE_2FA` still does. Turning two-factor off for an account now takes a current code.
- The heartbeat now includes this site's hostname, server address and trusted-proxy setup, so it can be allowed through a firewall. No visitor addresses are sent.

Protection and reporting:

- Blocklist lookups read one row, however long the list is. A failed download is tried again within minutes.
- A report batch that cannot be sent is set aside, and newer reports carry on. Send it again or discard it from the Sync and reporting tab, or with `wp tfwp report-retry-batch` and `wp tfwp report-discard-batch`.
- Activation no longer allowlists an address that may belong to a proxy or private network.
- Lookups and cached answers use the same minimum confidence as the sync, and oversized server replies are refused.
- An update is installed only if the download matches its published checksum.

Screens and records:

- Protected is shown only for a recent, checked blocklist. Destructive buttons ask first.
- Changes to settings and the allowlist, the kill switch and clearing the log are recorded.
- Failed logins no longer store the username that was typed, and names stored earlier are removed. Expired bans stay listed for seven days.
- Plugins and themes can be left out of the vulnerability check.
- Clearer wording, better contrast and screen-reader headings. The Status screen is now called Overview.

## 0.3.0

This is the stable release after 0.2.11. Protection settings stay as they are. New health reports stay off until you turn them on.

Daily UTC totals are a separate opt-in. They stay off by default. This restricted private preview runs only on provisioned sites. It does not activate community reporting.

Optional site-bound health reports can be previewed, submitted by hand and approved on this site. Hourly polling starts disabled, and the local history stays bounded. The status screen separates feed sync, reporting, heartbeat and optional diagnostics. Free-text reasons and request details stay on this site. On Linux, the heartbeat may include the host's uptime in whole seconds and the scope host. Both fields are left out when they cannot be read.

Report retries keep their original batch and need a matching receipt. A failed database read no longer clears a pending report. Once the database recovers, the plugin can reuse the original batch and avoid counting it twice. The plugin saves the matching receipt before it updates the queue, so an interrupted update can finish locally without sending the batch again. New manual reports keep their sent marker even if a scheduled retry completes them.

When the server asks the site to wait before retrying, the plugin honors delays of up to 24 hours. Overlapping report runs check ownership and the saved settings. A late reply cannot pause a newer run or clear its error. An invalid report counts against the observation that was sent. A delayed response cannot replace a newer pending batch, and retrying a saved refusal no longer charges the same attempt twice. A change in capitalisation keeps the updated observation in the queue. Identical observations queued in the same second now have distinct local IDs.

If the report queue cannot be read, status and heartbeat say it is unavailable instead of showing zero. Diagnostics that need a count are left out until the queue can be read. A queue that was read and is empty still shows zero.

Queued reports with no saved payload need review before upgrading. Older snapshots with indistinguishable observations need review. Wait for pending batches to close before any downgrade.

## 0.3.0-rc.3

When the server asks your site to wait before retrying, the plugin now honors delays of up to 24 hours.

Overlapping report runs now check ownership and saved settings when updating the queue and its status. Changing a saved key during a refusal leaves unresolved reports in place. A late reply can no longer pause a newer run or clear its error. Retries check the saved rate limit even when a page has already read an older status.

An invalid report now counts against the observation that was sent. A delayed response cannot replace a newer pending batch, and retrying a saved refusal no longer charges the same attempt twice.

A failed database read no longer clears a pending report batch. Once the database recovers, the plugin can reuse the original batch ID and avoid counting a report twice.

When an observation changes while a report is awaiting a reply, even a change in capitalisation now keeps the updated observation in the queue. The comparison also handles older tables that use a different character set from the database connection.

The plugin now saves the matching receipt before updating the queue. After an interrupted update it can finish locally without sending the batch again. New manual reports keep their sent marker even if a scheduled retry completes them.

Identical observations queued in the same second now have distinct local IDs. The plugin checks that the batch has closed before announcing success. Changing a key after the queue update no longer stalls a confirmed batch. Older snapshots with indistinguishable observations need review.

## 0.3.0-rc.2

Report retries retain their original batch and require a matching receipt. Queued reports with no saved payload need review before upgrading. Free-text reasons and request details stay local. The status screen separates feed sync, reporting, heartbeat and optional diagnostics. On Linux, the heartbeat may include the host's uptime in whole seconds and the scope host. Both fields are left out when that cannot be read. Protection settings are unchanged.

## 0.3.0-rc.1

Optional site-bound health reports with preview, manual submission, approval, opt-in hourly polling and bounded local history.

## 0.2.11

### Added

Download diagnostics with an optional site domain in the filename and a local support ID in the report. The standard download omits both. Reports include recent heartbeats, submitted batch sizes, overdue tasks, vulnerability counts by severity and the first observed time of this version. After the next full import, see IPv4 and IPv6 range counts, timing and request peak memory. These additions stay local and leave protection settings unchanged.

## 0.2.10

### Added

The diagnostics download now shows up to 32 recent feed checks and 32 report batches, including failures, rejections and dropped reports. This local history begins after the update and survives a successful retry. It contains no request bodies, addresses or credentials. Blocking and feed settings stay the same.

## 0.2.9

### Added

- **Connect from the settings screen.** Threatfeed → Settings now starts with a *Connection* box: enter the server address and the API key for the site, press *Save and test*, and it says whether the server accepted the key. Editing `wp-config.php` is no longer needed to get a site running.
- **The saved key is sealed.** It is encrypted with the secret keys in the site's `wp-config.php`, is never shown again after saving (only its last four characters), and a value written straight into the database will not be accepted in its place.
- **The diagnostics file says where the address and key come from**: `wp-config.php` or the settings screen. Never the values.

### After updating

Nothing to do. A site that defines `TFWP_API_URL` and `TFWP_API_KEY` in `wp-config.php` keeps using them, and they override anything entered on the screen. That remains the stronger choice where the file can be edited.

## 0.2.8

### Added

- **A crawler rule.** Threatfeed → Settings → *Crawler rule* can turn away three groups of crawlers, each ticked on its own: SEO and marketing crawlers (Semrush, Ahrefs, DotBot, MJ12bot and similar), AI crawlers (GPTBot, ClaudeBot, CCBot, Bytespider and similar), and search engines other than Google, Bing and DuckDuckGo (Baidu, Yandex and similar). Nothing is ticked until you tick it. A crawler is recognised by the name it gives, so one that pretends to be a browser is not caught. The rule follows the site's mode, and while the site enforces, robots.txt also asks those crawlers to stay away.
- **The diagnostics file shows how the plugin is set up.** It now lists every setting, each jail's thresholds and which `wp-config.php` constants are set. Addresses on the allowlist and email recipients are shown as a count only, and a constant only as set or not set.

### After updating

Nothing to do. The crawler rule stays off until you tick a group.

## 0.2.7

### Added

- **A diagnostics file you can download.** Threatfeed → Status → Diagnostics → *Download diagnostics* saves one text file to send to whoever supports the site: versions, sync and report state, jail strikes and bans per day, blocks per day, scheduled tasks and table sizes. It holds counts, settings and timings only. There is no API key, username, request path or site address in it, and attacker addresses are cut down to their network. Nothing is sent anywhere.
- **The check-in says whether the jails are working.** The heartbeat now carries three more counts for the last seven days: jail strikes, bans and reports queued.

### After updating

Nothing to do.

## 0.2.6

### Added

- **Pictures in the guides.** The getting started, firewall, admin screens, country rule and configuration guides each open with a screenshot of the screen they describe. The pictures ship with the plugin; nothing is loaded from another site.
- **A Screenshots tab in "View details"**, next to Description and Changelog.

### After updating

Nothing to do.

## 0.2.5

### Added

- **An About tab.** Threatfeed → Status → About says what the plugin does, who makes it, which version is running, where the guides and release notes are, and the licence.
- **The Threatfeed shield and wordmark** replace the generic shield icon in the header and in the admin menu. The images ship with the plugin; nothing is loaded from another site.
- **The plugin has its own icon and banner in WordPress.** The shield appears next to Threatfeed on Dashboard → Updates, and "View details" opens with a Threatfeed banner.

### Changed

- The plugin's author is now shown as Security Tools on the Plugins screen.

### After updating

Nothing to do.

## 0.2.4

### Fixed

- **"Check for an update" now works.** On Threatfeed → Status → Diagnostics the button left the panel reading "Not checked yet" with the latest release "unknown", even while the Plugins screen was offering the update. It now asks GitHub every time it is pressed and shows the answer.
- The same panel no longer reads "Not checked yet" when WordPress already knows the latest release.
- If GitHub cannot be reached, the last release it reported is kept and shown with the error. Before, a failed check could hide an update that was already on offer.

### After updating

Nothing to do.

## 0.2.3

### New

- **Allow list.** Settings → Country rule now has two lists: the block list you already have, and a new allow list. Choose which one is in use. With the allow list, only the countries on it are let in and every other country is turned away. Your own country is added to it when you save, so you cannot lock yourself out.
- **The two lists are kept separately.** Switching between them changes which one is used and leaves both as they are. Each is marked "In use" or "Not in use".
- **Country not known.** With the allow list in use, you can also turn away visitors whose country is not known. It is off by default and needs Cloudflare or your web server as the country source.

### Changed

- The country field on the Settings screen is now called Block list.

### After updating

Nothing to do. Your country rule becomes the block list and stays in use.

## 0.2.2

### New

- **Country picker.** Settings → Country rule no longer asks for two-letter codes. Start typing a country's name or code and choose it from the list; typing R lists Romania, Russia, Rwanda and the rest. Each country chosen is shown by name and can be removed with one click. Older names such as UK, Holland and Burma are found too.
- **Help beside every setting.** Each setting has an "i". Click it or rest the pointer on it to see what the setting does, the value we recommend and why, the value it starts with, and a link to the guide.
- **Country codes guide.** Threatfeed → Status → Documentation has a new page listing all 250 country codes by name and by code.
- **Recommended settings in the documentation.** The configuration reference now shows the default and the recommended value of every setting, and starts with the five settings worth changing on a new site.

### Changed

- The Status screens show blocked countries by name instead of by code.
- A two-letter entry that is not a country code is now left out of the country rule when you save, with a message naming it. Before, it was stored and matched nothing.

### After updating

Nothing to do. A country rule you already have is kept and shown as names.

## 0.2.1

### New

- **Redesigned admin screens.** Threatfeed → Status is now six tabs: Overview, Firewall, Login security, Vulnerabilities, Activity and Diagnostics. The Overview says whether the site is protected and lists anything that needs fixing.
- **Choose where the country rule gets the country.** Settings → Country rule now offers Threatfeed server, Cloudflare or your own web server, and shows whether each one is arriving on the current request. With Cloudflare or a web server GeoIP module the rule can cover every request, not only logins. `TFWP_COUNTRY_HEADER` still works and overrides the screen.
- **Activity log filter.** Filter by outcome, search by address, path or reason, and page through up to 1,000 entries.
- **Documentation inside wp-admin.** Threatfeed → Status → Documentation shows a guide per topic, including a full country rule guide with Cloudflare, nginx and Apache setup. Each tab and the Settings screen link to the guide that explains them, and the Plugins screen has Settings and Documentation links. The guides ship with the plugin, so they match the installed version and need no outbound access. The same files are in the `docs` folder.

### Changed

- The country rule, rate limit, allowlist and two-factor take-up are now shown on the Status tabs, not only in Settings.
- Problems are listed on the Overview instead of as banners across the plugin's own screens. The dashboard and Plugins screen still show them as notices.
- The "View details" popup on the Plugins screen now describes the plugin and shows formatted release notes.
- Edge export collapses to one line when no target is in use.
- The code now passes the WordPress coding standards (WordPress-Extra) and a PHP 7.4+ compatibility check, and both run on every change.
- Added a WordPress-format `readme.txt`. The release zip no longer contains the test suite.

### Fixed

- A warning that reporting was stuck appeared when a jail had recorded hits but banned nobody. It now appears only when an address was actually banned and not reported.

### After updating

Nothing to do. Existing settings, including a `TFWP_COUNTRY_HEADER` constant, keep working as before.

## 0.2.0

### New

- **What was blocked.** Every request the firewall turns away is counted per day, per reason and per address. The Status screen and the WordPress dashboard show the totals, a 30-day chart and the addresses that came back most.
- **Two-factor login codes.** Any user can switch them on for their own account under Users → Profile. Standard authenticator apps work, and ten backup codes are issued.
- **Known vulnerabilities.** Once a day the site asks your Threatfeed server whether the installed WordPress, plugin and theme versions have published vulnerabilities, and shows any findings with the version that fixes them.
- **Country rule.** Block a list of countries on the login paths or on the whole site.
- **Rate limit.** A new jail that bans an address making more than 240 requests a minute while signed out. Verified search engine crawlers are exempt.
- **Login challenge.** An optional Cloudflare Turnstile challenge on the login form.
- **Weekly summary email**, and an optional email when a new vulnerability is found.
- **Multisite.** Network activation sets up every site, and new sites are set up as they are created.

### Changed

- Background tasks now still run on sites where WP-Cron is not being triggered. The Status screen says when the plugin had to step in, which means the site needs a real cron entry.
- A failed login now says the same thing whether or not the username exists, and shows how many attempts are left.
- The heartbeat reports blocked-request counts for addresses that Threatfeed listed.

### Off until you switch it on

The country rule, rate limit, login challenge and both emails are off by default. Two-factor codes are each user's own choice. Reporting blocked requests and the vulnerability check are on, and can be switched off under Threatfeed → Settings.

### After updating

Three database tables are added the first time an admin page loads. Nothing needs to be done by hand.
