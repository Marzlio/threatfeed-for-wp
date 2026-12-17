# Changelog

Each `## <version>` section below becomes the notes of that GitHub release, and
those notes are what a site shows under "View details" before it updates. Keep
the entries short and written for a site owner: what changes for them, and what
stays off until they switch it on.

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
