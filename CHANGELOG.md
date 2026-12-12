# Changelog

Each `## <version>` section below becomes the notes of that GitHub release, and
those notes are what a site shows under "View details" before it updates. Keep
the entries short and written for a site owner: what changes for them, and what
stays off until they switch it on.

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
