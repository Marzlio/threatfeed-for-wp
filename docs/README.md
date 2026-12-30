# Threatfeed WP documentation

Threatfeed WP consumes the blocklist and can submit local observations for
review. Receiving sites decide what to enforce. Installation is in the [README](../README.md#install).

## Start here

1. [Getting started](getting-started.md): roll out in monitor mode, check the
   log, then enforce.
2. [Visitor addresses and trusted proxies](proxies.md): required reading if the
   site is behind Cloudflare, nginx or any other proxy.
3. [Admin screens](admin-screens.md): where to look once it is running.

## Protection

- [The firewall](firewall.md): how a request is judged, what is counted, the
  kill switch and the must-use loader.
- [Jails](jails.md): the six detectors that ban attackers, including the rate
  limit.
- [Country rule](country-rule.md): blocking by country, and the three ways the
  plugin can learn a visitor's country.
- [Country codes](country-codes.md): every two-letter code the country rule
  accepts, by name and by code.
- [Login security](login-security.md): two-factor codes, the login challenge
  and login messages.
- [Known vulnerabilities](vulnerabilities.md): the daily check of installed
  WordPress, plugin and theme versions.
- [Edge export](edge-export.md): pushing the blocklist to nginx or Cloudflare.

## Reference

- [Configuration reference](configuration.md): every `wp-config.php` constant
  and every field on the Settings screen, with the default and the recommended
  value of each.
- [Running it](operations.md): heartbeat, cron, multisite, updates, the
  blocklist delta, the optional health report and the `wp tfwp` commands. The
  heartbeat stays within 40 status fields and 4096 bytes.
- [What it stores and what it sends](data-and-privacy.md): the tables and
  options the plugin keeps, and everything that leaves the site.
- [Troubleshooting](troubleshooting.md): symptoms and what to check.
- [Changelog](../CHANGELOG.md): what changed in each version.

## If something is wrong

To stop everything the plugin does without uninstalling it, use the
[kill switch](firewall.md#the-kill-switch): run `wp tfwp disable`, or create an
empty file named `threatfeed-wp-disabled` in `wp-content`.
