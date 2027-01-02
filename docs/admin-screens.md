# Admin screens

![The Activity tab: every decision with its address, reason and path](images/activity.png)

**Threatfeed → Overview** is eight tabs under one header that always shows the
mode (Enforcing, Monitor mode or Switched off). A green mark means something was
checked and found healthy; a blue one only means it is switched on.

- **Overview.** Whether the site is protected, anything that needs fixing, the
  block totals and 30-day chart, visits seen from excluded countries (once the
  server has sent a watch list), the most persistent addresses, and six
  at-a-glance answers that link to the detail. *This site is protected* needs a
  blocklist that has entries, synced recently and matched the server's own
  count. Blocklist, reporting and check-in are three of those answers, and each
  one is the same state the *Sync and reporting* tab shows.
- **Firewall.** Mode and blocklist state, the country rule, rate limit and
  allowlist as they stand, *Sync now*, an address tester that answers "would
  this visitor be blocked, and why", a manual ban, and the banned addresses
  with an unban button.
- **Login security.** Two-factor take-up, the login form options, and per-jail
  activity for the last 24 hours.
- **Vulnerabilities.** Findings with severity and the version that fixes each.
- **Activity.** The decision log, with a filter, a search and paging. Clearing
  it asks first and leaves a note of who cleared it.
  Entries for something a person changed end with who did it: "by user 3",
  "by WP-CLI", or "by system" for an automatic ban or a scheduled task.
- **Sync and reporting.** Five separate channels at the top: protection mode,
  blocklist sync, attacker reporting, the check-in, and the optional health
  report. One being off or failing does not stop the others. *Sync now*
  starts the sync in the background and returns at once (reload to see the
  result); *Accept smaller feed* appears when a sync was refused for being less
  than half the stored size. Reports that cannot safely be sent again are
  listed as *held*, with buttons to send them as new or discard them (reports
  queued for a previous server or API key can only be discarded). The
  check-in card says when the last one reached the server.
- **Diagnostics.** *Share a health report* shows the exact JSON and sends
  it only after approval; see
  [Optional health report](operations.md#optional-health-report). *Export (dry
  run)* gives counts and a preview, writing nothing. *Download diagnostics*
  saves a text file of counts, settings and timings to send to support; see
  [Diagnostics file](operations.md#diagnostics-file). *Check for an update*
  asks GitHub and installs nothing.
- **Documentation.** These guides, read from the plugin's own folder. They
  match the installed version and nothing is fetched from outside the site. Its
  *About* page says what the plugin does, who makes it, the versions of the
  plugin, WordPress and PHP on this site, and links to the release notes, the
  issue tracker and the licence. The links to GitHub, securitytools.co.za and
  syneater.com open in a new tab; nothing is loaded from them until you click.

The header of every tab and of the Settings screen has a *Guide* link to the
page that explains it, and the plugin's row on the Plugins screen has
*Settings* and *Documentation* links.

Problems that used to appear as banners on these screens are now listed on the
Overview; the dashboard and the Plugins screen still show them as notices.

**Threatfeed → Settings** has the monitor/enforce toggle, the confidence floor,
the sync interval, lookup and reporting switches with their cache TTLs, the
allowlist editor, the block message, the login options, the country rule and
where it takes the country from, per-jail thresholds and windows, and the
export configuration. Every field is listed in the
[configuration reference](configuration.md#the-settings-screen).

Each setting has an **i** beside its name. Clicking it, or resting the pointer
on it, opens a panel with what the setting does, the recommended value and the
reason for it, the default, and a link to the guide. Escape or a click
elsewhere closes it. The countries for the country rule are chosen from a list
that narrows as you type a name or a code.

Both screens are `manage_options` only, every write checks the capability and a
nonce, and logged-in administrators are never blocked or jailed regardless of
what any list says. The decision log records the kind of a turned-away request,
never its path or query string.
