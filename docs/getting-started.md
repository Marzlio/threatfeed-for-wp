# Getting started

![The Overview tab: totals, a 30-day chart and what needs attention](images/overview.png)

Install the plugin as described in the [README](../README.md#install), then follow this rollout. The plugin starts in monitor mode on purpose: it reaches every decision and records it, and blocks nothing until you say so.

## Rollout: monitor then enforce

Monitor mode is the default and reaches exactly the same decisions as enforce
mode — it just does not act on them. Use it.

1. **Sync and confirm the blocklist exists.** `wp tfwp status` should show a
   blocklist row count in the hundreds of thousands and a `sync_last_status` of
   `ok`.
2. **Run in monitor mode for at least a few days**, longer if the site has weekly
   traffic patterns or a scheduled integration that only runs monthly.
3. **Read the decision log.** `would-block` entries are requests enforcement
   would have turned away, and `jail_would_ban` entries are jail trips that would
   have become bans. Check every one you do not recognise. Uptime monitors,
   payment gateway callbacks, staging servers and office VPNs all show up here,
   and all of them belong on the allowlist rather than in the blocklist.
4. **Verify addresses resolve correctly** — see the section above. This is the
   step people skip.
5. **Allowlist what needs it.**

   ```sh
   wp tfwp allowlist add 203.0.113.0/24
   wp tfwp allowlist list
   ```

6. **Spot-check the tester** on an address the log says would be blocked:

   ```sh
   wp tfwp check 203.0.113.10
   ```

7. **Switch to enforce** in the settings screen, or pin it in `wp-config.php`
   with `define( 'TFWP_MODE', 'enforce' );`.
8. **Watch the log again for a day.** `block` and `jail_ban` entries are now real.
   If a jail turns out to be noisy on this site, set it to "monitor only" on its
   own rather than dropping the whole site back to monitoring.

Two things stay true in monitor mode and surprise people:

- **The bans table stays completely empty.** The firewall reads that table
  directly, so a row in it *is* a block; monitor mode therefore writes none.
  An empty ban list on a monitoring site is correct, not broken.
- **Reporting still happens.** Detection is independent of enforcement, because a
  site that is only watching is still a useful sensor, and corroboration from
  several sources can support review. Each receiver applies its own threshold.

## After the first day

Open **Threatfeed → Status** and read the Overview. A healthy site shows:

- the header pill reading *Monitor mode* or *Enforcing*, never *Switched off*;
- a blocklist in the hundreds of thousands of ranges, updated within the last
  sync interval;
- *Threatfeed server: Connected* under At a glance, which means the heartbeat is
  arriving;
- nothing marked *Fix* in the list at the top.

Then decide what else to switch on. All of these are off until you choose them:

| Feature | Where | Guide |
|---|---|---|
| Country rule | Settings → Country rule | [Country rule](country-rule.md) |
| Rate limit | Settings → Jails → Request rate | [Jails](jails.md) |
| Two-factor codes | each user's own profile | [Login security](login-security.md) |
| Login challenge | Settings → Login protection | [Login security](login-security.md) |
| Weekly summary email | Settings → Summary email and history | [The firewall](firewall.md#what-was-blocked) |
| Edge export | Settings → Edge export | [Edge export](edge-export.md) |
| Health report | Status → Diagnostics, after a separate key is set | [Optional health report](operations.md#optional-health-report) |
