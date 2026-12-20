# Private daily reporting

Daily UTC totals are a separate opt-in. They stay off until an administrator enables them on that site. This is a restricted private preview for provisioned sites only. It does not activate community reporting, attacker reports, sightings, host uptime, email or enforcement.

The site needs WordPress 5.8 or newer, PHP 7.4 or newer, and InnoDB. Activate Threatfeed WP. The optional must-use loader can run the firewall earlier. Daily totals do not depend on it.

## Provision each site

1. Have the operator register the tenant's individual site UUID and independent site proof with private consent. Community permission is separate and is never requested by this plugin. Keep the site's existing Threatfeed client connection configured. Require HTTPS and redact both authentication headers in any HTTP diagnostics.
2. Define `TFWP_WP_DAY_SITES` in `wp-config.php` before WordPress loads. Map each integer blog ID to its own array. Use the exact WordPress home option, the configured API base without a trailing slash, the lowercase registered UUID and its 43-character URL-safe site proof. Supply the proof from protected configuration. Set `daily_from` to Central's effective first UTC date in YYYY-MM-DD format. Never share one registration across sites or copy the configuration into a clone.

```php
define( 'TFWP_WP_DAY_SITES', array(
    1 => array(
        'home'     => 'https://site.example.invalid',
        'server'   => 'https://central.example.invalid',
        'site_id'  => getenv( 'TFWP_REGISTERED_SITE_ID' ),
        'site_key' => getenv( 'TFWP_REGISTERED_SITE_PROOF' ),
        'daily_from' => getenv( 'TFWP_DAILY_FROM' ),
        'verify_minutes' => false,
    ),
) );
```

3. In **Threatfeed → Daily reporting**, check the destination and site, then choose **Enable private daily reporting**. Repeat separately on each participating blog. The administrator needs `manage_options` and the database needs permission to create the local table. Provisioning alone never enables collection.
4. Collection starts at the later of the next UTC midnight after local opt-in and `daily_from`. No earlier row is eligible for delivery. Ensure real WP-Cron or WP-CLI runs the existing `tfwp_heartbeat` hook every 15 minutes. After UTC midnight check the screen for queued, retry, held or acknowledged days. Rotate credentials in protected configuration against the same registered identity. A changed site, home, server, start date or monitoring policy needs fresh consent.

## Optional verification of coverage

Without a continuous monitor, leave `verify_minutes` false. Heartbeats and traffic provide no proof of continuous protection. Daily reports remain partial with zero verified minutes.

Set `verify_minutes` to boolean true before enrolment only where an independent local monitor continuously verifies this blog's live firewall, working detector hooks, durable counters and absence of outages or counter losses. Run `wp --url=<blog-url> eval 'TFWP_WP_Day_Worker::monitor();'` once per UTC minute, finishing within its first 30 seconds. Use a trusted local integration for the `tfwp_wp_day_minute_evidence` filter. It receives null, site UUID, start and end Unix seconds for the minute just closed.

For the exact half-open interval, return an array with matching `site_id`, integer `start_utc` and `end_utc`, boolean `continuous` and `counters_healthy` both true, and integer `gaps` equal to zero **only** when backed by independent continuous evidence. Otherwise return null. Do not echo the arguments as proof. No monitor or credentials are bundled. A simple uptime ping cannot establish uninterrupted detector operation.

The plugin also checks fresh sync, a populated list, schema, all five enabled detector hooks and a successful aggregate write. Consecutive local checks bracket each credited minute. Missing or repeated checks never backfill a gap. All 1,440 minutes, stable configuration, a successful sync and no degradation are needed for healthy full-day status. This is evidence of the monitored interval, not an estimate of attacks.

## Data and withdrawal

One local row per observed UTC day holds decision totals by actual outcome, five detector trip totals, sync successes and failures, sampled minutes, mode, health, an integer configuration tag and delivery state. The authenticated POST sends only the site UUID, UTC day, schema and revision, configuration tag, mode, coverage, status and 21 counters. No addresses, URLs, usernames, visitor identifiers, evidence, raw requests or credentials enter the daily row or request body. The server receives the connection and authentication headers.

A stale or missing sync, a failure or a changed configuration marks the day degraded. Configuration records the first sampled settings and modes accumulate across the day. Manual bans may deny a request in monitor mode.

One closed day is attempted per tick. Exact bytes retry with backoff for up to 12 attempts per revision. Two late corrections are allowed. Conflicts, invalid data, refusals and exhausted limits need operator reconciliation. Local retention covers today and 14 past UTC days, including held rows, pruned during active collection and ticks. Preserve any necessary aggregate evidence before expiry.

**Turn off and clear local daily reports** stops collection and removes this site's local queue, including held and unsent days. A request already sent may complete. Ask the operator to revoke server consent and withdraw previously received data separately. Removing configuration, deactivating the plugin or using the kill switch pauses work and leaves stored rows in place. Uninstall removes the table and consent option.
