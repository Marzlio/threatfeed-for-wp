<?php
/**
 * Threatfeed WP — configuration reference for wp-config.php
 *
 * This plugin does not read a .env file. Copy the defines you need into
 * wp-config.php (above the "That's all, stop editing!" line). Secrets live in
 * wp-config.php on purpose so a database compromise cannot retarget the plugin.
 *
 * Full reference: docs/configuration.md, or Threatfeed → Status → Documentation.
 *
 * Do not require this file — it is a sample only.
 */

// --- Required, here or under Threatfeed -> Settings -> Connection ---
// Defined here they override the settings screen and never touch the database.
define( 'TFWP_API_URL', 'https://threatfeed.example.com' ); // no trailing slash
define( 'TFWP_API_KEY', 'your-client-api-key' );             // never a staff token

// Optional health-report sharing. A separate 64-character hex key per site,
// never the client API key. The outer key is the exact HTTPS API base URL.
// Polling stays off until an administrator enables it on Diagnostics.
// define( 'TFWP_DIAGNOSTICS_KEYS', array(
//     'https://threatfeed.example.com' => array(
//         'example.org' => 'your-64-hex-diagnostics-key',
//     ),
// ) );

// TFWP_API_URL must be https. Plain http is refused, because the key and the
// blocklist would travel unencrypted. Only for a private link (a Threatfeed
// container on the same Docker network):
// define( 'TFWP_ALLOW_HTTP_API', true );

// --- Mode / kill switch ---
// define( 'TFWP_MODE', 'monitor' );   // or 'enforce'; overrides the admin setting
// define( 'TFWP_DISABLE', true );     // halt enforcement, jails, reporting, sync, heartbeat and health-report sharing
// define( 'TFWP_DISABLE_UPDATES', true ); // stop checking GitHub Releases for plugin updates
// define( 'TFWP_RELEASE_CHANNEL', 'full' ); // or 'prerelease'; overrides the admin setting
// define( 'TFWP_UPDATE_PUBLIC_KEY', '' );  // base64 Ed25519 key: install only signed releases

// --- Trusted proxies (only when the site sits behind a CDN/load balancer) ---
// Empty / unset means REMOTE_ADDR is the client. Never set 0.0.0.0/0.
// define( 'TFWP_TRUSTED_PROXIES', '173.245.48.0/20,103.21.244.0/22,...' );
// define( 'TFWP_CLIENT_IP_HEADER', 'CF-Connecting-IP' );  // or X-Forwarded-For

// --- Extra allowlist (merged with the admin-screen list; not editable from it) ---
// define( 'TFWP_ALLOWLIST', '203.0.113.10,198.51.100.0/24' );

// --- Flush email (optional; off unless set). Sent after POST /api/client/report, not when a jail queues. ---
// define( 'TFWP_REPORT_ALERT_TO', 'you@example.com' );

// --- Edge export (optional) ---
// The nginx include path can only be set here, not on the admin screen.
// define( 'TFWP_EXPORT_NGINX_PATH', '/etc/nginx/conf.d/tfwp-deny.conf' );
// define( 'TFWP_CF_API_TOKEN', '' );    // Cloudflare rules-list write token
// define( 'TFWP_CF_ACCOUNT_ID', '' );
// define( 'TFWP_CF_LIST_ID', '' );

// --- Working files (optional) ---
// Where the feed is downloaded while it is imported. Defaults to a private folder
// in the system temp directory, outside the web root.
// define( 'TFWP_DATA_DIR', '/var/lib/threatfeed-wp' );

// --- Must-use loader only (when the plugin is not in wp-content/plugins/threatfeed-wp) ---
// define( 'TFWP_PLUGIN_DIR', '/var/www/example.com/private/threatfeed-wp' );

// --- Country rule (optional) ---
// Where your CDN or web server states the visitor's country. Only name a header
// your front end sets on every request.
// Optional: the same choice is on Threatfeed -> Settings -> Country rule. Set it
// here only to fix it where the database cannot change it.
// define( 'TFWP_COUNTRY_HEADER', 'CF-IPCountry' );
// The header is read only from a TFWP_TRUSTED_PROXIES address. Set this instead
// when your own web server sets and overwrites the header.
// define( 'TFWP_COUNTRY_HEADER_TRUSTED', true );

// --- Login hardening (optional) ---
// Cloudflare Turnstile keys make the login challenge available in the settings.
// define( 'TFWP_TURNSTILE_SITE_KEY', '' );
// define( 'TFWP_TURNSTILE_SECRET', '' );
// Stop asking for two-factor codes: the way back in when an authenticator is lost.
// define( 'TFWP_DISABLE_2FA', true );
// Encrypt two-factor secrets with this instead of a key derived from the salts.
// define( 'TFWP_2FA_KEY', 'a long random string' );
