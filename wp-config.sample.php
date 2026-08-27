<?php
/**
 * Threatfeed WP — configuration reference for wp-config.php
 *
 * This plugin does not read a .env file. Copy the defines you need into
 * wp-config.php (above the "That's all, stop editing!" line). Secrets live in
 * wp-config.php on purpose so a database compromise cannot retarget the plugin.
 *
 * Full docs: README.md → "wp-config.php constants"
 *
 * Do not require this file — it is a sample only.
 */

// --- Required ---
define( 'TFWP_API_URL', 'https://threatfeed.example.com' ); // no trailing slash
define( 'TFWP_API_KEY', 'your-client-api-key' );             // never a staff token

// --- Mode / kill switch ---
// define( 'TFWP_MODE', 'monitor' );   // or 'enforce'; overrides the admin setting
// define( 'TFWP_DISABLE', true );     // halt enforcement, jails, reporting and sync
// define( 'TFWP_DISABLE_UPDATES', true ); // stop checking GitHub Releases for plugin updates

// --- Trusted proxies (only when the site sits behind a CDN/load balancer) ---
// Empty / unset means REMOTE_ADDR is the client. Never set 0.0.0.0/0.
// define( 'TFWP_TRUSTED_PROXIES', '173.245.48.0/20,103.21.244.0/22,...' );
// define( 'TFWP_CLIENT_IP_HEADER', 'CF-Connecting-IP' );  // or X-Forwarded-For

// --- Extra allowlist (merged with the admin-screen list; not editable from it) ---
// define( 'TFWP_ALLOWLIST', '203.0.113.10,198.51.100.0/24' );

// --- Flush email (optional; off unless set). Sent after POST /api/client/report, not when a jail queues. ---
// define( 'TFWP_REPORT_ALERT_TO', 'you@example.com' );

// --- Edge export (optional) ---
// define( 'TFWP_EXPORT_NGINX_PATH', '/etc/nginx/conf.d/tfwp-deny.conf' );
// define( 'TFWP_CF_API_TOKEN', '' );    // Cloudflare rules-list write token
// define( 'TFWP_CF_ACCOUNT_ID', '' );
// define( 'TFWP_CF_LIST_ID', '' );

// --- Must-use loader only (when the plugin is not in wp-content/plugins/threatfeed-wp) ---
// define( 'TFWP_PLUGIN_DIR', '/var/www/example.com/private/threatfeed-wp' );
