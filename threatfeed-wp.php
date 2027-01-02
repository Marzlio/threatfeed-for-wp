<?php
/**
 * Plugin Name: Threatfeed WP
 * Plugin URI:  https://github.com/Marzlio/threatfeed-for-wp
 * Description: Blocks traffic from addresses on your Threatfeed blocklist and reports attackers back, so a detection on one site protects the rest.
 * Version:     0.3.5
 * Requires PHP: 7.4
 * Requires at least: 5.8
 * Author:      Security Tools
 * Author URI:  https://securitytools.co.za
 * License:     GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: threatfeed-wp
 * Update URI:  https://github.com/Marzlio/threatfeed-for-wp
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'TFWP_VERSION', '0.3.5' );
define( 'TFWP_FILE', __FILE__ );
define( 'TFWP_DIR', plugin_dir_path( __FILE__ ) );
define( 'TFWP_URL', plugin_dir_url( __FILE__ ) );

require_once TFWP_DIR . 'includes/loader.php';

tfwp_load_core();

require_once TFWP_DIR . 'includes/class-tfwp-lock.php';
require_once TFWP_DIR . 'includes/class-tfwp-sync.php';
require_once TFWP_DIR . 'includes/class-tfwp-watch.php';
require_once TFWP_DIR . 'includes/class-tfwp-lookup.php';
require_once TFWP_DIR . 'includes/class-tfwp-reporter.php';
require_once TFWP_DIR . 'includes/class-tfwp-heartbeat.php';
require_once TFWP_DIR . 'includes/class-tfwp-cron.php';
// Not in includes/loader.php on purpose: nothing in the exporter belongs on the
// request path, and the must-use loader must not pull it in.
require_once TFWP_DIR . 'includes/class-tfwp-export.php';
require_once TFWP_DIR . 'includes/class-tfwp-diagnostics.php';
require_once TFWP_DIR . 'includes/class-tfwp-jail-manager.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail-login-fail.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail-xmlrpc-abuse.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail-path-scan.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail-user-enum.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail-rest-abuse.php';
require_once TFWP_DIR . 'includes/jails/class-tfwp-jail-rate-limit.php';
require_once TFWP_DIR . 'includes/class-tfwp-login.php';
require_once TFWP_DIR . 'includes/class-tfwp-vulnerabilities.php';
require_once TFWP_DIR . 'includes/class-tfwp-dashboard.php';
require_once TFWP_DIR . 'includes/class-tfwp-docs.php';
require_once TFWP_DIR . 'includes/class-tfwp-countries.php';
require_once TFWP_DIR . 'includes/class-tfwp-help.php';
require_once TFWP_DIR . 'includes/class-tfwp-preset.php';
require_once TFWP_DIR . 'includes/class-tfwp-admin.php';
require_once TFWP_DIR . 'includes/class-tfwp-wp-day-worker.php';
add_action( 'tfwp_heartbeat', array( 'TFWP_WP_Day_Worker', 'tick' ), 30 );
if ( is_admin() ) {
	require_once TFWP_DIR . 'includes/class-tfwp-wp-day-admin.php';
	add_action( 'admin_menu', array( 'TFWP_WP_Day_Admin', 'menu' ), 20 );
	add_action( 'admin_post_tfwp_wp_day_consent', array( 'TFWP_WP_Day_Admin', 'save' ) );
}
require_once TFWP_DIR . 'includes/class-tfwp-sharing.php';
add_action( TFWP_Sharing::HOOK, array( 'TFWP_Sharing', 'poll' ) );
add_action( 'admin_init', array( 'TFWP_Sharing', 'schedule' ) );
require_once TFWP_DIR . 'includes/class-tfwp-updater.php';

register_activation_hook( __FILE__, array( 'TFWP_Install', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'TFWP_Install', 'deactivate' ) );

TFWP_Install::boot_network();

/**
 * The firewall runs at priority 1 so a blocked request costs as little as
 * possible. When the must-use loader is installed it has already run this check
 * before regular plugins were even loaded, and sets TFWP_FIREWALL_RAN so the
 * work is not repeated.
 */
add_action(
	'plugins_loaded',
	static function () {
		// First, so that a request the firewall is about to refuse can still
		// trigger overdue work: some sites see little else.
		TFWP_Cron::boot();

		if ( ! defined( 'TFWP_FIREWALL_RAN' ) ) {
			TFWP_Firewall::run();
		}
		TFWP_Jail_Manager::boot();
		TFWP_Sync::boot();
		TFWP_Reporter::boot();
		TFWP_Heartbeat::boot();
		TFWP_Stats::boot();
		TFWP_Crawlers::boot();
		TFWP_Dashboard::boot();
		TFWP_Login::boot();
		TFWP_Vulnerabilities::boot();
	},
	1
);

// Registered outside the plugins_loaded closure because WP-Cron only runs an
// event whose hook is attached, and this one has nothing to do with the request.
add_action( TFWP_Export::CRON_HOOK, array( 'TFWP_Export', 'cron' ) );

// Record the first admin or scheduled load of a release, even after a manual update.
add_action( 'admin_init', array( 'TFWP_Install', 'observe_version' ), 1 );
add_action( 'tfwp_heartbeat', array( 'TFWP_Install', 'observe_version' ), 1 );

add_action(
	'init',
	static function () {
		load_plugin_textdomain( 'threatfeed-wp', false, dirname( plugin_basename( TFWP_FILE ) ) . '/languages' );
	}
);
add_action( 'admin_menu', array( 'TFWP_Admin', 'menu' ) );
add_action( 'admin_init', array( 'TFWP_Admin', 'init' ) );
add_action( 'admin_enqueue_scripts', array( 'TFWP_Admin', 'assets' ) );
add_action( 'admin_notices', array( 'TFWP_Admin', 'notices' ) );
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), array( 'TFWP_Admin', 'action_links' ) );
add_filter( 'plugin_row_meta', array( 'TFWP_Admin', 'row_meta' ), 10, 2 );
add_action( 'admin_notices', array( 'TFWP_Admin', 'vulnerability_notice' ) );

TFWP_Updater::boot();

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once TFWP_DIR . 'cli.php';
}
