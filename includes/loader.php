<?php
/**
 * Shared bootstrap for the classes the firewall needs.
 *
 * Split out from the main plugin file because the must-use loader has to pull
 * these in long before regular plugins are loaded, and must not drag in the
 * admin screens, jails or cron wiring to do it.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'tfwp_load_core' ) ) {

	/**
	 * Load the minimum needed to decide whether to block a request.
	 */
	function tfwp_load_core() {
		if ( defined( 'TFWP_CORE_LOADED' ) ) {
			return;
		}
		define( 'TFWP_CORE_LOADED', true );

		$dir = __DIR__ . '/';

		require_once $dir . 'class-tfwp-connection.php';
		require_once $dir . 'class-tfwp-settings.php';
		require_once $dir . 'class-tfwp-ip.php';
		require_once $dir . 'class-tfwp-failsafe.php';
		require_once $dir . 'class-tfwp-store.php';
		require_once $dir . 'class-tfwp-api.php';
		require_once $dir . 'class-tfwp-stats.php';
		require_once $dir . 'class-tfwp-wp-day.php';
		require_once $dir . 'class-tfwp-country.php';
		require_once $dir . 'class-tfwp-crawlers.php';
		require_once $dir . 'class-tfwp-firewall.php';
		require_once $dir . 'class-tfwp-install.php';
	}
}
