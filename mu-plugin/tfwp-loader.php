<?php
/**
 * Plugin Name: Threatfeed WP Loader
 * Description: Runs the Threatfeed firewall before regular plugins load. Copy this file into wp-content/mu-plugins/ (optional).
 * Version:     0.1.2
 *
 * Optional. Without it the firewall runs on plugins_loaded, which is early
 * enough for almost everything. With it a blocked request is turned away before
 * any other plugin's code executes, which is what you want on a site whose
 * plugins are themselves the thing being attacked.
 *
 * Everything here is defensive. A must-use plugin cannot be deactivated from the
 * admin screens, so if this file could fatal the site the only fix would be FTP.
 * It therefore assumes nothing: not that the plugin directory exists, not that
 * the files are complete, not that the database is reachable.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( defined( 'TFWP_DISABLE' ) && TFWP_DISABLE ) {
	return;
}

if ( defined( 'WP_INSTALLING' ) && WP_INSTALLING ) {
	return;
}

if ( defined( 'TFWP_CORE_LOADED' ) ) {
	return;
}

/**
 * Where the plugin lives.
 *
 * Checked in order: an explicit wp-config override, the normal plugins
 * directory, then the must-use directory for sites that keep the whole plugin
 * there.
 *
 * @return string Trailing-slashed path, or '' if no usable copy was found.
 */
$tfwp_locate_plugin = static function () {
	$candidates = array();

	if ( defined( 'TFWP_PLUGIN_DIR' ) && TFWP_PLUGIN_DIR ) {
		$candidates[] = rtrim( (string) TFWP_PLUGIN_DIR, '/\\' ) . '/';
	}
	if ( defined( 'WP_PLUGIN_DIR' ) ) {
		$candidates[] = WP_PLUGIN_DIR . '/threatfeed-wp/';
	}
	if ( defined( 'WPMU_PLUGIN_DIR' ) ) {
		$candidates[] = WPMU_PLUGIN_DIR . '/threatfeed-wp/';
	}

	foreach ( $candidates as $candidate ) {
		// Both files are required for a block decision. A directory containing
		// only one of them is a half-finished update, and loading it would be
		// worse than not loading anything.
		if ( is_readable( $candidate . 'includes/loader.php' )
			&& is_readable( $candidate . 'includes/class-tfwp-firewall.php' ) ) {
			return $candidate;
		}
	}

	return '';
};

$tfwp_dir = $tfwp_locate_plugin();
unset( $tfwp_locate_plugin );

if ( '' === $tfwp_dir ) {
	return;
}

try {
	require_once $tfwp_dir . 'includes/loader.php';

	if ( ! function_exists( 'tfwp_load_core' ) ) {
		return;
	}

	tfwp_load_core();

	if ( ! class_exists( 'TFWP_Firewall' ) ) {
		return;
	}

	TFWP_Firewall::run();

	// Tells the main plugin file the check has already happened, so it is not
	// repeated on plugins_loaded.
	if ( ! defined( 'TFWP_FIREWALL_RAN' ) ) {
		define( 'TFWP_FIREWALL_RAN', true );
	}
} catch ( Throwable $tfwp_error ) {
	// A must-use plugin that throws takes the whole site down and cannot be
	// switched off from the admin. Swallowing the error means the firewall is
	// skipped for this request and the main plugin still gets its chance on
	// plugins_loaded, which is exactly the right trade.
	if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
		error_log( 'threatfeed-wp loader: ' . $tfwp_error->getMessage() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions
	}
}

unset( $tfwp_dir );
