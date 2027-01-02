<?php
/**
 * Plugin Name: Threatfeed WP Loader
 * Description: Runs the Threatfeed firewall before regular plugins load. Copy this file into wp-content/mu-plugins/ (optional).
 * Version:     0.3.5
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

	// Everything includes/loader.php requires, and itself. A missing one is a
	// fatal error that no try/catch can stop, on every request, from a plugin
	// that cannot be switched off in wp-admin: a half-finished update is reason
	// to load nothing. Keep this in step with tfwp_load_core(). Checking costs
	// one file stat each.
	$needed = array(
		'loader.php',
		'class-tfwp-firewall.php',
		'class-tfwp-connection.php',
		'class-tfwp-settings.php',
		'class-tfwp-ip.php',
		'class-tfwp-failsafe.php',
		'class-tfwp-store.php',
		'class-tfwp-api.php',
		'class-tfwp-stats.php',
		'class-tfwp-wp-day.php',
		'class-tfwp-country.php',
		'class-tfwp-crawlers.php',
		'class-tfwp-install.php',
	);

	foreach ( $candidates as $candidate ) {
		foreach ( $needed as $file ) {
			if ( ! is_readable( $candidate . 'includes/' . $file ) ) {
				continue 2;
			}
		}
		return $candidate;
	}

	return '';
};

$tfwp_dir = $tfwp_locate_plugin();
unset( $tfwp_locate_plugin );

if ( '' === $tfwp_dir ) {
	return;
}

/*
 * Deactivated means off.
 *
 * Deactivating the plugin is how people test whether it is the cause of a
 * problem, and how they get back in after a bad block. This loader is a separate
 * file that the Plugins screen cannot switch off, so without this check it kept
 * enforcing the stored blocklist and bans after deactivation -- with the sync
 * stopped, so the list it enforced only got older.
 *
 * Only applies to the copy in the normal plugins directory. A copy kept
 * elsewhere (TFWP_PLUGIN_DIR, or inside mu-plugins) is never "activated" in the
 * first place, so this loader is the only thing that runs it.
 */
if ( defined( 'WP_PLUGIN_DIR' ) && WP_PLUGIN_DIR . '/threatfeed-wp/' === $tfwp_dir && function_exists( 'get_option' ) ) {
	// Without its main file the plugin no longer syncs or runs its jails, and
	// enforcing what it last stored is what deactivating is meant to stop.
	if ( ! is_readable( $tfwp_dir . 'threatfeed-wp.php' ) ) {
		unset( $tfwp_dir );
		return;
	}

	$tfwp_basename = 'threatfeed-wp/threatfeed-wp.php';
	$tfwp_active   = in_array( $tfwp_basename, (array) get_option( 'active_plugins', array() ), true );

	if ( ! $tfwp_active && function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'get_site_option' ) ) {
		$tfwp_network = (array) get_site_option( 'active_sitewide_plugins', array() );
		$tfwp_active  = isset( $tfwp_network[ $tfwp_basename ] );
		unset( $tfwp_network );
	}

	if ( ! $tfwp_active ) {
		unset( $tfwp_dir, $tfwp_basename, $tfwp_active );
		return;
	}

	unset( $tfwp_basename, $tfwp_active );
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
