<?php
/**
 * Remove everything the plugin created.
 *
 * Runs standalone: WordPress loads this file without loading the plugin, so it
 * cannot call any TFWP class. The table suffixes and option names below mirror
 * TFWP_Install and must be kept in step with it.
 *
 * Deactivation keeps data on purpose; uninstall is the only thing that destroys
 * it.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

foreach ( array( 'tfwp_sync', 'tfwp_report_flush', 'tfwp_cleanup', 'tfwp_export_cron' ) as $tfwp_hook ) {
	wp_clear_scheduled_hook( $tfwp_hook );
}

// tfwp_blocklist_old only exists if a rename was interrupted mid-swap, but a
// leftover copy of 400k rows is not something to leave behind.
$tfwp_tables = array(
	'tfwp_blocklist',
	'tfwp_blocklist_import',
	'tfwp_blocklist_old',
	'tfwp_events',
	'tfwp_bans',
	'tfwp_report_queue',
);

foreach ( $tfwp_tables as $tfwp_suffix ) {
	$tfwp_table = $wpdb->prefix . $tfwp_suffix;
	$wpdb->query( "DROP TABLE IF EXISTS {$tfwp_table}" ); // phpcs:ignore WordPress.DB
}

foreach ( array( 'tfwp_settings', 'tfwp_db_version', 'tfwp_sync_state', 'tfwp_decision_log', 'tfwp_report_state', 'tfwp_cleanup_at' ) as $tfwp_option ) {
	delete_option( $tfwp_option );
}

// Lookup verdicts and circuit-breaker state are transients keyed by a hash, so
// they can only be removed by pattern.
$tfwp_like = $wpdb->esc_like( 'tfwp_' ) . '%';
$wpdb->query( // phpcs:ignore WordPress.DB
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
		'_transient_' . $tfwp_like,
		'_transient_timeout_' . $tfwp_like
	)
);

// With a persistent object cache the transients above never reached the options
// table, and their names cannot be enumerated. A flush is blunt but it is the
// only way to be sure nothing of ours survives.
if ( function_exists( 'wp_cache_flush' ) ) {
	wp_cache_flush();
}

// Downloaded feeds. Only the files this plugin writes are removed, never the
// uploads directory itself.
$tfwp_uploads = wp_upload_dir();
if ( empty( $tfwp_uploads['error'] ) ) {
	$tfwp_dir = trailingslashit( $tfwp_uploads['basedir'] ) . 'threatfeed-wp/';

	if ( is_dir( $tfwp_dir ) ) {
		$tfwp_files = glob( $tfwp_dir . '*' );
		if ( is_array( $tfwp_files ) ) {
			foreach ( $tfwp_files as $tfwp_file ) {
				if ( is_file( $tfwp_file ) ) {
					@unlink( $tfwp_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
				}
			}
		}

		$tfwp_hidden = $tfwp_dir . '.htaccess';
		if ( is_file( $tfwp_hidden ) ) {
			@unlink( $tfwp_hidden ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
		}

		@rmdir( $tfwp_dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
	}
}
