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

/**
 * Everything one site holds: its schedule, tables, options, transients and
 * downloaded feeds. On a network this runs once inside each site.
 */
function tfwp_uninstall_site() {
	global $wpdb;
	delete_option( 'tfwp_wp_day_optin' );

	foreach ( array( 'tfwp_diagnostic_poll', 'tfwp_sync', 'tfwp_sync_now', 'tfwp_heartbeat', 'tfwp_blocks_flush', 'tfwp_report_flush', 'tfwp_cleanup', 'tfwp_export_cron', 'tfwp_weekly_summary', 'tfwp_vuln_check' ) as $tfwp_hook ) {
		// Every event on the hook, whatever arguments it was scheduled with.
		wp_unschedule_hook( $tfwp_hook );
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
		'tfwp_log',
		'tfwp_block_days',
		'tfwp_block_ips',
		'tfwp_rate',
		'tfwp_watchlist',
		'tfwp_watchlist_import',
		'tfwp_watchlist_old',
		'tfwp_watch_ips',
		'tfwp_wp_day',
	);

	foreach ( $tfwp_tables as $tfwp_suffix ) {
		$tfwp_table = $wpdb->prefix . $tfwp_suffix;
		$wpdb->query( "DROP TABLE IF EXISTS {$tfwp_table}" ); // phpcs:ignore WordPress.DB
	}

	foreach ( array( 'tfwp_diagnostic_state', 'tfwp_lock_diagnostics', 'tfwp_settings', 'tfwp_connection', 'tfwp_connection_secret', 'tfwp_db_version', 'tfwp_local_installation', 'tfwp_sync_state', 'tfwp_decision_log', 'tfwp_report_state', 'tfwp_cleanup_at', 'tfwp_report_pending_batch', 'tfwp_report_destination', 'tfwp_lock_sync', 'tfwp_lock_report', 'tfwp_lock_export', 'tfwp_sync_requested', 'tfwp_heartbeat_state', 'tfwp_blocks_state', 'tfwp_blocks_pending_batch', 'tfwp_blocks_destination', 'tfwp_lock_blocks', 'tfwp_summary_state', 'tfwp_2fa_in_use', 'tfwp_vuln_state', 'tfwp_rescue_state', 'tfwp_lock_rescue', 'tfwp_lock_vuln', 'tfwp_blocklist_merged', 'tfwp_allowlist_unseeded', 'tfwp_report_held_batch', 'tfwp_report_days', 'tfwp_watch_state', 'tfwp_watch_entries', 'tfwp_watch_pending_batch' ) as $tfwp_option ) {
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

	// With a persistent object cache the transients never reached the database.
	// The ones with fixed names are deleted by name. This used to flush the whole
	// object cache instead, which on a shared Redis or Memcached empties every
	// other plugin's cache, and on some hosts every other site's. The only entries
	// left behind are cached lookup verdicts, which are keyed by a hash, cannot be
	// listed, and expire on their own within twelve hours.
	foreach ( array( 'tfwp_breaker_feed', 'tfwp_breaker_lookup', 'tfwp_breaker_report', 'tfwp_blocklist_count', 'tfwp_export_lock', 'tfwp_sync_lock', 'tfwp_report_shutdown_flush', 'tfwp_schema_retry', 'tfwp_heartbeat_unsupported', 'tfwp_blocks_unsupported', 'tfwp_vuln_unsupported', 'tfwp_rescue_throttle', 'tfwp_breaker_watch', 'tfwp_watch_unsupported' ) as $tfwp_transient ) {
		delete_transient( $tfwp_transient );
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

	// The last imported feed is kept so a later sync can apply a delta. It is
	// the blocklist in plain text and must not survive uninstall.
	$tfwp_private = '';
	if ( defined( 'TFWP_DATA_DIR' ) && TFWP_DATA_DIR ) {
		$tfwp_private = rtrim( (string) TFWP_DATA_DIR, '/\\' ) . '/';
	} elseif ( function_exists( 'sys_get_temp_dir' ) && function_exists( 'wp_salt' ) ) {
		$tfwp_private = rtrim( (string) sys_get_temp_dir(), '/\\' ) . '/tfwp-' . substr( md5( wp_salt( 'nonce' ) . ABSPATH ), 0, 16 ) . '/';
	}
	if ( '' !== $tfwp_private && is_dir( $tfwp_private ) ) {
		$tfwp_cache = glob( $tfwp_private . 'blocklist-feed-*' );
		if ( is_array( $tfwp_cache ) ) {
			foreach ( $tfwp_cache as $tfwp_file ) {
				if ( is_file( $tfwp_file ) ) {
					@unlink( $tfwp_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
				}
			}
		}
		$tfwp_feeds = glob( $tfwp_private . 'feed-*' );
		if ( is_array( $tfwp_feeds ) ) {
			foreach ( $tfwp_feeds as $tfwp_file ) {
				if ( is_file( $tfwp_file ) ) {
					@unlink( $tfwp_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
				}
			}
		}
	}
}

if ( is_multisite() ) {
	// Every site, not only the ones the plugin was active on: a site it was
	// once activated on and then removed from still has its tables.
	$tfwp_sites = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( (array) $tfwp_sites as $tfwp_site ) {
		switch_to_blog( (int) $tfwp_site );
		tfwp_uninstall_site();
		restore_current_blog();
	}
	delete_site_option( 'tfwp_2fa_in_use' );
	delete_site_option( 'tfwp_release_channel' );
} else {
	tfwp_uninstall_site();
}

$tfwp_like = $wpdb->esc_like( 'tfwp_' ) . '%';

// Two-factor secrets and backup codes. Left behind they are credentials with
// no plugin to manage them.
foreach ( array( 'tfwp_2fa_secret', 'tfwp_2fa_pending', 'tfwp_2fa_enabled', 'tfwp_2fa_backup', 'tfwp_2fa_last_step' ) as $tfwp_meta ) {
	delete_metadata( 'user', 0, $tfwp_meta, '', true );
}

// The updater keeps its release check in a site transient, which is stored
// under a different name: in options on a single site, in sitemeta on multisite.
$wpdb->query( // phpcs:ignore WordPress.DB
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
		'_site_transient_' . $tfwp_like,
		'_site_transient_timeout_' . $tfwp_like
	)
);
if ( is_multisite() && ! empty( $wpdb->sitemeta ) ) {
	$wpdb->query( // phpcs:ignore WordPress.DB
		$wpdb->prepare(
			"DELETE FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s OR meta_key LIKE %s",
			'_site_transient_' . $tfwp_like,
			'_site_transient_timeout_' . $tfwp_like
		)
	);
}

foreach ( array( 'tfwp_github_release', 'tfwp_github_release_error' ) as $tfwp_transient ) {
	delete_site_transient( $tfwp_transient );
}
