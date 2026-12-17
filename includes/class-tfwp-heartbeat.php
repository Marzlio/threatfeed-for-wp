<?php
/**
 * Periodic check-in with the Threatfeed server.
 *
 * The server otherwise hears from this site only when there is a feed to pull
 * or an attacker to report, so a site that has quietly stopped working looks
 * exactly like a site having a quiet day. A sync that has failed for a week,
 * WP-Cron that never runs, a plugin stuck in monitor mode, a version two
 * releases behind: none of it was visible to whoever runs the feed.
 *
 * Every fifteen minutes the site says it is alive and how it is doing. The
 * status is a small, flat set of numbers and flags. Nothing about visitors,
 * users or content is in it: no addresses, no usernames, no URLs beyond the
 * site's own hostname, which reports already carry.
 *
 * It is the least important call the plugin makes, and behaves like it: one
 * short request, off the request path, never retried, and silent on a server
 * that does not have the endpoint yet.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Heartbeat {

	const HOOK     = 'tfwp_heartbeat';
	const SCHEDULE = 'tfwp_15min';
	const INTERVAL = 900;

	/** Set when the server has no heartbeat endpoint, so it is not asked again for a day. */
	const UNSUPPORTED_KEY = 'tfwp_heartbeat_unsupported';

	const STATE_OPTION = 'tfwp_heartbeat_state';

	public static function boot() {
		add_action( self::HOOK, array( __CLASS__, 'send' ) );

		if ( self::is_enabled() && ! wp_installing() && ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 120, self::SCHEDULE, self::HOOK );
		}
	}

	/**
	 * On unless filtered off, configured, and not halted by the kill switch.
	 *
	 * The kill switch stops every call to the API, this one included. A site
	 * with the switch on therefore goes silent upstream, which is the honest
	 * signal: nobody is being protected by it.
	 */
	public static function is_enabled() {
		if ( ! apply_filters( 'tfwp_heartbeat_enabled', true ) ) {
			return false;
		}
		if ( ! TFWP_Settings::configured() ) {
			return false;
		}
		return ! TFWP_Failsafe::is_disabled();
	}

	/**
	 * Send one heartbeat.
	 *
	 * @return array {sent:bool, message:string}
	 */
	public static function send() {
		// A plugin update that adds a table only creates it on an administrator's
		// next visit. A site nobody signs in to would run the new code against
		// the old schema indefinitely, so the timer checks as well.
		TFWP_Install::maybe_upgrade();

		if ( ! self::is_enabled() ) {
			return self::result( false, 'Heartbeat is disabled, unconfigured or halted by the kill switch.' );
		}
		if ( get_transient( self::UNSUPPORTED_KEY ) ) {
			return self::result( false, 'This Threatfeed server has no heartbeat endpoint; it will be tried again tomorrow.' );
		}

		$response = TFWP_API::heartbeat( self::payload() );

		if ( is_wp_error( $response ) ) {
			$data = $response->get_error_data();
			if ( is_array( $data ) && isset( $data['status'] ) && in_array( (int) $data['status'], array( 404, 405 ), true ) ) {
				// An older server. Not an error, and not worth asking every
				// fifteen minutes.
				set_transient( self::UNSUPPORTED_KEY, 1, DAY_IN_SECONDS );
				return self::result( false, 'This Threatfeed server has no heartbeat endpoint yet.', 'HTTP ' . (int) $data['status'] );
			}
			$status  = is_array( $data ) ? (int) ( $data['status'] ?? 0 ) : 0;
			$outcome = ( $status >= 400 && $status <= 599 ) ? 'HTTP ' . $status : 'error';
			if ( false !== strpos( $response->get_error_message(), 'cURL error 28:' ) ) {
				$outcome = 'timeout';
			}
			return self::result( false, $response->get_error_message(), $outcome );
		}

		return self::result( true, 'Heartbeat sent.' );
	}

	/**
	 * What the server is told.
	 *
	 * @return array
	 */
	public static function payload() {
		return array(
			'instance'         => TFWP_API::source_host(),
			'version'          => defined( 'TFWP_VERSION' ) ? TFWP_VERSION : '0',
			'interval_seconds' => self::INTERVAL,
			'status'           => self::status(),
		);
	}

	/**
	 * A flat map of scalars. The server drops anything that is not.
	 *
	 * @return array
	 */
	public static function status() {
		global $wp_version;

		$sync   = TFWP_Sync::state();
		$report = TFWP_Reporter::state();
		$age    = TFWP_Sync::feed_age();
		$today  = TFWP_Stats::totals( 1 );
		$week   = TFWP_Stats::totals( 7 );

		$breakers = array();
		foreach ( array( 'feed', 'lookup', 'report' ) as $bucket ) {
			if ( TFWP_API::breaker_open( $bucket ) ) {
				$breakers[] = $bucket;
			}
		}

		// Whether the jails are tripping, so staff need not ask for a diagnostics file.
		$jails = class_exists( 'TFWP_Diagnostics' )
			? TFWP_Diagnostics::jail_week()
			: array(
				'jail_strikes_7d'   => 0,
				'jail_bans_7d'      => 0,
				'reports_queued_7d' => 0,
			);

		return array(
			'jail_strikes_7d'     => (int) $jails['jail_strikes_7d'],
			'jail_bans_7d'        => (int) $jails['jail_bans_7d'],
			'reports_queued_7d'   => (int) $jails['reports_queued_7d'],
			'mode'                => TFWP_Settings::mode(),
			'min_confidence'      => TFWP_Settings::min_confidence(),
			'blocklist_rows'      => (int) $sync['rows'],
			'sync_last_status'    => (string) $sync['last_status'],
			'sync_age_seconds'    => ( null === $age ) ? -1 : (int) $age,
			'sync_failures'       => (int) $sync['failures'],
			'sync_stale'          => TFWP_Sync::is_stale(),
			'sync_verified'       => (bool) $sync['verified'],
			'sync_last_error'     => substr( (string) $sync['last_error'], 0, 200 ),
			'report_enabled'      => TFWP_Reporter::is_enabled(),
			'report_queue'        => TFWP_Reporter::queue_size(),
			'report_last_success' => (int) $report['last_success'],
			'report_last_error'   => substr( (string) $report['last_error'], 0, 200 ),
			'breakers_open'       => implode( ',', $breakers ),
			'lookups'             => (bool) TFWP_Settings::get( 'lookup_enabled', 1 ),
			'proxies_configured'  => ! empty( TFWP_Settings::trusted_proxies() ),
			'mu_loader'           => defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/tfwp-loader.php' ),
			'wp_cron_disabled'    => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
			'wp_version'          => isset( $wp_version ) ? (string) $wp_version : '',
			'php_version'         => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
			'multisite'           => function_exists( 'is_multisite' ) && is_multisite(),
			// Counts only. Which addresses were turned away travels separately,
			// and only when reporting is on.
			'blocked_today'       => (int) $today['blocked'],
			'blocked_7d'          => (int) $week['blocked'],
			'would_block_7d'      => (int) $week['would_block'],
			'blocked_ips_7d'      => TFWP_Stats::address_count( time() - 7 * DAY_IN_SECONDS ),
			'block_reporting'     => TFWP_Stats::reporting_enabled(),
			'vulnerable_items'    => class_exists( 'TFWP_Vulnerabilities' ) ? count( TFWP_Vulnerabilities::findings() ) : 0,
			'two_factor_users'    => class_exists( 'TFWP_Login' ) ? TFWP_Login::enrolled_count() : 0,
			// True when the plugin had to run its own schedule in the last day:
			// the site's cron is not doing it.
			'cron_rescued'        => class_exists( 'TFWP_Cron' ) && TFWP_Cron::recently_rescued(),
		);
	}

	/**
	 * Last outcome, for the status screen and WP-CLI.
	 *
	 * @return array
	 */
	public static function state() {
		$state = get_option( self::STATE_OPTION, array() );
		return array_merge(
			array(
				'last_attempt' => 0,
				'last_success' => 0,
				'last_message' => '',
			),
			is_array( $state ) ? $state : array()
		);
	}

	private static function result( $sent, $message, $outcome = 'skipped' ) {
		$state            = self::state();
		$patch            = array(
			'last_attempt' => time(),
			'last_message' => substr( (string) $message, 0, 255 ),
		);
		$history          = is_array( $state['history'] ?? null ) ? $state['history'] : array();
		$history[]        = array(
			'utc'     => gmdate( 'Y-m-d H:i:s', $patch['last_attempt'] ),
			'outcome' => $sent ? 'sent' : $outcome,
		);
		$patch['history'] = array_slice( $history, -32 );
		if ( $sent ) {
			$patch['last_success'] = time();
		}
		update_option( self::STATE_OPTION, array_merge( $state, $patch ), false );

		return array(
			'sent'    => (bool) $sent,
			'message' => (string) $message,
		);
	}
}
