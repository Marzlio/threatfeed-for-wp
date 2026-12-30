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
 * users or content is in it: no visitor addresses, no usernames, no URLs. It
 * does say how to identify the site itself (public hostname, server address,
 * trusted-proxy header and ranges), so that it can be allowed through a
 * firewall without guessing.
 *
 * On Linux, when host uptime can be read, two more fields go in: how many
 * whole seconds the host has been up, and the scope `host`. That number is the
 * machine's uptime, not how long this PHP request has been running. The first
 * source is `/proc/uptime`. If that file is hidden or unreadable, `/proc/stat`
 * `btime` is used when it yields a reliable value. If neither source works,
 * the value is out of range, or the two fields would push the status past 40
 * keys or 4096 bytes, neither field is sent. Nothing about visitors is read.
 *
 * It is the least important call the plugin makes, and behaves like it: a
 * short request, off the request path, retried once after a failed attempt,
 * and silent on a server that does not have the endpoint yet.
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

	/** The server keeps this many status fields and drops the rest without notice. */
	const STATUS_MAX_KEYS = 40;

	/** The server replaces a status map whose JSON is larger than this. */
	const STATUS_MAX_BYTES = 4096;

	/** Largest uptime, in seconds, that fits a signed 32-bit integer. */
	const UPTIME_MAX_SECONDS = 2147483647;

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

		$payload  = self::payload();
		$response = self::dispatch( $payload );

		if ( is_wp_error( $response ) && self::should_retry( $response ) ) {
			self::record_failure( $response );
			$delay = (int) apply_filters( 'tfwp_heartbeat_retry_delay', 1 );
			if ( $delay > 0 ) {
				sleep( min( 5, $delay ) );
			}
			$response = self::dispatch( $payload );
		}

		if ( is_wp_error( $response ) ) {
			if ( self::is_unsupported( $response ) ) {
				$data = $response->get_error_data();
				$code = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 404;
				// An older server. Not an error, and not worth asking every
				// fifteen minutes. Do not retry: the endpoint will still be missing.
				set_transient( self::UNSUPPORTED_KEY, 1, DAY_IN_SECONDS );
				return self::result( false, 'This Threatfeed server has no heartbeat endpoint yet.', 'HTTP ' . $code );
			}
			return self::record_failure( $response );
		}

		return self::result( true, 'Heartbeat sent.' );
	}

	/**
	 * One heartbeat POST. Callers decide whether a failure is retried.
	 *
	 * @param array $payload
	 * @return array|WP_Error
	 */
	private static function dispatch( array $payload ) {
		return TFWP_API::heartbeat( $payload );
	}

	/**
	 * True when the server answered that it has no heartbeat endpoint.
	 *
	 * @param WP_Error $error
	 * @return bool
	 */
	private static function is_unsupported( $error ) {
		$data = $error->get_error_data();
		return is_array( $data ) && isset( $data['status'] ) && in_array( (int) $data['status'], array( 404, 405 ), true );
	}

	/**
	 * Retry a timeout or a transient fault once. Do not retry a missing
	 * endpoint, a rejected key, or a throttle.
	 *
	 * @param WP_Error $error
	 * @return bool
	 */
	private static function should_retry( $error ) {
		if ( self::is_unsupported( $error ) ) {
			return false;
		}
		$data = $error->get_error_data();
		if ( is_array( $data ) && isset( $data['status'] ) && in_array( (int) $data['status'], array( 401, 403, 429 ), true ) ) {
			return false;
		}
		return true;
	}

	/**
	 * @param WP_Error $response
	 * @return array {sent:bool, message:string}
	 */
	private static function record_failure( $response ) {
		$data    = $response->get_error_data();
		$status  = is_array( $data ) ? (int) ( $data['status'] ?? 0 ) : 0;
		$outcome = ( $status >= 400 && $status <= 599 ) ? 'HTTP ' . $status : 'error';
		if ( false !== strpos( $response->get_error_message(), 'cURL error 28:' ) ) {
			$outcome = 'timeout';
		}
		return self::result( false, $response->get_error_message(), $outcome );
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

		$sync     = TFWP_Sync::state();
		$report   = TFWP_Reporter::state();
		$age      = TFWP_Sync::feed_age();
		$today    = TFWP_Stats::totals( 1 );
		$week     = TFWP_Stats::totals( 7 );
		$identity = self::identity();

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

		$status = array(
			'jail_strikes_7d'     => (int) $jails['jail_strikes_7d'],
			'jail_bans_7d'        => (int) $jails['jail_bans_7d'],
			// Null when that table cannot be read. A measured empty queue stays 0.
			'reports_queued_7d'   => $jails['reports_queued_7d'],
			'reports_accepted_7d' => (int) ( $jails['reports_accepted_7d'] ?? 0 ),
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
			// Null when the queue cannot be read. Callers must not turn that into 0.
			'report_queue'        => TFWP_Reporter::queue_size(),
			'report_last_success' => (int) $report['last_success'],
			'report_last_error'   => substr( self::report_error( (string) $report['last_error'] ), 0, 200 ),
			'breakers_open'       => implode( ',', $breakers ),
			'lookups'             => (bool) TFWP_Settings::get( 'lookup_enabled', 1 ),
			'proxies_configured'  => ! empty( TFWP_Settings::trusted_proxies() ),
			'site_hostname'       => $identity['site_hostname'],
			'server_addr'         => $identity['server_addr'],
			'proxy_header'        => $identity['proxy_header'],
			'proxy_ranges'        => $identity['proxy_ranges'],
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

		return self::fit_uptime( $status, self::host_uptime() );
	}

	/**
	 * A set-aside batch leaves the last flush looking healthy, so say it here.
	 */
	private static function report_error( $last ) {
		if ( '' !== $last ) {
			return $last;
		}
		$held = count( TFWP_Reporter::held() );
		return $held ? sprintf( '%d report batch(es) held for a decision.', $held ) : '';
	}

	/**
	 * How to recognise this site from outside: never anything about a visitor.
	 *
	 * The server address is the one the web server answers on. Under WP-CLI or a
	 * system cron there is none, and the address the host's own name resolves to
	 * stands in for it.
	 *
	 * @return array{site_hostname:string,server_addr:string,proxy_header:string,proxy_ranges:string}
	 */
	public static function identity() {
		$server = isset( $_SERVER['SERVER_ADDR'] ) ? trim( (string) wp_unslash( $_SERVER['SERVER_ADDR'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated as an address below.
		if ( false === filter_var( $server, FILTER_VALIDATE_IP ) ) {
			$name   = function_exists( 'gethostname' ) ? (string) gethostname() : '';
			$server = '' === $name ? '' : (string) gethostbyname( $name );
			if ( false === filter_var( $server, FILTER_VALIDATE_IP ) ) {
				$server = '';
			}
		}

		// Whole entries only, so a long list is shortened rather than corrupted.
		$ranges = '';
		foreach ( TFWP_Settings::trusted_proxies() as $range ) {
			$range = trim( (string) $range );
			if ( ! preg_match( '#^[0-9A-Fa-f:.]{2,45}(?:/\d{1,3})?$#D', $range ) ) {
				continue;
			}
			$next = '' === $ranges ? $range : $ranges . ',' . $range;
			if ( strlen( $next ) > 300 ) {
				break;
			}
			$ranges = $next;
		}

		$host   = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$header = (string) TFWP_Settings::client_ip_header();

		return array(
			'site_hostname' => preg_match( '/^[a-z0-9._:\[\]-]{1,190}$/D', $host ) ? $host : '',
			'server_addr'   => $server,
			'proxy_header'  => preg_match( '/^[A-Z0-9_]{1,64}$/D', $header ) ? $header : '',
			'proxy_ranges'  => $ranges,
		);
	}

	/**
	 * Host uptime from Linux procfs.
	 *
	 * `/proc/uptime` is preferred. When that file is hidden, unreadable or
	 * unusable, `/proc/stat` `btime` is tried. An empty array means neither
	 * source produced a reliable host value, and the caller then sends neither
	 * uptime field.
	 *
	 * @return array Empty, or uptime_seconds and uptime_scope.
	 */
	public static function host_uptime() {
		$from_proc = self::host_uptime_from( self::read_proc_file( '/proc/uptime', 64 ) );
		if ( $from_proc ) {
			return $from_proc;
		}
		return self::host_uptime_from_stat( self::read_proc_stat_btime(), time() );
	}

	/**
	 * Parse the first field of `/proc/uptime`.
	 *
	 * @param mixed $raw File contents, or anything else when the read failed.
	 * @return array Empty, or uptime_seconds and uptime_scope.
	 */
	public static function host_uptime_from( $raw ) {
		if ( ! is_string( $raw ) || '' === $raw ) {
			return array();
		}
		if ( ! preg_match( '/\A([0-9]{1,10})(?:\.[0-9]+)?(?:\s|\z)/', $raw, $match ) ) {
			return array();
		}
		$digits = $match[1];
		if ( 10 === strlen( $digits ) && strcmp( $digits, (string) self::UPTIME_MAX_SECONDS ) > 0 ) {
			return array();
		}
		return array(
			'uptime_seconds' => (int) $digits,
			'uptime_scope'   => 'host',
		);
	}

	/**
	 * Host uptime from `/proc/stat` when `/proc/uptime` cannot be used.
	 *
	 * `btime` is the Unix time the kernel recorded for boot. The uptime is
	 * `$now - btime`. A missing line, a boot time in the future, or a value
	 * outside 0..2147483647 yields an empty array.
	 *
	 * @param mixed $raw File contents, or anything else when the read failed.
	 * @param int   $now Current Unix time.
	 * @return array Empty, or uptime_seconds and uptime_scope.
	 */
	public static function host_uptime_from_stat( $raw, $now ) {
		if ( ! is_string( $raw ) || '' === $raw || ! is_int( $now ) || $now < 1 ) {
			return array();
		}
		if ( ! preg_match( '/^btime ([0-9]{1,12})\n/m', $raw, $match ) ) {
			return array();
		}
		$btime = (int) $match[1];
		if ( $btime < 1 || $btime > $now ) {
			return array();
		}
		$seconds = $now - $btime;
		if ( $seconds < 0 || $seconds > self::UPTIME_MAX_SECONDS ) {
			return array();
		}
		return array(
			'uptime_seconds' => $seconds,
			'uptime_scope'   => 'host',
		);
	}

	/**
	 * Add host uptime when both fields are valid and the map still fits.
	 *
	 * @param array $status Flat status map, without uptime.
	 * @param array $uptime Parsed uptime, or empty.
	 * @return array
	 */
	public static function fit_uptime( array $status, array $uptime ) {
		if ( ! isset( $uptime['uptime_seconds'], $uptime['uptime_scope'] ) || 'host' !== $uptime['uptime_scope'] ) {
			return $status;
		}
		$seconds = $uptime['uptime_seconds'];
		if ( ! is_int( $seconds ) || $seconds < 0 || $seconds > self::UPTIME_MAX_SECONDS ) {
			return $status;
		}
		if ( count( $status ) + 2 > self::STATUS_MAX_KEYS ) {
			return $status;
		}

		$with                   = $status;
		$with['uptime_seconds'] = $seconds;
		$with['uptime_scope']   = 'host';
		$encoded                = wp_json_encode( $with );
		if ( ! is_string( $encoded ) || strlen( $encoded ) > self::STATUS_MAX_BYTES ) {
			return $status;
		}
		return $with;
	}

	/**
	 * Read a small procfs file without a warning.
	 *
	 * `is_readable()` and `file_get_contents()` warn when open_basedir hides
	 * the path, and the files are absent on Windows. Either case is no uptime
	 * from that source.
	 *
	 * @param string $path  Absolute procfs path.
	 * @param int    $bytes Maximum bytes to read.
	 * @return string
	 */
	/**
	 * The `btime` line from `/proc/stat`, including its newline, or ''.
	 *
	 * The file is read a line at a time so a large CPU count cannot hide
	 * `btime` behind a byte cap, and a truncated last line is never used.
	 *
	 * @return string
	 */
	private static function read_proc_stat_btime() {
		$path = '/proc/stat';
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- a missing or restricted procfs must not warn on the heartbeat.
		set_error_handler(
			static function () {
				return true;
			}
		);
		$line = '';
		try {
			if ( ! is_readable( $path ) ) {
				return '';
			}
			$handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $handle ) {
				return '';
			}
			while ( false !== ( $row = fgets( $handle ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
				if ( 0 === strpos( $row, 'btime ' ) ) {
					$line = $row;
					break;
				}
			}
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		} finally {
			restore_error_handler();
		}
		return $line;
	}

	private static function read_proc_file( $path, $bytes ) {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- a missing or restricted procfs must not warn on the heartbeat.
		set_error_handler(
			static function () {
				return true;
			}
		);
		try {
			if ( ! is_readable( $path ) ) {
				return '';
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- procfs is not a WordPress filesystem path.
			$raw = file_get_contents( $path, false, null, 0, max( 1, (int) $bytes ) );
		} finally {
			restore_error_handler();
		}
		return is_string( $raw ) ? $raw : '';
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
