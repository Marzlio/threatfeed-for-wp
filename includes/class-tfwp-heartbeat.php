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
 * status is a small set of numbers and flags, and one map of the site's
 * protection settings (see settings()). Nothing about visitors,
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
 * the value is out of range, or the two fields would push the status past 42
 * keys or 4096 bytes, neither field is sent. Nothing about visitors is read.
 *
 * It is the least important call the plugin makes, and behaves like it: a
 * bounded request, off the request path, retried once after a failed attempt,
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

	/**
	 * Most status fields sent. The server drops what is over its own limit
	 * without notice; that limit is 48.
	 */
	const STATUS_MAX_KEYS = 42;

	/** The server replaces a status map whose JSON is larger than this. */
	const STATUS_MAX_BYTES = 4096;

	/** Most country codes the settings map carries. */
	const MAX_COUNTRIES = 250;

	/** Largest uptime, in seconds, that fits a signed 32-bit integer. */
	const UPTIME_MAX_SECONDS = 2147483647;

	/** cURL errors where another address family may get through: DNS, connect, timeout, TLS. */
	const CONNECTION_ERRNOS = array( 6, 7, 28, 35 );

	/** Every value sync_last_error and report_last_error can take, besides ''. */
	const ERROR_CODES = array( 'auth', 'rate_limited', 'server_error', 'http_error', 'dns', 'connect', 'timeout', 'tls', 'network', 'paused', 'feed_invalid', 'storage', 'bad_response', 'config', 'local', 'held', 'other' );

	const MESSAGE_SENT        = 'Heartbeat sent.';
	const MESSAGE_OFF         = 'Heartbeat is disabled, unconfigured or halted by the kill switch.';
	const MESSAGE_WAITING     = 'This Threatfeed server has no heartbeat endpoint; it will be tried again tomorrow.';
	const MESSAGE_UNSUPPORTED = 'This Threatfeed server has no heartbeat endpoint yet.';
	const MESSAGE_FAILED      = 'Heartbeat failed. No further detail is kept.';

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
			return self::result( false, self::MESSAGE_OFF );
		}
		if ( get_transient( self::UNSUPPORTED_KEY ) ) {
			return self::result( false, self::MESSAGE_WAITING );
		}

		$payload  = self::payload();
		$attempt  = null;
		$retried  = false;
		$response = self::dispatch( $payload, $attempt );

		if ( is_wp_error( $response ) && self::should_retry( $response ) ) {
			self::record_failure( $response, $attempt, $retried );
			$delay = (int) apply_filters( 'tfwp_heartbeat_retry_delay', 1 );
			if ( $delay > 0 ) {
				sleep( min( 5, $delay ) );
			}
			$retried  = true;
			$response = self::dispatch( $payload, $attempt, ! self::is_connection_failure( $response ) );
		}

		if ( is_wp_error( $response ) ) {
			if ( self::is_unsupported( $response ) ) {
				$data = $response->get_error_data();
				$code = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 404;
				// An older server. Not an error, and not worth asking every
				// fifteen minutes. Do not retry: the endpoint will still be missing.
				set_transient( self::UNSUPPORTED_KEY, 1, DAY_IN_SECONDS );
				return self::result( false, self::MESSAGE_UNSUPPORTED, 'HTTP ' . $code, $attempt, $retried );
			}
			return self::record_failure( $response, $attempt, $retried );
		}

		return self::result( true, self::MESSAGE_SENT, 'sent', $attempt, $retried );
	}

	/**
	 * One heartbeat POST. Callers decide whether a failure is retried.
	 *
	 * @param array      $payload
	 * @param array|null $attempt What the request did, filled by the client.
	 * @param bool       $ipv4    Ask for IPv4.
	 * @return array|WP_Error
	 */
	private static function dispatch( array $payload, &$attempt, $ipv4 = true ) {
		return TFWP_API::heartbeat( $payload, $attempt, $ipv4 );
	}

	/**
	 * True when the request did not get through, so the next try should not be
	 * held to IPv4. A host or route with only IPv6 fails this way.
	 *
	 * @param WP_Error $error
	 * @return bool
	 */
	public static function is_connection_failure( $error ) {
		return in_array( self::curl_errno_of( $error->get_error_message() ), self::CONNECTION_ERRNOS, true );
	}

	/** The cURL error number named in a transport message, or 0. */
	private static function curl_errno_of( $message ) {
		return preg_match( '/cURL error (\d{1,3})\b/', (string) $message, $match ) ? (int) $match[1] : 0;
	}

	/**
	 * A fixed sentence for a cURL error. Transport text can carry URLs, proxy
	 * credentials or headers, and this is stored and exported.
	 */
	private static function curl_summary( $errno ) {
		$reasons = array(
			6  => 'the server name did not resolve',
			7  => 'could not connect',
			28 => 'timed out',
			35 => 'the TLS handshake failed',
			60 => 'the server certificate was not accepted',
		);
		return sprintf( 'Heartbeat failed: %s (cURL error %d).', $reasons[ $errno ] ?? 'the request failed', $errno );
	}

	private static function http_summary( $status ) {
		return sprintf( 'Heartbeat was answered with HTTP %d.', $status );
	}

	/**
	 * A stored message made safe to show. Earlier versions kept the transport
	 * text as it came; only its error number or HTTP status is carried over.
	 *
	 * @param mixed $message
	 * @return string
	 */
	private static function safe_message( $message ) {
		$message = is_string( $message ) ? $message : '';
		if ( in_array( $message, array( '', self::MESSAGE_SENT, self::MESSAGE_OFF, self::MESSAGE_WAITING, self::MESSAGE_UNSUPPORTED, self::MESSAGE_FAILED ), true ) ) {
			return $message;
		}
		$errno = self::curl_errno_of( $message );
		if ( $errno ) {
			return self::curl_summary( $errno );
		}
		if ( preg_match( '/\bHTTP ([1-5]\d\d)\b/', $message, $match ) ) {
			return self::http_summary( (int) $match[1] );
		}
		return self::MESSAGE_FAILED;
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
	 * @param WP_Error   $response
	 * @param array|null $attempt
	 * @param bool       $retried
	 * @return array {sent:bool, message:string}
	 */
	private static function record_failure( $response, $attempt, $retried ) {
		$data    = $response->get_error_data();
		$status  = is_array( $data ) ? (int) ( $data['status'] ?? 0 ) : 0;
		$outcome = ( $status >= 400 && $status <= 599 ) ? 'HTTP ' . $status : 'error';
		$errno   = self::curl_errno_of( $response->get_error_message() );
		if ( 28 === $errno ) {
			$outcome = 'timeout';
		}
		return self::result( false, self::failure_summary( $response ), $outcome, $attempt, $retried );
	}

	/**
	 * What may be stored or shown about a failed check-in: a fixed sentence
	 * from the cURL error number or HTTP status, never the error's own text.
	 *
	 * @param WP_Error $error
	 * @return string
	 */
	public static function failure_summary( $error ) {
		$errno = self::curl_errno_of( $error->get_error_message() );
		if ( $errno ) {
			return self::curl_summary( $errno );
		}
		$data   = $error->get_error_data();
		$status = is_array( $data ) ? (int) ( $data['status'] ?? 0 ) : 0;
		return $status ? self::http_summary( $status ) : self::MESSAGE_FAILED;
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
	 * Scalars, plus the settings map. A server that does not read that map
	 * drops it and keeps the rest.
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
			// The watch list: how many entries, and when it was last confirmed.
			'watch_entries'       => class_exists( 'TFWP_Watch' ) ? TFWP_Watch::entries() : 0,
			'watch_synced_at'     => class_exists( 'TFWP_Watch' ) ? TFWP_Watch::synced_at() : null,
			// A fixed code. The sentence itself stays in this site's diagnostics.
			'sync_last_error'     => self::error_code( (string) $sync['last_error'], (string) ( $sync['last_error_code'] ?? '' ) ),
			'report_enabled'      => TFWP_Reporter::is_enabled(),
			// Null when the queue cannot be read. Callers must not turn that into 0.
			'report_queue'        => TFWP_Reporter::queue_size(),
			'report_last_success' => (int) $report['last_success'],
			'report_last_error'   => self::report_error( $report ),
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

		// Settings last: they are the first thing left out if the map is too big.
		return self::fit_settings( self::fit_uptime( $status, self::host_uptime() ), self::settings() );
	}

	/**
	 * The protection settings in force: setting values only, never a key,
	 * name, address of a person or path. Null means the plugin has no such
	 * setting or cannot read it.
	 *
	 * @return array
	 */
	public static function settings() {
		// The whole plugin is loaded on a real site; a partial load says nothing.
		if ( ! class_exists( 'TFWP_Country' ) || ! class_exists( 'TFWP_Crawlers' )
			|| ! class_exists( 'TFWP_Jail_Manager' ) || ! class_exists( 'TFWP_Login' ) ) {
			return array();
		}

		$countries = TFWP_Country::active();
		$rate      = TFWP_Jail_Manager::jail( 'rate_limit' );

		return array(
			// An empty list is the rule switched off, in either mode.
			'country_mode'        => empty( $countries ) ? 'off' : TFWP_Country::mode(),
			'country_scope'       => TFWP_Country::scope(),
			'countries'           => array_slice( $countries, 0, self::MAX_COUNTRIES ),
			'crawler_groups'      => TFWP_Crawlers::enabled(),
			'rate_limit'          => null === $rate ? null : array(
				'enabled'        => (bool) $rate->is_enabled(),
				'requests'       => (int) $rate->threshold(),
				'window_seconds' => (int) $rate->window(),
			),
			// Ticked without both Turnstile keys does nothing, so that is off.
			'login_challenge'     => TFWP_Login::challenge_enabled(),
			// Two-factor is each account's own choice; the plugin cannot require it.
			'two_factor_required' => null,
			'release_channel'     => 'prerelease' === TFWP_Settings::release_channel() ? 'prerelease' : 'stable',
			'auto_update'         => self::auto_update(),
		);
	}

	/**
	 * Will WordPress update this plugin by itself? The switch on the Plugins
	 * screen, unless wp-config.php has turned updates off.
	 *
	 * @return bool
	 */
	private static function auto_update() {
		if ( ( defined( 'TFWP_DISABLE_UPDATES' ) && TFWP_DISABLE_UPDATES )
			|| ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) ) {
			return false;
		}
		return in_array( plugin_basename( TFWP_FILE ), (array) get_site_option( 'auto_update_plugins', array() ), true );
	}

	/**
	 * Add the settings map when it fits the same limits as the rest.
	 *
	 * @param array $status   Status map without settings.
	 * @param array $settings See settings().
	 * @return array
	 */
	public static function fit_settings( array $status, array $settings ) {
		if ( empty( $settings ) ) {
			return $status;
		}
		$with             = $status;
		$with['settings'] = $settings;
		$encoded          = wp_json_encode( $with );
		if ( count( $with ) > self::STATUS_MAX_KEYS || ! is_string( $encoded ) || strlen( $encoded ) > self::STATUS_MAX_BYTES ) {
			return $status;
		}
		return $with;
	}

	/**
	 * Which of a fixed set of codes describes a stored sync or report error.
	 * Nothing of the text itself is returned.
	 *
	 * @param string $message The stored sentence, '' for no error.
	 * @param string $cause   Error code or stage stored with it, when there is one.
	 * @return string One of ERROR_CODES, or ''.
	 */
	public static function error_code( $message, $cause = '' ) {
		if ( '' === $message ) {
			return '';
		}
		if ( 'tfwp_breaker_open' === $cause ) {
			return 'paused';
		}
		$errno = self::curl_errno_of( $message );
		if ( $errno ) {
			$network = array(
				6  => 'dns',
				7  => 'connect',
				28 => 'timeout',
				35 => 'tls',
				60 => 'tls',
			);
			return $network[ $errno ] ?? 'network';
		}
		if ( preg_match( '/_http_([1-5]\d\d)$/D', $cause, $match ) || preg_match( '/\bHTTP ([1-5]\d\d)\b/', $message, $match ) ) {
			$status = (int) $match[1];
			if ( 401 === $status || 403 === $status ) {
				return 'auth';
			}
			if ( 429 === $status ) {
				return 'rate_limited';
			}
			return $status >= 500 ? 'server_error' : 'http_error';
		}
		if ( preg_match( '/^tfwp_(feed_(truncated|corrupt|hash|read|open|missing)|delta_|import_(empty|shrunk))/', $cause ) ) {
			return 'feed_invalid';
		}
		if ( preg_match( '/^(tfwp_(import_|lock_lost|uploads|mkdir)|storage$)/', $cause ) ) {
			return 'storage';
		}
		if ( in_array( $cause, array( 'tfwp_bad_json', 'tfwp_response_too_large', 'tfwp_report_unacknowledged' ), true ) ) {
			return 'bad_response';
		}
		if ( 'configuration' === $cause || 'tfwp_not_configured' === $cause ) {
			return 'config';
		}
		if ( 'local' === $cause ) {
			return 'local';
		}
		return 'other';
	}

	/**
	 * A set-aside batch leaves the last flush looking healthy, so say it here.
	 *
	 * @param array $report See TFWP_Reporter::state().
	 */
	private static function report_error( array $report ) {
		$code = self::error_code( (string) $report['last_error'], (string) ( $report['last_error_code'] ?? '' ) );
		// A report refusal or a local fault with a batch set aside is the same news.
		if ( in_array( $code, array( '', 'local', 'other' ), true ) && TFWP_Reporter::held() ) {
			return 'held';
		}
		return $code;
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
		$state = array_merge(
			array(
				'last_attempt' => 0,
				'last_success' => 0,
				'last_message' => '',
			),
			is_array( $state ) ? $state : array()
		);
		// Every reader (screen, WP-CLI, diagnostics) comes through here.
		$state['last_message'] = self::safe_message( $state['last_message'] );
		return $state;
	}

	/**
	 * Store one history row. A row with no request behind it shows '-'.
	 *
	 * @param bool       $sent
	 * @param string     $message
	 * @param string     $outcome
	 * @param array|null $attempt See TFWP_API::heartbeat().
	 * @param bool       $retried Whether this was the second try.
	 * @return array {sent:bool, message:string}
	 */
	private static function result( $sent, $message, $outcome = 'skipped', $attempt = null, $retried = false ) {
		$state   = self::state();
		$patch   = array(
			'last_attempt' => time(),
			'last_message' => substr( (string) $message, 0, 255 ),
		);
		$history = is_array( $state['history'] ?? null ) ? $state['history'] : array();
		$row     = array(
			'utc'        => gmdate( 'Y-m-d H:i:s', $patch['last_attempt'] ),
			'outcome'    => $sent ? 'sent' : $outcome,
			'retry'      => $retried ? 'yes' : 'no',
			'errno'      => '-',
			'elapsed_ms' => '-',
			'timeout_s'  => '-',
			'connect_s'  => '-',
			'ip_resolve' => '-',
			'family'     => '-',
			'bytes'      => '-',
		);
		// Only the listed columns, so nothing else can reach the stored log.
		$history[]        = array_merge( $row, array_intersect_key( (array) $attempt, $row ) );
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
