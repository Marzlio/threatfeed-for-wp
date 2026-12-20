<?php
/**
 * Per-blog UTC aggregates. Also available to the early must-use firewall.
 * No visitor identifiers or request content enter these methods.
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class TFWP_WP_Day {
	const OPTION = 'tfwp_wp_day_optin';
	const DAYS   = 14;
	const MAX    = 1000000000;
	const COUNTS = array(
		'list_denies',
		'list_matches_only',
		'lookup_denies',
		'lookup_matches_only',
		'jail_denies',
		'jail_matches_only',
		'manual_denies',
		'manual_matches_only',
		'country_denies',
		'country_matches_only',
		'rate_denies',
		'rate_matches_only',
		'crawler_denies',
		'crawler_matches_only',
		'login_trips',
		'xmlrpc_trips',
		'path_trips',
		'enumeration_trips',
		'rest_trips',
		'sync_successes',
		'sync_failures',
	);

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'tfwp_wp_day';
	}

	/** Provisioning is local to one blog, one home URL and one pinned HTTPS server. */
	public static function provisioning() {
		if ( ! defined( 'TFWP_WP_DAY_SITES' ) || ! is_array( TFWP_WP_DAY_SITES ) ) {
			return null;
		}
		$blog = get_current_blog_id();
		$site = TFWP_WP_DAY_SITES[ $blog ] ?? null;
		if ( ! is_array( $site ) ) {
			return null;
		}
		foreach ( array( 'site_id', 'site_key', 'home', 'server', 'daily_from' ) as $field ) {
			if ( ! isset( $site[ $field ] ) || ! is_string( $site[ $field ] ) ) {
				return null;
			}
		}
		if ( ! preg_match( '/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/D', $site['site_id'] )
			|| ! preg_match( '/^[a-zA-Z0-9_-]{43}$/D', $site['site_key'] )
			|| ! self::date_valid( $site['daily_from'] )
			|| '' === $site['home'] || get_option( 'home' ) !== $site['home']
			|| 0 !== strpos( $site['server'], 'https://' ) || TFWP_Settings::api_url() !== $site['server'] ) {
			return null;
		}
		foreach ( TFWP_WP_DAY_SITES as $other_blog => $other ) {
			if ( $other_blog !== $blog && ( ( $other['site_id'] ?? null ) === $site['site_id']
				|| ( $other['site_key'] ?? null ) === $site['site_key'] ) ) {
				return null;
			}
		}
		$client = TFWP_Settings::api_key();
		if ( ! preg_match( '/^[!-~]+$/D', $client ) || $client === $site['site_key'] ) {
			return null;
		}
		// Rotation changes the credentials but not the registered destination.
		$monitor  = true === ( $site['verify_minutes'] ?? false );
		$identity = wp_json_encode( array( $blog, $site['home'], $site['server'], $site['site_id'], $site['daily_from'], $monitor ) );
		if ( ! is_string( $identity ) ) {
			return null;
		}
		return array(
			'daily_from' => $site['daily_from'],
			'monitor'    => $monitor,
			'binding'    => hash( 'sha256', $identity ),
			'site_id'    => $site['site_id'],
			'site_key'   => $site['site_key'],
			'client'     => $client,
			'server'     => $site['server'],
		);
	}

	private static function date_valid( $day ) {
		return preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/D', $day, $parts )
			&& checkdate( (int) $parts[2], (int) $parts[3], (int) $parts[1] );
	}

	public static function active( $include_pending = false ) {
		if ( ! defined( 'TFWP_WP_DAY_SITES' ) || TFWP_Failsafe::is_disabled() ) {
			return null;
		}
		$token = get_option( self::OPTION, '' );
		if ( ! is_string( $token ) || ! preg_match( '/^[a-f0-9]{32}:[a-f0-9]{64}:(\d{4}-\d{2}-\d{2})$/D', $token, $parts )
			|| ! self::date_valid( $parts[1] ) ) {
			return null;
		}
		$site = self::provisioning();
		if ( ! $site || substr( $token, 33, 64 ) !== $site['binding'] ) {
			return null;
		}
		$site['daily_from'] = max( $site['daily_from'], $parts[1] );
		if ( ! $include_pending && gmdate( 'Y-m-d' ) < $site['daily_from'] ) {
			return null;
		}
		$site['token']      = $token;
		$site['generation'] = substr( $token, 0, 32 );
		return $site;
	}

	public static function decision( $source, $jail, $denied ) {
		$names = array(
			'blocklist'    => 'list',
			'lookup'       => 'lookup',
			'lookup_cache' => 'lookup',
			'country'      => 'country',
			'crawler'      => 'crawler',
			'rate_limit'   => 'rate',
		);
		if ( 'local_ban' === $source ) {
			$names['local_ban'] = array(
				'manual'     => 'manual',
				'rate_limit' => 'rate',
			)[ $jail ] ?? 'jail';
		}
		if ( isset( $names[ $source ] ) ) {
			self::capture( $names[ $source ] . ( $denied ? '_denies' : '_matches_only' ) );
		}
	}

	public static function trip( $jail ) {
		if ( ! is_string( $jail ) ) {
			return;
		}
		$names = array(
			'login_fail'   => 'login_trips',
			'xmlrpc_abuse' => 'xmlrpc_trips',
			'path_scan'    => 'path_trips',
			'user_enum'    => 'enumeration_trips',
			'rest_abuse'   => 'rest_trips',
		);
		if ( isset( $names[ $jail ] ) ) {
			self::capture( $names[ $jail ] );
		}
	}

	public static function sync( $status ) {
		if ( 'ok' === $status || 'unchanged' === $status ) {
			self::capture( 'sync_successes' );
		} elseif ( 'error' === $status ) {
			self::capture( 'sync_failures' );
		}
	}

	public static function probe() {
		return self::capture( null );
	}

	/** Stable across key rotation, timezone changes and unrelated reporting preferences. */
	public static function config_version() {
		$keys   = array(
			'min_confidence',
			'sync_interval',
			'lookup_enabled',
			'lookup_ttl_listed',
			'lookup_ttl_clean',
			'blocked_countries',
			'allowed_countries',
			'country_mode',
			'country_unknown',
			'country_scope',
			'country_source',
			'country_header',
			'crawler_groups',
			'login_challenge',
			'jails',
		);
		$config = array(
			'detectors' => 'rc3.1',
			'mode'      => TFWP_Settings::mode(),
		);
		foreach ( $keys as $key ) {
			$config[ $key ] = TFWP_Settings::get( $key );
		}
		$data = wp_json_encode( self::canonical( $config ) );
		if ( ! is_string( $data ) ) {
			throw new RuntimeException();
		}
		return 1 + (int) hexdec( substr( hash( 'sha256', $data ), 0, 7 ) );
	}

	private static function canonical( $value ) {
		if ( is_array( $value ) ) {
			ksort( $value, SORT_STRING );
			return array_map( array( __CLASS__, 'canonical' ), $value );
		}
		return $value;
	}

	private static function capture( $counter ) {
		global $wpdb;
		try {
			$now  = time();
			$site = self::active();
			if ( ! $site || gmdate( 'Y-m-d', $now ) < $site['daily_from'] ) {
				return;
			}
			$suppress = $wpdb->suppress_errors( true );
			try {
				return self::increment( $site, $counter, $now );
			} finally {
				$wpdb->suppress_errors( $suppress );
			}
		} catch ( Throwable $ignored ) {
			unset( $ignored );
			// Analytics is best effort. The firewall, local stats and RC3 queues must continue.
		}
	}

	/**
	 * A single upsert counts the event. The live consent row gates even a process
	 * whose object cache predates revocation. Never wait on a network recipient.
	 */
	private static function increment( $site, $counter, $now ) {
		global $wpdb;
		$table     = self::table();
		$state     = get_option( 'tfwp_sync_state', array() );
		$last      = max( (int) ( $state['last_success'] ?? 0 ), (int) ( $state['last_run'] ?? 0 ) );
		$bad       = 'sync_failures' === $counter || ! empty( $state['failures'] )
			|| $last < $now - DAY_IN_SECONDS || $last > $now;
		$column    = '';
		$value     = '';
		$increment = '';
		if ( in_array( $counter, self::COUNTS, true ) ) {
			$column    = ", $counter";
			$value     = ', 1';
			$increment = "held = IF($counter >= 1000000000, 'overflow', held),
				$counter = LEAST(1000000000, $counter + 1),";
		}

		// Only WordPress table names and a closed list of column names are interpolated.
		$sql    = "INSERT INTO $table
			(generation, day_utc, config_version, mode_flags, status_flags$column)
			SELECT %s, %s, %d, %d, %d$value FROM $wpdb->options
			WHERE option_name = %s AND BINARY option_value = %s
			ON DUPLICATE KEY UPDATE
				$increment
				status_flags = status_flags | VALUES(status_flags) | IF(config_version <> VALUES(config_version), 2, 0),
				mode_flags = mode_flags | VALUES(mode_flags),
				serial_no = serial_no + 1";
		$result = $wpdb->query(
			$wpdb->prepare(
				$sql, // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table and counter names are a closed local list; values are placeholders.
				$site['generation'],
				gmdate( 'Y-m-d', $now ),
				self::config_version(),
				TFWP_Settings::is_enforcing() ? 2 : 1,
				$bad ? 3 : 1,
				self::OPTION,
				$site['token']
			)
		);
		if ( 1 === $result ) {
			self::prune( $now );
		} elseif ( false === $result ) {
			// Best effort only. Independent interval evidence must also exclude
			// counter loss during an outage where even this write cannot persist.
			$wpdb->query(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
					"UPDATE $table SET status_flags = 3, serial_no = serial_no + 1 WHERE generation = %s AND day_utc = %s",
					$site['generation'],
					gmdate( 'Y-m-d', $now )
				)
			);
		}
		return $result > 0;
	}

	public static function prune( $now ) {
		global $wpdb;
		$table = self::table();
		$first = gmdate( 'Y-m-d', $now - self::DAYS * DAY_IN_SECONDS );
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
				"DELETE FROM $table WHERE day_utc < %s",
				$first
			)
		);
	}
}
