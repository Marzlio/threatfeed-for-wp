<?php
/**
 * The watch list: addresses on the threat list from countries the site's owner
 * chose not to block.
 *
 * The server leaves them out of the blocklist feed and names them in a feed of
 * their own. They are recognised and counted, and never refused. Nothing here
 * may affect the blocklist: this runs after its sync, with its own state,
 * circuit breaker and tables, and swallows its own failures.
 *
 * A failed or refused download keeps the list already held. A server without
 * the feed is asked again a day later.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Watch {

	const FEED         = 'watch_ip_list';
	const STATE_OPTION = 'tfwp_watch_state';

	/** Set when the server does not offer the feed, so it is not asked again for a day. */
	const UNSUPPORTED_KEY = 'tfwp_watch_unsupported';

	public static function enabled() {
		return (bool) TFWP_Settings::get( 'watch_enabled', 1 );
	}

	/** Ranges in the local watch list. */
	public static function entries() {
		return self::enabled() ? (int) get_option( TFWP_Store::WATCH_OPTION, 0 ) : 0;
	}

	/** @return int|null When the list was last confirmed, or null. */
	public static function synced_at() {
		$at = (int) self::state()['synced_at'];
		return ( $at > 0 && self::enabled() ) ? $at : null;
	}

	/** Has the server ever given this site a watch list? The screens say nothing until then. */
	public static function available() {
		return null !== self::synced_at();
	}

	public static function state() {
		$state = get_option( self::STATE_OPTION, array() );
		return array_merge(
			array(
				'etag'        => '',
				'floor'       => 0,
				'synced_at'   => 0,
				'last_status' => '',
				'last_error'  => '',
				'destination' => '',
			),
			is_array( $state ) ? $state : array()
		);
	}

	private static function save( array $patch ) {
		update_option( self::STATE_OPTION, array_merge( self::state(), $patch ), false );
	}

	/**
	 * Drop the list, and what is known about it.
	 */
	public static function clear() {
		global $wpdb;

		// The flag first: from here no request reads the table.
		delete_option( TFWP_Store::WATCH_OPTION );
		delete_option( self::STATE_OPTION );
		delete_transient( self::UNSUPPORTED_KEY );
		delete_transient( 'tfwp_breaker_watch' );
		TFWP_Store::forget_lookups();

		if ( TFWP_Install::table_exists( 'watchlist' ) ) {
			$table = TFWP_Install::table( 'watchlist' );
			$wpdb->query( "DELETE FROM {$table}" ); // phpcs:ignore WordPress.DB
		}
	}

	/** Switching watching off also drops the counts still waiting to be sent. */
	public static function switch_off() {
		self::clear();
		TFWP_Stats::forget_watch_pending();
	}

	/**
	 * Bring the local watch list up to date. The caller holds the sync lock.
	 *
	 * @param bool   $force  Ignore the stored ETag.
	 * @param bool   $manual A person is waiting, so try even after failures.
	 * @param string $lock   Owner token of the sync lock.
	 * @return string off, skipped, unsupported, unchanged, ok or error.
	 */
	public static function sync( $force, $manual, $lock ) {
		try {
			return self::run( $force, $manual, $lock );
		} catch ( Throwable $e ) {
			self::save(
				array(
					'last_status' => 'error',
					'last_error'  => substr( $e->getMessage(), 0, 255 ),
				)
			);
			return 'error';
		}
	}

	private static function run( $force, $manual, $lock ) {
		if ( ! self::enabled() ) {
			if ( get_option( TFWP_Store::WATCH_OPTION ) || get_option( self::STATE_OPTION ) ) {
				self::switch_off();
			}
			return 'off';
		}

		// A list from another server or key says nothing about this one.
		$destination = hash_hmac( 'sha256', TFWP_Settings::api_url() . "\n" . TFWP_Settings::api_key(), wp_salt() );
		$state       = self::state();
		if ( '' !== $state['destination'] && $state['destination'] !== $destination ) {
			self::clear();
			$state = self::state();
		}

		if ( ! $manual && ( get_transient( self::UNSUPPORTED_KEY ) || TFWP_API::breaker_open( 'watch' ) ) ) {
			return 'skipped';
		}

		$dir = TFWP_Sync::working_dir();
		if ( is_wp_error( $dir ) ) {
			return self::failed( $dir->get_error_message(), $destination );
		}

		$floor  = TFWP_Settings::min_confidence();
		$stored = (int) get_option( TFWP_Store::WATCH_OPTION, 0 );
		// Only claim to hold the list when the table still does.
		$etag = ( ! $force && (int) $state['floor'] === $floor && TFWP_Store::table_count( 'watchlist' ) === $stored ) ? (string) $state['etag'] : '';
		$file = $dir . 'feed-' . self::FEED . '-' . substr( md5( wp_salt( 'nonce' ) . 'tfwp-feed' ), 0, 12 ) . '-' . uniqid() . '.txt';

		try {
			$response = TFWP_API::fetch_feed( self::FEED, $file, $etag, $floor, $manual, 'watch' );

			if ( is_wp_error( $response ) ) {
				$data = $response->get_error_data();
				// 403: this key is not allowed the feed.
				if ( is_array( $data ) && in_array( (int) ( $data['status'] ?? 0 ), array( 403, 404, 405 ), true ) ) {
					if ( 404 !== (int) $data['status'] ) {
						set_transient( self::UNSUPPORTED_KEY, 1, DAY_IN_SECONDS );
					}
					self::save(
						array(
							'last_status' => 'unsupported',
							'last_error'  => '',
							'destination' => $destination,
						)
					);
					return 'unsupported';
				}
				return self::failed( $response->get_error_message(), $destination );
			}
			delete_transient( self::UNSUPPORTED_KEY );

			$done = array(
				'synced_at'   => time(),
				'last_status' => 'unchanged',
				'last_error'  => '',
				'destination' => $destination,
			);
			if ( 304 === (int) $response['status'] ) {
				self::save( $done );
				return 'unchanged';
			}

			$rows = self::import( $file, ! empty( $response['trailer'] ), $lock );
			if ( is_wp_error( $rows ) ) {
				TFWP_Store::discard_import( 'watchlist' );
				return self::failed( $rows->get_error_message(), $destination );
			}
			update_option( TFWP_Store::WATCH_OPTION, $rows, true );
			TFWP_Store::forget_lookups();
			self::save(
				array_merge(
					$done,
					array(
						'etag'        => (string) $response['etag'],
						'floor'       => $floor,
						'last_status' => 'ok',
					)
				)
			);
			return 'ok';
		} finally {
			if ( file_exists( $file ) ) {
				@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			}
		}
	}

	private static function failed( $message, $destination ) {
		self::save(
			array(
				'last_status' => 'error',
				'last_error'  => substr( (string) $message, 0, 255 ),
				'destination' => $destination,
			)
		);
		return 'error';
	}

	/**
	 * Store a downloaded watch list, writing only what differs. Unlike the
	 * blocklist an empty one is normal: no country is excluded.
	 *
	 * @return int|WP_Error Ranges now stored.
	 */
	private static function import( $file, $expect_trailer, $lock ) {
		$handle = is_readable( $file ) ? fopen( $file, 'rb' ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $handle ) {
			return new WP_Error( 'tfwp_watch_open', 'The downloaded watch list could not be opened.' );
		}
		if ( ! TFWP_Install::table_exists( 'watchlist' ) || ! TFWP_Install::table_exists( 'watch_ips' ) ) {
			TFWP_Install::create_tables();
		}

		$work   = TFWP_Sync::hash_work_dir();
		$ranges = new TFWP_Ranges( '' !== $work ? $work : TFWP_Sync::working_dir() );
		// An over-broad range here would stop the blocklist blocking.
		$min_v4   = (int) apply_filters( 'tfwp_import_min_prefix_v4', 8 );
		$min_v6   = (int) apply_filters( 'tfwp_import_min_prefix_v6', 20 );
		$batch    = array();
		$entries  = 0;
		$usable   = 0;
		$declared = null;

		while ( false !== ( $line = fgets( $handle ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			if ( preg_match( '/^#\s*end\s+count=(\d+)\s*$/', trim( $line ), $match ) ) {
				$declared = (int) $match[1];
				continue;
			}
			$value = TFWP_Sync::parse_line( preg_replace( '/^\xEF\xBB\xBF/', '', $line ) );
			if ( '' === $value ) {
				continue;
			}
			++$entries;
			$prefix = TFWP_IP::prefix_of( $value );
			$bounds = TFWP_IP::bounds( $value );
			if ( false === $bounds || ( null !== $prefix && $prefix < ( false !== strpos( $value, '.' ) ? $min_v4 : $min_v6 ) ) ) {
				continue;
			}
			++$usable;
			$batch[] = $bounds;
			if ( count( $batch ) >= TFWP_Sync::BATCH ) {
				if ( false === $ranges->add( $batch ) ) {
					break;
				}
				$batch = array();
			}
		}
		$complete = feof( $handle );
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions

		if ( ! $complete || ( $batch && false === $ranges->add( $batch ) ) ) {
			return new WP_Error( 'tfwp_watch_read', 'The watch list could not be read to the end, so the previous one was kept.' );
		}
		if ( ( $expect_trailer && null === $declared ) || ( null !== $declared && $declared !== $entries ) ) {
			return new WP_Error( 'tfwp_watch_truncated', 'The watch list download was cut off, so the previous one was kept.' );
		}
		if ( $entries > 0 && 0 === $usable ) {
			return new WP_Error( 'tfwp_watch_unusable', 'The watch list contained no usable addresses, so the previous one was kept.' );
		}

		$keepalive = static function () use ( $lock ) {
			return TFWP_Lock::extend( 'sync', $lock, TFWP_Sync::LOCK_TTL );
		};

		return TFWP_Sync::store_ranges( $ranges, $keepalive, 'watchlist' );
	}
}
