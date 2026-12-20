<?php
/** Closed UTC days only. Store exact bytes before the first network attempt. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class TFWP_WP_Day_Worker {
	const MAX_REVISIONS = 3;
	const MAX_ATTEMPTS  = 12;

	/**
	 * Optional WP-CLI sampler. A local continuous monitor must also attest the
	 * just-closed interval. A probe, a cron schedule or traffic alone never does.
	 */
	public static function monitor() {
		try {
			$now  = time();
			$site = TFWP_WP_Day::active();
			if ( ! defined( 'WP_CLI' ) || ! WP_CLI || ! $site || ! $site['monitor']
				|| $now % 60 >= 30 || ! self::current( $site ) || ! self::healthy()
				|| ! TFWP_WP_Day::probe() ) {
				return false;
			}
			$end   = $now - ( $now % 60 );
			$start = $end - 60;
			$proof = apply_filters( 'tfwp_wp_day_minute_evidence', null, $site['site_id'], $start, $end );
			if ( time() >= $end + 30 || ! self::current( $site ) ) {
				return false;
			}
			return self::advance( $site, $end, $proof );
		} catch ( Throwable $ignored ) {
			return false;
		}
	}

	// A repeated call cannot credit a minute twice. A missing live probe
	// cannot be backfilled, even if an external observer later returns.
	private static function advance( $site, $end, $proof ) {
		global $wpdb;
		$table    = TFWP_WP_Day::table();
		$start    = $end - 60;
		$verified = false;
		if ( is_array( $proof ) && ( $proof['site_id'] ?? null ) === $site['site_id']
			&& ( $proof['start_utc'] ?? null ) === $start && ( $proof['end_utc'] ?? null ) === $end
			&& true === ( $proof['continuous'] ?? null ) && true === ( $proof['counters_healthy'] ?? null )
			&& 0 === ( $proof['gaps'] ?? null ) && gmdate( 'Y-m-d', $start ) >= $site['daily_from'] ) {
			$minute   = 1 + intdiv( $start % DAY_IN_SECONDS, 60 );
			$verified = 1 === $wpdb->query(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
					"UPDATE $table SET last_verified = %d, coverage_minutes = coverage_minutes + 1, serial_no = serial_no + 1
				WHERE generation = %s AND day_utc = %s AND last_probe = %d AND last_verified < %d
				AND config_version = %d AND status_flags = 1 AND held = '' AND coverage_minutes < 1440",
					$minute,
					$site['generation'],
					gmdate( 'Y-m-d', $start ),
					$minute,
					$minute,
					TFWP_WP_Day::config_version()
				)
			);
		}
		$minute = 1 + intdiv( $end % DAY_IN_SECONDS, 60 );
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
				"UPDATE $table SET last_probe = %d WHERE generation = %s AND day_utc = %s
			AND last_probe < %d AND status_flags = 1 AND held = ''",
				$minute,
				$site['generation'],
				gmdate( 'Y-m-d', $end ),
				$minute
			)
		);
		return $verified;
	}

	private static function healthy() {
		global $wpdb;
		$state     = TFWP_Sync::state();
		$age       = TFWP_Sync::feed_age();
		$blocklist = TFWP_Install::table( 'blocklist' );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_Install::table().
		$listed = $wpdb->get_var( "SELECT 1 FROM {$blocklist} LIMIT 1" );
		if ( null === $age || $age > DAY_IN_SECONDS || TFWP_Sync::is_stale() || ! empty( $state['failures'] )
			|| ! TFWP_Install::schema_ready() || ! class_exists( 'TFWP_Firewall', false )
			|| ! $listed ) {
			return false;
		}
		$hooks = array(
			array( 'login_fail', 'wp_login_failed', 'on_login_failed' ),
			array( 'xmlrpc_abuse', 'xmlrpc_call', 'on_call' ),
			array( 'path_scan', 'template_redirect', 'on_request' ),
			array( 'user_enum', 'template_redirect', 'on_author_probe' ),
			array( 'user_enum', 'rest_pre_dispatch', 'on_rest_request' ),
			array( 'rest_abuse', 'rest_post_dispatch', 'on_dispatch' ),
		);
		foreach ( $hooks as list( $name, $hook, $method ) ) {
			$jail = TFWP_Jail_Manager::jail( $name );
			if ( ! $jail || ! $jail->is_enabled() || false === has_filter( $hook, array( $jail, $method ) ) ) {
				return false;
			}
		}
		return true;
	}

	/** Piggyback on the existing fifteen-minute event. No sends on visitor requests. */
	public static function tick() {
		global $wpdb;
		try {
			if ( ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
				return;
			}
			$site = TFWP_WP_Day::active();
			if ( ! $site ) {
				return;
			}
			TFWP_WP_Day::probe();
			$suppress = $wpdb->suppress_errors( true );
			try {
				self::flush_one( $site );
			} finally {
				$wpdb->suppress_errors( $suppress );
			}
		} catch ( Throwable $ignored ) {
			unset( $ignored );
			// Persisted requests remain retryable. Never log HTTP exceptions or headers.
		}
	}

	private static function flush_one( $site ) {
		global $wpdb;
		$now   = time();
		$table = TFWP_WP_Day::table();
		TFWP_WP_Day::prune( $now );
		// Let the final minute's live verification finish before freezing a day.
		if ( $site['monitor'] && $now % DAY_IN_SECONDS < 60 ) {
			return;
		}
		$row = $wpdb->get_row(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
				"SELECT * FROM $table WHERE generation = %s AND day_utc >= %s AND day_utc < %s
			AND held = '' AND (pending <> '' OR serial_no > snapshot_no)
			ORDER BY day_utc LIMIT 1",
				$site['generation'],
				max( $site['daily_from'], gmdate( 'Y-m-d', $now - TFWP_WP_Day::DAYS * DAY_IN_SECONDS ) ),
				gmdate( 'Y-m-d', $now )
			),
			ARRAY_A
		);
		if ( ! $row || (int) $row['next_at'] > $now ) {
			return;
		}

		$first    = '' === $row['pending'];
		$revision = (int) $row['revision'] + ( $first ? 1 : 0 );
		$attempt  = (int) $row['attempts'] + 1;
		$snapshot = (int) ( $first ? $row['serial_no'] : $row['snapshot_no'] );
		$body     = $first ? self::encode( $site, $row, $revision ) : $row['pending'];
		$guard    = $wpdb->prepare(
			"generation = %s AND day_utc = %s AND revision = %d AND attempts = %d AND held = ''
			AND serial_no = %s AND next_at <= %d AND BINARY pending = %s",
			$site['generation'],
			$row['day_utc'],
			$row['revision'],
			$row['attempts'],
			$row['serial_no'],
			$now,
			$row['pending']
		);
		if ( $attempt > self::MAX_ATTEMPTS || $revision > self::MAX_REVISIONS ) {
			$wpdb->query( "UPDATE $table SET held = 'limit' WHERE $guard" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- internal table and a clause already passed through prepare().
			return;
		}
		if ( ! self::valid( $body, $site, $row, $revision ) ) {
			$wpdb->query( "UPDATE $table SET held = 'invalid' WHERE $guard" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- internal table and a clause already passed through prepare().
			return;
		}

		// Backoff doubles to six hours. Claim and deadline survive a worker crash.
		$next  = $now + min( 21600, 900 * ( 1 << ( $attempt - 1 ) ) );
		$claim = $wpdb->prepare(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
			"UPDATE $table SET pending = %s, snapshot_no = %s, revision = %d, attempts = %d, next_at = %d",
			$body,
			$snapshot,
			$revision,
			$attempt,
			$next
		);
		if ( 1 !== $wpdb->query( "$claim WHERE $guard" ) || ! self::current( $site ) ) { // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- both fragments were prepared above.
			return;
		}

		$response = wp_remote_post(
			$site['server'] . '/api/client/reporting/wp-day',
			array(
				'headers'             => array(
					'Authorization' => 'Bearer ' . $site['client'],
					'X-TF-Site-Key' => $site['site_key'],
					'Accept'        => 'application/json',
					'Content-Type'  => 'application/json',
				),
				'body'                => $body,
				'user-agent'          => 'threatfeed-wp/day-v1',
				'redirection'         => 0,
				'sslverify'           => true,
				'timeout'             => 8,
				'limit_response_size' => 4096,
			)
		);
		if ( is_wp_error( $response ) ) {
			return;
		}

		// A later claim, withdrawal or re-enrolment fences an old worker. A new
		// event may advance serial_no in flight, leaving a correction outstanding.
		$claimed = $wpdb->prepare(
			"generation = %s AND day_utc = %s AND revision = %d AND attempts = %d AND held = '' AND BINARY pending = %s",
			$site['generation'],
			$row['day_utc'],
			$revision,
			$attempt,
			$body
		);
		$code    = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 === $code && self::acknowledged( $response, $site['site_id'], $row['day_utc'], $revision ) ) {
			$wpdb->query( "UPDATE $table SET pending = '', attempts = 0, next_at = 0 WHERE $claimed" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- internal table and a clause already passed through prepare().
		} elseif ( 409 === $code ) {
			$wpdb->query( "UPDATE $table SET held = 'conflict' WHERE $claimed" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- internal table and a clause already passed through prepare().
		} elseif ( in_array( $code, array( 400, 410, 413, 422 ), true ) ) {
			$wpdb->query( "UPDATE $table SET held = 'refused' WHERE $claimed" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- internal table and a clause already passed through prepare().
		} elseif ( 429 === $code || 503 === $code ) {
			$raw   = trim( (string) wp_remote_retrieve_header( $response, 'retry-after' ) );
			$until = ctype_digit( $raw ) ? time() + min( DAY_IN_SECONDS, (int) $raw ) : (int) strtotime( $raw );
			$until = min( time() + DAY_IN_SECONDS, $until );
			if ( $until > $next ) {
				$query = $wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
					"UPDATE $table SET next_at = %d",
					$until
				);
				$wpdb->query( "$query WHERE $claimed" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- both fragments were prepared above.
			}
		}
	}

	/** Recheck consent and RC3 option fingerprints without trusting request-local caches. */
	private static function current( $site ) {
		global $wpdb;
		if ( TFWP_WP_Day::active() !== $site ) {
			return false;
		}
		$hashes = TFWP_Settings::report_option_hashes();
		if ( ! is_array( $hashes ) ) {
			return false;
		}
		$hashes[ TFWP_WP_Day::OPTION ] = hash( 'sha256', $site['token'] );
		foreach ( $hashes as $name => $expected ) {
			$value       = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM $wpdb->options WHERE option_name = %s", $name ) );
			$fingerprint = null === $value ? null : hash( 'sha256', $value );
			if ( $wpdb->last_error || $fingerprint !== $expected ) {
				return false;
			}
		}
		return true;
	}

	private static function encode( $site, $row, $revision ) {
		if ( (int) $row['coverage_minutes'] > 0 && ( ! $site['monitor']
			|| (int) $row['coverage_minutes'] > (int) $row['last_verified']
			|| (int) $row['last_verified'] > (int) $row['last_probe'] || (int) $row['last_probe'] > 1440 ) ) {
			return false;
		}
		$counts = array();
		foreach ( TFWP_WP_Day::COUNTS as $key ) {
			if ( ! isset( $row[ $key ] ) || ! ctype_digit( (string) $row[ $key ] ) ) {
				return false;
			}
			$counts[ $key ] = (int) $row[ $key ];
		}
		return wp_json_encode(
			array(
				'site_id'          => $site['site_id'],
				'day_utc'          => $row['day_utc'],
				'schema_version'   => 1,
				'revision'         => $revision,
				'config_version'   => (int) $row['config_version'],
				'mode_flags'       => (int) $row['mode_flags'],
				'coverage_minutes' => (int) $row['coverage_minutes'],
				'status_flags'     => 1440 === (int) $row['coverage_minutes'] && 1 === (int) $row['status_flags']
					&& 3 !== (int) $row['mode_flags'] && ! $counts['sync_failures'] && $counts['sync_successes'] ? 0 : (int) $row['status_flags'],
				'counts'           => $counts,
			)
		);
	}

	/** Never transmit a corrupt or expanded stored payload. */
	private static function valid( $body, $site, $row, $revision ) {
		$id   = $site['site_id'];
		$day  = $row['day_utc'];
		$data = is_string( $body ) ? json_decode( $body, true ) : null;
		if ( ! is_array( $data ) || wp_json_encode( $data ) !== $body || count( $data ) !== 9
			|| ( $data['site_id'] ?? null ) !== $id || ( $data['day_utc'] ?? null ) !== $day
			|| ! preg_match( '/^\d{4}-\d{2}-\d{2}$/D', $day ) || gmdate( 'Y-m-d', (int) strtotime( $day . ' UTC' ) ) !== $day
			|| 1 !== ( $data['schema_version'] ?? null ) || $revision < 1 || ( $data['revision'] ?? null ) !== $revision
			|| ! is_int( $data['config_version'] ?? null ) || $data['config_version'] < 1 || $data['config_version'] > 268435456
			|| ! in_array( $data['mode_flags'] ?? null, array( 1, 2, 3 ), true )
			|| ! in_array( $data['status_flags'] ?? null, array( 0, 1, 3 ), true )
			|| ! is_int( $data['coverage_minutes'] ?? null ) || $data['coverage_minutes'] < 0 || $data['coverage_minutes'] > 1440
			|| $data['coverage_minutes'] > (int) $row['coverage_minutes']
			|| ( $data['coverage_minutes'] && ! $site['monitor'] )
			|| ( 0 === $data['status_flags'] && ( 1440 !== $data['coverage_minutes'] || 1440 !== (int) $row['last_verified']
				|| 1440 !== (int) $row['last_probe'] || 3 === $data['mode_flags'] ) )
			|| ! is_array( $data['counts'] ?? null ) || array_keys( $data['counts'] ) !== TFWP_WP_Day::COUNTS ) {
			return false;
		}
		foreach ( $data['counts'] as $count ) {
			if ( ! is_int( $count ) || $count < 0 || $count > TFWP_WP_Day::MAX ) {
				return false;
			}
		}
		return 0 !== $data['status_flags'] || ( $data['counts']['sync_successes'] && ! $data['counts']['sync_failures'] );
	}

	private static function acknowledged( $response, $id, $day, $revision ) {
		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		return is_array( $data ) && 4 === count( $data ) && ( $data['site_id'] ?? null ) === $id
			&& ( $data['day_utc'] ?? null ) === $day && ( $data['revision'] ?? null ) === $revision
			&& in_array( $data['status'] ?? null, array( 'accepted', 'replay' ), true );
	}
}
