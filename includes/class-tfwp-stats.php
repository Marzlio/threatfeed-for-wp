<?php
/**
 * What the firewall stopped.
 *
 * Until now a blocked request left one throttled line in the decision log and
 * nothing else. The site owner could not see how much the plugin was doing,
 * and the Threatfeed server heard nothing at all: an address on the feed is
 * turned away before any jail can see it, so the busiest attackers were exactly
 * the ones a site never reported.
 *
 * Two small tables fix both (and a third, watch_ips, counts requests from
 * watched addresses: let through, never part of any blocked figure):
 *
 *   block_days  one row per day, source and outcome. Never more than a few
 *               rows a day, so a year of history costs nothing.
 *   block_ips   one row per address that was turned away, with a running
 *               total and the part of it not yet sent upstream.
 *
 * Each block is two upserts. They sit on the path that is meant to make an
 * attack cheap, so nothing here reads before it writes, nothing throws, and a
 * missing table is silence rather than an error.
 *
 * Upstream the server is told which listed addresses came calling and how
 * often. Addresses banned only by this site's own jails are not sent here:
 * the jail already reported them, and that report is what staff review.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Stats {

	/** Sources as stored. The cached and the live lookup are one thing to a reader. */
	const SOURCES = array( 'blocklist', 'lookup', 'local_ban', 'country', 'rate_limit', 'crawler' );

	/** Sources whose addresses came from the Threatfeed server, and go back to it as sightings. */
	const FEED_SOURCES = array( 'blocklist', 'lookup' );

	/** Days of daily totals kept. */
	const DAYS_KEPT = 400;

	/** Days an address is kept after it was last turned away. */
	const IPS_KEPT = 30;

	/** Addresses removed per DELETE, so no single statement holds a long lock. */
	const PRUNE_BATCH = 5000;

	/** Seconds one run spends pruning addresses before leaving the rest. */
	const PRUNE_SECONDS = 10;

	/** Addresses per upstream batch. The endpoint refuses more. */
	const MAX_BATCH = 500;

	/** Batches sent per run, so a backlog clears without one run taking minutes. */
	const MAX_BATCHES = 4;

	/** Its own event, so stopping the heartbeat does not silently stop this. */
	const HOOK = 'tfwp_blocks_flush';

	const STATE_OPTION   = 'tfwp_blocks_state';
	const PENDING_OPTION = 'tfwp_blocks_pending_batch';

	/** The same for the batch of watched requests in flight. */
	const WATCH_PENDING_OPTION = 'tfwp_watch_pending_batch';

	/** Which server and key the unsent counts were collected for. */
	const DESTINATION_OPTION = 'tfwp_blocks_destination';

	/** Set when the server has no blocks endpoint, so it is not asked again for a day. */
	const UNSUPPORTED_KEY = 'tfwp_blocks_unsupported';

	const FLUSH_LOCK_TTL = 120;

	/** @var bool */
	private static $booted = false;

	public static function boot() {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		add_action( self::HOOK, array( __CLASS__, 'flush' ), 10, 0 );
		add_action( 'tfwp_cleanup', array( __CLASS__, 'prune' ) );

		// A site updated in place has no such event until it is added here.
		// flush() itself checks the switches, the connection and the kill switch.
		if ( ! wp_installing() && ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 420, 'tfwp_15min', self::HOOK );
		}
	}

	/* ---------------------------------------------------------------- record */

	/**
	 * Count one request that was, or in monitor mode would have been, turned away.
	 *
	 * @param string $ip
	 * @param string $source   A firewall decision source.
	 * @param bool   $enforced False in monitor mode.
	 */
	public static function record( $ip, $source, $enforced ) {
		global $wpdb;

		try {
			$source = self::normalise_source( $source );
			$action = $enforced ? 'block' : 'would-block';
			$days   = TFWP_Install::table( 'block_days' );
			$ips    = TFWP_Install::table( 'block_ips' );
			if ( '' === $days || '' === $ips ) {
				return;
			}

			$suppress = $wpdb->suppress_errors( true );

			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query(
				$wpdb->prepare(
					"INSERT INTO {$days} (day, source, action, hits) VALUES (%d, %s, %s, 1)
					 ON DUPLICATE KEY UPDATE hits = hits + 1", // phpcs:ignore WordPress.DB.PreparedSQL
					self::today(),
					$source,
					$action
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

			if ( TFWP_IP::is_valid( $ip ) && TFWP_IP::is_public( $ip ) ) {
				// Held per actor, as bans are: the address for IPv4, the /64 for
				// IPv6. Otherwise one IPv6 subscriber is a new row per request.
				$actor   = TFWP_IP::actor( $ip );
				$now     = time();
				$pending = ( in_array( $source, self::FEED_SOURCES, true ) && self::reporting_enabled() ) ? 1 : 0;
				if ( $pending ) {
					// Before this hit is counted, so it is not dropped with the old ones.
					$pending = self::bind_destination() ? 1 : 0;
				}

				// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->query(
					$wpdb->prepare(
						"INSERT INTO {$ips} (ip_text, source, hits, pending_hits, sending_hits, first_seen, last_seen)
						 VALUES (%s, %s, 1, %d, 0, %d, %d)
						 ON DUPLICATE KEY UPDATE
						   source = VALUES(source),
						   hits = hits + 1,
						   pending_hits = pending_hits + VALUES(pending_hits),
						   last_seen = VALUES(last_seen)", // phpcs:ignore WordPress.DB.PreparedSQL
						substr( (string) $actor, 0, 45 ),
						$source,
						$pending,
						$now,
						$now
					)
				);
				// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			}

			$wpdb->suppress_errors( $suppress );
		} catch ( Throwable $e ) {
			// Counting a block must never be the thing that lets a request through
			// or breaks the page.
			return;
		}
	}

	/**
	 * Count one request from a watched address that was let through: one row per
	 * address and day.
	 *
	 * @param string $ip
	 */
	public static function record_watch( $ip ) {
		global $wpdb;

		try {
			$table = TFWP_Install::table( 'watch_ips' );
			if ( '' === $table || ! TFWP_IP::is_valid( $ip ) || ! TFWP_IP::is_public( $ip ) ) {
				return;
			}

			$suppress = $wpdb->suppress_errors( true );
			$now      = time();
			$pending  = ( self::reporting_enabled() && self::bind_destination() ) ? 1 : 0;

			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query(
				$wpdb->prepare(
					"INSERT INTO {$table} (ip_text, day, hits, pending_hits, sending_hits, first_seen, last_seen)
					 VALUES (%s, %d, 1, %d, 0, %d, %d)
					 ON DUPLICATE KEY UPDATE
					   hits = hits + 1,
					   pending_hits = pending_hits + VALUES(pending_hits),
					   last_seen = VALUES(last_seen)", // phpcs:ignore WordPress.DB.PreparedSQL
					substr( (string) TFWP_IP::actor( $ip ), 0, 45 ),
					self::today( $now ),
					$pending,
					$now,
					$now
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

			$wpdb->suppress_errors( $suppress );
		} catch ( Throwable $e ) {
			// Counting must never break the page.
			return;
		}
	}

	/**
	 * Watched requests over the last $days days, today included.
	 *
	 * @param int $days
	 * @return array {hits:int, addresses:int}
	 */
	public static function watch_totals( $days = 1 ) {
		global $wpdb;

		$table    = TFWP_Install::table( 'watch_ips' );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT COALESCE(SUM(hits), 0) AS hits, COUNT(DISTINCT ip_text) AS addresses FROM {$table} WHERE day >= %d", // phpcs:ignore WordPress.DB.PreparedSQL
				self::day_ago( max( 1, (int) $days ) - 1 )
			),
			ARRAY_A
		);
		$wpdb->suppress_errors( $suppress );

		return array(
			'hits'      => (int) ( $row['hits'] ?? 0 ),
			'addresses' => (int) ( $row['addresses'] ?? 0 ),
		);
	}

	/**
	 * Today, in the site's own timezone, as YYYYMMDD.
	 *
	 * The site's day rather than UTC: "blocked today" on the dashboard should
	 * roll over when the owner's day does.
	 *
	 * @param int $timestamp Unix time, or 0 for now.
	 * @return int
	 */
	public static function today( $timestamp = 0 ) {
		$timestamp = $timestamp > 0 ? (int) $timestamp : time();
		$offset    = function_exists( 'get_option' ) ? (float) get_option( 'gmt_offset', 0 ) : 0.0;
		return (int) gmdate( 'Ymd', $timestamp + (int) round( $offset * 3600 ) );
	}

	/**
	 * The day $days_ago days before today, as YYYYMMDD.
	 *
	 * @param int $days_ago
	 * @return int
	 */
	public static function day_ago( $days_ago ) {
		return self::today( time() - max( 0, (int) $days_ago ) * 86400 );
	}

	private static function normalise_source( $source ) {
		$source = strtolower( (string) $source );
		if ( 'lookup_cache' === $source ) {
			return 'lookup';
		}
		return in_array( $source, self::SOURCES, true ) ? $source : 'blocklist';
	}

	/* ----------------------------------------------------------------- read */

	/**
	 * Totals over the last $days days, today included.
	 *
	 * @param int $days
	 * @return array {blocked:int, would_block:int, by_source:array<string,int>}
	 */
	public static function totals( $days = 1 ) {
		global $wpdb;

		$out = array(
			'blocked'     => 0,
			'would_block' => 0,
			'by_source'   => array(),
		);

		$table = TFWP_Install::table( 'block_days' );
		if ( '' === $table ) {
			return $out;
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT source, action, SUM(hits) AS hits FROM {$table} WHERE day >= %d GROUP BY source, action", // phpcs:ignore WordPress.DB.PreparedSQL
				self::day_ago( max( 1, (int) $days ) - 1 )
			),
			ARRAY_A
		);
		$wpdb->suppress_errors( $suppress );

		foreach ( (array) $rows as $row ) {
			$hits = (int) $row['hits'];
			if ( 'block' === $row['action'] ) {
				$out['blocked'] += $hits;
			} else {
				$out['would_block'] += $hits;
			}
			$source                      = (string) $row['source'];
			$out['by_source'][ $source ] = ( isset( $out['by_source'][ $source ] ) ? $out['by_source'][ $source ] : 0 ) + $hits;
		}

		return $out;
	}

	/**
	 * Totals for the $days days that ended $offset days ago, for "against the
	 * week before".
	 *
	 * @param int $days
	 * @param int $offset
	 * @return int Blocked and would-block together.
	 */
	public static function total_between( $days, $offset ) {
		global $wpdb;

		$table = TFWP_Install::table( 'block_days' );
		if ( '' === $table ) {
			return 0;
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$total = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COALESCE(SUM(hits), 0) FROM {$table} WHERE day >= %d AND day <= %d", // phpcs:ignore WordPress.DB.PreparedSQL
				self::day_ago( (int) $offset + max( 1, (int) $days ) - 1 ),
				self::day_ago( (int) $offset )
			)
		);
		$wpdb->suppress_errors( $suppress );

		return (int) $total;
	}

	/**
	 * One figure per day, oldest first, with quiet days present as zero.
	 *
	 * @param int $days
	 * @return array<int,int> Keyed by YYYYMMDD.
	 */
	public static function series( $days = 30 ) {
		global $wpdb;

		$days = max( 1, min( self::DAYS_KEPT, (int) $days ) );
		$out  = array();
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$out[ self::day_ago( $i ) ] = 0;
		}

		$table = TFWP_Install::table( 'block_days' );
		if ( '' === $table ) {
			return $out;
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT day, SUM(hits) AS hits FROM {$table} WHERE day >= %d GROUP BY day", // phpcs:ignore WordPress.DB.PreparedSQL
				self::day_ago( $days - 1 )
			),
			ARRAY_A
		);
		$wpdb->suppress_errors( $suppress );

		foreach ( (array) $rows as $row ) {
			$day = (int) $row['day'];
			if ( isset( $out[ $day ] ) ) {
				$out[ $day ] = (int) $row['hits'];
			}
		}

		return $out;
	}

	/**
	 * The addresses turned away most, among those seen since $since.
	 *
	 * @param int $limit
	 * @param int $since Unix time.
	 * @return array[]
	 */
	public static function top_ips( $limit = 10, $since = 0 ) {
		global $wpdb;

		$table = TFWP_Install::table( 'block_ips' );
		if ( '' === $table ) {
			return array();
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ip_text, source, hits, first_seen, last_seen FROM {$table}
				 WHERE last_seen >= %d ORDER BY hits DESC, last_seen DESC LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
				(int) $since,
				max( 1, min( 200, (int) $limit ) )
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * How many different addresses were turned away since $since.
	 *
	 * @param int $since Unix time.
	 * @return int
	 */
	public static function address_count( $since = 0 ) {
		global $wpdb;

		$table = TFWP_Install::table( 'block_ips' );
		if ( '' === $table ) {
			return 0;
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE last_seen >= %d", (int) $since ) ); // phpcs:ignore WordPress.DB.PreparedSQL
		$wpdb->suppress_errors( $suppress );

		return (int) $count;
	}

	/**
	 * Hits counted but not yet sent upstream.
	 *
	 * @return int
	 */
	public static function pending_hits() {
		global $wpdb;

		$table = TFWP_Install::table( 'block_ips' );
		if ( '' === $table ) {
			return 0;
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL
		$count   = $wpdb->get_var( "SELECT COALESCE(SUM(pending_hits + sending_hits), 0) FROM {$table} WHERE pending_hits > 0 OR sending_hits > 0" );
		$watched = $wpdb->get_var( 'SELECT COALESCE(SUM(pending_hits + sending_hits), 0) FROM ' . TFWP_Install::table( 'watch_ips' ) . ' WHERE pending_hits > 0 OR sending_hits > 0' ); // phpcs:ignore WordPress.DB
		$wpdb->suppress_errors( $suppress );

		return (int) $count + (int) $watched;
	}

	/* ---------------------------------------------------------------- flush */

	/**
	 * Is the site allowed to tell the server what it turned away?
	 *
	 * Follows the reporting switch, with its own switch underneath for a site
	 * that wants jail reports sent and block counts kept to itself.
	 */
	public static function reporting_enabled() {
		if ( ! TFWP_Settings::get( 'report_enabled' ) || ! TFWP_Settings::get( 'report_blocks', 1 ) ) {
			return false;
		}
		if ( ! TFWP_Settings::configured() ) {
			return false;
		}
		return ! TFWP_Failsafe::is_disabled();
	}

	/**
	 * Keep unsent counts with the server they were collected for.
	 *
	 * When the server address or key has changed, what was waiting is dropped
	 * rather than sent to the new one. The totals shown on this site stay.
	 * Autoloaded, so the check costs the request path no query.
	 *
	 * @return bool False when old counts could not be cleared: send and count nothing.
	 */
	public static function bind_destination() {
		// AUTH_SALT rather than wp_salt(): the must-use path runs before it exists.
		$now = hash_hmac( 'sha256', TFWP_Settings::api_url() . "\n" . TFWP_Settings::api_key(), ( defined( 'AUTH_SALT' ) ? AUTH_SALT : '' ) . 'tfwp-sightings' );
		$was = (string) get_option( self::DESTINATION_OPTION, '' );
		if ( $was === $now ) {
			return true;
		}

		// With nothing recorded, this is the first run: existing counts belong
		// to the connection in use.
		if ( '' !== $was ) {
			$dropped = self::pending_hits();
			if ( ! self::forget_pending() ) {
				return false;
			}
			// The old server's "no such endpoint" says nothing about this one.
			delete_transient( self::UNSUPPORTED_KEY );
			if ( $dropped > 0 ) {
				TFWP_Failsafe::log(
					'sightings_discarded',
					array(
						'reason' => sprintf( 'The server connection changed, so %d counted request(s) not yet sent were discarded.', $dropped ),
						'uri'    => '',
					)
				);
			}
		}
		update_option( self::DESTINATION_OPTION, $now, true );

		return true;
	}

	/**
	 * Send what has been counted since the last run.
	 *
	 * @return array {sent:int, hits:int, error:string}
	 */
	public static function flush() {
		$result = array(
			'sent'  => 0,
			'hits'  => 0,
			'error' => '',
		);

		if ( ! self::reporting_enabled() ) {
			$result['error'] = 'Reporting blocked requests is switched off.';
			return $result;
		}
		if ( ! self::bind_destination() ) {
			$result['error'] = 'Counts for a previous server could not be cleared, so nothing was sent.';
			return $result;
		}
		if ( get_transient( self::UNSUPPORTED_KEY ) ) {
			$result['error'] = 'This Threatfeed server does not take block counts yet; it will be tried again tomorrow.';
			return $result;
		}
		if ( ! class_exists( 'TFWP_Lock' ) ) {
			return $result;
		}

		$lock = TFWP_Lock::acquire( 'blocks', self::FLUSH_LOCK_TTL );
		if ( false === $lock ) {
			$result['error'] = 'Another run is already sending block counts.';
			return $result;
		}

		try {
			// Watched requests travel in batches of their own, so a refusal of one
			// kind never loses the other.
			$kinds = array( false );
			if ( class_exists( 'TFWP_Watch' ) && TFWP_Watch::enabled() ) {
				$kinds[] = true;
			}
			foreach ( $kinds as $watch ) {
				for ( $i = 0; $i < self::MAX_BATCHES && '' === $result['error']; $i++ ) {
					$batch           = self::flush_one( $watch );
					$result['sent'] += $batch['sent'];
					$result['hits'] += $batch['hits'];
					$result['error'] = $batch['error'];
					if ( $batch['sent'] < self::MAX_BATCH ) {
						break;
					}
				}
			}
		} finally {
			TFWP_Lock::release( 'blocks', $lock );
		}

		$state = array( 'last_run' => time() );
		if ( '' === $result['error'] ) {
			$state['last_error'] = '';
			if ( $result['sent'] > 0 ) {
				$state['last_success'] = time();
				$state['last_sent']    = $result['sent'];
				$state['last_hits']    = $result['hits'];
			}
		} else {
			$state['last_error'] = substr( $result['error'], 0, 255 );
		}
		update_option( self::STATE_OPTION, array_merge( self::state(), $state ), false );

		return $result;
	}

	/**
	 * One batch: claim it, send it, and only then let go of it.
	 *
	 * A count is moved from pending_hits to sending_hits before the request and
	 * cleared after the acknowledgement. A request whose answer never arrives
	 * is sent again with the same id and the same numbers, which the server
	 * recognises, so a timeout neither loses a count nor doubles it.
	 *
	 * @param bool $watch Send watched requests rather than blocked ones.
	 * @return array {sent:int, hits:int, error:string}
	 */
	private static function flush_one( $watch = false ) {
		global $wpdb;

		$out = array(
			'sent'  => 0,
			'hits'  => 0,
			'error' => '',
		);

		$name   = $watch ? 'watch_ips' : 'block_ips';
		$option = $watch ? self::WATCH_PENDING_OPTION : self::PENDING_OPTION;
		$source = $watch ? "'watch' AS source" : 'source';
		$table  = TFWP_Install::table( $name );
		if ( '' === $table || ! TFWP_Install::table_exists( $name ) ) {
			return $out;
		}

		$batch_id = self::pending_batch_id( $option, $table );
		if ( '' === $batch_id ) {
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$claimed = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$table} SET sending_hits = sending_hits + pending_hits, pending_hits = 0
					 WHERE pending_hits > 0 ORDER BY last_seen ASC LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
					self::MAX_BATCH
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			if ( ! $claimed ) {
				return $out;
			}
			$batch_id = self::new_batch_id();
			update_option(
				$option,
				array(
					'id'      => $batch_id,
					'created' => time(),
				),
				false
			);
		}

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, ip_text, {$source}, sending_hits, first_seen, last_seen FROM {$table}
				 WHERE sending_hits > 0 ORDER BY id ASC LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
				self::MAX_BATCH
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		if ( empty( $rows ) ) {
			delete_option( $option );
			return $out;
		}

		$items     = array();
		$ids       = array();
		$allowlist = TFWP_Settings::allowlist();
		foreach ( $rows as $row ) {
			$ids[] = (int) $row['id'];
			$ip    = (string) $row['ip_text'];

			// The allowlist can have changed since the block was counted.
			if ( ! TFWP_IP::is_public( $ip ) || ( ! empty( $allowlist ) && TFWP_IP::in_ranges( $ip, $allowlist ) ) ) {
				continue;
			}

			$item = array(
				'value'      => $ip,
				'hits'       => (int) $row['sending_hits'],
				'source'     => (string) $row['source'],
				'first_seen' => (int) $row['first_seen'],
				'last_seen'  => (int) $row['last_seen'],
			);
			if ( TFWP_IP::is_native_v6( $ip ) ) {
				if ( 64 !== TFWP_IP::v6_prefix() ) {
					// The server holds IPv6 per /64 and nothing else.
					continue;
				}
				$item['prefix_len'] = 64;
			}

			$items[]      = $item;
			$out['hits'] += $item['hits'];
		}

		if ( empty( $items ) ) {
			self::release( $ids, $table, $option );
			return $out;
		}

		$response = TFWP_API::blocks(
			array(
				'source_host' => TFWP_API::source_host(),
				'batch_id'    => $batch_id,
				'enforcing'   => TFWP_Settings::is_enforcing(),
				'blocks'      => $items,
			)
		);

		if ( is_wp_error( $response ) ) {
			$out['hits'] = 0;
			$data        = $response->get_error_data();
			$status      = ( is_array( $data ) && isset( $data['status'] ) ) ? (int) $data['status'] : 0;

			if ( in_array( $status, array( 404, 405 ), true ) ) {
				// An older server. The counts are let go rather than kept: held
				// for weeks they would arrive as one lump on the day the server
				// is updated and read as an attack that never happened.
				set_transient( self::UNSUPPORTED_KEY, 1, DAY_IN_SECONDS );
				self::forget_pending();
				$out['error'] = 'This Threatfeed server does not take block counts yet.';
				return $out;
			}

			if ( in_array( $status, array( 400, 413, 422 ), true ) ) {
				// Refused for what was in it. Sending the same again changes nothing.
				self::release( $ids, $table, $option );
			}

			$out['error'] = $response->get_error_message();
			return $out;
		}

		if ( ! TFWP_Reporter::is_acknowledged( $response ) ) {
			$out['hits']  = 0;
			$out['error'] = 'Threatfeed answered, but not with an acknowledgement, so the counts were kept and will be sent again.';
			return $out;
		}

		self::release( $ids, $table, $option );
		$out['sent'] = count( $items );

		return $out;
	}

	/**
	 * The id of a batch that was sent and never acknowledged, or ''.
	 */
	private static function pending_batch_id( $option, $table ) {
		global $wpdb;

		$pending = get_option( $option, null );
		if ( ! is_array( $pending ) || empty( $pending['id'] ) ) {
			return '';
		}

		// The server remembers a batch id for two days. Past one day the claimed
		// counts go back with the rest and travel under a new id.
		if ( empty( $pending['created'] ) || ( time() - (int) $pending['created'] ) > DAY_IN_SECONDS ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL
			$wpdb->query( "UPDATE {$table} SET pending_hits = pending_hits + sending_hits, sending_hits = 0 WHERE sending_hits > 0" );
			delete_option( $option );
			return '';
		}

		return (string) $pending['id'];
	}

	/**
	 * The batch is finished with: clear what was claimed for it.
	 *
	 * @param int[] $ids
	 */
	private static function release( array $ids, $table, $option ) {
		global $wpdb;

		delete_option( $option );

		$ids = array_values( array_filter( array_map( 'absint', $ids ) ) );
		if ( empty( $ids ) ) {
			return;
		}

		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		// phpcs:disable WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name from $wpdb->prefix and a generated list of %d placeholders; every value is prepared.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET sending_hits = 0 WHERE id IN ({$placeholders})", // phpcs:ignore WordPress.DB.PreparedSQL
				$ids
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
	}

	/**
	 * Drop every count waiting to be sent. The totals shown on the site stay.
	 *
	 * @return bool False when the database refused.
	 */
	public static function forget_pending() {
		global $wpdb;

		delete_option( self::PENDING_OPTION );

		$table = TFWP_Install::table( 'block_ips' );
		if ( '' === $table ) {
			return true;
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL
		$done = $wpdb->query( "UPDATE {$table} SET pending_hits = 0, sending_hits = 0 WHERE pending_hits > 0 OR sending_hits > 0" );
		$wpdb->suppress_errors( $suppress );

		return self::forget_watch_pending() && false !== $done;
	}

	/**
	 * Drop the watched requests waiting to be sent.
	 *
	 * @return bool False when the database refused.
	 */
	public static function forget_watch_pending() {
		global $wpdb;

		delete_option( self::WATCH_PENDING_OPTION );

		$table    = TFWP_Install::table( 'watch_ips' );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL
		$done = $wpdb->query( "UPDATE {$table} SET pending_hits = 0, sending_hits = 0 WHERE pending_hits > 0 OR sending_hits > 0" );
		$wpdb->suppress_errors( $suppress );

		// A site updated in place has no such table until it is first needed, and
		// then nothing is waiting in it.
		return false !== $done || ! ( method_exists( 'TFWP_Install', 'table_exists' ) && TFWP_Install::table_exists( 'watch_ips' ) );
	}

	private static function new_batch_id() {
		try {
			$random = bin2hex( random_bytes( 12 ) );
		} catch ( Exception $e ) {
			$random = md5( uniqid( (string) mt_rand(), true ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand -- last-resort fallback; wp_rand() is not loaded yet when the must-use loader runs.
		}
		return 'wpb-' . $random;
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
				'last_run'     => 0,
				'last_success' => 0,
				'last_sent'    => 0,
				'last_hits'    => 0,
				'last_error'   => '',
			),
			is_array( $state ) ? $state : array()
		);
	}

	/* ---------------------------------------------------------------- prune */

	/**
	 * Runs on the daily cleanup.
	 *
	 * @return int Rows removed.
	 */
	public static function prune() {
		global $wpdb;

		$removed = 0;
		$days    = TFWP_Install::table( 'block_days' );
		$ips     = TFWP_Install::table( 'block_ips' );

		$suppress = $wpdb->suppress_errors( true );

		if ( '' !== $days ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$removed += (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$days} WHERE day < %d", self::day_ago( self::DAYS_KEPT ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL
		}

		if ( '' !== $ips ) {
			$keep = max( 1, (int) apply_filters( 'tfwp_block_ips_days', self::IPS_KEPT ) );
			// Anything still waiting to be sent is kept whatever its age.
			$removed += self::prune_addresses( $ips, time() - $keep * DAY_IN_SECONDS );
			if ( method_exists( 'TFWP_Install', 'table_exists' ) && TFWP_Install::table_exists( 'watch_ips' ) ) {
				$removed += self::prune_addresses( TFWP_Install::table( 'watch_ips' ), time() - $keep * DAY_IN_SECONDS );
			}
		}

		$wpdb->suppress_errors( $suppress );

		return $removed;
	}

	/**
	 * Delete old addresses in batches until none are left or time runs out. A
	 * run that stops early says so, and the clean-up is run again.
	 *
	 * @param string $table
	 * @param int    $cutoff
	 * @return int Rows removed.
	 */
	private static function prune_addresses( $table, $cutoff ) {
		global $wpdb;

		$removed = 0;
		$until   = microtime( true ) + (float) apply_filters( 'tfwp_block_ips_prune_seconds', self::PRUNE_SECONDS );

		do {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$deleted = $wpdb->query(
				$wpdb->prepare(
					"DELETE FROM {$table} WHERE last_seen < %d AND pending_hits = 0 AND sending_hits = 0 LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
					$cutoff,
					self::PRUNE_BATCH
				)
			);

			$removed += (int) $deleted;
			$finished = false !== $deleted && (int) $deleted < self::PRUNE_BATCH;
		} while ( ! $finished && false !== $deleted && microtime( true ) < $until );

		if ( ! $finished && class_exists( 'TFWP_Jail_Manager' ) ) {
			TFWP_Jail_Manager::mark_unfinished();
		}

		return $removed;
	}
}
