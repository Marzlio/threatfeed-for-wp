<?php
/**
 * Scheduled blocklist sync.
 *
 * The feed is around 6MB and 400k lines at min_confidence 90, so it is streamed
 * from disk a line at a time and inserted in batches. Reading it into a string
 * would cost more memory than most shared hosts give a whole request.
 *
 * A list already in place is changed only where the new one differs, in one
 * transaction. A first import, or one that changes too much for that, writes a
 * staging table and swaps it in with one rename. Either way a download that
 * dies halfway through leaves the previous blocklist intact and enforcement
 * never sees a half-empty table.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/class-tfwp-ranges.php';

class TFWP_Sync {

	const STATE_OPTION = 'tfwp_sync_state';
	const LOCK         = 'tfwp_sync_lock';
	const FEED         = 'bad_ip_list';
	const BATCH        = 1000;

	/** Longest a sync may hold the lock before another run may take over. */
	const LOCK_TTL = 1800;

	public static function boot() {
		add_action( 'tfwp_sync', array( __CLASS__, 'run_scheduled' ) );

		// A manual entry point that WP-CLI, a webhook or another plugin can fire
		// without knowing the class name.
		// Two arguments: force, and accept a smaller feed. The admin "Sync now"
		// button schedules this hook so the sync runs outside the page request.
		add_action( 'tfwp_sync_now', array( __CLASS__, 'run_manual' ), 10, 2 );

		add_action( 'tfwp_cleanup', array( 'TFWP_Install', 'cleanup' ) );

		// Schema upgrades belong on an admin request: dbDelta is far too expensive
		// to consider on a front-end page view, and activation is skipped entirely
		// when a site is deployed by copying files.
		add_action( 'admin_init', array( 'TFWP_Install', 'maybe_upgrade' ) );

		// WP-Cron only runs events whose hook is registered, and a site that was
		// deployed without activation has none scheduled at all.
		add_action( 'init', array( __CLASS__, 'ensure_scheduled' ) );
	}

	public static function ensure_scheduled() {
		if ( ! wp_next_scheduled( 'tfwp_sync' ) && ! wp_installing() ) {
			TFWP_Install::schedule_events();
		}
	}

	public static function run_scheduled() {
		self::run( false );
	}

	/**
	 * Try a failed download again in minutes rather than at the next interval:
	 * after about 5, 10 and 20, then leave it to the regular schedule. The random
	 * part keeps sites that failed together from returning together.
	 *
	 * A rejected key stays rejected, and an open circuit breaker already sets its
	 * own wait, so neither is retried early.
	 *
	 * @param WP_Error $error Why the download failed.
	 */
	private static function schedule_retry( $error ) {
		if ( in_array( $error->get_error_code(), array( 'tfwp_breaker_open', 'tfwp_feed_http_401', 'tfwp_feed_http_403' ), true ) ) {
			return;
		}

		$failures = (int) self::state()['failures'];
		if ( $failures < 1 || $failures > 3 || wp_next_scheduled( 'tfwp_sync', array( 'retry' ) ) ) {
			return;
		}

		$data  = $error->get_error_data();
		$after = ( is_array( $data ) && ! empty( $data['retry_after'] ) ) ? (int) $data['retry_after'] : 0;
		$delay = $after > 0 ? $after : ( 5 * MINUTE_IN_SECONDS * ( 1 << ( $failures - 1 ) ) );
		wp_schedule_single_event( time() + $delay + wp_rand( 0, 120 ), 'tfwp_sync', array( 'retry' ) );
	}

	/**
	 * @param bool $force Ignore the stored ETag.
	 * @return array
	 */
	/**
	 * A sync a person asked for.
	 *
	 * @param bool $force          Ignore the stored ETag.
	 * @param bool $accept_smaller Skip the shrink guard for this one run.
	 * @return array
	 */
	public static function run_manual( $force = true, $accept_smaller = false ) {
		return self::run( (bool) $force, true, (bool) $accept_smaller );
	}

	/**
	 * Fetch and import the feed.
	 *
	 * @param bool $force          Ignore the stored ETag, so an unchanged feed is
	 *                             still downloaded and reimported. Used to rebuild
	 *                             a table that was truncated or dropped underneath
	 *                             us. Does not ignore the lock: see below.
	 * @param bool $manual         A person is waiting for the answer, so try even
	 *                             while the circuit breaker is open.
	 * @param bool $accept_smaller Swap in the feed even if it is less than half
	 *                             the size of the stored one.
	 * @return array {status:string, message:string, rows:int, duration:float}
	 */
	public static function run( $force = false, $manual = false, $accept_smaller = false ) {
		$started = microtime( true );

		// The kill switch means "do nothing", not "do nothing on the request path":
		// a site with the disable file present should not be pulling 6MB an hour.
		if ( TFWP_Failsafe::is_disabled() ) {
			return self::result( 'skipped', 'Plugin is disabled by kill switch.', 0, $started, false );
		}

		$problem = TFWP_Settings::configuration_problem();
		if ( '' !== $problem ) {
			return self::result( 'error', $problem, 0, $started, true, 'configuration' );
		}

		// The lock applies to a forced run too. Two runs share one staging table:
		// the one that finished first swapped in whatever the other had inserted
		// so far, which the 50% shrink guard is not tight enough to catch. "Sync
		// now" while the hourly cron sync is mid-download is all it takes.
		//
		// TFWP_Lock takes it in one database statement. The transient this
		// replaced was a read followed by a write, and two requests arriving
		// together both got through. A lock left by a killed run expires after
		// LOCK_TTL.
		$lock = TFWP_Lock::acquire( 'sync', self::LOCK_TTL );
		if ( false === $lock ) {
			return self::result( 'busy', 'A sync is already running.', 0, $started, false );
		}

		// Held until every table and file this run touched has been dealt with.
		// Releasing before the cleanup let the next run create its staging table
		// and then have it dropped by this run's cleanup.
		try {
			$result = self::run_locked( $force, $manual, $accept_smaller, $started, $lock );
			// After the blocklist and whatever its outcome. It keeps its own
			// state, and nothing it does changes the result above.
			if ( class_exists( 'TFWP_Watch' ) ) {
				TFWP_Watch::sync( $force, $manual, $lock );
			}
			return $result;
		} finally {
			TFWP_Lock::release( 'sync', $lock );
		}
	}

	/**
	 * The body of a sync. The caller holds the lock and releases it afterwards.
	 *
	 * @return array
	 */
	private static function run_locked( $force, $manual, $accept_smaller, $started, $lock ) {
		// A full import is minutes of work on a slow host, and the default 30s
		// limit would kill it partway through leaving the staging table behind.
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		ignore_user_abort( true );

		$dir = self::working_dir();
		if ( is_wp_error( $dir ) ) {
			return self::result( 'error', $dir->get_error_message(), 0, $started, true, 'storage' );
		}

		// The lock is held, so nothing else can be downloading and every file
		// already in here belongs to a run that was killed.
		self::clean_temp_files( 0 );

		$file  = $dir . self::temp_filename();
		$state = self::state();
		$floor = TFWP_Settings::min_confidence();

		// An ETag is a promise that we still hold what it describes. With an empty
		// table that promise is false, and sending it gets back "304, nothing
		// changed" forever while the site blocks nothing.
		$etag = (string) $state['etag'];
		if ( $force || 0 === TFWP_Store::table_count( 'blocklist' ) ) {
			$etag = '';
		}

		$download_start = microtime( true );
		$download_time  = 0;
		$import_path    = $file;
		$expect_trailer = false;
		$patched        = '';
		$used_delta     = false;
		$response       = null;
		$try_delta      = ( ! $force && '' !== $etag && self::cache_ready( $etag, $floor, $state ) && '' !== (string) ( $state['cursor'] ?? '' ) );

		if ( $try_delta ) {
			$delta         = TFWP_API::fetch_delta( self::FEED, (string) $state['cursor'], $floor, $manual );
			$download_time = microtime( true ) - $download_start;
			if ( is_wp_error( $delta ) ) {
				if ( ! self::delta_fallback( $delta ) ) {
					self::delete_file( $file );
					$result = self::result( 'error', $delta->get_error_message(), 0, $started, true, 'download', $delta );
					self::schedule_retry( $delta );
					return $result;
				}
			} else {
				$parsed = self::parse_delta_payload( $delta, (string) $state['cursor'] );
				if ( is_wp_error( $parsed ) ) {
					$delta = $parsed;
				} elseif ( 'unchanged' === $parsed['mode'] ) {
					self::delete_file( $file );
					$local = self::membership_digest( self::verified_cache_path( $floor, $state ) );
					// The hash already proves membership. state['entries'] is imported
					// rows and skips over-broad CIDRs, so it is not compared here.
					if ( is_wp_error( $local ) ) {
						$delta = $local;
					} elseif ( '' === $parsed['membership_hash'] || $local !== $parsed['membership_hash'] ) {
						$delta = new WP_Error( 'tfwp_delta_hash', 'The unchanged delta membership hash does not match the local list.' );
					} else {
						self::retarget_cache( $parsed, $floor, $state );
						self::update_state(
							array(
								'last_checked' => time(),
								'last_success' => time(),
								'failures'     => 0,
								'last_status'  => 'unchanged',
								'last_error'   => '',
							)
						);
						return self::result( 'unchanged', 'Feed unchanged since the last sync.', (int) $state['rows'], $started, false );
					}
				} elseif ( 'full' === $parsed['mode'] ) {
					// Do not treat the mode=full ETag as a validator. The recovery
					// download omits If-None-Match so a 304 cannot keep a stale list.
					$delta = new WP_Error( 'tfwp_delta_full', 'The server asked for a full feed instead of a delta.' );
					$etag  = '';
				} else {
					$patched = $dir . self::temp_filename();
					$applied = self::apply_delta_payload( self::verified_cache_path( $floor, $state ), $parsed, $patched );
					if ( is_wp_error( $applied ) ) {
						self::delete_file( $patched );
						$patched = '';
						$delta   = $applied;
					} else {
						$hash = self::membership_digest( $patched );
						if ( is_wp_error( $hash ) ) {
							self::delete_file( $patched );
							$patched = '';
							$delta   = $hash;
						} elseif ( '' === $parsed['membership_hash'] || $hash !== $parsed['membership_hash'] ) {
							self::delete_file( $patched );
							$patched = '';
							$delta   = new WP_Error( 'tfwp_delta_hash', 'The delta membership hash does not match the patched list.' );
						} else {
							$import_path    = $patched;
							$expect_trailer = true;
							$used_delta     = true;
							$response       = array(
								'status'          => 200,
								'etag'            => $parsed['etag'],
								'trailer'         => true,
								'generation'      => $parsed['generation'],
								'cursor'          => $parsed['cursor'],
								'membership_hash' => $parsed['membership_hash'],
								'contract'        => TFWP_API::FEED_CONTRACT,
							);
						}
					}
				}
			}

			if ( ! $used_delta ) {
				if ( is_wp_error( $delta ) && ! self::delta_fallback( $delta ) ) {
					self::delete_file( $file );
					$result = self::result( 'error', $delta->get_error_message(), 0, $started, true, 'download', $delta );
					self::schedule_retry( $delta );
					return $result;
				}
				$try_delta = false;
				// Recovery after a delta attempt must not send If-None-Match.
				$etag = '';
			}
		}

		if ( ! $used_delta ) {
			$download_start = microtime( true );
			$response       = TFWP_API::fetch_feed( self::FEED, $file, $etag, $floor, $manual );
			$download_time += microtime( true ) - $download_start;

			if ( is_wp_error( $response ) ) {
				self::delete_file( $file );
				$result = self::result( 'error', $response->get_error_message(), 0, $started, true, 'download', $response );
				self::schedule_retry( $response );
				return $result;
			}

			if ( 304 === (int) $response['status'] ) {
				self::delete_file( $file );
				if ( self::accept_not_modified( $response, $floor, $state ) ) {
					self::remember_cursor( $response );

					// Nothing changed upstream, so only the "we checked" timestamps move.
					// Deliberately not touching row count or last_run: the admin screen
					// should keep showing when the blocklist itself was last rebuilt.
					self::update_state(
						array(
							'last_checked' => time(),
							'last_success' => time(),
							'failures'     => 0,
							'last_status'  => 'unchanged',
							'last_error'   => '',
						)
					);

					return self::result( 'unchanged', 'Feed unchanged since the last sync.', (int) $state['rows'], $started, false );
				}
				// A cache is possible but missing, or the local hash differs.
				// Recover once without If-None-Match. Do not do this on every poll
				// when no private cache can be kept at all.
				$file     = $dir . self::temp_filename();
				$response = TFWP_API::fetch_feed( self::FEED, $file, '', $floor, $manual );
				if ( is_wp_error( $response ) ) {
					self::delete_file( $file );
					$result = self::result( 'error', $response->get_error_message(), 0, $started, true, 'download', $response );
					self::schedule_retry( $response );
					return $result;
				}
			}

			$import_path    = $file;
			$expect_trailer = ! empty( $response['trailer'] );
		}

		// Changing the confidence floor changes how long the list is on purpose,
		// so the shrink guard would refuse the very thing that was asked for.
		$floor_changed = ( (int) $state['floor'] !== $floor ) && (int) $state['last_run'] > 0;

		$import_start = microtime( true );
		$want_hash    = ! empty( $response['membership_hash'] ) ? (string) $response['membership_hash'] : '';
		$imported     = self::import_file(
			$import_path,
			$expect_trailer,
			$accept_smaller || $floor_changed,
			$lock,
			$want_hash
		);
		if ( ! is_wp_error( $imported ) ) {
			// A 200 without a cursor still installs the new body. Clear the old
			// cursor so the next poll uses the full feed until a cursor arrives.
			if ( empty( $response['cursor'] ) ) {
				$response['cursor']          = '';
				$response['membership_hash'] = '';
			}
			self::store_cache( $import_path, (string) $response['etag'], $floor, $response );
		}
		self::delete_file( $file );
		self::delete_file( $patched );

		if ( is_wp_error( $imported ) ) {
			TFWP_Store::discard_import();
			return self::result( 'error', $imported->get_error_message(), 0, $started, true, 'import', $imported );
		}

		self::update_state(
			array(
				'etag'            => (string) $response['etag'],
				'generation'      => (string) ( $response['generation'] ?? '' ),
				'cursor'          => (string) ( $response['cursor'] ?? '' ),
				'membership_hash' => (string) ( $response['membership_hash'] ?? '' ),
				'import_metrics'  => array(
					'ipv4'               => $imported['ipv4'],
					'ipv6'               => $imported['entries'] - $imported['ipv4'],
					'download_s'         => round( $download_time, 3 ),
					'db_s'               => round( $imported['db_time'], 3 ),
					'processing_s'       => round( max( 0, microtime( true ) - $import_start - $imported['db_time'] ), 3 ),
					'request_peak_bytes' => memory_get_peak_usage( true ),
				),
				'rows'            => $imported['rows'],
				'entries'         => $imported['entries'],
				'floor'           => $floor,
				'verified'        => $imported['verified'] ? 1 : 0,
				'last_skipped'    => $imported['skipped'],
				'last_run'        => time(),
				'last_checked'    => time(),
				'last_success'    => time(),
				'failures'        => 0,
				'last_status'     => 'ok',
				'last_error'      => '',
				'duration'        => round( microtime( true ) - $started, 2 ),
			)
		);

		TFWP_Store::flush_count();

		$message = $used_delta
			? sprintf( 'Imported %d ranges from a delta.', $imported['rows'] )
			: sprintf( 'Imported %d ranges.', $imported['rows'] );

		return self::result( 'ok', $message, $imported['rows'], $started, false );
	}

	/* ----------------------------------------------------------------- import */

	/**
	 * Stream a downloaded feed into the staging table and swap it in.
	 *
	 * @param string $file
	 * @param bool   $expect_trailer The server promised a closing count line, so
	 *                               its absence means the download was cut off.
	 * @param bool   $accept_smaller Skip the shrink guard.
	 * @param string $lock           Owner token of the sync lock, kept alive while
	 *                               a long import runs.
	 * @param string $membership_hash Server membership hash, or '' to skip hashing.
	 * @return array|WP_Error {rows:int, skipped:int, verified:bool}
	 */
	private static function import_file( $file, $expect_trailer = false, $accept_smaller = false, $lock = '', $membership_hash = '' ) {
		if ( ! is_readable( $file ) ) {
			return new WP_Error( 'tfwp_feed_missing', 'The downloaded feed could not be read.' );
		}

		$ipv4     = 0;
		$db_start = microtime( true );

		// A list already in use is changed where it differs, so the new one is
		// collected on disk. Otherwise it goes to a staging table to be swapped in.
		$ranges = null;
		if ( method_exists( 'TFWP_Store', 'can_update_in_place' ) && TFWP_Store::can_update_in_place() ) {
			$work = self::hash_work_dir();
			if ( '' !== $work ) {
				$ranges = new TFWP_Ranges( $work );
			}
		}
		if ( null === $ranges && ! TFWP_Store::prepare_import() ) {
			return new WP_Error( 'tfwp_import_table', 'The staging table could not be created.' );
		}

		$db_time = microtime( true ) - $db_start;
		$handle  = fopen( $file, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $handle ) {
			return new WP_Error( 'tfwp_feed_open', 'The downloaded feed could not be opened.' );
		}

		$existing = TFWP_Store::table_count( 'blocklist' );
		$batch    = array();
		$rows     = 0;
		$skipped  = 0;
		$first    = true;
		$entries  = 0;    // Lines the server would have counted.
		$declared = null; // The count from the trailer, once seen.
		$batches  = 0;

		// Refuse over-broad CIDR rows before they become range queries that match
		// every visitor. A poisoned 0.0.0.0/0 line is recoverable; importing it is not.
		$min_v4 = (int) apply_filters( 'tfwp_import_min_prefix_v4', 8 );
		$min_v6 = (int) apply_filters( 'tfwp_import_min_prefix_v6', 20 );

		while ( false !== ( $line = fgets( $handle ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition -- the feed is streamed line by line; it is too large to hold in memory.
			if ( $first ) {
				$line  = preg_replace( '/^\xEF\xBB\xBF/', '', $line );
				$first = false;
			}

			if ( null !== $declared && '' !== trim( $line ) ) {
				// Nothing may follow the trailer. If something does, the body was
				// spliced or the count line is not where the server put it.
				fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				return new WP_Error( 'tfwp_feed_corrupt', 'The feed has data after its end marker, so it was not used.' );
			}

			if ( preg_match( '/^#\s*end\s+count=(\d+)\s*$/', trim( $line ), $match ) ) {
				$declared = (int) $match[1];
				continue;
			}

			$value = self::parse_line( $line );
			if ( '' === $value ) {
				continue;
			}

			++$entries;

			$prefix = TFWP_IP::prefix_of( $value );
			if ( null !== $prefix ) {
				$floor = ( false !== strpos( $value, '.' ) ) ? $min_v4 : $min_v6;
				if ( $prefix < $floor ) {
					++$skipped;
					continue;
				}
			}

			$bounds = TFWP_IP::bounds( $value );
			if ( false === $bounds ) {
				++$skipped;
				continue;
			}

			if ( false === strpos( $value, ':' ) ) {
				++$ipv4;
			}
			$batch[] = $bounds;

			if ( count( $batch ) >= self::BATCH ) {
				$db_start = microtime( true );
				$inserted = $ranges ? $ranges->add( $batch ) : TFWP_Store::insert_import_batch( $batch );
				$db_time += microtime( true ) - $db_start;
				if ( false === $inserted ) {
					fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
					return self::insert_failed();
				}
				$rows += $inserted;
				$batch = array();

				// A big list on a slow database can outlast the lock. Renew it as we
				// go, and stop if it has been lost: another run owns the staging
				// table now, and carrying on would corrupt its import.
				++$batches;
				if ( '' !== $lock && 0 === ( $batches % 50 ) && ! TFWP_Lock::extend( 'sync', $lock, self::LOCK_TTL ) ) {
					fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
					return new WP_Error( 'tfwp_lock_lost', 'The sync lock was lost mid-import, so the import was abandoned.' );
				}
			}
		}

		// fgets returns false at end of file and on a read error alike. Without
		// this check a disk or network-filesystem fault halfway through looked
		// like a short but complete feed.
		$read_error = ! feof( $handle );
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions

		if ( $read_error ) {
			return new WP_Error( 'tfwp_feed_read', 'The downloaded feed could not be read to the end, so it was not used.' );
		}

		if ( ! empty( $batch ) ) {
			$db_start = microtime( true );
			$inserted = $ranges ? $ranges->add( $batch ) : TFWP_Store::insert_import_batch( $batch );
			$db_time += microtime( true ) - $db_start;
			if ( false === $inserted ) {
				return self::insert_failed();
			}
			$rows += $inserted;
		}

		// The count line is the only thing that arrives strictly after the last
		// entry, so it is what proves the download is whole.
		if ( $expect_trailer && null === $declared ) {
			return new WP_Error(
				'tfwp_feed_truncated',
				sprintf( 'The feed download was cut off before its end marker (%d entries arrived), so it was not used.', $entries )
			);
		}
		if ( null !== $declared && $declared !== $entries ) {
			return new WP_Error(
				'tfwp_feed_truncated',
				sprintf( 'The feed says it has %d entries but %d arrived, so it was not used.', $declared, $entries )
			);
		}

		if ( 0 === $rows ) {
			return new WP_Error( 'tfwp_import_empty', 'The feed contained no usable addresses.' );
		}

		// A second line of defence for servers that send no count line: a download
		// truncated by a timeout or a proxy looks exactly like a successful import
		// of a much shorter feed, and swapping it in would quietly unblock most of
		// the blocklist. Refusing leaves the previous list in place, which is the
		// safe direction. Kept even for a verified feed, because a fault upstream
		// can produce a short list that is complete and still wrong.
		// Compared entry for entry: the stored table is shorter than the feed it
		// came from once overlaps are merged, which would loosen the guard.
		$previous = (int) self::state()['entries'];
		$previous = ( $existing > 0 && $previous > 0 ) ? $previous : $existing;
		if ( ! $accept_smaller && $previous > 0 && $rows < (int) floor( $previous / 2 ) ) {
			return new WP_Error(
				'tfwp_import_shrunk',
				sprintf(
					'Refused to swap in %1$d entries, less than half the %2$d in the stored list. %3$s If the smaller list is expected, use "Accept smaller feed" under Diagnostics or run: wp tfwp sync --accept-smaller',
					$rows,
					$previous,
					( null !== $declared )
						? 'The download itself is complete, so the list upstream really is that much shorter.'
						: 'The download was probably truncated.'
				)
			);
		}

		// Hash before the swap so a mismatch keeps the live table, ETag and cache.
		if ( '' !== $membership_hash ) {
			$local_hash = self::membership_digest( $file );
			if ( is_wp_error( $local_hash ) ) {
				return $local_hash;
			}
			if ( $local_hash !== $membership_hash ) {
				return new WP_Error( 'tfwp_feed_hash', 'The downloaded feed membership hash does not match the server, so the previous list was kept.' );
			}
		}

		$db_start  = microtime( true );
		$keepalive = static function () use ( $lock ) {
			return '' === $lock || TFWP_Lock::extend( 'sync', $lock, self::LOCK_TTL );
		};
		if ( $ranges ) {
			$stored = self::store_ranges( $ranges, $keepalive );
			if ( is_wp_error( $stored ) ) {
				return $stored;
			}
		} else {
			$removed = TFWP_Store::merge_import( $keepalive );
			if ( false === $removed ) {
				return new WP_Error( 'tfwp_import_merge', 'Overlapping ranges in the new blocklist could not be merged, so the previous list was kept.' );
			}
			if ( ! TFWP_Store::swap_import() ) {
				return new WP_Error( 'tfwp_import_swap', 'The staged blocklist could not be swapped in.' );
			}
			$stored = $rows - $removed;
		}
		update_option( TFWP_Store::MERGED_OPTION, 1, true );

		return array(
			'rows'     => $stored,
			'entries'  => $rows,
			'ipv4'     => $ipv4,
			'db_time'  => $db_time + ( microtime( true ) - $db_start ),
			'skipped'  => $skipped,
			'verified' => null !== $declared,
		);
	}

	/**
	 * Apply a new list to the live table: only the difference where that can be
	 * done, and otherwise through the staging table.
	 *
	 * @return int|WP_Error Ranges now stored.
	 */
	public static function store_ranges( TFWP_Ranges $ranges, callable $keepalive, $list = 'blocklist' ) {
		$failed = new WP_Error( 'tfwp_import_swap', 'The new blocklist could not be stored, so the previous list was kept.' );
		try {
			if ( ! $ranges->close() ) {
				return self::insert_failed();
			}
			$done = ( 'blocklist' === $list || TFWP_Store::can_update_in_place( $list ) )
				? TFWP_Store::update_in_place( $ranges, $keepalive, $list )
				: false;
			if ( false !== $done ) {
				return $done['rows'];
			}
			if ( ! $keepalive() || ! TFWP_Store::prepare_import( $list ) ) {
				return $failed;
			}
			$rows  = 0;
			$batch = array();
			foreach ( $ranges->merged() as $range ) {
				$batch[] = array( hex2bin( $range[0] ), hex2bin( $range[1] ) );
				if ( count( $batch ) >= self::BATCH ) {
					if ( false === TFWP_Store::insert_import_batch( $batch, $list ) || ! $keepalive() ) {
						return self::insert_failed();
					}
					$rows += count( $batch );
					$batch = array();
				}
			}
			if ( false === TFWP_Store::insert_import_batch( $batch, $list ) ) {
				return self::insert_failed();
			}
			$rows += count( $batch );
			return TFWP_Store::swap_import( $list ) ? $rows : $failed;
		} catch ( RuntimeException $e ) {
			unset( $e );
			return $failed;
		}
	}

	private static function insert_failed() {
		global $wpdb;

		$detail = ( isset( $wpdb->last_error ) && '' !== (string) $wpdb->last_error ) ? ' Database said: ' . substr( (string) $wpdb->last_error, 0, 200 ) : '';

		return new WP_Error(
			'tfwp_import_insert',
			'Writing the new blocklist failed partway through, so the previous list was kept.' . $detail
		);
	}

	/**
	 * Whether a failed delta request should be retried as a full download.
	 *
	 * A rejected key, a throttle, a 503 or an open breaker will not be helped
	 * by a second feed request. Every other delta fault falls back.
	 *
	 * @param WP_Error $error
	 * @return bool
	 */
	public static function delta_fallback( $error ) {
		if ( ! is_wp_error( $error ) ) {
			return false;
		}
		$code = $error->get_error_code();
		if ( in_array( $code, array( 'tfwp_breaker_open', 'tfwp_feed_http_401', 'tfwp_feed_http_403', 'tfwp_feed_http_429', 'tfwp_feed_http_503' ), true ) ) {
			return false;
		}
		$data = $error->get_error_data();
		if ( is_array( $data ) && isset( $data['status'] ) && in_array( (int) $data['status'], array( 401, 403, 429, 503 ), true ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Private directory for the per-site feed cache, or '' when none is safe.
	 *
	 * The cache is the blocklist in plain text. It is never written under
	 * uploads, even when a download has to land there.
	 *
	 * @return string Trailing-slashed path, or ''.
	 */
	public static function cache_dir() {
		$dir = self::private_dir();
		if ( '' === $dir || self::is_inside_site( $dir ) || self::is_inside_uploads( $dir ) ) {
			return '';
		}
		return $dir;
	}

	/**
	 * Per-site cache file in the private directory.
	 *
	 * @param string $dir Private directory with trailing slash.
	 * @return string
	 */
	public static function cache_path( $dir ) {
		$site = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1;
		return $dir . 'blocklist-feed-' . max( 1, $site ) . '.cache';
	}

	/**
	 * Sidecar that records the ETag, floor and content hash of the cache file.
	 *
	 * @param string $dir
	 * @return string
	 */
	public static function cache_meta_path( $dir ) {
		$site = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 1;
		return $dir . 'blocklist-feed-' . max( 1, $site ) . '.meta';
	}

	/**
	 * True when a delta can be requested: private cache matches ETag, floor and hash.
	 *
	 * @param string $etag
	 * @param int    $floor
	 * @param array  $state
	 * @return bool
	 */
	public static function cache_ready( $etag, $floor, array $state ) {
		return '' !== self::verified_cache_path( $floor, $state, $etag );
	}

	/**
	 * Path of a verified cache file, or ''.
	 *
	 * @param int    $floor
	 * @param array  $state
	 * @param string $etag Optional expected ETag.
	 * @return string
	 */
	public static function verified_cache_path( $floor, array $state, $etag = '' ) {
		$dir = self::cache_dir();
		if ( '' === $dir ) {
			return '';
		}
		$path = self::cache_path( $dir );
		$meta = self::cache_meta_path( $dir );
		if ( ! is_readable( $path ) || ! is_readable( $meta ) ) {
			return '';
		}
		$info = json_decode( (string) file_get_contents( $meta ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( ! is_array( $info ) || empty( $info['etag'] ) || empty( $info['sha256'] ) ) {
			return '';
		}
		$want_etag = ( '' !== $etag ) ? $etag : (string) ( $state['etag'] ?? '' );
		if ( '' === $want_etag || (string) $info['etag'] !== $want_etag ) {
			return '';
		}
		if ( (int) ( $info['floor'] ?? -1 ) !== (int) $floor ) {
			return '';
		}
		if ( (string) ( $state['cache_etag'] ?? '' ) !== $want_etag || (string) ( $state['cache_hash'] ?? '' ) !== (string) $info['sha256'] ) {
			return '';
		}
		$hash = hash_file( 'sha256', $path );
		if ( ! is_string( $hash ) || ! hash_equals( (string) $info['sha256'], $hash ) ) {
			return '';
		}
		return $path;
	}

	/**
	 * Keep the imported feed so the next poll can ask for a delta.
	 *
	 * @param string $source Imported feed file.
	 * @param string $etag
	 * @param int    $floor
	 * @param array  $response Feed or delta response carrying cursor headers.
	 */
	private static function store_cache( $source, $etag, $floor, array $response ) {
		$dir = self::cache_dir();
		if ( '' === $dir || '' === $etag || ! is_readable( $source ) ) {
			return;
		}
		$dest = self::cache_path( $dir );
		$tmp  = $dest . '.part-' . uniqid( '', true );
		if ( ! @copy( $source, $tmp ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			self::delete_file( $tmp );
			return;
		}
		if ( ! @rename( $tmp, $dest ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			self::delete_file( $tmp );
			return;
		}
		$hash = hash_file( 'sha256', $dest );
		if ( ! is_string( $hash ) ) {
			self::delete_file( $dest );
			return;
		}
		$meta = array(
			'etag'            => $etag,
			'floor'           => (int) $floor,
			'sha256'          => $hash,
			'generation'      => (string) ( $response['generation'] ?? '' ),
			'cursor'          => (string) ( $response['cursor'] ?? '' ),
			'membership_hash' => (string) ( $response['membership_hash'] ?? '' ),
		);
		file_put_contents( self::cache_meta_path( $dir ), wp_json_encode( $meta ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		self::update_state(
			array(
				'cache_etag'      => $etag,
				'cache_floor'     => (int) $floor,
				'cache_hash'      => $hash,
				'generation'      => $meta['generation'],
				'cursor'          => $meta['cursor'],
				'membership_hash' => $meta['membership_hash'],
			)
		);
	}

	/**
	 * Keep the verified cache hash and rewrite ETag, cursor and generation together.
	 *
	 * @param array $parsed Unchanged delta payload.
	 * @param int   $floor
	 * @param array $state
	 */
	private static function retarget_cache( array $parsed, $floor, array $state ) {
		$dir = self::cache_dir();
		if ( '' === $dir ) {
			return;
		}
		$meta_path = self::cache_meta_path( $dir );
		$info      = is_readable( $meta_path ) ? json_decode( (string) file_get_contents( $meta_path ), true ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$hash      = is_array( $info ) && ! empty( $info['sha256'] ) ? (string) $info['sha256'] : (string) ( $state['cache_hash'] ?? '' );
		if ( '' === $hash || empty( $parsed['etag'] ) ) {
			return;
		}
		$meta = array(
			'etag'            => (string) $parsed['etag'],
			'floor'           => (int) $floor,
			'sha256'          => $hash,
			'generation'      => (string) ( $parsed['generation'] ?? '' ),
			'cursor'          => (string) ( $parsed['cursor'] ?? '' ),
			'membership_hash' => (string) ( $parsed['membership_hash'] ?? '' ),
		);
		file_put_contents( $meta_path, wp_json_encode( $meta ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		self::update_state(
			array(
				'etag'            => $meta['etag'],
				'cache_etag'      => $meta['etag'],
				'cache_floor'     => (int) $floor,
				'cache_hash'      => $hash,
				'generation'      => $meta['generation'],
				'cursor'          => $meta['cursor'],
				'membership_hash' => $meta['membership_hash'],
			)
		);
	}

	/**
	 * Store generation and cursor from a full download, 304 or unchanged delta.
	 *
	 * @param array $payload
	 */
	private static function remember_cursor( array $payload ) {
		$patch = array();
		if ( ! empty( $payload['etag'] ) ) {
			$patch['etag'] = (string) $payload['etag'];
		}
		if ( isset( $payload['generation'] ) && '' !== (string) $payload['generation'] ) {
			$patch['generation'] = (string) $payload['generation'];
		}
		$opted_in = ! empty( $payload['contract'] ) || ! empty( $payload['membership_hash'] ) || ! empty( $payload['delta'] );
		if ( isset( $payload['cursor'] ) && '' !== (string) $payload['cursor'] ) {
			$patch['cursor'] = (string) $payload['cursor'];
		} elseif ( $opted_in ) {
			// An opted-in 304 may arrive without a cursor. Keep the list and
			// use the full feed until a later response includes a cursor.
			$patch['cursor'] = '';
		}
		if ( isset( $payload['membership_hash'] ) && '' !== (string) $payload['membership_hash'] ) {
			$patch['membership_hash'] = (string) $payload['membership_hash'];
		}
		if ( $patch ) {
			self::update_state( $patch );
		}
	}

	/**
	 * Membership hash of a feed file.
	 *
	 * Trim each line, drop blanks and comments, remove duplicates, sort
	 * bytewise, end every line with a newline, then SHA-256 lowercase hex.
	 *
	 * @param string $file
	 * @return string Empty when the file cannot be read or hashed.
	 */
	public static function membership_hash( $file ) {
		$hash = self::membership_digest( $file );
		return is_wp_error( $hash ) ? '' : $hash;
	}

	/**
	 * Membership hash, or an error when the private temp files cannot be written.
	 *
	 * The feed is sorted in fixed-size chunks on disk so a 400,000-line list
	 * does not have to fit in memory.
	 *
	 * @param string $file
	 * @return string|WP_Error
	 */
	private static function membership_digest( $file ) {
		if ( '' === $file || ! is_readable( $file ) ) {
			return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not be read.' );
		}

		$dir = self::hash_work_dir();
		if ( '' === $dir ) {
			return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not write its temporary files.' );
		}

		$runs  = array();
		$chunk = array();
		$in    = fopen( $file, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $in ) {
			return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not be read.' );
		}

		$first = true;
		$error = null;
		while ( false !== ( $line = fgets( $in ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			if ( $first ) {
				$line  = preg_replace( '/^\xEF\xBB\xBF/', '', $line );
				$first = false;
			}
			$value = trim( (string) $line );
			if ( '' === $value || '#' === $value[0] ) {
				continue;
			}
			$chunk[] = $value;
			if ( count( $chunk ) >= 4096 ) {
				$run = self::write_hash_chunk( $dir, $chunk );
				if ( is_wp_error( $run ) ) {
					$error = $run;
					break;
				}
				$runs[] = $run;
				$chunk  = array();
			}
		}
		fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( $error ) {
			self::delete_hash_runs( $runs );
			return $error;
		}
		if ( $chunk ) {
			$run = self::write_hash_chunk( $dir, $chunk );
			if ( is_wp_error( $run ) ) {
				self::delete_hash_runs( $runs );
				return $run;
			}
			$runs[] = $run;
		}

		$hash = self::hash_sorted_runs( $dir, $runs );
		self::delete_hash_runs( $runs );
		return $hash;
	}

	/**
	 * Directory for membership-hash sort files.
	 *
	 * @return string Trailing-slashed path, or ''.
	 */
	public static function hash_work_dir() {
		$candidates = array();
		$temp       = function_exists( 'sys_get_temp_dir' ) ? (string) sys_get_temp_dir() : '';
		if ( '' !== $temp && ! self::is_inside_site( $temp ) && ! self::is_inside_uploads( $temp ) ) {
			$candidates[] = trailingslashit( $temp );
		}
		if ( defined( 'TFWP_DATA_DIR' ) || function_exists( 'wp_salt' ) ) {
			$cache = self::cache_dir();
			if ( '' !== $cache ) {
				$candidates[] = $cache;
			}
		}
		foreach ( $candidates as $dir ) {
			if ( is_dir( $dir ) && is_writable( $dir ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
				return $dir;
			}
		}
		return '';
	}

	/**
	 * Sort one chunk and write it as a run file.
	 *
	 * @param string   $dir
	 * @param string[] $chunk
	 * @return string|WP_Error
	 */
	private static function write_hash_chunk( $dir, array $chunk ) {
		sort( $chunk, SORT_STRING );
		$path = $dir . 'feed-hash-' . uniqid( '', true );
		$out  = fopen( $path, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $out ) {
			return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not write its temporary files.' );
		}
		$last = null;
		foreach ( $chunk as $value ) {
			if ( $value === $last ) {
				continue;
			}
			if ( false === fwrite( $out, $value . "\n" ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
				fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				self::delete_file( $path );
				return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not write its temporary files.' );
			}
			$last = $value;
		}
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return $path;
	}

	/**
	 * Merge sorted runs, drop duplicates and hash the canonical lines.
	 *
	 * @param string   $dir
	 * @param string[] $runs
	 * @return string|WP_Error
	 */
	private static function hash_sorted_runs( $dir, array $runs ) {
		$run_count = count( $runs );
		while ( $run_count > 32 ) {
			$next = array();
			foreach ( array_chunk( $runs, 32 ) as $group ) {
				$merged = $dir . 'feed-hash-' . uniqid( '', true );
				$error  = self::merge_hash_runs( $group, $merged, null );
				self::delete_hash_runs( $group );
				if ( is_wp_error( $error ) ) {
					self::delete_file( $merged );
					self::delete_hash_runs( $next );
					return $error;
				}
				$next[] = $merged;
			}
			$runs      = $next;
			$run_count = count( $runs );
		}

		$ctx   = hash_init( 'sha256' );
		$error = self::merge_hash_runs( $runs, '', $ctx );
		self::delete_hash_runs( $runs );
		if ( is_wp_error( $error ) ) {
			return $error;
		}
		return hash_final( $ctx );
	}

	/**
	 * Merge sorted unique run files into another file or a hash context.
	 *
	 * @param string[]      $runs
	 * @param string        $dest Destination file, or '' when hashing.
	 * @param resource|object|null $ctx Hash context when not writing a file.
	 * @return true|WP_Error
	 */
	private static function merge_hash_runs( array $runs, $dest, $ctx ) {
		$handles = array();
		$heads   = array();
		foreach ( $runs as $index => $path ) {
			$handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $handle ) {
				foreach ( $handles as $open ) {
					fclose( $open ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				}
				return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not read its temporary files.' );
			}
			$handles[ $index ] = $handle;
			$line              = fgets( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false !== $line ) {
				$heads[ $index ] = rtrim( $line, "\r\n" );
			}
		}

		$out = null;
		if ( '' !== $dest ) {
			$out = fopen( $dest, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $out ) {
				foreach ( $handles as $open ) {
					fclose( $open ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				}
				return new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not write its temporary files.' );
			}
		}

		$last  = null;
		$error = null;
		while ( $heads ) {
			$min_index = null;
			$min_value = null;
			foreach ( $heads as $index => $value ) {
				if ( null === $min_value || strcmp( $value, $min_value ) < 0 ) {
					$min_index = $index;
					$min_value = $value;
				}
			}
			if ( $min_value !== $last ) {
				if ( null !== $out ) {
					if ( false === fwrite( $out, $min_value . "\n" ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
						$error = new WP_Error( 'tfwp_feed_hash', 'The feed membership hash could not write its temporary files.' );
						break;
					}
				} else {
					hash_update( $ctx, $min_value . "\n" );
				}
				$last = $min_value;
			}
			$line = fgets( $handles[ $min_index ] ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $line ) {
				unset( $heads[ $min_index ] );
			} else {
				$heads[ $min_index ] = rtrim( $line, "\r\n" );
			}
		}

		foreach ( $handles as $open ) {
			fclose( $open ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		if ( null !== $out ) {
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		return $error ? $error : true;
	}

	/**
	 * @param string[] $runs
	 */
	private static function delete_hash_runs( array $runs ) {
		foreach ( $runs as $path ) {
			self::delete_file( $path );
		}
	}

	/**
	 * Whether a 304 can keep the local list.
	 *
	 * A missing private cache is not the same as a hash mismatch. When no
	 * private cache can be kept, the stored ETag is enough, and a stored
	 * membership hash is compared when one exists.
	 *
	 * @param array $response 304 feed response.
	 * @param int   $floor
	 * @param array $state
	 * @return bool
	 */
	private static function accept_not_modified( array $response, $floor, array $state ) {
		$want = isset( $response['membership_hash'] ) ? (string) $response['membership_hash'] : '';
		if ( '' === $want ) {
			return true;
		}

		$dir = self::cache_dir();
		if ( '' === $dir ) {
			$stored = (string) ( $state['membership_hash'] ?? '' );
			return '' === $stored || $stored === $want;
		}

		$path = self::verified_cache_path( $floor, $state, (string) ( $state['etag'] ?? '' ) );
		if ( '' !== $path ) {
			$local = self::membership_digest( $path );
			return ! is_wp_error( $local ) && $local === $want;
		}

		// Cache is possible but missing. Accept only when a stored hash already
		// matches, so a first recovery is allowed and later polls do not loop.
		$stored = (string) ( $state['membership_hash'] ?? '' );
		return '' !== $stored && $stored === $want;
	}

	/**
	 * Validate a decoded delta JSON object.
	 *
	 * @param array  $payload
	 * @param string $want_cursor Cursor the client sent as since=.
	 * @return array|WP_Error
	 */
	public static function parse_delta_payload( array $payload, $want_cursor ) {
		$contract = isset( $payload['contract'] ) ? (string) $payload['contract'] : '';
		if ( TFWP_API::FEED_CONTRACT !== $contract ) {
			return new WP_Error( 'tfwp_delta_contract', 'The delta response did not use contract threatfeed.feed.delta.v1.' );
		}
		$mode = isset( $payload['mode'] ) ? (string) $payload['mode'] : '';
		if ( ! in_array( $mode, array( 'unchanged', 'delta', 'full' ), true ) ) {
			return new WP_Error( 'tfwp_delta_mode', 'The delta response did not name a usable mode.' );
		}
		if ( isset( $payload['feed_type'] ) && 'bad_ip_list' !== (string) $payload['feed_type'] ) {
			return new WP_Error( 'tfwp_delta_feed', 'The delta response was for a different feed.' );
		}

		$body_cursor = isset( $payload['cursor'] ) ? trim( (string) $payload['cursor'] ) : '';
		$since       = isset( $payload['since'] ) ? trim( (string) $payload['since'] ) : '';
		$want_cursor = trim( (string) $want_cursor );

		if ( '' === $want_cursor ) {
			return new WP_Error( 'tfwp_delta_base', 'The delta did not name the cursor this site holds.' );
		}
		if ( 'full' !== $mode && ( '' === $since || $since !== $want_cursor ) ) {
			return new WP_Error( 'tfwp_delta_base', 'The delta did not name the cursor this site holds.' );
		}
		if ( 'full' !== $mode && '' === $body_cursor ) {
			return new WP_Error( 'tfwp_delta_base', 'The delta response had no cursor, so it was not used.' );
		}
		if ( isset( $payload['_headers']['cursor'] ) && '' !== trim( (string) $payload['_headers']['cursor'] ) && '' !== $body_cursor
			&& trim( (string) $payload['_headers']['cursor'] ) !== $body_cursor ) {
			return new WP_Error( 'tfwp_delta_base', 'The delta cursor in the body and the header do not match.' );
		}

		$etag = '';
		if ( isset( $payload['etag'] ) && '' !== trim( (string) $payload['etag'] ) ) {
			$etag = trim( (string) $payload['etag'] );
		}
		if ( 'full' !== $mode && '' === $etag ) {
			return new WP_Error( 'tfwp_delta_etag', 'The delta response had no ETag, so it was not used.' );
		}

		$generation = '';
		if ( isset( $payload['generation'] ) && '' !== trim( (string) $payload['generation'] ) ) {
			$generation = trim( (string) $payload['generation'] );
		}

		$membership = '';
		if ( isset( $payload['membership_hash'] ) ) {
			$membership = strtolower( trim( (string) $payload['membership_hash'] ) );
		}
		$entry_count = null;
		if ( array_key_exists( 'entry_count', $payload ) && null !== $payload['entry_count'] && '' !== $payload['entry_count'] ) {
			if ( ! is_numeric( $payload['entry_count'] ) ) {
				return new WP_Error( 'tfwp_delta_format', 'The delta response entry count is not a number.' );
			}
			$entry_count = (int) $payload['entry_count'];
		}

		$out = array(
			'mode'            => $mode,
			'etag'            => $etag,
			'generation'      => $generation,
			'cursor'          => $body_cursor,
			'since'           => $since,
			'membership_hash' => $membership,
			'added'           => array(),
			'removed'         => array(),
			'entry_count'     => $entry_count,
		);

		if ( 'full' === $mode ) {
			return $out;
		}
		if ( '' === $membership || ! preg_match( '/^[0-9a-f]{64}$/', $membership ) ) {
			return new WP_Error( 'tfwp_delta_hash', 'The delta response had no membership hash, so it was not used.' );
		}
		if ( 'unchanged' === $mode ) {
			return $out;
		}

		if ( ! isset( $payload['added'], $payload['removed'] ) || ! is_array( $payload['added'] ) || ! is_array( $payload['removed'] ) ) {
			return new WP_Error( 'tfwp_delta_format', 'The delta response did not list added and removed entries.' );
		}
		if ( isset( $payload['added_count'] ) && count( $payload['added'] ) !== (int) $payload['added_count'] ) {
			return new WP_Error( 'tfwp_delta_format', 'The delta added_count does not match the added list.' );
		}
		if ( isset( $payload['removed_count'] ) && count( $payload['removed'] ) !== (int) $payload['removed_count'] ) {
			return new WP_Error( 'tfwp_delta_format', 'The delta removed_count does not match the removed list.' );
		}

		$max = 50000;
		if ( count( $payload['added'] ) + count( $payload['removed'] ) > $max ) {
			return new WP_Error( 'tfwp_delta_too_large', 'The delta listed more entries than the plugin will apply.' );
		}

		foreach ( $payload['removed'] as $value ) {
			$value = self::parse_line( (string) $value );
			if ( '' === $value ) {
				return new WP_Error( 'tfwp_delta_format', 'A removed delta entry was not an address or range.' );
			}
			$out['removed'][ $value ] = true;
		}
		foreach ( $payload['added'] as $value ) {
			$value = self::parse_line( (string) $value );
			if ( '' === $value ) {
				return new WP_Error( 'tfwp_delta_format', 'An added delta entry was not an address or range.' );
			}
			$out['added'][ $value ] = true;
		}
		return $out;
	}

	/**
	 * Apply removed then added to a verified cache and write the patched feed.
	 *
	 * @param string $cache  Verified cache path.
	 * @param array  $parsed parse_delta_payload() result in delta mode.
	 * @param string $dest   Where to write the patched feed.
	 * @return true|WP_Error
	 */
	public static function apply_delta_payload( $cache, array $parsed, $dest ) {
		if ( '' === $cache || ! is_readable( $cache ) ) {
			return new WP_Error( 'tfwp_delta_missing', 'The cached feed could not be read.' );
		}
		if ( empty( $parsed['etag'] ) ) {
			return new WP_Error( 'tfwp_delta_etag', 'The delta response had no ETag, so it was not used.' );
		}

		$remove = $parsed['removed'];
		$add    = $parsed['added'];
		$seen   = array();
		$kept   = 0;
		$in     = fopen( $cache, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$out    = fopen( $dest, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $in || false === $out ) {
			if ( is_resource( $in ) ) {
				fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
			if ( is_resource( $out ) ) {
				fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
			return new WP_Error( 'tfwp_delta_open', 'The cached feed or the patched feed could not be opened.' );
		}

		$first = true;
		while ( false !== ( $line = fgets( $in ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			if ( $first ) {
				$line  = preg_replace( '/^\xEF\xBB\xBF/', '', $line );
				$first = false;
			}
			$value = self::parse_line( $line );
			if ( '' === $value ) {
				continue;
			}
			if ( isset( $remove[ $value ] ) ) {
				if ( isset( $seen[ $value ] ) ) {
					fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions
					fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
					return new WP_Error( 'tfwp_delta_remove', 'The delta removed an entry that appears more than once, so it was not used.' );
				}
				$seen[ $value ] = true;
				continue;
			}
			if ( isset( $add[ $value ] ) ) {
				fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				return new WP_Error( 'tfwp_delta_add', 'The delta added an entry this site already holds, so it was not used.' );
			}
			fwrite( $out, $value . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			++$kept;
		}
		$read_error = ! feof( $in );
		fclose( $in ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( $read_error ) {
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			return new WP_Error( 'tfwp_delta_read', 'The cached feed could not be read to the end.' );
		}

		if ( count( $seen ) !== count( $remove ) ) {
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			return new WP_Error( 'tfwp_delta_remove', 'The delta removed an entry this site does not hold, so it was not used.' );
		}

		foreach ( $add as $value => $unused ) {
			unset( $unused );
			fwrite( $out, $value . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			++$kept;
		}

		if ( null !== $parsed['entry_count'] && $kept !== (int) $parsed['entry_count'] ) {
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			return new WP_Error(
				'tfwp_delta_count',
				sprintf( 'The delta says the feed has %d entries but %d were written, so it was not used.', (int) $parsed['entry_count'], $kept )
			);
		}

		fwrite( $out, '# end count=' . (int) $kept . "\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions

		return true;
	}

	/**
	 * Pull one address or CIDR out of a feed line.
	 *
	 * The feed is one value per line, but comment headers, quoting and a trailing
	 * field are all possible, so the first usable token is taken and quotes are
	 * stripped rather than treated as separators.
	 *
	 * @param string $line
	 * @return string Empty when the line carries no value.
	 */
	public static function parse_line( $line ) {
		$line = trim( $line );
		if ( '' === $line || '#' === $line[0] ) {
			return '';
		}

		$parts = preg_split( '/[\s,;]+/', $line );
		if ( ! is_array( $parts ) ) {
			return '';
		}

		foreach ( $parts as $part ) {
			$part = trim( $part, "\"'" );
			if ( '' !== $part ) {
				return $part;
			}
		}

		return '';
	}

	/* ------------------------------------------------------------------ state */

	/**
	 * Sync state for the admin screen and WP-CLI.
	 *
	 * @return array
	 */
	public static function state() {
		$defaults = array(
			'etag'            => '',
			'rows'            => 0,
			'last_run'        => 0,
			'last_checked'    => 0,
			'last_status'     => '',
			'last_error'      => '',
			'last_skipped'    => 0,
			'duration'        => 0,
			// When the API last answered properly, whether or not the list changed.
			// last_run only moves on a rebuild, so on its own it cannot tell "the
			// feed has been quiet" from "we have not reached the server in a week".
			'last_success'    => 0,
			// Consecutive failed syncs.
			'failures'        => 0,
			// The min_confidence the stored list was built with.
			'floor'           => 0,
			// 1 when the last import was checked against the server's own count.
			'verified'        => 0,
			// Usable feed entries in that import, before overlaps were merged.
			'entries'         => 0,
			// ETag of the feed copy kept so a later delta can be applied.
			'cache_etag'      => '',
			'cache_floor'     => 0,
			'cache_hash'      => '',
			'generation'      => '',
			'cursor'          => '',
			'membership_hash' => '',
		);

		$state = get_option( self::STATE_OPTION, array() );
		if ( ! is_array( $state ) ) {
			$state = array();
		}

		return array_merge( $defaults, $state );
	}

	/**
	 * Merge into the stored state.
	 *
	 * Always a merge, never a replace: an error path must not drop the ETag, or
	 * the next sync downloads the whole feed again for nothing.
	 *
	 * @param array $patch
	 */
	public static function update_state( array $patch ) {
		$state = self::state();
		if ( isset( $patch['last_status'] ) ) {
			$history   = isset( $state['sync_history'] ) && is_array( $state['sync_history'] ) ? $state['sync_history'] : array();
			$history[] = array(
				'utc'           => gmdate( 'Y-m-d H:i:s' ),
				'outcome'       => $patch['last_status'],
				'failure'       => $patch['failure_stage'] ?? '-',
				'active_rows'   => (int) ( $patch['rows'] ?? $state['rows'] ),
				'skipped_lines' => $patch['last_skipped'] ?? '-',
				'seconds'       => $patch['duration'] ?? '-',
			);
			unset( $patch['failure_stage'] );
			$patch['sync_history'] = array_slice( $history, -32 );
		}
		update_option( self::STATE_OPTION, array_merge( $state, $patch ), false );
	}

	/**
	 * Record the outcome and hand it back to the caller.
	 *
	 * @param string $status
	 * @param string $message
	 * @param int    $rows
	 * @param float  $started
	 * @param bool   $persist Whether to write the outcome to the state option.
	 * @param string $stage Failure stage for local diagnostics.
	 * @param WP_Error|null $error Optional cause. Only known codes enter history.
	 * @return array
	 */
	private static function result( $status, $message, $rows, $started, $persist = true, $stage = '', $error = null ) {
		$duration = round( microtime( true ) - $started, 2 );

		if ( $persist ) {
			$patch = array(
				'last_checked'    => time(),
				'last_status'     => $status,
				'last_error'      => ( 'error' === $status ) ? $message : '',
				'duration'        => $duration,
				// For the heartbeat, which sends a code and not the sentence.
				'last_error_code' => ( 'error' !== $status ) ? '' : ( $error ? (string) $error->get_error_code() : $stage ),
			);
			if ( 'error' === $status ) {
				$current                = self::state();
				$patch['failures']      = (int) $current['failures'] + 1;
				$patch['failure_stage'] = $stage;
				if ( $error && preg_match( '/^tfwp_feed_http_([45][0-9]{2})$/D', $error->get_error_code(), $matches ) ) {
					$patch['failure_stage'] = 'HTTP ' . $matches[1];
				} elseif ( $error && in_array( $error->get_error_code(), array( 'tfwp_feed_truncated', 'tfwp_feed_corrupt', 'tfwp_import_empty', 'tfwp_import_shrunk', 'tfwp_breaker_open', 'tfwp_lock_lost' ), true ) ) {
					$patch['failure_stage'] = substr( $error->get_error_code(), 5 );
				}
			}
			self::update_state( $patch );
		}

		TFWP_WP_Day::sync( $status );

		return array(
			'status'   => $status,
			'message'  => $message,
			'rows'     => (int) $rows,
			'duration' => $duration,
		);
	}

	/**
	 * Seconds since the API last answered a sync, or null if it never has.
	 *
	 * @return int|null
	 */
	public static function feed_age() {
		$state = self::state();
		$last  = max( (int) $state['last_success'], (int) $state['last_run'] );

		return $last > 0 ? max( 0, time() - $last ) : null;
	}

	/**
	 * Has the blocklist gone too long without a successful sync?
	 *
	 * A stale list keeps blocking what it knew about and misses everything
	 * since, and nothing on the front of the site shows it. Three missed
	 * intervals, and never less than a day, before it is called stale: one
	 * failed hourly run is not news.
	 *
	 * @return bool
	 */
	public static function is_stale() {
		if ( ! TFWP_Settings::configured() || TFWP_Failsafe::is_disabled() ) {
			return false;
		}

		$age = self::feed_age();
		if ( null === $age ) {
			return false;
		}

		$limit = (int) apply_filters( 'tfwp_stale_after', DAY_IN_SECONDS );

		return $age > max( HOUR_IN_SECONDS, $limit );
	}

	/* --------------------------------------------------------------- filesystem */

	/**
	 * Directory the feed is downloaded into, created and guarded on first use.
	 *
	 * @return string|WP_Error Trailing-slashed path.
	 */
	public static function working_dir() {
		$private = self::private_dir();
		if ( '' !== $private ) {
			return $private;
		}

		// Fallback: the plugin's folder under uploads, with the guards below. It
		// is web-served, so it is only used when nothing private is writable.
		$uploads = wp_upload_dir();
		if ( ! empty( $uploads['error'] ) ) {
			return new WP_Error( 'tfwp_uploads', (string) $uploads['error'] );
		}

		$dir = trailingslashit( $uploads['basedir'] ) . 'threatfeed-wp/';

		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new WP_Error( 'tfwp_mkdir', sprintf( 'Could not create %s.', $dir ) );
		}

		// The uploads directory is web-served. These make the download unreadable
		// on Apache and unlistable everywhere; the filename itself carries a
		// per-site suffix for the servers that ignore .htaccess.
		if ( ! file_exists( $dir . 'index.php' ) ) {
			file_put_contents( $dir . 'index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		if ( ! file_exists( $dir . '.htaccess' ) ) {
			$rules = "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n"
				. "<IfModule !mod_authz_core.c>\n\tOrder allow,deny\n\tDeny from all\n</IfModule>\n";
			file_put_contents( $dir . '.htaccess', $rules ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}

		return $dir;
	}

	/**
	 * Is this path inside the WordPress uploads directory?
	 *
	 * @param string $path
	 * @return bool
	 */
	private static function is_inside_uploads( $path ) {
		if ( ! function_exists( 'wp_upload_dir' ) ) {
			return false;
		}
		$uploads = wp_upload_dir();
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return false;
		}
		$real = realpath( $path );
		$path = trailingslashit( wp_normalize_path( false !== $real ? $real : $path ) );
		$root = realpath( $uploads['basedir'] );
		$root = trailingslashit( wp_normalize_path( false !== $root ? $root : $uploads['basedir'] ) );
		return 0 === strpos( $path, $root );
	}

	/**
	 * A directory for the feed download that no web server will serve.
	 *
	 * The download is the whole blocklist in plain text. Under uploads it was
	 * one guessed filename away from anyone, protected by an .htaccess that
	 * nginx ignores. TFWP_DATA_DIR names a directory outright; otherwise the
	 * system temp directory is used, in a per-site subfolder, as long as it is
	 * really outside the site.
	 *
	 * @return string Trailing-slashed path, or '' when none is usable.
	 */
	private static function private_dir() {
		$candidates = array();
		if ( defined( 'TFWP_DATA_DIR' ) && TFWP_DATA_DIR ) {
			$candidates[] = rtrim( (string) TFWP_DATA_DIR, '/\\' ) . '/';
		} else {
			$temp = function_exists( 'sys_get_temp_dir' ) ? (string) sys_get_temp_dir() : '';
			if ( '' !== $temp && ! self::is_inside_site( $temp ) ) {
				$candidates[] = rtrim( $temp, '/\\' ) . '/tfwp-' . substr( md5( wp_salt( 'nonce' ) . ABSPATH ), 0, 16 ) . '/';
			}
		}

		foreach ( $candidates as $dir ) {
			if ( ! is_dir( $dir ) && ! @mkdir( $dir, 0700, true ) && ! is_dir( $dir ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
				continue;
			}
			if ( is_writable( $dir ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
				return $dir;
			}
		}

		return '';
	}

	/**
	 * Is this path inside the WordPress install or its content directory?
	 */
	private static function is_inside_site( $path ) {
		$real = realpath( $path );
		$path = wp_normalize_path( false !== $real ? $real : $path );

		$roots = array( ABSPATH );
		if ( defined( 'WP_CONTENT_DIR' ) ) {
			$roots[] = WP_CONTENT_DIR;
		}
		foreach ( $roots as $root ) {
			$real_root = realpath( $root );
			$root      = trailingslashit( wp_normalize_path( false !== $real_root ? $real_root : $root ) );
			if ( 0 === strpos( trailingslashit( $path ), $root ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Download filename: unguessable from outside the site, and unique per run.
	 *
	 * The per-run part matters as much as the unguessable part. With a fixed name
	 * two overlapping runs stream into the same file, and one of them imports
	 * whatever the other has written so far.
	 */
	private static function temp_filename() {
		$suffix = substr( md5( wp_salt( 'nonce' ) . 'tfwp-feed' ), 0, 12 );

		return 'feed-' . self::FEED . '-' . $suffix . '-' . uniqid() . '.txt';
	}

	private static function delete_file( $file ) {
		if ( $file && file_exists( $file ) ) {
			@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
		}
	}

	/**
	 * Remove downloads left behind by a run that was killed mid-import.
	 *
	 * @param int $max_age Only delete files at least this many seconds old. The
	 *                     default is generous because the daily cleanup runs
	 *                     without the lock and must not unlink a download that is
	 *                     still streaming. A caller holding the lock knows nothing
	 *                     else can be downloading and passes 0.
	 */
	public static function clean_temp_files( $max_age = DAY_IN_SECONDS ) {
		$dir = self::working_dir();
		if ( is_wp_error( $dir ) ) {
			return;
		}

		$files = glob( $dir . 'feed-*' );
		if ( ! is_array( $files ) ) {
			$files = array();
		}

		$cutoff = time() - max( 0, (int) $max_age );
		foreach ( $files as $file ) {
			if ( is_file( $file ) && filemtime( $file ) <= $cutoff ) {
				@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			}
		}

		$cache_dir = self::cache_dir();
		if ( '' !== $cache_dir ) {
			$partial = glob( $cache_dir . 'blocklist-feed-*.cache.part-*' );
			if ( is_array( $partial ) ) {
				foreach ( $partial as $file ) {
					if ( is_file( $file ) && filemtime( $file ) <= $cutoff ) {
						@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
					}
				}
			}
		}
	}
}
