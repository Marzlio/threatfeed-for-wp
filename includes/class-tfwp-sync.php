<?php
/**
 * Scheduled blocklist sync.
 *
 * The feed is around 6MB and 400k lines at min_confidence 90, so it is streamed
 * from disk a line at a time and inserted in batches. Reading it into a string
 * would cost more memory than most shared hosts give a whole request.
 *
 * The import writes to a staging table and swaps it in with one rename, so a
 * download that dies halfway through leaves the previous blocklist intact and
 * enforcement never sees a half-empty table.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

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

		$delay = 5 * MINUTE_IN_SECONDS * ( 1 << ( $failures - 1 ) );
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
			return self::run_locked( $force, $manual, $accept_smaller, $started, $lock );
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
		$response       = TFWP_API::fetch_feed( self::FEED, $file, $etag, $floor, $manual );
		$download_time  = microtime( true ) - $download_start;

		if ( is_wp_error( $response ) ) {
			self::delete_file( $file );
			$result = self::result( 'error', $response->get_error_message(), 0, $started, true, 'download', $response );
			self::schedule_retry( $response );
			return $result;
		}

		if ( 304 === (int) $response['status'] ) {
			self::delete_file( $file );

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

		// Changing the confidence floor changes how long the list is on purpose,
		// so the shrink guard would refuse the very thing that was asked for.
		$floor_changed = ( (int) $state['floor'] !== $floor ) && (int) $state['last_run'] > 0;

		$import_start = microtime( true );
		$imported     = self::import_file(
			$file,
			! empty( $response['trailer'] ),
			$accept_smaller || $floor_changed,
			$lock
		);
		self::delete_file( $file );

		if ( is_wp_error( $imported ) ) {
			TFWP_Store::discard_import();
			return self::result( 'error', $imported->get_error_message(), 0, $started, true, 'import', $imported );
		}

		self::update_state(
			array(
				'etag'           => (string) $response['etag'],
				'import_metrics' => array(
					'ipv4'               => $imported['ipv4'],
					'ipv6'               => $imported['entries'] - $imported['ipv4'],
					'download_s'         => round( $download_time, 3 ),
					'db_s'               => round( $imported['db_time'], 3 ),
					'processing_s'       => round( max( 0, microtime( true ) - $import_start - $imported['db_time'] ), 3 ),
					'request_peak_bytes' => memory_get_peak_usage( true ),
				),
				'rows'           => $imported['rows'],
				'entries'        => $imported['entries'],
				'floor'          => $floor,
				'verified'       => $imported['verified'] ? 1 : 0,
				'last_skipped'   => $imported['skipped'],
				'last_run'       => time(),
				'last_checked'   => time(),
				'last_success'   => time(),
				'failures'       => 0,
				'last_status'    => 'ok',
				'last_error'     => '',
				'duration'       => round( microtime( true ) - $started, 2 ),
			)
		);

		TFWP_Store::flush_count();

		return self::result( 'ok', sprintf( 'Imported %d ranges.', $imported['rows'] ), $imported['rows'], $started, false );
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
	 * @return array|WP_Error {rows:int, skipped:int, verified:bool}
	 */
	private static function import_file( $file, $expect_trailer = false, $accept_smaller = false, $lock = '' ) {
		if ( ! is_readable( $file ) ) {
			return new WP_Error( 'tfwp_feed_missing', 'The downloaded feed could not be read.' );
		}

		$ipv4     = 0;
		$db_start = microtime( true );
		if ( ! TFWP_Store::prepare_import() ) {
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
				$inserted = TFWP_Store::insert_import_batch( $batch );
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
			$inserted = TFWP_Store::insert_import_batch( $batch );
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

		$db_start = microtime( true );
		$removed  = TFWP_Store::merge_import(
			static function () use ( $lock ) {
				return '' === $lock || TFWP_Lock::extend( 'sync', $lock, self::LOCK_TTL );
			}
		);
		if ( false === $removed ) {
			return new WP_Error( 'tfwp_import_merge', 'Overlapping ranges in the new blocklist could not be merged, so the previous list was kept.' );
		}
		if ( ! TFWP_Store::swap_import() ) {
			return new WP_Error( 'tfwp_import_swap', 'The staged blocklist could not be swapped in.' );
		}
		update_option( TFWP_Store::MERGED_OPTION, 1, true );

		return array(
			'rows'     => $rows - $removed,
			'entries'  => $rows,
			'ipv4'     => $ipv4,
			'db_time'  => $db_time + ( microtime( true ) - $db_start ),
			'skipped'  => $skipped,
			'verified' => null !== $declared,
		);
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
	 * Pull one address or CIDR out of a feed line.
	 *
	 * The feed is one value per line, but comment headers, quoting and a trailing
	 * field are all possible, so the first usable token is taken and quotes are
	 * stripped rather than treated as separators.
	 *
	 * @param string $line
	 * @return string Empty when the line carries no value.
	 */
	private static function parse_line( $line ) {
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
			'etag'         => '',
			'rows'         => 0,
			'last_run'     => 0,
			'last_checked' => 0,
			'last_status'  => '',
			'last_error'   => '',
			'last_skipped' => 0,
			'duration'     => 0,
			// When the API last answered properly, whether or not the list changed.
			// last_run only moves on a rebuild, so on its own it cannot tell "the
			// feed has been quiet" from "we have not reached the server in a week".
			'last_success' => 0,
			// Consecutive failed syncs.
			'failures'     => 0,
			// The min_confidence the stored list was built with.
			'floor'        => 0,
			// 1 when the last import was checked against the server's own count.
			'verified'     => 0,
			// Usable feed entries in that import, before overlaps were merged.
			'entries'      => 0,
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
				'last_checked' => time(),
				'last_status'  => $status,
				'last_error'   => ( 'error' === $status ) ? $message : '',
				'duration'     => $duration,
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
			return;
		}

		$cutoff = time() - max( 0, (int) $max_age );
		foreach ( $files as $file ) {
			if ( is_file( $file ) && filemtime( $file ) <= $cutoff ) {
				@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			}
		}
	}
}
