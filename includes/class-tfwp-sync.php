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
		add_action( 'tfwp_sync_now', array( __CLASS__, 'run_manual' ) );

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
	 * @param bool $force Ignore the stored ETag.
	 * @return array
	 */
	public static function run_manual( $force = true ) {
		return self::run( (bool) $force );
	}

	/**
	 * Fetch and import the feed.
	 *
	 * @param bool $force Ignore the stored ETag, so an unchanged feed is still
	 *                    downloaded and reimported. Used to rebuild a table that
	 *                    was truncated or dropped underneath us. Does not ignore
	 *                    the lock: see below.
	 * @return array {status:string, message:string, rows:int, duration:float}
	 */
	public static function run( $force = false ) {
		$started = microtime( true );

		// The kill switch means "do nothing", not "do nothing on the request path":
		// a site with the disable file present should not be pulling 6MB an hour.
		if ( TFWP_Failsafe::is_disabled() ) {
			return self::result( 'skipped', 'Plugin is disabled by kill switch.', 0, $started, false );
		}

		if ( ! TFWP_Settings::configured() ) {
			return self::result( 'error', 'TFWP_API_URL and TFWP_API_KEY are not set in wp-config.php.', 0, $started );
		}

		// Do not block the sync: a self-hosted instance on a private network may
		// speak plain HTTP on purpose. Record it so the operator can see the
		// feed is being fetched in the clear.
		if ( 0 !== strpos( TFWP_Settings::api_url(), 'https://' ) ) {
			TFWP_Failsafe::log(
				'sync_insecure_url',
				array( 'note' => 'TFWP_API_URL does not start with https://; the feed will be fetched in the clear.' )
			);
		}

		// The lock applies to a forced run too. Two runs share one staging table
		// and, before this was fixed, one download path: the one that imported
		// first read whatever the other had streamed so far and swapped a partial
		// feed into the live table, which the 50% shrink guard is not tight enough
		// to catch. "Sync now" while the hourly cron sync is mid-download is all
		// it takes. A lock left behind by a killed run expires after LOCK_TTL.
		if ( get_transient( self::LOCK ) ) {
			return self::result( 'busy', 'A sync is already running.', 0, $started, false );
		}
		set_transient( self::LOCK, time(), self::LOCK_TTL );

		// A full import is minutes of work on a slow host, and the default 30s
		// limit would kill it partway through leaving the staging table behind.
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		ignore_user_abort( true );

		$dir = self::working_dir();
		if ( is_wp_error( $dir ) ) {
			delete_transient( self::LOCK );
			return self::result( 'error', $dir->get_error_message(), 0, $started );
		}

		// The lock is held, so nothing else can be downloading and every file
		// already in here belongs to a run that was killed.
		self::clean_temp_files( 0 );

		$file  = $dir . self::temp_filename();
		$state = self::state();
		$etag  = $force ? '' : (string) $state['etag'];

		$response = TFWP_API::fetch_feed( self::FEED, $file, $etag, TFWP_Settings::min_confidence() );

		if ( is_wp_error( $response ) ) {
			self::delete_file( $file );
			delete_transient( self::LOCK );
			return self::result( 'error', $response->get_error_message(), 0, $started );
		}

		if ( 304 === (int) $response['status'] ) {
			self::delete_file( $file );
			delete_transient( self::LOCK );

			// Nothing changed upstream, so only the "we checked" timestamp moves.
			// Deliberately not touching row count or last_run: the admin screen
			// should keep showing when the blocklist itself was last rebuilt.
			self::update_state(
				array(
					'last_checked' => time(),
					'last_status'  => 'unchanged',
					'last_error'   => '',
				)
			);

			return self::result( 'unchanged', 'Feed unchanged since the last sync.', (int) $state['rows'], $started, false );
		}

		$imported = self::import_file( $file );
		self::delete_file( $file );
		delete_transient( self::LOCK );

		if ( is_wp_error( $imported ) ) {
			TFWP_Store::discard_import();
			return self::result( 'error', $imported->get_error_message(), 0, $started );
		}

		self::update_state(
			array(
				'etag'         => (string) $response['etag'],
				'rows'         => $imported,
				'last_run'     => time(),
				'last_checked' => time(),
				'last_status'  => 'ok',
				'last_error'   => '',
				'duration'     => round( microtime( true ) - $started, 2 ),
			)
		);

		TFWP_Store::flush_count();

		return self::result( 'ok', sprintf( 'Imported %d ranges.', $imported ), $imported, $started, false );
	}

	/* ----------------------------------------------------------------- import */

	/**
	 * Stream a downloaded feed into the staging table and swap it in.
	 *
	 * @param string $file
	 * @return int|WP_Error Rows imported.
	 */
	private static function import_file( $file ) {
		if ( ! is_readable( $file ) ) {
			return new WP_Error( 'tfwp_feed_missing', 'The downloaded feed could not be read.' );
		}

		if ( ! TFWP_Store::prepare_import() ) {
			return new WP_Error( 'tfwp_import_table', 'The staging table could not be created.' );
		}

		$handle = fopen( $file, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $handle ) {
			return new WP_Error( 'tfwp_feed_open', 'The downloaded feed could not be opened.' );
		}

		$existing = TFWP_Store::table_count( 'blocklist' );
		$batch    = array();
		$rows     = 0;
		$skipped  = 0;
		$first    = true;

		// Same idea as TFWP_Export::DEFAULT_MIN_PREFIX_*: a single poisoned or
		// corrupted feed row describing 0.0.0.0/0 becomes a range query that
		// matches every visitor. Refusing loses coverage, which is recoverable;
		// importing takes the site offline, which is not.
		$min_v4 = (int) apply_filters( 'tfwp_import_min_prefix_v4', 8 );
		$min_v6 = (int) apply_filters( 'tfwp_import_min_prefix_v6', 20 );

		while ( false !== ( $line = fgets( $handle ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( $first ) {
				$line  = preg_replace( '/^\xEF\xBB\xBF/', '', $line );
				$first = false;
			}

			$value = self::parse_line( $line );
			if ( '' === $value ) {
				continue;
			}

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

			$batch[] = $bounds;

			if ( count( $batch ) >= self::BATCH ) {
				$rows += TFWP_Store::insert_import_batch( $batch );
				$batch = array();
			}
		}

		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions

		if ( ! empty( $batch ) ) {
			$rows += TFWP_Store::insert_import_batch( $batch );
		}

		if ( 0 === $rows ) {
			return new WP_Error( 'tfwp_import_empty', 'The feed contained no usable addresses.' );
		}

		// The guard that matters. A download truncated by a timeout or a proxy
		// looks exactly like a successful import of a much shorter feed, and
		// swapping it in would quietly unblock most of the blocklist. Refusing
		// leaves yesterday's list in place, which is the safe direction.
		if ( $existing > 0 && $rows < (int) floor( $existing / 2 ) ) {
			TFWP_Store::discard_import();

			return new WP_Error(
				'tfwp_import_shrunk',
				sprintf(
					'Refused to swap in %d ranges, less than half the %d already stored. The download was probably truncated.',
					$rows,
					$existing
				)
			);
		}

		if ( ! TFWP_Store::swap_import() ) {
			return new WP_Error( 'tfwp_import_swap', 'The staged blocklist could not be swapped in.' );
		}

		if ( $skipped > 0 ) {
			self::update_state( array( 'last_skipped' => $skipped ) );
		}

		return $rows;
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
		update_option( self::STATE_OPTION, array_merge( self::state(), $patch ), false );
	}

	/**
	 * Record the outcome and hand it back to the caller.
	 *
	 * @param string $status
	 * @param string $message
	 * @param int    $rows
	 * @param float  $started
	 * @param bool   $persist Whether to write the outcome to the state option.
	 * @return array
	 */
	private static function result( $status, $message, $rows, $started, $persist = true ) {
		$duration = round( microtime( true ) - $started, 2 );

		if ( $persist ) {
			self::update_state(
				array(
					'last_checked' => time(),
					'last_status'  => $status,
					'last_error'   => ( 'error' === $status ) ? $message : '',
					'duration'     => $duration,
				)
			);
		}

		return array(
			'status'   => $status,
			'message'  => $message,
			'rows'     => (int) $rows,
			'duration' => $duration,
		);
	}

	/* --------------------------------------------------------------- filesystem */

	/**
	 * Directory the feed is downloaded into, created and guarded on first use.
	 *
	 * @return string|WP_Error Trailing-slashed path.
	 */
	public static function working_dir() {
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
