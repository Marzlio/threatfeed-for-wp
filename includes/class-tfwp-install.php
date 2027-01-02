<?php
/**
 * Tables, cron events and activation.
 *
 * Every table this plugin owns is declared here, including the ones the jails
 * and the reporter write to, so there is exactly one place that knows the
 * schema and exactly one dbDelta call to keep consistent.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Install {

	/** Local support identity only. Never use this ID for authentication. */
	public static function observe_version() {
		$record = get_option( 'tfwp_local_installation', array() );
		if ( ! is_array( $record ) || empty( $record['id'] ) ) {
			$record = array( 'id' => wp_generate_uuid4() );
		}
		if ( ( $record['version'] ?? '' ) !== TFWP_VERSION ) {
			$record['version'] = TFWP_VERSION;
			$record['since']   = time();
			update_option( 'tfwp_local_installation', $record, false );
		}
	}

	const DB_VERSION_OPTION = 'tfwp_db_version';
	const DB_VERSION        = 7;

	/** Set when activation could not safely allowlist the administrator. */
	const UNSEEDED_OPTION = 'tfwp_allowlist_unseeded';

	/** Headers a proxy or CDN adds. Any of them means REMOTE_ADDR may be the proxy. */
	const FORWARDED_HEADERS = array( 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_FORWARDED', 'HTTP_X_REAL_IP', 'HTTP_CF_CONNECTING_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_FASTLY_CLIENT_IP', 'HTTP_X_SUCURI_CLIENTIP', 'HTTP_INCAP_CLIENT_IP', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_VIA' );

	/** How long an expired ban stays on the list. */
	const EXPIRED_BAN_DAYS = 7;

	/**
	 * Cron hooks, with the schedule each one runs on.
	 *
	 * Literal hook names rather than the constants the owning classes expose,
	 * because this class is loaded by the must-use path where the reporter and the
	 * exporter are not: referencing TFWP_Export::CRON_HOOK here would make a
	 * missing class fatal on a request that has no need of it.
	 */
	const EVENTS = array(
		'tfwp_sync'         => 'tfwp_hourly',
		'tfwp_report_flush' => 'tfwp_5min',
		'tfwp_heartbeat'    => 'tfwp_15min',
		'tfwp_blocks_flush' => 'tfwp_15min',
		'tfwp_cleanup'      => 'tfwp_daily',
		'tfwp_export_cron'  => 'tfwp_daily',
	);

	/** Short name => table suffix, so callers never hardcode a prefix. */
	const TABLES = array(
		'blocklist'        => 'tfwp_blocklist',
		'blocklist_import' => 'tfwp_blocklist_import',
		'events'           => 'tfwp_events',
		'bans'             => 'tfwp_bans',
		'report_queue'     => 'tfwp_report_queue',
		'log'              => 'tfwp_log',
		'block_days'       => 'tfwp_block_days',
		'block_ips'        => 'tfwp_block_ips',
		'rate'             => 'tfwp_rate',
		'watchlist'        => 'tfwp_watchlist',
		'watchlist_import' => 'tfwp_watchlist_import',
		'watch_ips'        => 'tfwp_watch_ips',
	);

	/**
	 * Fully prefixed name of one of our tables.
	 *
	 * @param string $short One of the TABLES keys.
	 * @return string Empty string for an unknown name, so a typo cannot produce
	 *                a query against an unrelated table.
	 */
	public static function table( $short ) {
		global $wpdb;

		if ( ! isset( self::TABLES[ $short ] ) ) {
			return '';
		}
		return $wpdb->prefix . self::TABLES[ $short ];
	}

	/**
	 * Custom intervals for the sync, report and cleanup events.
	 *
	 * Registered on every request rather than only at activation: WP-Cron
	 * resolves a schedule name to an interval each time it reschedules an event,
	 * and an unknown name silently stops the event from ever running again.
	 *
	 * @param array $schedules
	 * @return array
	 */
	public static function cron_schedules( $schedules ) {
		if ( ! is_array( $schedules ) ) {
			$schedules = array();
		}

		$schedules['tfwp_5min'] = array(
			'interval' => 300,
			'display'  => 'Every 5 minutes (Threatfeed)',
		);

		$schedules['tfwp_15min'] = array(
			'interval' => 900,
			'display'  => 'Every 15 minutes (Threatfeed)',
		);

		$schedules['tfwp_hourly'] = array(
			'interval' => HOUR_IN_SECONDS,
			'display'  => 'Hourly (Threatfeed)',
		);

		$schedules['tfwp_6hours'] = array(
			'interval' => 6 * HOUR_IN_SECONDS,
			'display'  => 'Every 6 hours (Threatfeed)',
		);

		$schedules['tfwp_daily'] = array(
			'interval' => DAY_IN_SECONDS,
			'display'  => 'Daily (Threatfeed)',
		);

		$schedules['tfwp_weekly'] = array(
			'interval' => WEEK_IN_SECONDS,
			'display'  => 'Weekly (Threatfeed)',
		);

		return $schedules;
	}

	/**
	 * Sync interval names offered to the admin screen.
	 *
	 * @return array<string,string>
	 */
	public static function sync_intervals() {
		return array(
			'tfwp_15min'  => 'Every 15 minutes',
			'tfwp_hourly' => 'Hourly',
			'tfwp_6hours' => 'Every 6 hours',
			'tfwp_daily'  => 'Daily',
		);
	}

	/** Sites set up inside one network activation; the rest set themselves up on first use. */
	const NETWORK_BATCH = 200;

	public static function activate( $network_wide = false ) {
		// Network activation runs this once, on the main site. Every site keeps
		// its own tables, bans, settings and schedule, so each one is set up in
		// turn here. A network larger than the batch is finished by
		// maybe_provision(), which each remaining site runs for itself.
		if ( $network_wide && function_exists( 'is_multisite' ) && is_multisite() ) {
			self::each_site( array( __CLASS__, 'provision' ) );
			return;
		}

		self::provision();
	}

	/**
	 * Tables, the installer's own address, the schedule: one site's setup.
	 */
	public static function provision() {
		$from = (int) get_option( self::DB_VERSION_OPTION, 0 );

		self::create_tables();
		self::seed_admin_allowlist();
		self::schedule_events();

		if ( self::schema_ready() ) {
			// Reactivating after replacing the files skips maybe_upgrade(), which
			// only looks at the version number this is about to write.
			self::upgrade_data( $from );
			update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
		}
	}

	/**
	 * One-off changes to stored rows when coming from an older version.
	 *
	 * @param int $from Schema version before this run; 0 for a new install.
	 */
	private static function upgrade_data( $from ) {
		global $wpdb;

		if ( $from < 1 || $from >= 6 ) {
			return;
		}

		// The stored list may hold overlapping ranges, so it is read the old way
		// until it has been imported again. Forgetting the ETag makes the next
		// sync do that even though the feed itself has not changed.
		delete_option( 'tfwp_blocklist_merged' );
		$sync = get_option( 'tfwp_sync_state', array() );
		if ( is_array( $sync ) && ! empty( $sync['etag'] ) ) {
			$sync['etag'] = '';
			update_option( 'tfwp_sync_state', $sync, false );
		}
		if ( ! wp_next_scheduled( 'tfwp_sync', array( 'upgrade' ) ) ) {
			wp_schedule_single_event( time() + wp_rand( 60, 600 ), 'tfwp_sync', array( 'upgrade' ) );
		}

		// Earlier versions stored the username that was tried, which is sometimes
		// a password typed into the wrong box.
		$events = self::table( 'events' );
		$wpdb->query( "UPDATE {$events} SET context = 'user=redacted' WHERE jail = 'login_fail' AND context LIKE 'user=%'" ); // phpcs:ignore WordPress.DB
		foreach ( array( self::table( 'bans' ), self::table( 'log' ) ) as $table ) {
			$wpdb->query( "UPDATE {$table} SET reason = CONCAT(SUBSTRING_INDEX(reason, '[user=', 1), '[user=redacted]') WHERE reason LIKE '%[user=%'" ); // phpcs:ignore WordPress.DB
		}
		$fallback = get_option( 'tfwp_decision_log', array() );
		if ( is_array( $fallback ) && $fallback ) {
			foreach ( $fallback as $index => $entry ) {
				if ( is_array( $entry ) && isset( $entry['reason'] ) ) {
					$fallback[ $index ]['reason'] = preg_replace( '/\[user=.*$/s', '[user=redacted]', (string) $entry['reason'] );
				}
			}
			update_option( 'tfwp_decision_log', $fallback, false );
		}
	}

	/**
	 * Is the plugin switched on for the whole network?
	 */
	public static function is_network_active() {
		if ( ! function_exists( 'is_multisite' ) || ! is_multisite() || ! defined( 'TFWP_FILE' ) ) {
			return false;
		}
		$active = (array) get_site_option( 'active_sitewide_plugins', array() );
		return isset( $active[ plugin_basename( TFWP_FILE ) ] );
	}

	/**
	 * Run something once inside each site of the network.
	 *
	 * @param callable $callback
	 * @param bool     $all      Every site, a page at a time, not only the first
	 *                           batch. For work a site cannot do for itself later.
	 */
	public static function each_site( $callback, $all = false ) {
		if ( ! function_exists( 'get_sites' ) ) {
			call_user_func( $callback );
			return;
		}

		$offset = 0;
		do {
			$ids = (array) get_sites(
				array(
					'fields'  => 'ids',
					'number'  => self::NETWORK_BATCH,
					'offset'  => $offset,
					'orderby' => 'id',
				)
			);

			foreach ( $ids as $id ) {
				switch_to_blog( (int) $id );
				// Settings are cached per request and belong to the site they were
				// read on.
				TFWP_Settings::flush();
				try {
					call_user_func( $callback );
				} finally {
					restore_current_blog();
					TFWP_Settings::flush();
				}
			}

			$offset += self::NETWORK_BATCH;
			$found   = count( $ids );
		} while ( $all && self::NETWORK_BATCH === $found );
	}

	/**
	 * Multisite wiring. Called on every request; does nothing on a single site.
	 */
	public static function boot_network() {
		if ( ! function_exists( 'is_multisite' ) || ! is_multisite() ) {
			return;
		}

		add_action( 'switch_blog', array( 'TFWP_Settings', 'flush' ) );
		add_filter( 'wpmu_drop_tables', array( __CLASS__, 'tables_of_deleted_site' ) );
		add_action( 'wp_initialize_site', array( __CLASS__, 'on_new_site' ), 200 );
		add_action( 'plugins_loaded', array( __CLASS__, 'maybe_provision' ), 2 );
	}

	/**
	 * A site added to a network that has the plugin switched on for everyone.
	 *
	 * @param WP_Site $site
	 */
	public static function on_new_site( $site ) {
		if ( ! self::is_network_active() || ! is_object( $site ) || empty( $site->blog_id ) ) {
			return;
		}

		switch_to_blog( (int) $site->blog_id );
		TFWP_Settings::flush();
		try {
			// Not provision(): whoever is creating the site is the network's
			// administrator, and their address is no business of the new site's
			// allowlist.
			self::create_tables();
			self::schedule_events();
			if ( self::schema_ready() ) {
				update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
			}
		} finally {
			restore_current_blog();
			TFWP_Settings::flush();
		}
	}

	/**
	 * A site of a network-active install that was never set up: one beyond the
	 * activation batch, or one whose setup failed. It sets itself up on its
	 * first request, and maybe_upgrade() keeps the retries ten minutes apart.
	 */
	public static function maybe_provision() {
		if ( (int) get_option( self::DB_VERSION_OPTION, 0 ) > 0 || ! self::is_network_active() ) {
			return;
		}
		self::maybe_upgrade();
	}

	/**
	 * WordPress drops a deleted site's own tables; ours go with them.
	 *
	 * @param string[] $tables
	 * @return string[]
	 */
	public static function tables_of_deleted_site( $tables ) {
		global $wpdb;

		$tables = (array) $tables;
		foreach ( array_merge( array_values( self::TABLES ), array( 'tfwp_blocklist_old', 'tfwp_watchlist_old', 'tfwp_wp_day' ) ) as $suffix ) {
			$tables[] = $wpdb->prefix . $suffix;
		}
		return $tables;
	}

	/**
	 * Did dbDelta actually leave every table in place?
	 *
	 * dbDelta reports nothing useful on failure. Recording the schema version
	 * anyway meant a site where table creation failed (no CREATE privilege, a
	 * full disk) was marked up to date and never tried again.
	 *
	 * @return bool
	 */
	public static function schema_ready() {
		foreach ( array( 'blocklist', 'events', 'bans', 'report_queue', 'log', 'block_days', 'block_ips', 'rate', 'watchlist', 'watch_ips' ) as $short ) {
			if ( ! self::table_exists( $short ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Stop the scheduled work but keep every row.
	 *
	 * Deactivation is routinely used to test whether this plugin is the cause of
	 * something, so the blocklist, bans and report queue all survive it. Only
	 * uninstall.php destroys data.
	 */
	public static function deactivate( $network_wide = false ) {
		if ( $network_wide && function_exists( 'is_multisite' ) && is_multisite() ) {
			self::each_site( array( __CLASS__, 'clear_events' ), true );
			return;
		}
		self::clear_events();
	}

	/**
	 * Re-run dbDelta after a plugin update that changed the schema.
	 *
	 * Called from an admin request rather than on every page view: dbDelta is
	 * expensive and needs upgrade.php loaded.
	 */
	public static function maybe_upgrade() {
		if ( (int) get_option( self::DB_VERSION_OPTION, 0 ) === self::DB_VERSION ) {
			return;
		}

		// dbDelta is expensive, and this runs on every admin page load until it
		// succeeds. If it keeps failing, try once every ten minutes, not once per
		// click.
		if ( get_transient( 'tfwp_schema_retry' ) ) {
			return;
		}

		$from = (int) get_option( self::DB_VERSION_OPTION, 0 );
		self::create_tables();
		self::schedule_events();

		if ( self::schema_ready() ) {
			self::upgrade_data( $from );
			update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
			delete_transient( 'tfwp_schema_retry' );
		} else {
			set_transient( 'tfwp_schema_retry', 1, 10 * MINUTE_IN_SECONDS );
		}
	}

	/* ----------------------------------------------------------------- schema */

	public static function create_tables() {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();

		foreach ( self::schema( $charset ) as $sql ) {
			dbDelta( $sql );
		}
	}

	/**
	 * The CREATE TABLE statements, in dbDelta's expected shape.
	 *
	 * Addresses are VARBINARY(16) throughout, always IPv4-mapped by TFWP_IP, so a
	 * v4 and a v6 value sort in the same space and one BETWEEN-style comparison
	 * answers both. Storing them as text would make the range query a scan.
	 *
	 * @param string $charset
	 * @return string[]
	 */
	private static function schema( $charset ) {
		$blocklist    = self::table( 'blocklist' );
		$import       = self::table( 'blocklist_import' );
		$events       = self::table( 'events' );
		$bans         = self::table( 'bans' );
		$report_queue = self::table( 'report_queue' );
		$log          = self::table( 'log' );
		$block_days   = self::table( 'block_days' );
		$block_ips    = self::table( 'block_ips' );
		$rate         = self::table( 'rate' );
		$watchlist    = self::table( 'watchlist' );
		$watch_import = self::table( 'watchlist_import' );
		$watch_ips    = self::table( 'watch_ips' );

		$statements = array();

		// The import table is created here as well as by the sync so its
		// definition can never drift from the live table it gets renamed into.
		foreach ( array( $blocklist, $import, $watchlist, $watch_import ) as $name ) {
			$statements[] = "CREATE TABLE {$name} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				ip_start varbinary(16) NOT NULL,
				ip_end varbinary(16) NOT NULL,
				PRIMARY KEY  (id),
				KEY ip_range (ip_start, ip_end)
			) {$charset};";
		}

		$statements[] = "CREATE TABLE {$events} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			ip varbinary(16) NOT NULL,
			ip_text varchar(45) NOT NULL,
			jail varchar(32) NOT NULL,
			weight smallint(5) unsigned NOT NULL DEFAULT 1,
			context varchar(255) NULL,
			created_at int(10) unsigned NOT NULL,
			PRIMARY KEY  (id),
			KEY jail_ip_time (jail, ip, created_at),
			KEY created (created_at)
		) {$charset};";

		// One ban per address regardless of which jail tripped: the unique key lets
		// an escalating jail bump strikes and expiry with a single upsert.
		$statements[] = "CREATE TABLE {$bans} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			ip varbinary(16) NOT NULL,
			ip_text varchar(45) NOT NULL,
			jail varchar(32) NOT NULL,
			reason varchar(255) NULL,
			strikes smallint(5) unsigned NOT NULL DEFAULT 1,
			created_at int(10) unsigned NOT NULL,
			expires_at int(10) unsigned NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY ip (ip),
			KEY expires (expires_at)
		) {$charset};";

		// Deduplicated per address and category so a burst of hits costs one row
		// and one upstream report rather than hundreds.
		$statements[] = "CREATE TABLE {$report_queue} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			ip_text varchar(45) NOT NULL,
			category varchar(32) NOT NULL,
			reason varchar(255) NULL,
			evidence text NULL,
			created_at int(10) unsigned NOT NULL,
			attempts smallint(5) unsigned NOT NULL DEFAULT 0,
			sent_at int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY ip_cat (ip_text, category),
			KEY created (created_at)
		) {$charset};";

		// The decision log. Append-only, pruned to a fixed number of rows by the
		// daily cleanup. The second key is what makes "have we just logged this
		// same decision for this address" a single index probe.
		$statements[] = "CREATE TABLE {$log} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			created_at int(10) unsigned NOT NULL,
			action varchar(40) NOT NULL,
			mode varchar(10) NOT NULL DEFAULT '',
			ip_text varchar(45) NOT NULL DEFAULT '',
			reason varchar(255) NULL,
			uri varchar(255) NULL,
			extra text NULL,
			PRIMARY KEY  (id),
			KEY ip_action_time (ip_text, action, created_at)
		) {$charset};";

		// What the firewall turned away, per day. A handful of rows a day, kept for
		// over a year, so the dashboard has history the decision log cannot hold.
		$statements[] = "CREATE TABLE {$block_days} (
			day int(10) unsigned NOT NULL,
			source varchar(20) NOT NULL,
			action varchar(12) NOT NULL,
			hits int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (day, source, action)
		) {$charset};";

		// One row per address turned away. pending_hits is the part of the total
		// the server has not been told about; sending_hits is the part in a batch
		// that has been sent and not yet acknowledged.
		$statements[] = "CREATE TABLE {$block_ips} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			ip_text varchar(45) NOT NULL,
			source varchar(20) NOT NULL DEFAULT '',
			hits int(10) unsigned NOT NULL DEFAULT 0,
			pending_hits int(10) unsigned NOT NULL DEFAULT 0,
			sending_hits int(10) unsigned NOT NULL DEFAULT 0,
			first_seen int(10) unsigned NOT NULL,
			last_seen int(10) unsigned NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY ip (ip_text),
			KEY last_seen (last_seen),
			KEY pending (pending_hits)
		) {$charset};";

		// Requests per address in ten-second buckets, for the rate-limit jail.
		// Holds a few minutes at most.
		$statements[] = "CREATE TABLE {$rate} (
			ip_text varchar(45) NOT NULL,
			bucket int(10) unsigned NOT NULL,
			hits int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (ip_text, bucket),
			KEY bucket (bucket)
		) {$charset};";

		// Requests from watched addresses, one row per address and day. Kept apart
		// from block_ips so they can never be counted as blocked.
		$statements[] = "CREATE TABLE {$watch_ips} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			ip_text varchar(45) NOT NULL,
			day int(10) unsigned NOT NULL,
			hits int(10) unsigned NOT NULL DEFAULT 0,
			pending_hits int(10) unsigned NOT NULL DEFAULT 0,
			sending_hits int(10) unsigned NOT NULL DEFAULT 0,
			first_seen int(10) unsigned NOT NULL,
			last_seen int(10) unsigned NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY ip_day (ip_text, day),
			KEY day (day),
			KEY last_seen (last_seen),
			KEY pending (pending_hits)
		) {$charset};";

		return $statements;
	}

	/**
	 * Does a table we own actually exist?
	 *
	 * Callers need this because activation can be skipped entirely: dropping the
	 * plugin into mu-plugins, or a failed dbDelta, both leave code running
	 * against tables that were never created.
	 *
	 * @param string $short
	 * @return bool
	 */
	public static function table_exists( $short ) {
		global $wpdb;

		$table = self::table( $short );
		if ( '' === $table ) {
			return false;
		}

		$suppress = $wpdb->suppress_errors( true );
		try {
			$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		} finally {
			$wpdb->suppress_errors( $suppress );
		}

		return $table === $found;
	}

	/* -------------------------------------------------------------- allowlist */

	/**
	 * Put the activating administrator's own address on the allowlist.
	 *
	 * The realistic failure of a plugin like this is locking out the person who
	 * installed it, usually because a proxy header was misread and their address
	 * resolved to something already on the feed. Seeding at activation means the
	 * one address we know belongs to an administrator is safe before enforcement
	 * is ever switched on.
	 *
	 * Only an address that is certainly a visitor's is added. Behind a proxy
	 * nobody has declared, every visitor arrives as that proxy, and allowlisting
	 * it would let all of them through for good.
	 */
	public static function seed_admin_allowlist() {
		$ip = TFWP_IP::client_ip();
		if ( '' === $ip || ! TFWP_IP::is_valid( $ip ) ) {
			return;
		}

		if ( self::may_be_proxy( $ip ) ) {
			update_option( self::UNSEEDED_OPTION, 1, false );
			return;
		}

		$list = TFWP_Settings::allowlist();
		if ( in_array( $ip, $list, true ) ) {
			return;
		}

		$list[] = $ip;
		TFWP_Settings::set( 'allowlist', array_values( $list ) );
	}

	/**
	 * Could this address belong to something in front of the site rather than to
	 * the person making the request?
	 *
	 * @param string $ip The resolved client address.
	 * @return bool
	 */
	public static function may_be_proxy( $ip ) {
		if ( ! TFWP_IP::is_public( $ip ) ) {
			return true;
		}

		$trusted = TFWP_Settings::trusted_proxies();
		if ( ! empty( $trusted ) ) {
			return TFWP_IP::in_ranges( $ip, $trusted );
		}

		return self::forwarded_headers_present();
	}

	/** @return bool */
	public static function forwarded_headers_present() {
		foreach ( self::FORWARDED_HEADERS as $header ) {
			if ( ! empty( $_SERVER[ $header ] ) ) {
				return true;
			}
		}
		return false;
	}

	/* ------------------------------------------------------------------- cron */

	public static function schedule_events() {
		foreach ( self::EVENTS as $hook => $default_schedule ) {
			$schedule = ( 'tfwp_sync' === $hook )
				? self::sync_schedule()
				: $default_schedule;

			if ( wp_next_scheduled( $hook ) ) {
				continue;
			}

			// Stagger the first run: activation already did enough work, and a
			// 6MB feed download inside the activation request would time out.
			wp_schedule_event( time() + 300, $schedule, $hook );
		}
	}

	public static function clear_events() {
		wp_clear_scheduled_hook( 'tfwp_diagnostic_poll' );
		foreach ( array_keys( self::EVENTS ) as $hook ) {
			// wp_clear_scheduled_hook() only removes events whose arguments match
			// the ones given, and the reporter's one-minute priority flush is
			// scheduled with an argument. Clearing with none left that event
			// behind to fire after deactivation. This removes every event on the
			// hook whatever its arguments.
			if ( function_exists( 'wp_unschedule_hook' ) ) {
				wp_unschedule_hook( $hook );
			} else {
				wp_clear_scheduled_hook( $hook );
			}
		}

		// A "Sync now" that was queued but has not run yet, and the weekly email,
		// which is only scheduled while it is switched on.
		if ( function_exists( 'wp_unschedule_hook' ) ) {
			wp_unschedule_hook( 'tfwp_sync_now' );
			wp_unschedule_hook( 'tfwp_weekly_summary' );
			wp_unschedule_hook( 'tfwp_vuln_check' );
		}
	}

	/**
	 * Move the sync event onto a different interval, used when the setting changes.
	 *
	 * @param string $schedule
	 */
	public static function reschedule_sync( $schedule = '' ) {
		if ( '' === $schedule ) {
			$schedule = self::sync_schedule();
		}
		if ( ! array_key_exists( $schedule, self::sync_intervals() ) ) {
			$schedule = 'tfwp_hourly';
		}

		wp_clear_scheduled_hook( 'tfwp_sync' );
		wp_schedule_event( time() + 60, $schedule, 'tfwp_sync' );
	}

	private static function sync_schedule() {
		$schedule = (string) TFWP_Settings::get( 'sync_interval', 'tfwp_hourly' );
		return array_key_exists( $schedule, self::sync_intervals() ) ? $schedule : 'tfwp_hourly';
	}

	/* ---------------------------------------------------------------- cleanup */

	/**
	 * Prune rows nothing will read again.
	 *
	 * Events are the only table that grows without bound on a busy site: one row
	 * per detected hit, and the jails only ever look at the last few minutes.
	 */
	public static function cleanup() {
		global $wpdb;

		$now = time();

		if ( self::table_exists( 'events' ) ) {
			$retain = (int) apply_filters( 'tfwp_event_retention', TFWP_Settings::event_retention() );
			$events = self::table( 'events' );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$events} WHERE created_at < %d", $now - max( HOUR_IN_SECONDS, $retain ) ) ); // phpcs:ignore WordPress.DB
		}

		if ( self::table_exists( 'bans' ) ) {
			$bans = self::table( 'bans' );
			// Lapsed bans stay listed for a while: "was this address banned last
			// week?" is the question that follows a complaint.
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$bans} WHERE expires_at < %d", $now - ( self::EXPIRED_BAN_DAYS * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB
		}

		if ( self::table_exists( 'report_queue' ) ) {
			// Anything still queued after a week has failed repeatedly; keeping it
			// only makes every flush pay to skip it again. The same age, and the
			// same filter, as the reporter's own prune.
			$max_age = (int) apply_filters( 'tfwp_report_max_age', 7 * DAY_IN_SECONDS );
			$queue   = self::table( 'report_queue' );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$queue} WHERE created_at < %d", $now - $max_age ) ); // phpcs:ignore WordPress.DB
		}

		if ( self::table_exists( 'rate' ) ) {
			$rate = self::table( 'rate' );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$rate} WHERE bucket < %d", (int) floor( $now / 10 ) - 360 ) ); // phpcs:ignore WordPress.DB
		}

		TFWP_Failsafe::prune_log();

		// Guarded because the core loader does not pull in the sync class: cleanup
		// is reachable from WP-CLI and from cron, but not every path has it.
		if ( class_exists( 'TFWP_Sync' ) ) {
			TFWP_Sync::clean_temp_files();
		}
	}
}

// Not inside a boot method: the schedules have to be present for WP-Cron even on
// requests where nothing else of ours runs, including the mu-plugin path.
if ( function_exists( 'add_filter' ) ) {
	add_filter( 'cron_schedules', array( 'TFWP_Install', 'cron_schedules' ) ); // phpcs:ignore WordPress.WP.CronInterval
}
