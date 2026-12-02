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

	const DB_VERSION_OPTION = 'tfwp_db_version';
	const DB_VERSION        = 3;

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
			'display'  => __( 'Every 5 minutes (Threatfeed)', 'threatfeed-wp' ),
		);

		$schedules['tfwp_15min'] = array(
			'interval' => 900,
			'display'  => __( 'Every 15 minutes (Threatfeed)', 'threatfeed-wp' ),
		);

		$schedules['tfwp_hourly'] = array(
			'interval' => HOUR_IN_SECONDS,
			'display'  => __( 'Hourly (Threatfeed)', 'threatfeed-wp' ),
		);

		$schedules['tfwp_6hours'] = array(
			'interval' => 6 * HOUR_IN_SECONDS,
			'display'  => __( 'Every 6 hours (Threatfeed)', 'threatfeed-wp' ),
		);

		$schedules['tfwp_daily'] = array(
			'interval' => DAY_IN_SECONDS,
			'display'  => __( 'Daily (Threatfeed)', 'threatfeed-wp' ),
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
			'tfwp_15min'  => __( 'Every 15 minutes', 'threatfeed-wp' ),
			'tfwp_hourly' => __( 'Hourly', 'threatfeed-wp' ),
			'tfwp_6hours' => __( 'Every 6 hours', 'threatfeed-wp' ),
			'tfwp_daily'  => __( 'Daily', 'threatfeed-wp' ),
		);
	}

	public static function activate( $network_wide = false ) {
		// Network activation runs this once, on the main site, and never creates
		// the tables or cron events on the other sites -- so they would load a
		// firewall with no blocklist and no sync, and look protected. Each site
		// has its own tables, bans and settings, so it is activated per site.
		if ( $network_wide && function_exists( 'is_multisite' ) && is_multisite() ) {
			if ( function_exists( 'deactivate_plugins' ) && defined( 'TFWP_FILE' ) ) {
				deactivate_plugins( plugin_basename( TFWP_FILE ), true, true );
			}
			wp_die(
				esc_html( 'Threatfeed WP cannot be network-activated. Activate it on each site that should be protected: every site keeps its own blocklist, bans and settings.' ),
				esc_html( 'Threatfeed WP' ),
				array( 'back_link' => true )
			);
		}

		self::create_tables();
		self::seed_admin_allowlist();
		self::schedule_events();

		if ( self::schema_ready() ) {
			update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
		}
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
		foreach ( array( 'blocklist', 'events', 'bans', 'report_queue', 'log' ) as $short ) {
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
	public static function deactivate() {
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

		self::create_tables();
		self::schedule_events();

		if ( self::schema_ready() ) {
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

		$statements = array();

		// The import table is created here as well as by the sync so its
		// definition can never drift from the live table it gets renamed into.
		foreach ( array( $blocklist, $import ) as $name ) {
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

		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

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
	 */
	public static function seed_admin_allowlist() {
		$ip = TFWP_IP::client_ip();
		if ( '' === $ip || ! TFWP_IP::is_valid( $ip ) ) {
			return;
		}

		$list = TFWP_Settings::allowlist();
		if ( in_array( $ip, $list, true ) ) {
			return;
		}

		$list[] = $ip;
		TFWP_Settings::set( 'allowlist', array_values( $list ) );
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

		// A "Sync now" that was queued but has not run yet.
		if ( function_exists( 'wp_unschedule_hook' ) ) {
			wp_unschedule_hook( 'tfwp_sync_now' );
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
			$retain = (int) apply_filters( 'tfwp_event_retention', 7 * DAY_IN_SECONDS );
			$events = self::table( 'events' );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$events} WHERE created_at < %d", $now - max( HOUR_IN_SECONDS, $retain ) ) ); // phpcs:ignore WordPress.DB
		}

		if ( self::table_exists( 'bans' ) ) {
			$bans = self::table( 'bans' );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$bans} WHERE expires_at < %d", $now ) ); // phpcs:ignore WordPress.DB
		}

		if ( self::table_exists( 'report_queue' ) ) {
			// Anything still queued after a week has failed repeatedly; keeping it
			// only makes every flush pay to skip it again.
			$queue = self::table( 'report_queue' );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$queue} WHERE created_at < %d", $now - ( 7 * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB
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
