<?php
/**
 * Registers the jails and owns the events and bans tables.
 *
 * The jails decide what counts as abuse; this class is the only place that
 * writes it down. Keeping the SQL here rather than in each jail means the
 * guards that matter -- allowlist, public addresses, kill switch -- are applied
 * once, in one place, and cannot be forgotten by a jail added later.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_Manager {

	const CLEANUP_HOOK = 'tfwp_cleanup';

	/** Arguments of the one-off event that resumes an unfinished clean-up. */
	const RESUME_ARGS = array( 'resume' );

	/** Seconds after a clean-up starts before it is tried again, if unfinished. */
	const RESUME_DELAY = 900;

	/** How long an expired ban is kept. */
	const BAN_RETENTION = 604800; // 7 days

	/** Jail name written by an administrator Block, not by a detector. */
	const MANUAL_JAIL = 'manual';

	/** Default length of a manual ban. */
	const MANUAL_TTL = 604800; // 7 days

	/**
	 * How long a strike is remembered for escalation purposes.
	 *
	 * Held separately from the ban row because rows are pruned on expiry, and an
	 * attacker who waits out a one-hour ban and comes back tomorrow is exactly the
	 * case escalation exists for. A transient rather than a table: it expires on
	 * its own, and forgetting a strike only ever means a shorter ban.
	 */
	const STRIKE_MEMORY = 2592000; // 30 days

	/** Rows removed per DELETE, so cleanup never holds a long lock. */
	const PRUNE_CHUNK = 2000;

	/** @var TFWP_Jail[]|null Keyed by jail name. */
	private static $jails = null;

	/** @var bool */
	private static $booted = false;

	/** @var bool Set by a prune that stopped before it was done. */
	private static $unfinished = false;

	/**
	 * Attach every enabled jail's hooks and the cleanup schedule.
	 */
	public static function boot() {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		// Pruning stays attached even when the plugin is switched off, so a site
		// that was left disabled does not come back to two tables nobody has
		// tidied for a year.
		// Begin before every prune on the hook and finish after all of them.
		add_action( self::CLEANUP_HOOK, array( __CLASS__, 'begin_cleanup' ), 1 );
		add_action( self::CLEANUP_HOOK, array( __CLASS__, 'cleanup' ) );
		add_action( self::CLEANUP_HOOK, array( __CLASS__, 'finish_cleanup' ), 1000 );

		// The kill switch has to stop detection as well as blocking. Recording hits
		// while disabled would build up a backlog that banned half the internet the
		// moment the switch came off.
		if ( TFWP_Failsafe::is_disabled() ) {
			return;
		}

		foreach ( self::jails() as $jail ) {
			if ( $jail->is_enabled() ) {
				$jail->register();
			}
		}
	}

	/**
	 * All known jails, enabled or not, so the admin screens can list them.
	 *
	 * @return TFWP_Jail[]
	 */
	public static function jails() {
		if ( null !== self::$jails ) {
			return self::$jails;
		}

		$instances = array(
			new TFWP_Jail_Login_Fail(),
			new TFWP_Jail_XMLRPC_Abuse(),
			new TFWP_Jail_Path_Scan(),
			new TFWP_Jail_User_Enum(),
			new TFWP_Jail_REST_Abuse(),
			new TFWP_Jail_Rate_Limit(),
		);

		/**
		 * Add or remove jails.
		 *
		 * @param TFWP_Jail[] $instances
		 */
		$instances = apply_filters( 'tfwp_jails', $instances );

		self::$jails = array();
		foreach ( (array) $instances as $jail ) {
			if ( $jail instanceof TFWP_Jail ) {
				self::$jails[ $jail->name() ] = $jail;
			}
		}

		return self::$jails;
	}

	/**
	 * @return TFWP_Jail|null
	 */
	public static function jail( $name ) {
		$jails = self::jails();
		return isset( $jails[ $name ] ) ? $jails[ $name ] : null;
	}

	/* ---------------------------------------------------------------- events */

	/**
	 * Write one weighted hit.
	 *
	 * @return bool
	 */
	public static function record_event( $ip, $jail, $weight = 1, $context = '' ) {
		global $wpdb;

		$ip = TFWP_IP::actor( $ip );

		if ( TFWP_Failsafe::is_disabled() ) {
			return false;
		}

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return false;
		}
		if ( TFWP_Failsafe::is_allowlisted( $ip ) ) {
			return false;
		}

		$table   = self::table( 'events' );
		$context = self::clean_context( $context );

		// Written with prepare() rather than $wpdb->insert() because the ip column
		// is VARBINARY and insert() runs its values through the charset handling
		// for text columns.
		$sql = $wpdb->prepare(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
			"INSERT INTO {$table} (ip, ip_text, jail, weight, context, created_at) VALUES (%s, %s, %s, %d, %s, %d)",
			$bin,
			substr( (string) $ip, 0, 45 ),
			substr( (string) $jail, 0, 32 ),
			max( 1, (int) $weight ),
			$context,
			time()
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- custom table; the statement was prepared above.
		return false !== $wpdb->query( $sql );
	}

	/**
	 * Summed weight for one address and jail since a timestamp.
	 *
	 * Summed rather than counted so a heavily weighted hit -- an XML-RPC
	 * multicall carrying two hundred logins -- reaches the threshold on its own.
	 *
	 * @return int
	 */
	public static function weight_since( $ip, $jail, $since ) {
		global $wpdb;

		$ip = TFWP_IP::actor( $ip );

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return 0;
		}

		$table = self::table( 'events' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT COALESCE(SUM(weight), 0) FROM {$table} WHERE jail = %s AND ip = %s AND created_at >= %d",
				substr( (string) $jail, 0, 32 ),
				$bin,
				(int) $since
			)
		);
	}

	/**
	 * Drop the counted history for one address and jail.
	 *
	 * @return int Rows removed.
	 */
	public static function clear_events( $ip, $jail = '' ) {
		global $wpdb;

		$ip = TFWP_IP::actor( $ip );

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return 0;
		}

		$table = self::table( 'events' );

		if ( '' !== (string) $jail ) {
			$sql = $wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"DELETE FROM {$table} WHERE jail = %s AND ip = %s",
				substr( (string) $jail, 0, 32 ),
				$bin
			);
		} else {
			$sql = $wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"DELETE FROM {$table} WHERE ip = %s",
				$bin
			);
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- custom table; the statement was prepared above.
		return (int) $wpdb->query( $sql );
	}

	/* ------------------------------------------------------------------ bans */

	/**
	 * Ban an address.
	 *
	 * Refuses to act on anything allowlisted or non-public: the firewall reads
	 * this table, so a row here is a block, and blocking the load balancer or the
	 * office range is worse than missing an attacker.
	 *
	 * @param string $ip
	 * @param string $jail
	 * @param string $reason
	 * @param int    $ttl    Seconds, or 0 to use the jail's configured length.
	 *
	 * @return array|null The stored ban, or null when nothing was written.
	 */
	public static function ban( $ip, $jail, $reason = '', $ttl = 0 ) {
		global $wpdb;

		if ( TFWP_Failsafe::is_disabled() ) {
			return null;
		}

		// An IPv6 ban covers the /64. The allowlist test below uses the address
		// that was actually given, so an allowlisted host is never the reason a
		// ban is written, and the firewall checks the allowlist before any ban.
		$given = $ip;
		$ip    = TFWP_IP::actor( $ip );

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return null;
		}

		// Manual bans are issued by a logged-in administrator about some other
		// address. is_allowlisted() also returns true for any manage_options
		// caller, which would make every Block from the UI refuse. The IP
		// allowlist still wins: never ban an address we have promised to let in.
		$on_allowlist = TFWP_IP::in_ranges( $given, TFWP_Settings::allowlist() ) || TFWP_IP::in_ranges( $ip, TFWP_Settings::allowlist() );
		if ( $on_allowlist || ( self::MANUAL_JAIL !== $jail && TFWP_Failsafe::is_allowlisted( $given ) ) ) {
			TFWP_Failsafe::log(
				'ban_refused_allowlist',
				array(
					'ip'   => $ip,
					'jail' => $jail,
				)
			);
			return null;
		}

		if ( ! TFWP_IP::is_public( $ip ) ) {
			TFWP_Failsafe::log(
				'ban_refused_private',
				array(
					'ip'   => $ip,
					'jail' => $jail,
					'note' => 'Private or reserved address; the plugin is probably behind an undeclared proxy.',
				)
			);
			return null;
		}

		$prior = self::strikes( $ip );

		$ttl = (int) $ttl;
		if ( $ttl <= 0 ) {
			if ( self::MANUAL_JAIL === $jail ) {
				$ttl = self::MANUAL_TTL;
			} else {
				$instance = self::jail( $jail );
				$ttl      = $instance ? $instance->ban_ttl_for( $prior ) : 3600;
			}
		}

		$now     = time();
		$expires = $now + max( 60, $ttl );
		$table   = self::table( 'bans' );

		$sql = $wpdb->prepare(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
			"INSERT INTO {$table} (ip, ip_text, jail, reason, strikes, created_at, expires_at)
			 VALUES (%s, %s, %s, %s, %d, %d, %d)
			 ON DUPLICATE KEY UPDATE
			   jail = VALUES(jail),
			   reason = VALUES(reason),
			   strikes = GREATEST(strikes + 1, VALUES(strikes)),
			   created_at = VALUES(created_at),
			   expires_at = GREATEST(expires_at, VALUES(expires_at))",
			$bin,
			substr( (string) $ip, 0, 45 ),
			substr( (string) $jail, 0, 32 ),
			substr( (string) $reason, 0, 255 ),
			$prior + 1,
			$now,
			$expires
		);

		// The strike count takes the larger of "one more than this row had" and
		// "one more than we remembered", so it stays monotonic when two requests
		// trip at once and still reflects history from a row that has since been
		// pruned. The expiry only ever moves outwards, so a concurrent shorter ban
		// cannot cut a longer one short.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- custom table; the statement was prepared above.
		if ( false === $wpdb->query( $sql ) ) {
			return null;
		}

		$row     = self::ban_row( $ip );
		$strikes = $row ? (int) $row['strikes'] : $prior + 1;
		self::remember_strikes( $ip, max( $strikes, $prior + 1 ) );

		TFWP_Failsafe::log(
			self::MANUAL_JAIL === $jail ? 'manual_ban' : 'jail_ban',
			array(
				'ip'      => $ip,
				'jail'    => $jail,
				// A jail's ban is automatic, whoever happens to be signed in.
				'reason'  => TFWP_Failsafe::attributed( $reason, self::MANUAL_JAIL === $jail ? TFWP_Failsafe::actor() : 'system' ),
				'ttl'     => $ttl,
				'strikes' => $strikes,
				// Not the path of the request that tripped the jail.
				'uri'     => '',
			)
		);

		/**
		 * Fires after an address has been banned.
		 *
		 * @param string     $ip
		 * @param string     $jail
		 * @param array|null $row
		 */
		do_action( 'tfwp_banned', $ip, $jail, $row );

		return $row;
	}

	/**
	 * Lift a ban and forget the history behind it.
	 *
	 * The events have to go too, or the next request from the address walks
	 * straight back into the same threshold and is banned again. The strike count
	 * goes with them: an admin lifting a ban by hand is saying this address was a
	 * mistake, so it should not come back with a longer ban next time.
	 *
	 * @return bool
	 */
	public static function unban( $ip ) {
		global $wpdb;

		$ip = TFWP_IP::actor( $ip );

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return false;
		}

		$table = self::table( 'bans' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$deleted = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"DELETE FROM {$table} WHERE ip = %s",
				$bin
			)
		);

		self::clear_events( $ip );
		delete_transient( self::strike_key( $ip ) );

		foreach ( self::jails() as $name => $jail ) {
			delete_transient( 'tfwp_trip_' . md5( $name . '|' . $ip ) );
		}

		TFWP_Failsafe::log(
			'unban',
			array(
				'ip'     => $ip,
				'reason' => TFWP_Failsafe::attributed( 'Unbanned', TFWP_Failsafe::actor() ),
			)
		);

		return (bool) $deleted;
	}

	/**
	 * The ban row for an address, expired or not.
	 *
	 * @return array|null
	 */
	public static function ban_row( $ip ) {
		global $wpdb;

		$ip = TFWP_IP::actor( $ip );

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return null;
		}

		$table = self::table( 'bans' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$row = $wpdb->get_row(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT id, ip_text, jail, reason, strikes, created_at, expires_at FROM {$table} WHERE ip = %s",
				$bin
			),
			ARRAY_A
		);

		return is_array( $row ) ? $row : null;
	}

	/**
	 * The ban row for an address only while it is still in force.
	 *
	 * @return array|null
	 */
	public static function active_ban( $ip ) {
		$row = self::ban_row( $ip );
		if ( null === $row ) {
			return null;
		}
		return ( (int) $row['expires_at'] > time() ) ? $row : null;
	}

	public static function is_banned( $ip ) {
		return null !== self::active_ban( $ip );
	}

	/**
	 * How many times this address has been banned before.
	 *
	 * The ban row is the record of truth while it exists, but expired rows are
	 * pruned, so the higher of the row and the remembered count is used.
	 *
	 * @return int
	 */
	public static function strikes( $ip ) {
		$ip         = TFWP_IP::actor( $ip );
		$row        = self::ban_row( $ip );
		$stored     = $row ? (int) $row['strikes'] : 0;
		$remembered = (int) get_transient( self::strike_key( $ip ) );

		return max( 0, $stored, $remembered );
	}

	private static function strike_key( $ip ) {
		return 'tfwp_strikes_' . md5( (string) $ip );
	}

	private static function remember_strikes( $ip, $count ) {
		$ttl = (int) apply_filters( 'tfwp_strike_memory', self::STRIKE_MEMORY );
		set_transient( self::strike_key( $ip ), max( 1, (int) $count ), max( 3600, $ttl ) );
	}

	/* ------------------------------------------------------- admin reporting */

	/**
	 * Most recent bans, newest first, including lapsed ones.
	 *
	 * @return array[] Each row plus an 'active' flag and 'expires_in' seconds.
	 */
	public static function recent_bans( $limit = 25 ) {
		global $wpdb;

		$limit = max( 1, min( 500, (int) $limit ) );
		$table = self::table( 'bans' );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT id, ip_text, jail, reason, strikes, created_at, expires_at
				 FROM {$table} ORDER BY created_at DESC, id DESC LIMIT %d",
				$limit
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		$now = time();
		$out = array();
		foreach ( (array) $rows as $row ) {
			$row['active']     = ( (int) $row['expires_at'] > $now );
			$row['expires_in'] = max( 0, (int) $row['expires_at'] - $now );
			$out[]             = $row;
		}

		return $out;
	}

	/**
	 * Most recent hits, newest first.
	 *
	 * @return array[]
	 */
	public static function recent_events( $limit = 50, $jail = '' ) {
		global $wpdb;

		$limit = max( 1, min( 500, (int) $limit ) );
		$table = self::table( 'events' );

		if ( '' !== (string) $jail ) {
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
			$sql = $wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT id, ip_text, jail, weight, context, created_at
				 FROM {$table} WHERE jail = %s ORDER BY id DESC LIMIT %d",
				substr( (string) $jail, 0, 32 ),
				$limit
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		} else {
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
			$sql = $wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT id, ip_text, jail, weight, context, created_at
				 FROM {$table} ORDER BY id DESC LIMIT %d",
				$limit
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- custom table; the statement was prepared above.
		$rows = $wpdb->get_results( $sql, ARRAY_A );

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Per-jail activity for the status screen.
	 *
	 * Every registered jail appears, including quiet ones, so the screen shows
	 * "nothing seen" rather than omitting the row and looking broken.
	 *
	 * @param int $since Seconds of history to summarise.
	 *
	 * @return array<string,array>
	 */
	public static function activity( $since = 86400 ) {
		global $wpdb;

		$cutoff = time() - max( 60, (int) $since );
		$events = self::table( 'events' );
		$bans   = self::table( 'bans' );

		$out = array();
		foreach ( self::jails() as $name => $jail ) {
			$out[ $name ] = array_merge(
				self::blank_activity( $jail->label() ),
				array(
					'enabled'   => $jail->is_enabled(),
					'enforces'  => $jail->enforces(),
					'threshold' => $jail->threshold(),
					'window'    => $jail->window(),
					'ban_ttl'   => $jail->ban_ttl(),
				)
			);
		}

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT jail, COUNT(*) AS hits, COALESCE(SUM(weight), 0) AS weight,
				        COUNT(DISTINCT ip) AS addresses, MAX(created_at) AS last_seen
				 FROM {$events} WHERE created_at >= %d GROUP BY jail",
				$cutoff
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		foreach ( (array) $rows as $row ) {
			$name = (string) $row['jail'];
			// A jail that has been disabled by a filter can still have history, and
			// the screen should show it rather than lose the rows.
			if ( ! isset( $out[ $name ] ) ) {
				$out[ $name ] = self::blank_activity( $name );
			}
			$out[ $name ]['hits']      = (int) $row['hits'];
			$out[ $name ]['weight']    = (int) $row['weight'];
			$out[ $name ]['addresses'] = (int) $row['addresses'];
			$out[ $name ]['last_seen'] = (int) $row['last_seen'];
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT jail, COUNT(*) AS bans FROM {$bans} WHERE created_at >= %d GROUP BY jail",
				$cutoff
			),
			ARRAY_A
		);

		foreach ( (array) $rows as $row ) {
			$name = (string) $row['jail'];
			if ( ! isset( $out[ $name ] ) ) {
				$out[ $name ] = self::blank_activity( $name );
			}
			$out[ $name ]['bans'] = (int) $row['bans'];
		}

		return $out;
	}

	/**
	 * Every key the status screen reads, so it never has to check for one.
	 *
	 * @return array
	 */
	private static function blank_activity( $label ) {
		return array(
			'label'     => (string) $label,
			'enabled'   => false,
			'enforces'  => false,
			'threshold' => 0,
			'window'    => 0,
			'ban_ttl'   => 0,
			'hits'      => 0,
			'weight'    => 0,
			'addresses' => 0,
			'bans'      => 0,
			'last_seen' => 0,
		);
	}

	/**
	 * Headline numbers for the status screen.
	 *
	 * @return array
	 */
	public static function counts() {
		global $wpdb;

		$events = self::table( 'events' );
		$bans   = self::table( 'bans' );
		$now    = time();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$active = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$bans} WHERE expires_at > %d", $now ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$recent = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$bans} WHERE created_at >= %d", $now - 86400 ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$hits = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$events} WHERE created_at >= %d", $now - 86400 ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$stored = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$bans}" );

		return array(
			'bans_active'  => $active,
			'bans_24h'     => $recent,
			'bans_stored'  => $stored,
			'events_24h'   => $hits,
			'mode'         => TFWP_Settings::mode(),
			'disabled'     => TFWP_Failsafe::is_disabled(),
			'last_cleanup' => (int) get_option( 'tfwp_cleanup_at', 0 ),
		);
	}

	/* --------------------------------------------------------------- cleanup */

	/**
	 * Arrange to run again before pruning starts: a run that dies half way
	 * never gets to say so.
	 */
	public static function begin_cleanup() {
		self::$unfinished = false;
		if ( ! wp_next_scheduled( self::CLEANUP_HOOK, self::RESUME_ARGS ) ) {
			wp_schedule_single_event( time() + self::RESUME_DELAY, self::CLEANUP_HOOK, self::RESUME_ARGS );
		}
	}

	/**
	 * A prune calls this when it leaves rows behind.
	 */
	public static function mark_unfinished() {
		self::$unfinished = true;
	}

	/**
	 * Only when every prune finished: note the time and drop the retry.
	 */
	public static function finish_cleanup() {
		if ( self::$unfinished ) {
			return;
		}
		update_option( 'tfwp_cleanup_at', time(), false );
		wp_clear_scheduled_hook( self::CLEANUP_HOOK, self::RESUME_ARGS );
	}

	/**
	 * Prune lapsed bans and stale hits. Runs on the tfwp_cleanup cron hook.
	 *
	 * Bans are given a week's grace after they lapse rather than being deleted the
	 * moment they expire, so the status screen can show what has recently been
	 * banned and not only what is banned right now. Escalation deliberately does
	 * not depend on that grace period: TFWP_Install::cleanup() also prunes this
	 * table on expiry, so the strike count is remembered separately.
	 *
	 * @return array Rows removed, per table.
	 */
	public static function cleanup() {
		$now = time();

		$ban_retention = (int) apply_filters( 'tfwp_ban_retention', self::BAN_RETENTION );
		$event_keep    = (int) apply_filters( 'tfwp_event_retention', TFWP_Settings::event_retention() );

		$bans   = self::prune( 'bans', 'expires_at', $now - max( 3600, $ban_retention ) );
		$events = self::prune( 'events', 'created_at', $now - max( 3600, $event_keep ) );

		return array(
			'bans'   => $bans,
			'events' => $events,
		);
	}

	/**
	 * Delete in chunks, because a single unbounded DELETE on a table that has not
	 * been pruned for months can lock it for long enough to time out requests.
	 *
	 * @return int
	 */
	private static function prune( $short, $column, $cutoff ) {
		global $wpdb;

		$table    = self::table( $short );
		$removed  = 0;
		$finished = false;

		for ( $i = 0; $i < 20; $i++ ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
			$deleted = $wpdb->query(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table and column are internal.
					"DELETE FROM {$table} WHERE {$column} < %d LIMIT %d",
					(int) $cutoff,
					self::PRUNE_CHUNK
				)
			);

			if ( false === $deleted ) {
				break;
			}

			$removed += (int) $deleted;
			if ( (int) $deleted < self::PRUNE_CHUNK ) {
				$finished = true;
				break;
			}
		}

		if ( ! $finished ) {
			self::mark_unfinished();
		}

		return $removed;
	}

	/* --------------------------------------------------------------- helpers */

	private static function table( $short ) {
		return TFWP_Install::table( $short );
	}

	/**
	 * Context is written to the admin screens, so strip anything that is not
	 * printable and keep it inside the column.
	 */
	private static function clean_context( $context ) {
		if ( ! is_string( $context ) || '' === $context ) {
			return '';
		}
		$context = preg_replace( '/[^\x20-\x7E]/', '', $context );
		return substr( (string) $context, 0, 255 );
	}
}
