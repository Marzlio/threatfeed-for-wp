<?php
/**
 * The local blocklist and ban table.
 *
 * Reads here sit on the request path, so everything is one indexed query and
 * nothing throws: a database problem has to look like "no opinion", not like a
 * blocked visitor or a fatal error.
 *
 * Addresses are passed to MySQL as hex through UNHEX() rather than as raw bytes
 * in a prepared string. VARBINARY values contain NUL and arbitrary high bytes,
 * and pushing those through a utf8mb4 connection is the kind of detail that
 * works on one host and silently mismatches on the next. Hex is unambiguous.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Store {

	const COUNT_CACHE = 'tfwp_blocklist_count';

	/**
	 * Set once the live table holds no overlapping ranges, which is what allows
	 * the one-row lookup below. Autoloaded, so reading it costs no query.
	 */
	const MERGED_OPTION = 'tfwp_blocklist_merged';

	/** Ranges in the watch list, 0 without one. Autoloaded, like the flag above. */
	const WATCH_OPTION = 'tfwp_watch_entries';

	/** Rows read per step while merging the staging table. */
	const MERGE_PAGE = 5000;

	/** @var array<string,bool> */
	private static $blocked = array();

	/** @var array<string,bool> */
	private static $watched = array();

	/**
	 * Is this address inside any listed range?
	 *
	 * The import expands addresses and CIDRs into start/end bounds and merges
	 * any that overlap. The only range that can then hold an address is the one
	 * with the nearest start at or below it, so one index row is read and its end
	 * checked here. A query with both bounds in the WHERE clause reads every
	 * range below the address: hundreds of thousands of rows on a high address.
	 *
	 * A list imported before the merge existed may still overlap, and is searched
	 * the old way until the next import replaces it.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public static function is_blocked( $ip ) {
		global $wpdb;

		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return false;
		}

		if ( isset( self::$blocked[ $ip ] ) ) {
			return self::$blocked[ $ip ];
		}

		$table = TFWP_Install::table( 'blocklist' );
		$hex   = bin2hex( $bin );

		$suppress = $wpdb->suppress_errors( true );
		if ( get_option( self::MERGED_OPTION ) ) {
			$end = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT HEX(ip_end) FROM {$table} WHERE ip_start <= UNHEX(%s) ORDER BY ip_start DESC LIMIT 1", // phpcs:ignore WordPress.DB.PreparedSQL
					$hex
				)
			); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			// Both sides are 32 hex digits, so text order is byte order.
			$hit = ( null !== $end && strcasecmp( (string) $end, $hex ) >= 0 );
		} else {
			$hit = null !== $wpdb->get_var(
				$wpdb->prepare(
					"SELECT 1 FROM {$table} WHERE ip_start <= UNHEX(%s) AND ip_end >= UNHEX(%s) LIMIT 1", // phpcs:ignore WordPress.DB.PreparedSQL
					$hex,
					$hex
				)
			); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		$wpdb->suppress_errors( $suppress );

		self::$blocked[ $ip ] = $hit;
		return $hit;
	}

	/**
	 * Is this address on the watch list: listed, but from a country the site's
	 * owner chose not to block?
	 *
	 * A watched address is never refused for being listed, so this wins over
	 * the blocklist. Without a watch list, or with watching off, it costs no
	 * query; otherwise one index row. The watch list is always stored merged.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public static function is_watched( $ip ) {
		global $wpdb;

		if ( ! get_option( self::WATCH_OPTION ) || ! TFWP_Settings::get( 'watch_enabled', 1 ) ) {
			return false;
		}
		$bin = TFWP_IP::to_binary( $ip );
		if ( false === $bin ) {
			return false;
		}
		if ( isset( self::$watched[ $ip ] ) ) {
			return self::$watched[ $ip ];
		}

		$table = TFWP_Install::table( 'watchlist' );
		$hex   = bin2hex( $bin );

		$suppress = $wpdb->suppress_errors( true );
		$end      = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT HEX(ip_end) FROM {$table} WHERE ip_start <= UNHEX(%s) ORDER BY ip_start DESC LIMIT 1", // phpcs:ignore WordPress.DB.PreparedSQL
				$hex
			)
		); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->suppress_errors( $suppress );

		self::$watched[ $ip ] = ( null !== $end && strcasecmp( (string) $end, $hex ) >= 0 );
		return self::$watched[ $ip ];
	}

	/** Forget what was looked up, after a list changed under this request. */
	public static function forget_lookups() {
		self::$blocked = array();
		self::$watched = array();
	}

	/**
	 * The live local ban for this address, if any.
	 *
	 * The firewall reads the table directly instead of asking the jail manager,
	 * so the must-use loader can enforce bans without loading any jail code.
	 *
	 * @param string $ip
	 * @return array|null
	 */
	public static function local_ban( $ip ) {
		global $wpdb;

		// Bans are held per actor: the address for IPv4, the /64 for IPv6.
		$bin = TFWP_IP::to_binary( TFWP_IP::actor( $ip ) );
		if ( false === $bin ) {
			return null;
		}

		$table = TFWP_Install::table( 'bans' );

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT id, ip_text, jail, reason, strikes, created_at, expires_at
				 FROM {$table}
				 WHERE ip = UNHEX(%s) AND expires_at > %d
				 LIMIT 1", // phpcs:ignore WordPress.DB.PreparedSQL
				bin2hex( $bin ),
				time()
			),
			ARRAY_A
		); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );

		return is_array( $row ) ? $row : null;
	}

	/**
	 * How many ranges are in the live blocklist.
	 *
	 * Cached for a few minutes: COUNT(*) over 400k InnoDB rows is an index scan,
	 * and the only caller is a status screen.
	 *
	 * @param bool $fresh Skip the cache.
	 * @return int
	 */
	public static function count( $fresh = false ) {
		if ( ! $fresh ) {
			$cached = get_transient( self::COUNT_CACHE );
			if ( false !== $cached ) {
				return (int) $cached;
			}
		}

		$count = self::table_count( 'blocklist' );
		set_transient( self::COUNT_CACHE, $count, 5 * MINUTE_IN_SECONDS );

		return $count;
	}

	public static function flush_count() {
		delete_transient( self::COUNT_CACHE );
	}

	/**
	 * Row count of one of our tables, 0 if it is missing.
	 *
	 * @param string $short
	 * @return int
	 */
	public static function table_count( $short ) {
		global $wpdb;

		$table = TFWP_Install::table( $short );
		if ( '' === $table ) {
			return 0;
		}

		$suppress = $wpdb->suppress_errors( true );
		$count    = $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" ); // phpcs:ignore WordPress.DB
		$wpdb->suppress_errors( $suppress );

		return ( null === $count ) ? 0 : (int) $count;
	}

	/* ----------------------------------------------------------------- import */

	/**
	 * Empty staging table with the live table's exact definition.
	 *
	 * CREATE TABLE ... LIKE rather than a second CREATE statement, so the two can
	 * never drift: the staging table becomes the live table by rename, and a
	 * missing index would turn every request into a full scan.
	 *
	 * @return bool
	 */
	public static function prepare_import( $list = 'blocklist' ) {
		global $wpdb;

		if ( ! TFWP_Install::table_exists( $list ) ) {
			TFWP_Install::create_tables();
		}

		$live   = TFWP_Install::table( $list );
		$import = TFWP_Install::table( $list . '_import' );

		$wpdb->query( "DROP TABLE IF EXISTS {$import}" ); // phpcs:ignore WordPress.DB

		$created = $wpdb->query( "CREATE TABLE {$import} LIKE {$live}" ); // phpcs:ignore WordPress.DB

		return false !== $created;
	}

	/**
	 * Insert a batch of ranges into the staging table.
	 *
	 * One multi-row INSERT per batch: 400k single-row inserts would take minutes
	 * of round trips, and the WordPress insert helper cannot express UNHEX().
	 *
	 * @param array $rows Each entry a two-element array of 16-byte bounds.
	 * @return int|false Rows inserted, or false when the database refused the
	 *                   batch. The caller must abandon the import on false: a
	 *                   failed batch used to count as zero rows, and the import
	 *                   carried on and swapped in a list with a hole in it.
	 */
	public static function insert_import_batch( array $rows, $list = 'blocklist' ) {
		global $wpdb;

		if ( empty( $rows ) ) {
			return 0;
		}

		$import = TFWP_Install::table( $list . '_import' );

		$values = array();
		$args   = array();

		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || 2 !== count( $row ) ) {
				continue;
			}
			$values[] = '(UNHEX(%s),UNHEX(%s))';
			$args[]   = bin2hex( $row[0] );
			$args[]   = bin2hex( $row[1] );
		}

		if ( empty( $values ) ) {
			return 0;
		}

		$sql = "INSERT INTO {$import} (ip_start, ip_end) VALUES " . implode( ',', $values );

		$result = $wpdb->query( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore WordPress.DB

		if ( false === $result || count( $values ) !== (int) $result ) {
			return false;
		}

		return count( $values );
	}

	/**
	 * Merge overlapping ranges in the staging table, including repeats.
	 *
	 * The table is walked in (start, end) order a page at a time, so memory stays
	 * flat however long the list is. Ranges that only touch are left alone.
	 *
	 * @param callable|null $keepalive Called after each page; returning false
	 *                                 abandons the merge.
	 * @return int|false Rows removed, or false when the list could not be merged
	 *                   and so must not be swapped in.
	 */
	public static function merge_import( $keepalive = null ) {
		global $wpdb;

		$import  = TFWP_Install::table( 'blocklist_import' );
		$open    = null; // The range being grown: id, end, grown.
		$cursor  = null; // Last row read: start, end, id.
		$removed = 0;

		do {
			if ( null === $cursor ) {
				$sql = $wpdb->prepare( "SELECT id, HEX(ip_start) AS s, HEX(ip_end) AS e FROM {$import} ORDER BY ip_start, ip_end, id LIMIT %d", self::MERGE_PAGE ); // phpcs:ignore WordPress.DB.PreparedSQL
			} else {
				$sql = $wpdb->prepare(
					"SELECT id, HEX(ip_start) AS s, HEX(ip_end) AS e FROM {$import} WHERE ip_start >= UNHEX(%s) AND (ip_start > UNHEX(%s) OR ip_end > UNHEX(%s) OR (ip_end = UNHEX(%s) AND id > %d)) ORDER BY ip_start, ip_end, id LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
					$cursor[0],
					$cursor[0],
					$cursor[1],
					$cursor[1],
					$cursor[2],
					self::MERGE_PAGE
				);
			}

			$page = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB
			if ( ! is_array( $page ) || ! empty( $wpdb->last_error ) ) {
				return false;
			}

			$read     = count( $page );
			$absorbed = array();
			foreach ( $page as $row ) {
				$cursor = array( $row['s'], $row['e'], (int) $row['id'] );

				if ( null !== $open && strcmp( $row['s'], $open['end'] ) <= 0 ) {
					$absorbed[] = (int) $row['id'];
					if ( strcmp( $row['e'], $open['end'] ) > 0 ) {
						$open['end']   = $row['e'];
						$open['grown'] = true;
					}
					continue;
				}

				// A row that starts past the open range closes it. Its own start
				// is behind the cursor by now, so changing its end cannot make a
				// later page read it again.
				if ( ! self::close_range( $import, $open ) ) {
					return false;
				}
				$open = array(
					'id'    => (int) $row['id'],
					'end'   => $row['e'],
					'grown' => false,
				);
			}

			foreach ( array_chunk( $absorbed, 1000 ) as $ids ) {
				$marks   = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
				$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$import} WHERE id IN ({$marks})", $ids ) ); // phpcs:ignore WordPress.DB
				if ( false === $deleted ) {
					return false;
				}
				$removed += count( $ids );
			}

			if ( null !== $keepalive && false === call_user_func( $keepalive ) ) {
				return false;
			}
		} while ( self::MERGE_PAGE === $read );

		return self::close_range( $import, $open ) ? $removed : false;
	}

	/** Write the new end of a range that absorbed longer neighbours. */
	private static function close_range( $import, $open ) {
		global $wpdb;

		if ( null === $open || ! $open['grown'] ) {
			return true;
		}

		return false !== $wpdb->query( $wpdb->prepare( "UPDATE {$import} SET ip_end = UNHEX(%s) WHERE id = %d", $open['end'], $open['id'] ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Replace the live blocklist with the staged one.
	 *
	 * Both renames are in a single statement because MySQL performs a multi-table
	 * RENAME atomically: there is no instant where the live table name is
	 * missing, so a request arriving mid-swap still gets an answer.
	 *
	 * @return bool
	 */
	public static function swap_import( $list = 'blocklist' ) {
		global $wpdb;

		$live   = TFWP_Install::table( $list );
		$import = TFWP_Install::table( $list . '_import' );
		$old    = $live . '_old';

		$wpdb->query( "DROP TABLE IF EXISTS {$old}" ); // phpcs:ignore WordPress.DB

		$renamed = $wpdb->query( "RENAME TABLE {$live} TO {$old}, {$import} TO {$live}" ); // phpcs:ignore WordPress.DB
		if ( false === $renamed ) {
			return false;
		}

		$wpdb->query( "DROP TABLE IF EXISTS {$old}" ); // phpcs:ignore WordPress.DB

		self::flush_count();
		self::forget_lookups();

		return true;
	}

	/* ---------------------------------------------------- update in place */

	/** More changes than this and replacing the table is the cheaper write. */
	const MAX_CHANGES = 50000;

	/**
	 * Whether the live list can be changed where it is: it holds a merged list
	 * and its engine has transactions, so that a request never sees a list that
	 * is half changed.
	 */
	public static function can_update_in_place( $list = 'blocklist' ) {
		global $wpdb;

		if ( ( 'blocklist' === $list && ! get_option( self::MERGED_OPTION ) ) || 0 === self::table_count( $list ) ) {
			return false;
		}
		$live   = TFWP_Install::table( $list );
		$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like( $live ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

		return is_array( $status ) && 0 === strcasecmp( (string) ( $status['Engine'] ?? '' ), 'InnoDB' );
	}

	/**
	 * Bring the live table to the new list by deleting and inserting only the
	 * ranges that differ, in one transaction.
	 *
	 * @param TFWP_Ranges   $ranges    The new list.
	 * @param callable|null $keepalive Called after each page read; returning
	 *                                 false abandons the update.
	 * @return array|false {rows:int, added:int, removed:int}, or false when
	 *                     nothing was committed and the table should be
	 *                     replaced instead.
	 */
	public static function update_in_place( TFWP_Ranges $ranges, $keepalive = null, $list = 'blocklist' ) {
		global $wpdb;

		$live  = TFWP_Install::table( $list );
		$limit = min( self::MAX_CHANGES, max( 1000, (int) ( self::table_count( $list ) / 2 ) ) );
		$new   = $ranges->merged();
		$add   = array();
		$drop  = array();
		$rows  = 0;

		$cursor = null;
		$page   = array();
		$at     = 0;
		$more   = true;
		$old    = null;
		while ( true ) {
			if ( null === $old ) {
				if ( $at >= count( $page ) && $more ) {
					if ( null !== $keepalive && null !== $cursor && false === call_user_func( $keepalive ) ) {
						return false;
					}
					if ( null === $cursor ) {
						$sql = $wpdb->prepare( "SELECT id, HEX(ip_start) AS s, HEX(ip_end) AS e FROM {$live} ORDER BY ip_start, ip_end, id LIMIT %d", self::MERGE_PAGE ); // phpcs:ignore WordPress.DB.PreparedSQL
					} else {
						$sql = $wpdb->prepare(
							"SELECT id, HEX(ip_start) AS s, HEX(ip_end) AS e FROM {$live} WHERE ip_start >= UNHEX(%s) AND (ip_start > UNHEX(%s) OR ip_end > UNHEX(%s) OR (ip_end = UNHEX(%s) AND id > %d)) ORDER BY ip_start, ip_end, id LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
							$cursor[0],
							$cursor[0],
							$cursor[1],
							$cursor[1],
							$cursor[2],
							self::MERGE_PAGE
						);
					}
					$page = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB
					if ( ! is_array( $page ) || ! empty( $wpdb->last_error ) ) {
						return false;
					}
					$at   = 0;
					$more = self::MERGE_PAGE === count( $page );
				}
				if ( $at < count( $page ) ) {
					$row    = $page[ $at++ ];
					$cursor = array( $row['s'], $row['e'], (int) $row['id'] );
					$old    = array( strtolower( $row['s'] . $row['e'] ), (int) $row['id'] );
				}
			}

			$range = $new->valid() ? implode( '', $new->current() ) : null;
			if ( null === $old && null === $range ) {
				break;
			}
			$order = null === $old ? 1 : ( null === $range ? -1 : strcmp( $old[0], $range ) );
			if ( $order < 0 ) {
				$drop[] = $old[1];
				$old    = null;
			} else {
				if ( $order > 0 ) {
					$add[] = $range;
				} else {
					$old = null;
				}
				++$rows;
				$new->next();
			}
			if ( count( $add ) + count( $drop ) > $limit ) {
				return false;
			}
		}

		$done = array(
			'rows'    => $rows,
			'added'   => count( $add ),
			'removed' => count( $drop ),
		);
		if ( ! $add && ! $drop ) {
			return $done;
		}
		if ( ! self::write_difference( $live, $add, $drop ) ) {
			return false;
		}

		self::flush_count();
		self::forget_lookups();

		return $done;
	}

	private static function write_difference( $live, array $add, array $drop ) {
		global $wpdb;

		// phpcs:disable WordPress.DB
		$connection = $wpdb->get_var( 'SELECT CONNECTION_ID()' );
		if ( false === $wpdb->query( 'START TRANSACTION' ) ) {
			return false;
		}
		$good = true;
		foreach ( array_chunk( $drop, 1000 ) as $ids ) {
			$marks = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			$good  = $good && count( $ids ) === $wpdb->query( $wpdb->prepare( "DELETE FROM {$live} WHERE id IN ({$marks})", $ids ) );
		}
		foreach ( array_chunk( $add, 500 ) as $chunk ) {
			$values = array();
			$args   = array();
			foreach ( $chunk as $range ) {
				$values[] = '(UNHEX(%s),UNHEX(%s))';
				$args[]   = substr( $range, 0, 32 );
				$args[]   = substr( $range, 32, 32 );
			}
			$good = $good && count( $chunk ) === $wpdb->query( $wpdb->prepare( "INSERT INTO {$live} (ip_start, ip_end) VALUES " . implode( ',', $values ), $args ) );
		}
		// WordPress reconnects by itself, which silently ends a transaction.
		if ( ! $good || $connection !== $wpdb->get_var( 'SELECT CONNECTION_ID()' ) || false === $wpdb->query( 'COMMIT' ) ) {
			$wpdb->query( 'ROLLBACK' );
			return false;
		}
		// phpcs:enable WordPress.DB

		return true;
	}

	/**
	 * Throw away a staged import that will not be used.
	 */
	public static function discard_import( $list = 'blocklist' ) {
		global $wpdb;

		$import = TFWP_Install::table( $list . '_import' );

		$wpdb->query( "DROP TABLE IF EXISTS {$import}" ); // phpcs:ignore WordPress.DB
	}
}
