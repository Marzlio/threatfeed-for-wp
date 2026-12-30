<?php
/**
 * The ways out.
 *
 * A firewall plugin fails in one direction that matters: locking the owner out
 * of their own site. Everything here exists to make that recoverable without
 * database access, and to make the monitor-mode dry run trustworthy enough that
 * nobody switches enforcement on blind.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Failsafe {

	/** Dropping this file into wp-content halts enforcement with FTP alone. */
	const DISABLE_FILE = 'threatfeed-wp-disabled';

	const LOG_OPTION = 'tfwp_decision_log';
	const LOG_MAX    = 200;

	/** @var bool|null */
	private static $disabled = null;

	/** @var array<string,bool> */
	private static $allowlisted = array();

	/**
	 * Absolute path of the kill-switch file.
	 */
	public static function disable_file() {
		$dir = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
		return rtrim( $dir, '/\\' ) . '/' . self::DISABLE_FILE;
	}

	/**
	 * Is the plugin switched off entirely?
	 *
	 * Two independent switches on purpose. The constant covers "I can edit
	 * wp-config", the file covers "I only have FTP", and neither needs the admin
	 * screens or a working database to work.
	 *
	 * @return bool
	 */
	public static function is_disabled() {
		if ( defined( 'TFWP_DISABLE' ) && TFWP_DISABLE ) {
			return true;
		}

		// Memoised because this is checked on every request and a failed stat on a
		// network filesystem is not free.
		if ( null === self::$disabled ) {
			self::$disabled = file_exists( self::disable_file() );
		}

		return self::$disabled;
	}

	/**
	 * Why enforcement is off, for the admin screen.
	 *
	 * @return string Empty when enforcement is active.
	 */
	public static function disabled_reason() {
		if ( defined( 'TFWP_DISABLE' ) && TFWP_DISABLE ) {
			return 'constant';
		}
		if ( self::is_disabled() ) {
			return 'file';
		}
		return '';
	}

	/**
	 * Is this address exempt from every check?
	 *
	 * @param string $ip
	 * @return bool
	 */
	public static function is_allowlisted( $ip ) {
		if ( ! is_string( $ip ) || '' === $ip ) {
			return false;
		}

		// Only the address-range answer is memoised. Who the user is can change
		// during a request (an application password is recognised late), so that
		// half is asked fresh each time; it is a cookie check, not a query.
		if ( ! isset( self::$allowlisted[ $ip ] ) ) {
			$list                     = TFWP_Settings::allowlist();
			self::$allowlisted[ $ip ] = ! empty( $list ) && TFWP_IP::in_ranges( $ip, $list );
		}

		if ( self::$allowlisted[ $ip ] ) {
			return true;
		}

		// An administrator who is already authenticated is never a threat we can
		// usefully act on, and blocking them is the one outcome with no recovery
		// path through the UI.
		return self::is_logged_in_admin();
	}

	/**
	 * Is the request from a signed-in administrator?
	 *
	 * The firewall asks this on plugins_loaded, before WordPress has worked out
	 * who the user is. Calling current_user_can() there forces that decision
	 * early and pins it for the rest of the request: REST and XML-RPC requests
	 * that authenticate with an application password are only recognised later,
	 * so they were pinned as "nobody" and every one of them failed with 401.
	 *
	 * So before the user is set, the login cookie is checked directly, which
	 * answers the question without deciding anything for WordPress. Once the
	 * user has been set by core, the normal capability check is safe.
	 *
	 * @return bool
	 */
	private static function is_logged_in_admin() {
		if ( function_exists( 'did_action' ) && did_action( 'set_current_user' )
			&& function_exists( 'current_user_can' ) && function_exists( 'wp_get_current_user' ) ) {
			return current_user_can( 'manage_options' );
		}

		// Pluggable functions are not loaded yet on the must-use loader path.
		if ( ! function_exists( 'wp_validate_auth_cookie' ) || ! function_exists( 'user_can' ) ) {
			return false;
		}

		$user_id = (int) wp_validate_auth_cookie( '', 'logged_in' );

		return $user_id > 0 && user_can( $user_id, 'manage_options' );
	}

	/**
	 * Record what was decided, so monitor mode is worth running.
	 *
	 * Kept as a bounded ring in a single non-autoloaded option rather than a
	 * table: this is a debugging aid read only by the admin screen, and it must
	 * not add a table to migrate or grow without limit. The read-modify-write is
	 * racy under concurrency and that is accepted — losing one entry of a
	 * diagnostic log matters less than serialising requests to append to it.
	 *
	 * @param string $action What was decided, e.g. block, would-block, allow.
	 * @param array  $data   Context; ip, reason and source are the useful keys.
	 */
	public static function log( $action, array $data = array() ) {
		try {
			if ( ! apply_filters( 'tfwp_log_decisions', true, $action, $data ) ) {
				return;
			}

			$entry = array_merge(
				array(
					'time'   => time(),
					'action' => (string) $action,
					'mode'   => TFWP_Settings::mode(),
					'ip'     => '',
					'reason' => '',
					'uri'    => self::request_path(),
				),
				$data
			);

			if ( self::log_to_table( $entry ) ) {
				return;
			}

			// The table is created on an admin request after an update. Until
			// then, and on a site where it could not be created, fall back to
			// the old bounded option so nothing stops being recorded.
			$log = get_option( self::LOG_OPTION, array() );
			if ( ! is_array( $log ) ) {
				$log = array();
			}

			$log[] = $entry;
			if ( count( $log ) > self::LOG_MAX ) {
				$log = array_slice( $log, -self::LOG_MAX );
			}

			update_option( self::LOG_OPTION, $log, false );
		} catch ( Throwable $e ) {
			// Logging a decision must never be the thing that breaks the request.
			return;
		}
	}

	/**
	 * Record something a person changed, and who. Kept in the same trail as the
	 * decisions it affects. Never pass a key or a password.
	 *
	 * @param string $action What was changed.
	 * @param string $detail Short description.
	 */
	public static function audit( $action, $detail ) {
		$user = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		if ( $user > 0 ) {
			$who = 'user ' . $user;
		} else {
			$who = ( defined( 'WP_CLI' ) && WP_CLI ) ? 'WP-CLI' : 'the plugin';
		}

		self::log(
			$action,
			array(
				'ip'     => $user > 0 ? TFWP_IP::client_ip() : '',
				'reason' => substr( $detail . ' (by ' . $who . ')', 0, 255 ),
			)
		);
	}

	/**
	 * Most recent decisions, newest first.
	 *
	 * @param int $limit
	 * @return array
	 */
	public static function recent( $limit = 50 ) {
		$limit = max( 1, (int) $limit );

		$rows = self::recent_from_table( $limit );

		// Entries written before the table existed, or while it could not be
		// written, are still in the option. They are older than anything in the
		// table, so they follow it.
		if ( count( $rows ) < $limit ) {
			$log = get_option( self::LOG_OPTION, array() );
			if ( is_array( $log ) && ! empty( $log ) ) {
				$rows = array_merge( $rows, array_reverse( $log ) );
			}
		}

		return array_slice( $rows, 0, $limit );
	}

	public static function clear_log() {
		global $wpdb;

		delete_option( self::LOG_OPTION );

		$table = self::log_table();
		if ( '' !== $table ) {
			$suppress = $wpdb->suppress_errors( true );
			$wpdb->query( "DELETE FROM {$table}" ); // phpcs:ignore WordPress.DB
			$wpdb->suppress_errors( $suppress );
		}
	}

	/* ------------------------------------------------------------- log table */

	/**
	 * Rows kept in the log table. Older ones are removed by the daily cleanup.
	 */
	const LOG_TABLE_MAX = 5000;

	/**
	 * Seconds during which a repeat of the same decision about the same address
	 * is not written again.
	 */
	const LOG_REPEAT_WINDOW = 60;

	/** Decisions an attacker can cause at will, so the ones worth throttling. */
	const LOG_THROTTLED = array( 'block', 'would-block' );

	private static function log_table() {
		return class_exists( 'TFWP_Install' ) ? TFWP_Install::table( 'log' ) : '';
	}

	/**
	 * Append one decision to the log table.
	 *
	 * The log used to be a single option, read, extended and written back on
	 * every decision. Under attack that is one large option write per blocked
	 * request, with concurrent requests overwriting each other's entries, on
	 * the code path that is meant to make an attack cheap. An INSERT is a
	 * fraction of the cost and cannot lose another request's row.
	 *
	 * A flood is throttled too: the same decision about the same address is
	 * written once a minute, checked with one indexed read.
	 *
	 * @param array $entry
	 * @return bool False when the table is not there, so the caller falls back.
	 */
	private static function log_to_table( array $entry ) {
		global $wpdb;

		$table = self::log_table();
		if ( '' === $table ) {
			return false;
		}

		$action = substr( (string) $entry['action'], 0, 40 );
		$ip     = substr( (string) $entry['ip'], 0, 45 );
		$time   = (int) $entry['time'];

		$suppress         = $wpdb->suppress_errors( true );
		$wpdb->last_error = '';

		if ( '' !== $ip && in_array( $action, self::LOG_THROTTLED, true ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$recent = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT 1 FROM {$table} WHERE ip_text = %s AND action = %s AND created_at > %d LIMIT 1", // phpcs:ignore WordPress.DB.PreparedSQL
					$ip,
					$action,
					$time - self::LOG_REPEAT_WINDOW
				)
			);
			if ( null !== $recent ) {
				$wpdb->suppress_errors( $suppress );
				return true;
			}
			if ( '' !== (string) $wpdb->last_error ) {
				// The read failed, most likely because the table is missing.
				$wpdb->suppress_errors( $suppress );
				return false;
			}
		}

		$known = array( 'time', 'action', 'mode', 'ip', 'reason', 'uri' );
		$extra = array_diff_key( $entry, array_flip( $known ) );
		$json  = empty( $extra ) ? '' : (string) wp_json_encode( $extra );
		if ( strlen( $json ) > 2000 ) {
			$json = '';
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (created_at, action, mode, ip_text, reason, uri, extra) VALUES (%d, %s, %s, %s, %s, %s, %s)", // phpcs:ignore WordPress.DB.PreparedSQL
				$time,
				$action,
				substr( (string) $entry['mode'], 0, 10 ),
				$ip,
				substr( (string) $entry['reason'], 0, 255 ),
				substr( (string) $entry['uri'], 0, 255 ),
				$json
			)
		);

		$wpdb->suppress_errors( $suppress );

		return false !== $inserted;
	}

	/**
	 * @param int $limit
	 * @return array[] Newest first, in the same shape log() was given.
	 */
	private static function recent_from_table( $limit ) {
		global $wpdb;

		$table = self::log_table();
		if ( '' === $table ) {
			return array();
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT created_at, action, mode, ip_text, reason, uri, extra FROM {$table} ORDER BY id DESC LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
				max( 1, (int) $limit )
			),
			ARRAY_A
		);
		$wpdb->suppress_errors( $suppress );

		if ( ! is_array( $rows ) ) {
			return array();
		}

		$out = array();
		foreach ( $rows as $row ) {
			$extra = ( '' !== (string) $row['extra'] ) ? json_decode( (string) $row['extra'], true ) : array();
			$out[] = array_merge(
				is_array( $extra ) ? $extra : array(),
				array(
					'time'   => (int) $row['created_at'],
					'action' => (string) $row['action'],
					'mode'   => (string) $row['mode'],
					'ip'     => (string) $row['ip_text'],
					'reason' => (string) $row['reason'],
					'uri'    => (string) $row['uri'],
				)
			);
		}

		return $out;
	}

	/**
	 * Keep the log table bounded. Runs on the daily cleanup.
	 *
	 * @return int Rows removed.
	 */
	public static function prune_log() {
		global $wpdb;

		$table = self::log_table();
		if ( '' === $table ) {
			return 0;
		}

		$max = max( 100, (int) apply_filters( 'tfwp_log_max_rows', TFWP_Settings::log_max_rows() ) );

		$suppress = $wpdb->suppress_errors( true );
		// The id below which everything is surplus: the ($max)th newest row.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$floor   = $wpdb->get_var(
			$wpdb->prepare( "SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", $max ) // phpcs:ignore WordPress.DB.PreparedSQL
		);
		$removed = 0;
		if ( null !== $floor ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$removed = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id <= %d", (int) $floor ) ); // phpcs:ignore WordPress.DB.PreparedSQL
		}
		$wpdb->suppress_errors( $suppress );

		return $removed;
	}

	/**
	 * Path of the current request, trimmed to something loggable.
	 *
	 * The path only. Query strings carry password-reset keys, login nonces,
	 * preview tokens and whatever else a plugin puts in a link, and this log is
	 * a plain option any administrator or database backup can read.
	 */
	private static function request_path() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return '';
		}
		$uri  = (string) wp_unslash( $_SERVER['REQUEST_URI'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$path = strtok( $uri, '?#' );
		return substr( false === $path ? '' : $path, 0, 255 );
	}

	/**
	 * Drop the memoised state. Only useful in tests and long-running CLI.
	 */
	public static function reset() {
		self::$disabled    = null;
		self::$allowlisted = array();
	}
}
