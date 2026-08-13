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

		if ( isset( self::$allowlisted[ $ip ] ) ) {
			return self::$allowlisted[ $ip ];
		}

		$result = false;

		$list = TFWP_Settings::allowlist();
		if ( ! empty( $list ) && TFWP_IP::in_ranges( $ip, $list ) ) {
			$result = true;
		}

		// An administrator who is already authenticated is never a threat we can
		// usefully act on, and blocking them is the one outcome with no recovery
		// path through the UI. The function_exists guard matters: in the must-use
		// loader path pluggable.php has not been included yet, so calling this
		// would fatal the site on every request.
		if ( ! $result
			&& function_exists( 'current_user_can' )
			&& function_exists( 'wp_get_current_user' )
			&& current_user_can( 'manage_options' ) ) {
			$result = true;
		}

		self::$allowlisted[ $ip ] = $result;
		return $result;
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
	 * Most recent decisions, newest first.
	 *
	 * @param int $limit
	 * @return array
	 */
	public static function recent( $limit = 50 ) {
		$log = get_option( self::LOG_OPTION, array() );
		if ( ! is_array( $log ) || empty( $log ) ) {
			return array();
		}

		$log   = array_reverse( $log );
		$limit = max( 1, (int) $limit );

		return array_slice( $log, 0, $limit );
	}

	public static function clear_log() {
		delete_option( self::LOG_OPTION );
	}

	/**
	 * Path and query of the current request, trimmed to something loggable.
	 */
	private static function request_path() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return '';
		}
		$uri = (string) wp_unslash( $_SERVER['REQUEST_URI'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		return substr( $uri, 0, 255 );
	}

	/**
	 * Drop the memoised state. Only useful in tests and long-running CLI.
	 */
	public static function reset() {
		self::$disabled    = null;
		self::$allowlisted = array();
	}
}
