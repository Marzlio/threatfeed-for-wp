<?php
/**
 * Mutual exclusion that actually excludes.
 *
 * The obvious WordPress lock -- get_transient(), then set_transient() -- is two
 * steps, and two requests arriving together both pass the first before either
 * reaches the second. For the sync that meant two runs sharing one staging
 * table, and one of them swapping in a list the other was still writing.
 *
 * This takes the lock with a single INSERT IGNORE on the options table, whose
 * unique key on option_name lets the database pick exactly one winner. It is
 * the same approach core's own upgrader lock uses.
 *
 * Every lock has an owner token. Only the owner can release or extend it, so a
 * run that overran its time and lost the lock cannot delete the lock of the run
 * that replaced it.
 *
 * The rows are read and written directly rather than through get_option(), so a
 * persistent object cache never answers with a lock that has since been freed.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Lock {

	const PREFIX = 'tfwp_lock_';

	/**
	 * Take the lock, or fail immediately.
	 *
	 * @param string $name Short name, e.g. "sync".
	 * @param int    $ttl  Seconds before an abandoned lock may be taken over.
	 * @return string|false Owner token to pass to release(), or false if held.
	 */
	public static function acquire( $name, $ttl ) {
		global $wpdb;

		$option = self::PREFIX . $name;
		$token  = self::token();
		$value  = ( time() + max( 1, (int) $ttl ) ) . ':' . $token;

		$suppress = $wpdb->suppress_errors( true );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				$option,
				$value
			)
		);

		if ( 1 === (int) $inserted ) {
			$wpdb->suppress_errors( $suppress );
			return $token;
		}

		// Held, or left behind by a run that was killed. Take it over only when it
		// has expired, and only if nobody else got there first: the WHERE clause
		// matches the exact value read, so two takeovers cannot both succeed.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$current = $wpdb->get_var(
			$wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $option )
		);

		$taken = 0;
		if ( is_string( $current ) && (int) $current <= time() ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$taken = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
					$value,
					$option,
					$current
				)
			);
		}

		$wpdb->suppress_errors( $suppress );

		return ( 1 === (int) $taken ) ? $token : false;
	}

	/**
	 * Push the expiry out. Returns false if the lock is no longer ours.
	 *
	 * @param string $name
	 * @param string $token
	 * @param int    $ttl
	 * @return bool
	 */
	public static function extend( $name, $token, $ttl ) {
		global $wpdb;

		if ( ! is_string( $token ) || '' === $token ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value LIKE %s",
				( time() + max( 1, (int) $ttl ) ) . ':' . $token,
				self::PREFIX . $name,
				'%:' . $wpdb->esc_like( $token )
			)
		);

		return false !== $updated && self::owned( $name, $token );
	}

	/**
	 * Is the lock still held by this token?
	 */
	public static function owned( $name, $token ) {
		global $wpdb;

		if ( ! is_string( $token ) || '' === $token ) {
			return false;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$current = $wpdb->get_var(
			$wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::PREFIX . $name )
		);

		return is_string( $current ) && substr( $current, -strlen( ':' . $token ) ) === ':' . $token;
	}

	/**
	 * Release the lock if, and only if, this token still owns it.
	 *
	 * @param string $name
	 * @param string $token
	 */
	public static function release( $name, $token ) {
		global $wpdb;

		if ( ! is_string( $token ) || '' === $token ) {
			return;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value LIKE %s",
				self::PREFIX . $name,
				'%:' . $wpdb->esc_like( $token )
			)
		);
	}

	/**
	 * Is somebody holding an unexpired lock? For status screens only: never use
	 * this to decide whether to start work, that is what acquire() is for.
	 */
	public static function held( $name ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$current = $wpdb->get_var(
			$wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::PREFIX . $name )
		);

		return is_string( $current ) && (int) $current > time();
	}

	private static function token() {
		try {
			return bin2hex( random_bytes( 8 ) );
		} catch ( Exception $e ) {
			return md5( uniqid( (string) mt_rand(), true ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand -- last-resort fallback; wp_rand() is not loaded yet when the must-use loader runs.
		}
	}
}
