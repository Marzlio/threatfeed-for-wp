<?php
/**
 * Live lookups against the API, with local caching.
 *
 * The synced blocklist can lag new reports, so an address can be known
 * upstream and absent locally. A lookup closes that gap, but it is a network
 * call on the request path: it is only ever made for requests that justify it,
 * and both answers are cached so a repeat visitor costs nothing.
 *
 * Three-valued on purpose. Null means "we do not know", and every caller has to
 * treat that as permission to continue, because the alternative is a site that
 * blocks its own visitors whenever the API is unreachable.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Lookup {

	const CACHE_PREFIX = 'tfwp_lk_';

	/** @var array<string,bool|null> */
	private static $memo = array();

	/**
	 * Is this address listed upstream?
	 *
	 * @param string $ip
	 * @return bool|null True listed, false clean, null unknown.
	 */
	public static function check( $ip ) {
		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return null;
		}

		if ( ! TFWP_Settings::get( 'lookup_enabled', 1 ) ) {
			return null;
		}
		$scope = self::scope();
		if ( isset( self::$memo[ $ip ] ) && self::$memo[ $ip ][0] === $scope ) {
			return self::$memo[ $ip ][1];
		}

		$cached = self::cached( $ip );
		if ( null !== $cached ) {
			self::$memo[ $ip ] = array( $scope, $cached );
			return $cached;
		}

		if ( ! self::available() || ! TFWP_IP::is_public( $ip ) ) {
			return null;
		}

		$results = TFWP_API::lookup( array( $ip ) );
		if ( is_wp_error( $results ) || ! isset( $results[ $ip ] ) || ! is_array( $results[ $ip ] ) ) {
			// No verdict is cached on failure. Caching "unknown" would mean an
			// outage suppressed lookups for hours after it ended, and the circuit
			// breaker in the API client already stops us retrying in a tight loop.
			self::$memo[ $ip ] = array( $scope, null );
			return null;
		}

		$row = $results[ $ip ];

		// Only a real true or false is a verdict. Anything else -- a missing
		// field, a string, an error object that happens to carry the address --
		// is "unknown", and unknown must never be cached as "listed" for twelve
		// hours or "clean" for two.
		if ( ! array_key_exists( 'listed', $row ) || ! is_bool( $row['listed'] ) ) {
			self::$memo[ $ip ] = array( $scope, null );
			return null;
		}

		$listed = $row['listed'];

		self::remember( $ip, $listed, $row );
		self::$memo[ $ip ] = array( $scope, $listed );

		return $listed;
	}

	/**
	 * The cached verdict only, with no network call.
	 *
	 * The firewall consults this on every request; check() is reserved for the
	 * handful of requests worth a round trip.
	 *
	 * @param string $ip
	 * @return bool|null
	 */
	public static function cached( $ip ) {
		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return null;
		}

		// Switching lookups off has to stop them being enforced, not just stop
		// new ones being made: a verdict cached before the switch would otherwise
		// keep blocking for up to twelve hours with no way to see why.
		if ( ! TFWP_Settings::get( 'lookup_enabled', 1 ) ) {
			return null;
		}

		$entry = self::cached_details( $ip );
		if ( ! is_array( $entry ) || ! isset( $entry['listed'] ) ) {
			return null;
		}

		// Stored as an array rather than a bare 0 or 1 because get_transient
		// returns false for a missing value, which would be indistinguishable
		// from a cached "clean".
		return (bool) $entry['listed'];
	}

	/**
	 * The full cached row, for the admin screen and WP-CLI.
	 *
	 * @param string $ip
	 * @return array|null
	 */
	public static function cached_details( $ip ) {
		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return null;
		}

		$entry = get_transient( self::key( $ip ) );
		if ( ! is_array( $entry ) || ( $entry['scope'] ?? null ) !== self::scope() ) {
			return null;
		}
		unset( $entry['scope'] );
		return $entry;
	}

	private static function scope() {
		return hash_hmac( 'sha256', TFWP_Settings::api_url() . '|' . TFWP_Settings::min_confidence(), TFWP_Settings::api_key() );
	}

	/**
	 * Can a lookup be attempted at all?
	 *
	 * @return bool
	 */
	public static function available() {
		if ( ! TFWP_Settings::get( 'lookup_enabled', 1 ) ) {
			return false;
		}
		if ( ! TFWP_Settings::configured() ) {
			return false;
		}

		return ! TFWP_API::breaker_open( 'lookup' );
	}

	/**
	 * Cache a verdict.
	 *
	 * Listed answers are held far longer than clean ones: an address that is
	 * attacking is likely to keep attacking, while a clean answer going stale
	 * means missing an attacker who was listed five minutes later.
	 *
	 * @param string $ip
	 * @param bool   $listed
	 * @param array  $row Raw API row, trimmed to the fields worth keeping.
	 */
	private static function remember( $ip, $listed, array $row = array() ) {
		$ttl = $listed
			? (int) TFWP_Settings::get( 'lookup_ttl_listed', 43200 )
			: (int) TFWP_Settings::get( 'lookup_ttl_clean', 7200 );

		$ttl = max( 60, $ttl );

		$entry = array(
			'listed'     => $listed ? 1 : 0,
			'checked_at' => time(),
			'scope'      => self::scope(),
			'feed'       => isset( $row['feed'] ) ? substr( (string) $row['feed'], 0, 64 ) : '',
			'confidence' => isset( $row['confidence'] ) ? (int) $row['confidence'] : 0,
			'country'    => isset( $row['country'] ) ? substr( (string) $row['country'], 0, 8 ) : '',
		);

		set_transient( self::key( $ip ), $entry, $ttl );
	}

	/**
	 * Drop a cached verdict, so the next check asks upstream again.
	 *
	 * @param string $ip
	 */
	public static function forget( $ip ) {
		unset( self::$memo[ $ip ] );
		delete_transient( self::key( $ip ) );
	}

	/**
	 * Transient name for an address.
	 *
	 * Hashed because transient names are limited to 172 characters and an IPv6
	 * address with a long prefix is awkward to sanitise; the hash also keeps the
	 * options table free of readable visitor addresses.
	 */
	private static function key( $ip ) {
		return self::CACHE_PREFIX . md5( (string) $ip );
	}
}
