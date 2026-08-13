<?php
/**
 * Configuration.
 *
 * Anything that decides where the plugin talks or whether it enforces is read
 * from wp-config.php constants in preference to the options table. A database
 * compromise is the common WordPress outcome, and if the API URL and key lived
 * in options an attacker could repoint the plugin at their own server and have
 * it block whoever they liked.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Settings {

	const OPTION = 'tfwp_settings';

	const DEFAULTS = array(
		'mode'                 => 'monitor',
		'min_confidence'       => 90,
		'sync_interval'        => 'tfwp_hourly',
		'lookup_enabled'       => 1,
		'lookup_ttl_listed'    => 43200, // 12 hours
		'lookup_ttl_clean'     => 7200,  // 2 hours
		'report_enabled'       => 1,
		'allowlist'            => array(),
		'block_message'        => 'Access denied.',
		'jails'                => array(),
	);

	/** @var array|null */
	private static $cache = null;

	/**
	 * All settings, constants taking precedence over stored options.
	 */
	public static function all() {
		if ( null !== self::$cache ) {
			return self::$cache;
		}

		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		self::$cache = array_merge( self::DEFAULTS, $stored );
		return self::$cache;
	}

	public static function get( $key, $default = null ) {
		$all = self::all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : $default;
	}

	public static function set( $key, $value ) {
		$all         = self::all();
		$all[ $key ] = $value;
		self::$cache = $all;
		update_option( self::OPTION, $all, false );
	}

	public static function flush() {
		self::$cache = null;
	}

	/**
	 * Base URL of the Threatfeed API, without a trailing slash.
	 */
	public static function api_url() {
		if ( defined( 'TFWP_API_URL' ) && TFWP_API_URL ) {
			return untrailingslashit( TFWP_API_URL );
		}
		return '';
	}

	/**
	 * Client API key. Constant only, never stored in the database.
	 */
	public static function api_key() {
		if ( defined( 'TFWP_API_KEY' ) && TFWP_API_KEY ) {
			return (string) TFWP_API_KEY;
		}
		return '';
	}

	public static function configured() {
		return '' !== self::api_url() && '' !== self::api_key();
	}

	/**
	 * "monitor" logs what would have happened, "enforce" actually blocks.
	 *
	 * Monitor is the default and the constant wins, so a site can be dropped back
	 * to monitor by editing wp-config even if the admin screens are unreachable.
	 */
	public static function mode() {
		if ( defined( 'TFWP_MODE' ) ) {
			$mode = strtolower( (string) TFWP_MODE );
			return in_array( $mode, array( 'monitor', 'enforce' ), true ) ? $mode : 'monitor';
		}
		$mode = strtolower( (string) self::get( 'mode', 'monitor' ) );
		return 'enforce' === $mode ? 'enforce' : 'monitor';
	}

	public static function is_enforcing() {
		return 'enforce' === self::mode();
	}

	/**
	 * CIDRs of proxies permitted to declare the client address.
	 *
	 * Empty means the socket peer is the client, which is the only safe default:
	 * trusting a forwarded header from an untrusted peer lets any visitor claim
	 * any address, and defeats every jail at once.
	 */
	public static function trusted_proxies() {
		if ( ! defined( 'TFWP_TRUSTED_PROXIES' ) || ! TFWP_TRUSTED_PROXIES ) {
			return array();
		}
		$raw = TFWP_TRUSTED_PROXIES;
		if ( is_string( $raw ) ) {
			$raw = explode( ',', $raw );
		}
		if ( ! is_array( $raw ) ) {
			return array();
		}
		return array_values( array_filter( array_map( 'trim', $raw ) ) );
	}

	/**
	 * Header carrying the real client address, consulted only for trusted peers.
	 */
	public static function client_ip_header() {
		if ( defined( 'TFWP_CLIENT_IP_HEADER' ) && TFWP_CLIENT_IP_HEADER ) {
			return strtoupper( str_replace( '-', '_', (string) TFWP_CLIENT_IP_HEADER ) );
		}
		return '';
	}

	public static function min_confidence() {
		$value = (int) self::get( 'min_confidence', 90 );
		return max( 0, min( 100, $value ) );
	}

	/**
	 * Addresses and CIDRs that are never blocked, whatever the feed says.
	 */
	public static function allowlist() {
		$list = self::get( 'allowlist', array() );
		if ( ! is_array( $list ) ) {
			$list = array();
		}

		if ( defined( 'TFWP_ALLOWLIST' ) && TFWP_ALLOWLIST ) {
			$extra = TFWP_ALLOWLIST;
			if ( is_string( $extra ) ) {
				$extra = explode( ',', $extra );
			}
			if ( is_array( $extra ) ) {
				$list = array_merge( $list, array_map( 'trim', $extra ) );
			}
		}

		return array_values( array_unique( array_filter( $list ) ) );
	}

	/**
	 * Per-jail configuration merged over the jail's own defaults.
	 */
	public static function jail( $name, array $defaults ) {
		$all = self::get( 'jails', array() );
		$own = ( is_array( $all ) && isset( $all[ $name ] ) && is_array( $all[ $name ] ) ) ? $all[ $name ] : array();
		return array_merge( $defaults, $own );
	}
}
