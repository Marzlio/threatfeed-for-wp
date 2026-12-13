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
		'mode'                  => 'monitor',
		'min_confidence'        => 90,
		'sync_interval'         => 'tfwp_hourly',
		'lookup_enabled'        => 1,
		'lookup_ttl_listed'     => 43200, // 12 hours
		'lookup_ttl_clean'      => 7200,  // 2 hours
		'report_enabled'        => 1,
		'report_blocks'         => 1,
		'summary_email'         => 0,
		'summary_recipients'    => '',
		'log_max_rows'          => 5000,
		'event_retention_days'  => 7,
		'blocked_countries'     => array(),
		'allowed_countries'     => array(),
		'country_mode'          => 'block',
		'country_unknown'       => 'allow',
		'country_scope'         => 'login',
		'country_source'        => 'threatfeed',
		'country_header'        => 'TF_COUNTRY',
		'crawler_groups'        => array(),
		'login_plain_errors'    => 1,
		'login_attempts_notice' => 1,
		'login_challenge'       => 0,
		'vuln_check'            => 1,
		'vuln_email'            => 0,
		'allowlist'             => array(),
		'block_message'         => 'Access denied.',
		'jails'                 => array(),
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
		if ( '' !== self::api_url_problem() ) {
			return '';
		}
		return untrailingslashit( trim( (string) TFWP_API_URL ) );
	}

	/**
	 * Why TFWP_API_URL cannot be used, or '' when it is fine.
	 *
	 * Every request carries the API key and brings back the list of addresses
	 * this site will block. Over plain http anyone on the path can read the key
	 * and rewrite the list, so http is refused unless TFWP_ALLOW_HTTP_API says
	 * the link is private (a Threatfeed container on the same Docker network).
	 *
	 * @return string
	 */
	public static function api_url_problem() {
		if ( ! defined( 'TFWP_API_URL' ) || ! TFWP_API_URL ) {
			return 'TFWP_API_URL is not set in wp-config.php.';
		}

		$url    = trim( (string) TFWP_API_URL );
		$parts  = wp_parse_url( $url );
		$scheme = is_array( $parts ) && isset( $parts['scheme'] ) ? strtolower( $parts['scheme'] ) : '';

		if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return 'TFWP_API_URL is not a valid http(s) address.';
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return 'TFWP_API_URL must not contain a username or password.';
		}
		if ( isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
			return 'TFWP_API_URL must be the base address only, with no query string.';
		}
		if ( 'http' === $scheme && ! ( defined( 'TFWP_ALLOW_HTTP_API' ) && TFWP_ALLOW_HTTP_API ) ) {
			return 'TFWP_API_URL must start with https://. The API key and the blocklist would otherwise travel unencrypted. For a private link, define TFWP_ALLOW_HTTP_API as true.';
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
	 * What is stopping the plugin from talking to the API, or '' when nothing is.
	 *
	 * @return string
	 */
	public static function configuration_problem() {
		$problem = self::api_url_problem();
		if ( '' !== $problem ) {
			return $problem;
		}
		if ( '' === self::api_key() ) {
			return 'TFWP_API_KEY is not set in wp-config.php.';
		}
		return '';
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
	 * Rows kept in the decision log.
	 */
	public static function log_max_rows() {
		return max( 100, min( 200000, (int) self::get( 'log_max_rows', 5000 ) ) );
	}

	/**
	 * Seconds a jail hit is kept for the admin screens. The jails themselves
	 * only ever look at the last few minutes.
	 */
	public static function event_retention() {
		return max( 1, min( 90, (int) self::get( 'event_retention_days', 7 ) ) ) * DAY_IN_SECONDS;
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
