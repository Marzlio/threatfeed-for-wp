<?php
/**
 * Configuration.
 *
 * Anything that decides where the plugin talks or whether it enforces is read
 * from wp-config.php constants in preference to the options table. A database
 * compromise is the common WordPress outcome, and if the API URL and key lived
 * in options as plain values an attacker could repoint the plugin at their own
 * server and have it block whoever they liked.
 *
 * The server address and key may also be entered in the admin screens, for
 * sites whose owners cannot edit wp-config.php. Those are kept sealed by
 * TFWP_Connection, which is what stops a database write from replacing them.
 * A constant always wins over a stored value.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Settings {

	const OPTION = 'tfwp_settings';

	/** Network-level release channel on multisite. */
	const CHANNEL_OPTION = 'tfwp_release_channel';

	const DEFAULTS = array(
		'mode'                  => 'monitor',
		'min_confidence'        => 90,
		'sync_interval'         => 'tfwp_hourly',
		'lookup_enabled'        => 1,
		'lookup_ttl_listed'     => 43200, // 12 hours
		'lookup_ttl_clean'      => 7200,  // 2 hours
		'report_enabled'        => 1,
		'report_blocks'         => 1,
		// Count listed visitors from excluded countries, without blocking them.
		'watch_enabled'         => 1,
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
		'vuln_exclude'          => array(),
		'vuln_approval'         => 0, // 1: only wordpress.org and approved software is sent.
		'vuln_approved'         => array(),
		'allowlist'             => array(),
		'block_message'         => 'Access denied.',
		'jails'                 => array(),
		// full: GitHub's latest non-prerelease. prerelease: newest release,
		// including GitHub prereleases. Auto-updates stay a separate switch.
		'release_channel'       => 'full',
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
	 * Fingerprints of the options used to build this request. The report
	 * worker checks them against the database in the write itself. Verify
	 * both PHP caches as well, since they may predate the option cache.
	 *
	 * @return array|null Option name to digest (null for absent), or null on drift.
	 */
	public static function report_option_hashes() {
		$stored = get_option( self::OPTION, null );
		if ( ( null !== $stored && ! is_array( $stored ) )
			|| self::all() !== array_merge( self::DEFAULTS, $stored ?? array() ) ) {
			return null;
		}
		$hashes = array( self::OPTION => null === $stored ? null : hash( 'sha256', maybe_serialize( $stored ) ) );
		if ( ! defined( 'WP_HOME' ) || ! WP_HOME ) {
			$hashes['home'] = hash( 'sha256', (string) get_option( 'home' ) );
		}
		if ( 'settings' === self::api_url_source() || 'settings' === self::api_key_source() ) {
			$sealed = get_option( TFWP_Connection::OPTION, '' );
			$opened = is_string( $sealed ) ? TFWP_Connection::open( $sealed ) : null;
			$cached = TFWP_Connection::get();
			if ( ! $opened || $cached['key'] !== $opened['key'] || $cached['url'] !== $opened['url'] ) {
				return null;
			}
			$hashes[ TFWP_Connection::OPTION ] = hash( 'sha256', $sealed );
			if ( 'database' === TFWP_Connection::protected_by() ) {
				$hashes[ TFWP_Connection::SECRET_OPTION ] = hash( 'sha256', (string) get_option( TFWP_Connection::SECRET_OPTION, '' ) );
			}
		}
		return $hashes;
	}

	/**
	 * Base URL of the Threatfeed API, without a trailing slash.
	 */
	public static function api_url() {
		if ( '' !== self::api_url_problem() ) {
			return '';
		}
		return untrailingslashit( trim( self::api_url_raw() ) );
	}

	/**
	 * Where the server address comes from: "wp-config", "settings" or "" when
	 * there is none.
	 *
	 * @return string
	 */
	public static function api_url_source() {
		if ( defined( 'TFWP_API_URL' ) && TFWP_API_URL ) {
			return 'wp-config';
		}
		return '' !== TFWP_Connection::get()['url'] ? 'settings' : '';
	}

	/**
	 * Where the API key comes from: "wp-config", "settings" or "".
	 *
	 * @return string
	 */
	public static function api_key_source() {
		if ( defined( 'TFWP_API_KEY' ) && TFWP_API_KEY ) {
			return 'wp-config';
		}
		return '' !== TFWP_Connection::get()['key'] ? 'settings' : '';
	}

	/**
	 * The address as given, before any checking.
	 */
	private static function api_url_raw() {
		if ( defined( 'TFWP_API_URL' ) && TFWP_API_URL ) {
			return (string) TFWP_API_URL;
		}
		return (string) TFWP_Connection::get()['url'];
	}

	/**
	 * Why the server address cannot be used, or '' when it is fine.
	 *
	 * Every request carries the API key and brings back the list of addresses
	 * this site will block. Over plain http anyone on the path can read the key
	 * and rewrite the list, so http is refused unless TFWP_ALLOW_HTTP_API says
	 * the link is private (a Threatfeed container on the same Docker network).
	 *
	 * @return string
	 */
	public static function api_url_problem() {
		$source = self::api_url_source();
		if ( '' === $source ) {
			if ( 'unreadable' === TFWP_Connection::get()['state'] ) {
				return 'The saved server address and API key can no longer be read, most likely because the secret keys in wp-config.php were changed. Enter them again under Threatfeed, Settings.';
			}
			return 'The Threatfeed server address is not set. Enter it under Threatfeed, Settings, or define TFWP_API_URL in wp-config.php.';
		}

		return self::check_api_url( self::api_url_raw(), 'wp-config' === $source ? 'TFWP_API_URL' : 'The server address' );
	}

	/**
	 * Check one address. Used for the configured one and for one about to be saved.
	 *
	 * @param string $url
	 * @param string $name What to call it in the message.
	 * @return string '' when it is fine.
	 */
	public static function check_api_url( $url, $name = 'The server address' ) {
		$url    = trim( (string) $url );
		$parts  = wp_parse_url( $url );
		$scheme = is_array( $parts ) && isset( $parts['scheme'] ) ? strtolower( $parts['scheme'] ) : '';

		if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return $name . ' is not a valid http(s) address.';
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return $name . ' must not contain a username or password.';
		}
		if ( isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
			return $name . ' must be the base address only, with no query string.';
		}
		if ( 'http' === $scheme && ! ( defined( 'TFWP_ALLOW_HTTP_API' ) && TFWP_ALLOW_HTTP_API ) ) {
			return $name . ' must start with https://. The API key and the blocklist would otherwise travel unencrypted. For a private link, define TFWP_ALLOW_HTTP_API as true.';
		}

		return '';
	}

	/**
	 * Client API key. The wp-config.php constant, or the one saved in the admin
	 * screens, which is kept sealed and never as plain text.
	 */
	public static function api_key() {
		if ( defined( 'TFWP_API_KEY' ) && TFWP_API_KEY ) {
			return (string) TFWP_API_KEY;
		}
		return (string) TFWP_Connection::get()['key'];
	}

	/**
	 * Where to tell someone to look when the server refuses the key.
	 *
	 * @return string
	 */
	public static function api_key_place() {
		return 'wp-config' === self::api_key_source()
			? 'TFWP_API_KEY in wp-config.php'
			: 'the API key under Threatfeed, Settings';
	}

	/**
	 * Where to tell someone to look when the address is wrong.
	 *
	 * @return string
	 */
	public static function api_url_place() {
		return 'wp-config' === self::api_url_source()
			? 'TFWP_API_URL'
			: 'the server address under Threatfeed, Settings,';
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
			return 'The Threatfeed API key is not set. Enter it under Threatfeed, Settings, or define TFWP_API_KEY in wp-config.php.';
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
	 * The channel stored for this site or network, ignoring wp-config.php.
	 *
	 * Shown on the settings screen so removing TFWP_RELEASE_CHANNEL does not
	 * leave the saved value silently opted in.
	 *
	 * @return string full or prerelease
	 */
	public static function saved_release_channel() {
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			$channel = get_site_option( self::CHANNEL_OPTION, 'full' );
		} else {
			$channel = self::get( 'release_channel', 'full' );
		}
		return self::normalize_channel( $channel );
	}

	/**
	 * Store the release channel. On multisite this is one network-level value.
	 *
	 * @param string $channel
	 */
	public static function set_release_channel( $channel ) {
		$channel = self::normalize_channel( $channel );
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			update_site_option( self::CHANNEL_OPTION, $channel );
			return;
		}
		self::set( 'release_channel', $channel );
	}

	/**
	 * Which GitHub releases this site is offered: "full" or "prerelease".
	 *
	 * Default is the latest full release. TFWP_RELEASE_CHANNEL in wp-config.php
	 * wins, so a controlled install can put a site on pre-release without using
	 * the settings screen. Auto-updates remain WordPress's own per-site switch.
	 *
	 * @return string
	 */
	public static function release_channel() {
		if ( defined( 'TFWP_RELEASE_CHANNEL' ) && TFWP_RELEASE_CHANNEL ) {
			return self::normalize_channel( TFWP_RELEASE_CHANNEL );
		}
		return self::saved_release_channel();
	}

	/**
	 * @param mixed $channel
	 * @return string
	 */
	private static function normalize_channel( $channel ) {
		$channel = strtolower( trim( (string) $channel ) );
		if ( in_array( $channel, array( 'prerelease', 'pre-release', 'pre' ), true ) ) {
			return 'prerelease';
		}
		return 'full';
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
