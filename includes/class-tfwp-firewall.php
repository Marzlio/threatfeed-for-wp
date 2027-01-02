<?php
/**
 * Enforcement.
 *
 * The order of the checks is the design. Cheap and local first, network last,
 * and every exit that is not a block is a plain return so the request carries on
 * as though the plugin were not installed:
 *
 *   1. kill switch          no database, no API, nothing
 *   2. allowlist            never block someone we know owns the site
 *   3. local ban table      what our own jails decided
 *   4. local blocklist      one indexed range query, and one for the watch
 *                           list when there is one: a watched address is never
 *                           refused for being listed (4 to 6), only counted
 *   5. cached lookup        free, already answered
 *   6. live lookup          only for requests worth a round trip
 *   7. country rule         where the request comes from
 *   8. crawler rule         what the request says it is
 *
 * In monitor mode the same decision is reached and recorded, then the request is
 * allowed through, so the log shows exactly what enforcement would have done.
 * Manual bans (jail "manual") are the exception: they always 403, because an
 * administrator who blocked an address by hand meant it.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Firewall {

	/** Fallback Retry-After, used when the block has no natural expiry. */
	const RETRY_AFTER = 3600;

	/** @var bool */
	private static $ran = false;

	/** @var array|null */
	private static $decision = null;

	/**
	 * Decide about the current request, and act on it.
	 */
	public static function run() {
		if ( self::$ran ) {
			return;
		}
		self::$ran = true;

		if ( TFWP_Failsafe::is_disabled() ) {
			return;
		}

		// WP-CLI and cron are not visitors. Blocking them would mean a banned
		// address in the bans table could stop the site's own maintenance work.
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}
		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return;
		}
		if ( function_exists( 'wp_installing' ) && wp_installing() ) {
			return;
		}

		$ip = TFWP_IP::client_ip();
		if ( '' === $ip ) {
			return;
		}

		// Before anything else, and before wp-login.php in particular: an
		// allowlisted address is never blocked, whatever the feed or the jails say.
		if ( TFWP_Failsafe::is_allowlisted( $ip ) ) {
			return;
		}

		$decision = self::evaluate( $ip );
		if ( empty( $decision['block'] ) ) {
			// Let through, so count it if the owner asked to see these.
			if ( TFWP_Store::is_watched( $ip ) ) {
				TFWP_Stats::record_watch( $ip );
			}
			return;
		}

		self::$decision = $decision;

		$manual = ( 'local_ban' === $decision['source'] && 'manual' === (string) $decision['jail'] );

		if ( ! TFWP_Settings::is_enforcing() && ! $manual ) {
			// Monitor mode. The point of the whole exercise: prove the address
			// resolution and the sources are right before anyone gets turned away.
			// Manual bans still 403: those rows exist because an administrator
			// asked for them, not because a jail tripped.
			TFWP_Failsafe::log(
				'would-block',
				array(
					'ip'     => $ip,
					'reason' => $decision['reason'],
					'source' => $decision['source'],
					'uri'    => self::request_kind(),
				)
			);
			TFWP_Stats::record( $ip, $decision['source'], false );
			TFWP_WP_Day::decision( $decision['source'], $decision['jail'], false );
			return;
		}

		self::refuse( $ip, $decision );
	}

	/**
	 * Refuse the request that has just earned a ban, so it is not served while
	 * only the next one is turned away.
	 *
	 * The same exits as run(): the kill switch, the command line, cron, the
	 * installer, the allowlist and signed-in administrators. Only a jail that
	 * enforces writes a ban, so nothing reaches this in monitor mode.
	 *
	 * @param string $actor The actor the jail banned: an IPv4 address or an IPv6 /64.
	 */
	public static function refuse_tripped( $actor ) {
		if ( TFWP_Failsafe::is_disabled()
			|| ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() )
			|| ( function_exists( 'wp_installing' ) && wp_installing() )
		) {
			return;
		}

		// A jail that counts at the end of a request has no request left to
		// refuse: the response has been produced, and exiting here would cut off
		// other shutdown work.
		if ( function_exists( 'doing_action' ) && doing_action( 'shutdown' ) ) {
			return;
		}

		// A jail can be told about an address other than the visitor's.
		$ip = TFWP_IP::client_ip();
		if ( '' === $ip || TFWP_IP::actor( $ip ) !== $actor || TFWP_Failsafe::is_allowlisted( $ip ) ) {
			return;
		}

		$decision = self::ban_decision( $ip );
		if ( empty( $decision['block'] ) ) {
			return;
		}

		self::$decision = $decision;
		self::refuse( $ip, $decision );
	}

	/**
	 * Log, count and turn away.
	 *
	 * @param string $ip
	 * @param array  $decision
	 */
	private static function refuse( $ip, array $decision ) {
		TFWP_Failsafe::log(
			'block',
			array(
				'ip'     => $ip,
				'reason' => $decision['reason'],
				'source' => $decision['source'],
				'uri'    => self::request_kind(),
			)
		);

		TFWP_Stats::record( $ip, $decision['source'], true );
		TFWP_WP_Day::decision( $decision['source'], $decision['jail'], true );

		self::block( $decision );
	}

	/**
	 * Why this address would be blocked, without acting on it.
	 *
	 * Public so the admin screen and WP-CLI can test an address, which is the
	 * only honest way to answer "would this visitor be turned away?".
	 *
	 * @param string $ip
	 * @return array {block:bool, source:string, reason:string, retry_after:int, jail:string}
	 */
	public static function evaluate( $ip ) {
		$allow = array(
			'block'       => false,
			'source'      => '',
			'reason'      => '',
			'retry_after' => 0,
			'jail'        => '',
		);

		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return $allow;
		}

		$ban = self::ban_decision( $ip );
		if ( null !== $ban ) {
			return $ban;
		}

		// The watch list wins over the blocklist and over lookups. Everything else
		// treats a watched address like any other.
		$watched = TFWP_Store::is_watched( $ip );

		if ( ! $watched && TFWP_Store::is_blocked( $ip ) ) {
			return self::deny( 'blocklist', 'On the synced Threatfeed blocklist', self::RETRY_AFTER );
		}

		if ( self::load_lookup() ) {
			$cached = TFWP_Lookup::cached( $ip );

			if ( true === $cached && ! $watched ) {
				return self::deny( 'lookup_cache', 'Listed upstream (cached verdict)', self::RETRY_AFTER );
			}

			// The only network call on the request path, and only for requests
			// where a few hundred milliseconds is worth spending. An ordinary page
			// view never reaches this, and a cached "clean" verdict skips it too.
			if ( null === $cached && ( self::is_high_value() || self::needs_country( $ip ) ) && true === TFWP_Lookup::check( $ip ) && ! $watched ) {
				return self::deny( 'lookup', 'Listed upstream', self::RETRY_AFTER );
			}
		}

		// Last, and only for an address nothing above had an opinion on. The
		// country comes from the web server or from the lookup just made, never
		// from a call of its own.
		$country = TFWP_Country::verdict( $ip, self::is_high_value() );
		if ( '' !== $country ) {
			return self::deny( 'country', TFWP_Country::reason( $country ), self::RETRY_AFTER );
		}

		// A crawler is known by what the request says, not by its address, so
		// this only has an answer for the visitor making the current request.
		if ( TFWP_IP::client_ip() === $ip ) {
			$crawler = TFWP_Crawlers::verdict();
			if ( '' !== $crawler ) {
				return self::deny( 'crawler', $crawler, self::RETRY_AFTER );
			}
		}

		return $allow;
	}

	/**
	 * Is a lookup needed to learn the country behind a comment or form post?
	 *
	 * Only when the country rule covers this request and nothing but the
	 * Threatfeed server can say where it comes from.
	 *
	 * @param string $ip
	 * @return bool
	 */
	private static function needs_country( $ip ) {
		return TFWP_IP::client_ip() === $ip
			&& TFWP_Country::covers_form_request()
			&& '' === TFWP_Country::source()['name'];
	}

	/**
	 * The decision for an address this site has banned, or null when it has not.
	 *
	 * @param string $ip
	 * @return array|null
	 */
	private static function ban_decision( $ip ) {
		$ban = TFWP_Store::local_ban( $ip );
		if ( ! is_array( $ban ) ) {
			return null;
		}

		return self::deny(
			'local_ban',
			sprintf(
				'Banned locally by the %s jail%s',
				(string) $ban['jail'],
				empty( $ban['reason'] ) ? '' : ': ' . (string) $ban['reason']
			),
			max( 60, (int) $ban['expires_at'] - time() ),
			(string) $ban['jail']
		);
	}

	/**
	 * @param string $source
	 * @param string $reason
	 * @param int    $retry_after
	 * @param string $jail
	 * @return array
	 */
	private static function deny( $source, $reason, $retry_after, $jail = '' ) {
		$decision = array(
			'block'       => true,
			'source'      => $source,
			'reason'      => $reason,
			'retry_after' => (int) $retry_after,
			'jail'        => (string) $jail,
		);

		/**
		 * Last word on whether a request is blocked.
		 *
		 * Returning false here allows the request; the decision is still logged,
		 * so an override remains visible in monitor and enforce alike.
		 */
		$decision['block'] = (bool) apply_filters( 'tfwp_should_block', true, $source, $reason );

		return $decision;
	}

	/**
	 * The decision reached for this request, if any.
	 *
	 * @return array|null
	 */
	public static function last_decision() {
		return self::$decision;
	}

	/**
	 * Is this a request worth a live lookup?
	 *
	 * Authentication, XML-RPC and REST writes are where a listed address does
	 * real damage, and they are a rounding error in traffic terms. Page views are
	 * excluded outright: adding an API call to every hit would make the plugin
	 * the slowest thing on the site.
	 *
	 * @return bool
	 */
	public static function is_high_value() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$path   = self::request_path();
		$writes = array( 'POST', 'PUT', 'PATCH', 'DELETE' );

		$high = false;

		if ( 'POST' === $method && self::path_is( $path, 'wp-login.php' ) ) {
			$high = true;
		} elseif ( self::path_is( $path, 'xmlrpc.php' ) ) {
			$high = true;
		} elseif ( in_array( $method, $writes, true ) && self::is_rest_path( $path ) ) {
			$high = true;
		}

		return (bool) apply_filters( 'tfwp_high_value_request', $high, $path, $method );
	}

	private static function request_path() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return '';
		}

		$uri  = (string) wp_unslash( $_SERVER['REQUEST_URI'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$path = wp_parse_url( $uri, PHP_URL_PATH );

		return is_string( $path ) ? $path : '';
	}

	/**
	 * What kind of request was refused, for the activity log. The path itself
	 * is not kept: it can hold names, addresses and one-time keys.
	 */
	private static function request_kind() {
		$path = self::request_path();

		if ( self::path_is( $path, 'wp-login.php' ) ) {
			return 'sign-in page';
		}
		if ( self::path_is( $path, 'xmlrpc.php' ) ) {
			return 'XML-RPC';
		}
		if ( self::path_is( $path, 'wp-comments-post.php' ) ) {
			return 'comment form';
		}
		if ( self::is_rest_path( $path ) ) {
			return 'REST API';
		}
		return false !== strpos( $path, '/wp-admin/' ) ? 'admin area' : 'other page';
	}

	private static function path_is( $path, $file ) {
		return ( '' !== $path && substr( $path, -strlen( '/' . $file ) ) === '/' . $file ) || $path === $file;
	}

	/**
	 * Both REST shapes: the pretty route and the query fallback used when
	 * permalinks are off.
	 */
	private static function is_rest_path( $path ) {
		if ( false !== strpos( $path, '/wp-json/' ) || '/wp-json' === $path ) {
			return true;
		}

		if ( isset( $_GET['rest_route'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification
			return true;
		}

		// The raw query string as well, because this can run from the must-use
		// loader where nothing has normalised the request yet, and some server
		// configurations hand the route through in a form PHP has not populated
		// into $_GET.
		$query = isset( $_SERVER['QUERY_STRING'] ) ? (string) wp_unslash( $_SERVER['QUERY_STRING'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		if ( '' === $query && ! empty( $_SERVER['REQUEST_URI'] ) ) {
			$query = (string) wp_parse_url( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), PHP_URL_QUERY ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		}

		return '' !== $query && false !== strpos( $query, 'rest_route=' );
	}

	/**
	 * Pull in the lookup class, which the core loader deliberately leaves out.
	 *
	 * The must-use loader only requires what a block decision needs, and a lookup
	 * is optional; loading it here keeps that path small without making the
	 * cached verdict unavailable.
	 *
	 * @return bool
	 */
	private static function load_lookup() {
		if ( ! class_exists( 'TFWP_Lookup' ) ) {
			$file = __DIR__ . '/class-tfwp-lookup.php';
			if ( ! is_readable( $file ) ) {
				return false;
			}
			require_once $file;
		}

		return class_exists( 'TFWP_Lookup' );
	}

	/* ------------------------------------------------------------------ output */

	/**
	 * Turn the request away.
	 *
	 * Raw headers and a minimal body rather than wp_die(): this runs from the
	 * must-use loader as well, where the theme, translations and the die handler
	 * are all still unavailable, and a blocked request should not be loading them
	 * anyway.
	 *
	 * @param array $decision
	 */
	private static function block( array $decision ) {
		$retry   = ( $decision['retry_after'] > 0 ) ? (int) $decision['retry_after'] : self::RETRY_AFTER;
		$message = (string) TFWP_Settings::get( 'block_message', 'Access denied.' );

		// Someone locked out for mistyping a password is the one blocked visitor
		// who is probably a customer. Tell them what happened and for how long.
		if ( 'local_ban' === $decision['source'] && 'login_fail' === (string) $decision['jail'] && TFWP_Settings::get( 'login_attempts_notice', 1 ) ) {
			$minutes = max( 1, (int) ceil( $retry / 60 ) );
			$message = sprintf( 'Too many failed login attempts from your address. Try again in %d minute%s.', $minutes, 1 === $minutes ? '' : 's' );
		}

		do_action( 'tfwp_blocked', $decision );

		if ( ! headers_sent() ) {
			header( 'HTTP/1.1 403 Forbidden', true, 403 );
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Retry-After: ' . $retry );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
			header( 'X-Robots-Tag: noindex, nofollow', true );
		}

		echo '<!DOCTYPE html><html><head><meta name="robots" content="noindex,nofollow"><title>403 Forbidden</title></head><body><p>'
			. esc_html( $message )
			. '</p></body></html>';

		exit;
	}
}
