<?php
/**
 * Too many requests, whatever they are for.
 *
 * The other jails each recognise one kind of abuse. This one recognises none:
 * it counts requests that reach PHP and acts on an address that makes far more
 * of them than a person or a well-behaved crawler does. It catches the scraper
 * walking every product page and the tool hammering search, neither of which
 * trips anything else.
 *
 * Off by default. A threshold that suits one site turns away another's
 * customers, so it is switched on deliberately, in monitor first.
 *
 * It does not write a row per request like the other jails; at this volume
 * that would be the load it is meant to prevent. Requests are counted in
 * ten-second buckets, one upsert and one indexed read each.
 *
 * Trips are not reported upstream. A fast client is a nuisance to this site,
 * not evidence of an attacker worth every other site blocking.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_Rate_Limit extends TFWP_Jail {

	/** Seconds per counting bucket. */
	const BUCKET = 10;

	/** Search engines whose crawlers are checked by reverse DNS before a ban. */
	const CRAWLERS = array(
		'googlebot'   => array( '.googlebot.com', '.google.com' ),
		'bingbot'     => array( '.search.msn.com' ),
		'duckduckbot' => array( '.duckduckgo.com' ),
		'applebot'    => array( '.applebot.apple.com' ),
		'yandex'      => array( '.yandex.ru', '.yandex.net', '.yandex.com' ),
	);

	public function name() {
		return 'rate_limit';
	}

	public function label() {
		return 'Request rate';
	}

	public function description() {
		return 'Counts every request from a visitor who is not signed in. Off by default: set the threshold above your busiest real visitor and run it in monitor first. Verified search engine crawlers are not banned.';
	}

	public function defaults() {
		return array_merge(
			parent::defaults(),
			array(
				'enabled'     => 0,
				// Four requests a second, sustained for a minute.
				'threshold'   => 240,
				'window'      => 60,
				'ban_ttl'     => 600,   // 10 minutes
				'ban_ttl_max' => 86400, // 1 day
			)
		);
	}

	protected function reports_upstream() {
		return false;
	}

	public function register() {
		// On init rather than straight away: who the user is has been settled
		// by then, and signed-in users are not counted.
		add_action( 'init', array( $this, 'on_request' ), 1 );
	}

	public function on_request() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || wp_installing() ) {
			return;
		}
		if ( TFWP_Failsafe::is_disabled() || is_user_logged_in() ) {
			return;
		}

		$ip = TFWP_IP::client_ip();
		if ( ! TFWP_IP::is_valid( $ip ) || ! TFWP_IP::is_public( $ip ) || TFWP_Failsafe::is_allowlisted( $ip ) ) {
			return;
		}

		$actor = TFWP_IP::actor( $ip );
		$total = self::count( $actor, $this->window() );
		if ( $total < $this->threshold() ) {
			return;
		}

		if ( $this->is_verified_crawler( $ip ) ) {
			return;
		}

		$this->trip( $actor, $total, sprintf( '%d requests in %ds', $total, $this->window() ) );
	}

	/**
	 * Count this request and return the address's total over the window.
	 *
	 * @param string $actor
	 * @param int    $window Seconds.
	 * @return int
	 */
	public static function count( $actor, $window ) {
		global $wpdb;

		$table = TFWP_Install::table( 'rate' );
		if ( '' === $table ) {
			return 0;
		}

		$bucket = (int) floor( time() / self::BUCKET );
		$oldest = $bucket - (int) ceil( max( self::BUCKET, (int) $window ) / self::BUCKET ) + 1;
		$actor  = substr( (string) $actor, 0, 45 );

		$suppress = $wpdb->suppress_errors( true );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (ip_text, bucket, hits) VALUES (%s, %d, 1)
				 ON DUPLICATE KEY UPDATE hits = hits + 1", // phpcs:ignore WordPress.DB.PreparedSQL
				$actor,
				$bucket
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$total = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COALESCE(SUM(hits), 0) FROM {$table} WHERE ip_text = %s AND bucket >= %d", // phpcs:ignore WordPress.DB.PreparedSQL
				$actor,
				$oldest
			)
		);

		// The table only ever needs the last few minutes. Tidied by roughly one
		// request in two hundred, so no request in particular pays for it and
		// it does not depend on cron running.
		if ( 0 === mt_rand( 0, 199 ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand -- sampling for cleanup, not security; wp_rand() is not loaded this early.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE bucket < %d LIMIT 5000", $bucket - 360 ) ); // phpcs:ignore WordPress.DB.PreparedSQL
		}

		$wpdb->suppress_errors( $suppress );

		return $total;
	}

	/**
	 * Is this one of the search engines' own crawlers?
	 *
	 * Anyone can send Googlebot's user agent, so the name is checked the way
	 * the search engines document: the address must resolve to one of their
	 * hostnames, and that hostname must resolve back to the address. Two DNS
	 * queries, made only once an address is over the threshold, and remembered
	 * for a day.
	 *
	 * @param string $ip
	 * @return bool
	 */
	private function is_verified_crawler( $ip ) {
		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		if ( '' === $agent ) {
			return false;
		}

		$suffixes = array();
		foreach ( self::CRAWLERS as $needle => $hosts ) {
			if ( false !== strpos( $agent, $needle ) ) {
				$suffixes = $hosts;
				break;
			}
		}
		if ( empty( $suffixes ) ) {
			return false;
		}

		$key    = 'tfwp_crawler_' . md5( $ip );
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return 'yes' === $cached;
		}

		$verified = self::resolves_to( $ip, $suffixes );
		set_transient( $key, $verified ? 'yes' : 'no', DAY_IN_SECONDS );

		return $verified;
	}

	/**
	 * Forward-confirmed reverse DNS against a list of hostname endings.
	 *
	 * @param string   $ip
	 * @param string[] $suffixes
	 * @return bool
	 */
	public static function resolves_to( $ip, array $suffixes ) {
		$host = @gethostbyaddr( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! is_string( $host ) || '' === $host || $host === $ip ) {
			return false;
		}

		$host    = strtolower( rtrim( $host, '.' ) );
		$matches = false;
		foreach ( $suffixes as $suffix ) {
			if ( substr( $host, -strlen( $suffix ) ) === $suffix ) {
				$matches = true;
				break;
			}
		}
		if ( ! $matches ) {
			return false;
		}

		$forward = array();
		$v4      = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( is_array( $v4 ) ) {
			$forward = $v4;
		}
		if ( function_exists( 'dns_get_record' ) && false !== strpos( $ip, ':' ) ) {
			$records = @dns_get_record( $host, DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			foreach ( (array) $records as $record ) {
				if ( is_array( $record ) && ! empty( $record['ipv6'] ) ) {
					$forward[] = $record['ipv6'];
				}
			}
		}

		$wanted = TFWP_IP::to_binary( $ip );
		foreach ( $forward as $candidate ) {
			if ( false !== $wanted && TFWP_IP::to_binary( (string) $candidate ) === $wanted ) {
				return true;
			}
		}

		return false;
	}
}
