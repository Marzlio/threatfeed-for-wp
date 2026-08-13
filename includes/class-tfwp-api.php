<?php
/**
 * HTTP client for the Threatfeed API.
 *
 * Every method returns WP_Error rather than throwing, and every caller treats an
 * error as "no opinion". A firewall that blocks the site when its threat feed is
 * unreachable is worse than no firewall at all.
 *
 * A circuit breaker sits in front of the calls so an outage costs one timeout
 * every few minutes rather than one on every page view.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_API {

	const BREAKER_THRESHOLD = 5;
	const BREAKER_BASE      = 300;  // 5 minutes
	const BREAKER_MAX       = 1800; // 30 minutes

	/**
	 * Download a feed to a local file, honouring ETag.
	 *
	 * @param string $feed_type      Feed name, e.g. bad_ip_list.
	 * @param string $destination    Absolute path to write to.
	 * @param string $etag           Previous ETag, or '' for a full fetch.
	 * @param int    $min_confidence Confidence floor.
	 *
	 * @return array|WP_Error {status:int, etag:string, file:string}
	 */
	public static function fetch_feed( $feed_type, $destination, $etag = '', $min_confidence = 0 ) {
		$query = array();
		if ( $min_confidence > 0 ) {
			$query['min_confidence'] = $min_confidence;
		}

		$url = self::url( '/api/client/feed/' . rawurlencode( $feed_type ), $query );
		if ( is_wp_error( $url ) ) {
			return $url;
		}
		if ( self::breaker_open( 'feed' ) ) {
			return new WP_Error( 'tfwp_breaker_open', 'Feed requests are paused after repeated failures.' );
		}

		$headers = self::headers();
		if ( '' !== $etag ) {
			$headers['If-None-Match'] = $etag;
		}

		// Not wp_safe_remote_get: that rejects private addresses, and a
		// self-hosted Threatfeed commonly sits on one. The URL is a wp-config
		// constant, not anything a request can influence.
		$response = wp_remote_get(
			$url,
			array(
				'headers'     => $headers,
				'timeout'     => (int) apply_filters( 'tfwp_feed_timeout', 300 ),
				'stream'      => true,
				'filename'    => $destination,
				'user-agent'  => self::user_agent(),
				'redirection' => 2,
			)
		);

		if ( is_wp_error( $response ) ) {
			self::breaker_fail( 'feed' );
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );

		if ( 304 === $code ) {
			self::breaker_reset( 'feed' );
			return array(
				'status' => 304,
				'etag'   => $etag,
				'file'   => $destination,
			);
		}

		if ( 200 !== $code ) {
			self::breaker_fail( 'feed' );
			return new WP_Error(
				'tfwp_feed_http_' . $code,
				sprintf( 'Feed request returned HTTP %d.', $code )
			);
		}

		self::breaker_reset( 'feed' );

		return array(
			'status' => 200,
			'etag'   => (string) wp_remote_retrieve_header( $response, 'etag' ),
			'file'   => $destination,
		);
	}

	/**
	 * Ask whether addresses are listed for this client.
	 *
	 * @param string[] $values
	 * @return array<string,array>|WP_Error Keyed by address.
	 */
	public static function lookup( array $values ) {
		$values = array_values( array_unique( array_filter( $values ) ) );
		if ( empty( $values ) ) {
			return array();
		}
		if ( self::breaker_open( 'lookup' ) ) {
			return new WP_Error( 'tfwp_breaker_open', 'Lookups are paused after repeated failures.' );
		}

		$url = self::url( '/api/client/lookup', array( 'values' => implode( ',', $values ) ) );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$response = wp_remote_get(
			$url,
			array(
				'headers'    => self::headers(),
				'timeout'    => (int) apply_filters( 'tfwp_lookup_timeout', 3 ),
				'user-agent' => self::user_agent(),
			)
		);

		$body = self::decode( $response, 'lookup' );
		if ( is_wp_error( $body ) ) {
			return $body;
		}

		$results = array();
		$rows    = isset( $body['results'] ) && is_array( $body['results'] ) ? $body['results'] : array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || empty( $row['value'] ) ) {
				continue;
			}
			$results[ (string) $row['value'] ] = $row;
		}

		return $results;
	}

	/**
	 * Submit observations. Batching is the caller's job.
	 *
	 * @param array $items Each {value, value_type, category, reason, evidence}.
	 * @return array|WP_Error
	 */
	public static function report( array $items ) {
		if ( empty( $items ) ) {
			return array();
		}
		if ( self::breaker_open( 'report' ) ) {
			return new WP_Error( 'tfwp_breaker_open', 'Reporting is paused after repeated failures.' );
		}

		$url = self::url( '/api/client/report' );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$payload = array(
			'source_host' => self::source_host(),
			'reports'     => array_values( $items ),
		);

		$response = wp_remote_post(
			$url,
			array(
				'headers'    => array_merge( self::headers(), array( 'Content-Type' => 'application/json' ) ),
				'body'       => wp_json_encode( $payload ),
				'timeout'    => (int) apply_filters( 'tfwp_report_timeout', 10 ),
				'user-agent' => self::user_agent(),
			)
		);

		return self::decode( $response, 'report' );
	}

	/**
	 * Turn a response into an array, or an error, updating the breaker either way.
	 *
	 * @return array|WP_Error
	 */
	private static function decode( $response, $bucket ) {
		if ( is_wp_error( $response ) ) {
			self::breaker_fail( $bucket );
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			// 4xx other than throttling is a configuration problem, not an outage,
			// so it counts against the breaker too: retrying a bad key at full rate
			// helps nobody.
			self::breaker_fail( $bucket );
			return new WP_Error(
				'tfwp_http_' . $code,
				sprintf( 'Threatfeed API returned HTTP %d.', $code ),
				array( 'body' => substr( (string) wp_remote_retrieve_body( $response ), 0, 500 ) )
			);
		}

		$decoded = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $decoded ) ) {
			self::breaker_fail( $bucket );
			return new WP_Error( 'tfwp_bad_json', 'Threatfeed API returned a response that was not JSON.' );
		}

		self::breaker_reset( $bucket );
		return $decoded;
	}

	private static function url( $path, array $query = array() ) {
		$base = TFWP_Settings::api_url();
		if ( '' === $base ) {
			return new WP_Error( 'tfwp_not_configured', 'TFWP_API_URL is not set in wp-config.php.' );
		}
		if ( '' === TFWP_Settings::api_key() ) {
			return new WP_Error( 'tfwp_not_configured', 'TFWP_API_KEY is not set in wp-config.php.' );
		}
		$url = $base . $path;
		return empty( $query ) ? $url : add_query_arg( $query, $url );
	}

	private static function headers() {
		return array(
			'Authorization' => 'Bearer ' . TFWP_Settings::api_key(),
			'Accept'        => 'application/json',
		);
	}

	private static function user_agent() {
		return 'threatfeed-wp/' . ( defined( 'TFWP_VERSION' ) ? TFWP_VERSION : '0' );
	}

	/**
	 * Identifies this site in reports, so a shared key still shows which site saw what.
	 */
	public static function source_host() {
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		return $host ? (string) $host : 'unknown';
	}

	/* ---------------------------------------------------------------- breaker */

	private static function breaker_key( $bucket ) {
		return 'tfwp_breaker_' . $bucket;
	}

	public static function breaker_open( $bucket ) {
		$state = get_transient( self::breaker_key( $bucket ) );
		if ( ! is_array( $state ) ) {
			return false;
		}
		return ! empty( $state['open_until'] ) && $state['open_until'] > time();
	}

	public static function breaker_state( $bucket ) {
		$state = get_transient( self::breaker_key( $bucket ) );
		return is_array( $state ) ? $state : array(
			'failures'   => 0,
			'open_until' => 0,
		);
	}

	private static function breaker_fail( $bucket ) {
		$state    = self::breaker_state( $bucket );
		$failures = (int) $state['failures'] + 1;

		$open_until = 0;
		if ( $failures >= self::BREAKER_THRESHOLD ) {
			$over       = $failures - self::BREAKER_THRESHOLD;
			$backoff    = min( self::BREAKER_MAX, self::BREAKER_BASE * ( 2 ** min( $over, 3 ) ) );
			$open_until = time() + $backoff;
		}

		set_transient(
			self::breaker_key( $bucket ),
			array(
				'failures'   => $failures,
				'open_until' => $open_until,
				'last_fail'  => time(),
			),
			self::BREAKER_MAX * 2
		);
	}

	private static function breaker_reset( $bucket ) {
		delete_transient( self::breaker_key( $bucket ) );
	}
}
