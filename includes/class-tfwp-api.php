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

	// Request one extra byte so a truncated JSON prefix cannot pass as complete.
	const JSON_RESPONSE_LIMIT = 1048576;

	/** Largest delta JSON the client will parse. A bigger body falls back to the full feed. */
	const DELTA_RESPONSE_LIMIT = 2097152;

	const FEED_CONTRACT = 'threatfeed.feed.delta.v1';

	const BREAKER_THRESHOLD = 5;
	const BREAKER_BASE      = 300;  // 5 minutes
	const BREAKER_MAX       = 1800; // 30 minutes

	/** Whole-request limit for a heartbeat, in seconds. */
	const HEARTBEAT_TIMEOUT = 10;

	/** Limit for DNS, TCP and TLS within that, in seconds. */
	const HEARTBEAT_CONNECT_TIMEOUT = 8;

	/** Wait this long after a 429 or 503 that names no Retry-After. */
	const DEFAULT_RETRY_AFTER = 60;

	/**
	 * Download a feed to a local file, honouring ETag.
	 *
	 * @param string $feed_type      Feed name, e.g. bad_ip_list.
	 * @param string $destination    Absolute path to write to.
	 * @param string $etag           Previous ETag, or '' for a full fetch.
	 * @param int    $min_confidence Confidence floor.
	 * @param bool   $ignore_breaker Try even while the breaker is open. For a
	 *                               person pressing "Sync now", who needs the
	 *                               real answer rather than "paused".
	 * @param string $bucket         Circuit breaker to use. The watch list has its
	 *                               own, so its failures never pause the blocklist.
	 * @return array|WP_Error {status:int, etag:string, file:string, trailer:bool, contract:string, generation:string, cursor:string, delta:string, membership_hash:string}
	 */
	public static function fetch_feed( $feed_type, $destination, $etag = '', $min_confidence = 0, $ignore_breaker = false, $bucket = 'feed' ) {
		// Ask for the closing "# end count=N" line. A server that predates it
		// ignores the parameter and says so by not sending X-Feed-Trailer.
		$query = array( 'trailer' => 1 );
		if ( $min_confidence > 0 ) {
			$query['min_confidence'] = $min_confidence;
		}

		$url = self::url( '/api/client/feed/' . rawurlencode( $feed_type ), $query );
		if ( is_wp_error( $url ) ) {
			return $url;
		}
		if ( ! $ignore_breaker && self::breaker_open( $bucket ) ) {
			return self::breaker_error( $bucket, 'Feed requests are paused' );
		}

		$headers                      = self::headers();
		$headers['Accept']            = 'text/plain';
		$headers['X-Feed-Want-Delta'] = '1';
		if ( '' !== $etag ) {
			$headers['If-None-Match'] = $etag;
		}

		// Not wp_safe_remote_get: that rejects private addresses, and a
		// self-hosted Threatfeed commonly sits on one. The URL is a wp-config
		// constant, not anything a request can influence.
		//
		// No redirects: the API key is in the request, and a redirect would hand
		// it to wherever the response pointed.
		$response = wp_remote_get(
			$url,
			array(
				'headers'     => $headers,
				'timeout'     => (int) apply_filters( 'tfwp_feed_timeout', 300 ),
				'stream'      => true,
				'filename'    => $destination,
				'user-agent'  => self::user_agent(),
				'redirection' => 0,
			)
		);

		if ( is_wp_error( $response ) ) {
			self::breaker_fail( $bucket, $response->get_error_message() );
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );

		if ( 304 === $code ) {
			self::breaker_reset( $bucket );
			return array_merge(
				array(
					'status'  => 304,
					'etag'    => $etag,
					'file'    => $destination,
					'trailer' => false,
				),
				self::feed_headers( $response )
			);
		}

		if ( 200 !== $code ) {
			// With stream=true the body went to the file, not the response.
			$body = '';
			if ( is_readable( $destination ) ) {
				$body = (string) file_get_contents( $destination, false, null, 0, 600 ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
			return self::http_error( $code, $response, $bucket, $body, 'tfwp_feed_http_' );
		}

		// A response with a declared length that arrived short was cut off. Only
		// comparable when the body was not compressed in transit; the trailer
		// line covers the streamed and compressed cases.
		$declared = wp_remote_retrieve_header( $response, 'content-length' );
		$encoding = wp_remote_retrieve_header( $response, 'content-encoding' );
		if ( '' !== (string) $declared && '' === (string) $encoding && is_numeric( $declared ) ) {
			clearstatcache( true, $destination );
			$actual = file_exists( $destination ) ? (int) filesize( $destination ) : 0;
			if ( $actual !== (int) $declared ) {
				$message = sprintf(
					'The feed download was cut short: %d of %d bytes arrived.',
					$actual,
					(int) $declared
				);
				self::breaker_fail( $bucket, $message );
				return new WP_Error( 'tfwp_feed_truncated', $message );
			}
		}

		self::breaker_reset( $bucket );

		return array_merge(
			array(
				'status'  => 200,
				'etag'    => (string) wp_remote_retrieve_header( $response, 'etag' ),
				'file'    => $destination,
				'trailer' => '' !== (string) wp_remote_retrieve_header( $response, 'x-feed-trailer' ),
			),
			self::feed_headers( $response )
		);
	}

	/**
	 * Ask for changes since a stored cursor.
	 *
	 * The client key stays in the Authorization header. The cursor is encoded
	 * with rawurlencode() so a reserved character cannot split the query.
	 *
	 * @param string $feed_type
	 * @param string $since          Cursor from the last successful poll.
	 * @param int    $min_confidence
	 * @param bool   $ignore_breaker
	 * @return array|WP_Error Decoded JSON object.
	 */
	public static function fetch_delta( $feed_type, $since, $min_confidence = 0, $ignore_breaker = false ) {
		$since = trim( (string) $since );
		if ( '' === $since ) {
			return new WP_Error( 'tfwp_delta_cursor', 'A delta request needs the cursor from the last successful feed poll.' );
		}
		if ( ! $ignore_breaker && self::breaker_open( 'feed' ) ) {
			return self::breaker_error( 'feed', 'Feed requests are paused' );
		}

		// The cursor is bound to min_confidence, trailer and max_entries.
		// Country and AbuseIPDB filters are not bound to the cursor.
		// max_entries is omitted here because the full download does not send it.
		$query = array( 'trailer' => 1 );
		if ( $min_confidence > 0 ) {
			$query['min_confidence'] = $min_confidence;
		}

		$url = self::url( '/api/client/feed/' . rawurlencode( $feed_type ) . '/delta' );
		if ( is_wp_error( $url ) ) {
			return $url;
		}
		$url .= ( false === strpos( $url, '?' ) ? '?' : '&' ) . 'since=' . rawurlencode( $since );
		$url  = add_query_arg( $query, $url );

		$headers           = self::headers();
		$headers['Accept'] = 'application/json';

		$response = wp_remote_get(
			$url,
			array(
				'headers'             => $headers,
				'timeout'             => (int) apply_filters( 'tfwp_feed_timeout', 300 ),
				'user-agent'          => self::user_agent(),
				'redirection'         => 0,
				'limit_response_size' => self::DELTA_RESPONSE_LIMIT + 1,
			)
		);

		if ( is_wp_error( $response ) ) {
			// A delta fault that will fall back to the full feed must not pause
			// that full request in the same run.
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			$touch = in_array( $code, array( 401, 403, 429, 503 ), true );
			return self::http_error( $code, $response, 'feed', (string) wp_remote_retrieve_body( $response ), 'tfwp_feed_http_', null, null, $touch );
		}

		$body = (string) wp_remote_retrieve_body( $response );
		if ( strlen( $body ) > self::DELTA_RESPONSE_LIMIT ) {
			return new WP_Error( 'tfwp_delta_too_large', 'The feed delta was larger than the plugin will parse.' );
		}

		$decoded = json_decode( $body, true );
		if ( ! is_array( $decoded ) ) {
			return new WP_Error( 'tfwp_delta_json', 'The feed delta was not JSON.' );
		}

		self::breaker_reset( 'feed' );

		$decoded['_headers'] = self::feed_headers( $response );
		$decoded['_etag']    = (string) wp_remote_retrieve_header( $response, 'etag' );
		return $decoded;
	}

	/**
	 * Optional 0.3.2 feed headers. A 0.3.1 server sends none of them.
	 *
	 * @param array $response
	 * @return array{contract:string,generation:string,cursor:string,delta:string,membership_hash:string}
	 */
	public static function feed_headers( $response ) {
		return array(
			'contract'        => (string) wp_remote_retrieve_header( $response, 'x-feed-contract' ),
			'generation'      => (string) wp_remote_retrieve_header( $response, 'x-feed-generation' ),
			'cursor'          => (string) wp_remote_retrieve_header( $response, 'x-feed-cursor' ),
			'delta'           => (string) wp_remote_retrieve_header( $response, 'x-feed-delta' ),
			'membership_hash' => strtolower( (string) wp_remote_retrieve_header( $response, 'x-feed-membership-hash' ) ),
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
			return self::breaker_error( 'lookup', 'Lookups are paused' );
		}

		$query = array( 'values' => implode( ',', $values ) );
		$floor = TFWP_Settings::min_confidence();
		if ( $floor > 0 ) {
			$query['min_confidence'] = $floor;
		}
		$url = self::url( '/api/client/lookup', $query );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$response = wp_remote_get(
			$url,
			array(
				'headers'             => self::headers(),
				'timeout'             => (int) apply_filters( 'tfwp_lookup_timeout', 3 ),
				'user-agent'          => self::user_agent(),
				'redirection'         => 0,
				'limit_response_size' => self::JSON_RESPONSE_LIMIT + 1,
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

	/** Send only typed observation data, even for rows queued by an older plugin. */
	private static function observation_fields( array $item ) {
		$input = isset( $item['evidence'] ) && is_array( $item['evidence'] ) ? $item['evidence'] : array();
		$jail  = $input['jail'] ?? 'other';
		$known = array( 'login_fail', 'xmlrpc_abuse', 'path_scan', 'user_enum', 'rest_abuse', 'rate_limit', 'manual' );
		$safe  = array( 'jail' => in_array( $jail, $known, true ) ? $jail : 'other' );
		foreach ( array( 'weight', 'threshold', 'window', 'strikes', 'days' ) as $field ) {
			if ( isset( $input[ $field ] ) && is_int( $input[ $field ] ) && $input[ $field ] >= 0 ) {
				$safe[ $field ] = $input[ $field ];
			}
		}
		if ( in_array( $input['mode'] ?? null, array( 'monitor', 'enforce' ), true ) ) {
			$safe['mode'] = $input['mode'];
		}
		// A free-text reason can contain a username, request path or a private admin note.
		$out             = array_intersect_key( $item, array_flip( array( 'value', 'value_type', 'category', 'prefix_len' ) ) );
		$out['evidence'] = $safe;
		return $out;
	}

	/**
	 * Submit observations. Batching is the caller's job.
	 *
	 * @param array  $items    Each {value, value_type, category, reason, evidence}.
	 * @param string $batch_id Stable id for this batch. Sending it again makes the
	 *                         server return its first answer instead of recording
	 *                         the reports a second time.
	 * @param callable $current      Last ownership check after request filters.
	 * @param callable   $save_breaker Stage the breaker for the worker's guarded status write.
	 * @param array|null $report_state Durable status read after acquiring the queue lock.
	 * @return array|WP_Error
	 */
	public static function report( array $items, $batch_id = '', $current = null, $save_breaker = null, $report_state = null ) {
		if ( empty( $items ) ) {
			return array();
		}
		if ( self::breaker_open( 'report', $report_state ) ) {
			return self::breaker_error( 'report', 'Reporting is paused', $report_state );
		}

		$url = self::url( '/api/client/report' );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$payload = array(
			'source_host' => self::source_host(),
			'reports'     => array_map( array( __CLASS__, 'observation_fields' ), array_values( $items ) ),
		);
		if ( '' !== (string) $batch_id ) {
			$payload['batch_id'] = (string) $batch_id;
		}

		$args = array(
			'headers'             => array_merge( self::headers(), array( 'Content-Type' => 'application/json' ) ),
			'body'                => wp_json_encode( $payload ),
			'timeout'             => (int) apply_filters( 'tfwp_report_timeout', 10 ),
			'user-agent'          => self::user_agent(),
			'redirection'         => 0,
			'limit_response_size' => self::JSON_RESPONSE_LIMIT + 1,
		);
		if ( $current && ! $current() ) {
			return new WP_Error( 'tfwp_lock_lost', 'Report ownership or settings changed before dispatch.' );
		}
		return self::decode( wp_remote_post( $url, $args ), 'report', $save_breaker, $report_state );
	}

	/**
	 * Tell the server this site is alive and how it is doing.
	 *
	 * Deliberately outside the circuit breaker and with a bounded timeout: it is
	 * the least important call there is, and a failure here must never pause
	 * feed syncs or reports, or be paused by them.
	 *
	 * @param array      $payload
	 * @param array|null $attempt Filled with what the request did, for the log:
	 *                            errno, elapsed_ms, timeout_s, connect_s,
	 *                            ip_resolve, family and bytes. Never the key, the
	 *                            payload or an address. Stays null when no request
	 *                            was made.
	 * @param bool       $ipv4    Ask for IPv4. False leaves the choice to cURL.
	 * @return array|WP_Error
	 */
	public static function heartbeat( array $payload, &$attempt = null, $ipv4 = true ) {
		$attempt = null;
		$url     = self::url( '/api/client/heartbeat' );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$body     = (string) wp_json_encode( $payload );
		$timeout  = max( 1, (int) apply_filters( 'tfwp_heartbeat_timeout', self::HEARTBEAT_TIMEOUT ) );
		$connect  = (int) apply_filters( 'tfwp_heartbeat_connect_timeout', self::HEARTBEAT_CONNECT_TIMEOUT );
		$connect  = max( 1, min( $timeout, $connect ) );
		$response = self::timed_post(
			$url,
			array(
				'headers'             => array_merge( self::headers(), array( 'Content-Type' => 'application/json' ) ),
				'body'                => $body,
				'timeout'             => $timeout,
				'user-agent'          => self::user_agent(),
				'redirection'         => 0,
				'limit_response_size' => self::JSON_RESPONSE_LIMIT + 1,
			),
			$connect,
			$ipv4 && apply_filters( 'tfwp_heartbeat_ipv4', true ),
			$attempt
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			return new WP_Error(
				'tfwp_heartbeat_http_' . $code,
				sprintf( 'Heartbeat was answered with HTTP %d.', $code ),
				array( 'status' => $code )
			);
		}

		$body = self::json_body( $response );
		if ( is_wp_error( $body ) ) {
			return $body;
		}
		$decoded = json_decode( $body, true );
		return is_array( $decoded ) ? $decoded : array();
	}

	/**
	 * A POST with its own connect timeout and, optionally, IPv4 only, timed.
	 *
	 * WordPress passes neither setting through its request arguments, so both
	 * are set on the cURL handle, for this URL and for the length of this call.
	 * Without the cURL transport neither applies and the request goes as usual.
	 *
	 * @param string     $url
	 * @param array      $args    wp_remote_post() arguments, with timeout and body.
	 * @param int        $connect Connect timeout in seconds.
	 * @param bool       $ipv4    Resolve to IPv4 only.
	 * @param array|null $attempt Filled with what the request did.
	 * @return array|WP_Error
	 */
	private static function timed_post( $url, array $args, $connect, $ipv4, &$attempt ) {
		$curl    = null;
		$errno   = 0;
		$family  = '';
		$resolve = 'any';

		$configure = static function ( &$handle, $parsed_args = array(), $target = '' ) use ( $url, $connect, $ipv4, &$curl, &$resolve ) {
			if ( $target !== $url ) {
				return;
			}
			$curl = $handle;
			// phpcs:disable WordPress.WP.AlternativeFunctions.curl_curl_setopt -- tuning the handle WordPress itself created.
			curl_setopt( $handle, CURLOPT_CONNECTTIMEOUT, $connect );
			if ( $ipv4 && defined( 'CURLOPT_IPRESOLVE' ) && defined( 'CURL_IPRESOLVE_V4' ) && curl_setopt( $handle, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4 ) ) {
				$resolve = 'ipv4';
			}
			// phpcs:enable
		};

		// Read while the transport still holds the handle, on success or failure.
		$inspect = static function () use ( &$curl, &$errno, &$family ) {
			if ( null === $curl ) {
				return;
			}
			// phpcs:disable WordPress.WP.AlternativeFunctions
			$errno   = (int) curl_errno( $curl );
			$address = (string) curl_getinfo( $curl, CURLINFO_PRIMARY_IP );
			// phpcs:enable
			if ( '' !== $address ) {
				$family = false === strpos( $address, ':' ) ? 'ipv4' : 'ipv6';
			}
		};

		add_action( 'http_api_curl', $configure, PHP_INT_MAX, 3 );
		add_action( 'requests-curl.after_send', $inspect, 10, 0 );
		$started = microtime( true );
		try {
			$response = wp_remote_post( $url, $args );
		} finally {
			remove_action( 'http_api_curl', $configure, PHP_INT_MAX );
			remove_action( 'requests-curl.after_send', $inspect, 10 );
		}
		$elapsed = (int) round( ( microtime( true ) - $started ) * 1000 );

		if ( ! $errno && is_wp_error( $response ) && preg_match( '/cURL error (\d+):/', $response->get_error_message(), $match ) ) {
			$errno = (int) $match[1];
		}

		$attempt = array(
			'errno'      => $errno ? $errno : '-',
			'elapsed_ms' => $elapsed,
			'timeout_s'  => (int) $args['timeout'],
			// Not in force when another transport carried the request.
			'connect_s'  => null === $curl ? '-' : $connect,
			'ip_resolve' => null === $curl ? '-' : $resolve,
			'family'     => '' === $family ? 'unknown' : $family,
			'bytes'      => strlen( $args['body'] ),
		);

		return $response;
	}

	/**
	 * Tell the server which listed addresses this site turned away, and how often.
	 *
	 * Outside the circuit breaker for the same reason the heartbeat is: it is
	 * background bookkeeping, and must neither pause a sync nor be paused by one.
	 *
	 * @param array $payload {source_host, batch_id, enforcing, blocks[]}
	 * @return array|WP_Error
	 */
	public static function blocks( array $payload ) {
		$url = self::url( '/api/client/blocks' );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$response = wp_remote_post(
			$url,
			array(
				'headers'             => array_merge( self::headers(), array( 'Content-Type' => 'application/json' ) ),
				'body'                => wp_json_encode( $payload ),
				'timeout'             => (int) apply_filters( 'tfwp_blocks_timeout', 10 ),
				'user-agent'          => self::user_agent(),
				'redirection'         => 0,
				'limit_response_size' => self::JSON_RESPONSE_LIMIT + 1,
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			return new WP_Error(
				'tfwp_blocks_http_' . $code,
				sprintf( 'Block counts were answered with HTTP %d.', $code ),
				array( 'status' => $code )
			);
		}

		$body = self::json_body( $response );
		if ( is_wp_error( $body ) ) {
			return $body;
		}
		$decoded = json_decode( $body, true );
		return is_array( $decoded ) ? $decoded : array();
	}

	/**
	 * Ask which installed plugins, themes and core have a known vulnerability.
	 *
	 * Outside the circuit breaker, like the heartbeat: advice, not protection,
	 * and it must not pause a sync or be paused by one. The timeout is long
	 * because the first check for a site makes the server look up every name
	 * it has not seen before.
	 *
	 * @param array $payload {source_host, core, plugins[], themes[], pending_items[]?}
	 * @return array|WP_Error
	 */
	public static function vulnerabilities( array $payload ) {
		$url = self::url( '/api/client/vulnerabilities' );
		if ( is_wp_error( $url ) ) {
			return $url;
		}

		$response = wp_remote_post(
			$url,
			array(
				'headers'             => array_merge( self::headers(), array( 'Content-Type' => 'application/json' ) ),
				'body'                => wp_json_encode( $payload ),
				'timeout'             => (int) apply_filters( 'tfwp_vuln_timeout', 40 ),
				'user-agent'          => self::user_agent(),
				'redirection'         => 0,
				'limit_response_size' => self::JSON_RESPONSE_LIMIT + 1,
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			return new WP_Error(
				'tfwp_vuln_http_' . $code,
				sprintf( 'The vulnerability check was answered with HTTP %d.', $code ),
				array( 'status' => $code )
			);
		}

		$body = self::json_body( $response );
		if ( is_wp_error( $body ) ) {
			return $body;
		}
		$decoded = json_decode( $body, true );
		return is_array( $decoded ) ? $decoded : array();
	}

	/**
	 * Did the server refuse this request because of what was in it?
	 *
	 * True only for the answers that will be the same however often the request
	 * is repeated: malformed, too large, failed validation. An outage, a
	 * throttle, a rejected key or a paused breaker say nothing about the payload,
	 * and the same rows may well be accepted once the cause is fixed.
	 *
	 * @param WP_Error $error
	 * @return bool
	 */
	public static function is_payload_error( $error ) {
		if ( ! is_wp_error( $error ) ) {
			return false;
		}
		return in_array( $error->get_error_code(), array( 'tfwp_http_400', 'tfwp_http_413', 'tfwp_http_422' ), true );
	}

	/** Check the decompressed byte count even when a transport ignores the limit. */
	private static function json_body( $response ) {
		$body = (string) wp_remote_retrieve_body( $response );
		if ( strlen( $body ) > self::JSON_RESPONSE_LIMIT ) {
			return new WP_Error( 'tfwp_response_too_large', 'Threatfeed API response exceeded 1 MiB.' );
		}
		return $body;
	}

	/**
	 * Turn a response into an array, or an error, updating the breaker either way.
	 *
	 * @return array|WP_Error
	 */
	private static function decode( $response, $bucket, $save_breaker = null, $report_state = null ) {
		if ( is_wp_error( $response ) ) {
			self::breaker_fail( $bucket, $response->get_error_message(), $save_breaker, $report_state );
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			return self::http_error( $code, $response, $bucket, '', 'tfwp_http_', $save_breaker, $report_state );
		}

		$body = self::json_body( $response );
		if ( is_wp_error( $body ) ) {
			self::breaker_fail( $bucket, $body->get_error_message(), $save_breaker, $report_state );
			return $body;
		}

		$decoded = json_decode( $body, true );
		if ( ! is_array( $decoded ) ) {
			$message = 'Threatfeed API returned a response that was not JSON.';
			self::breaker_fail( $bucket, $message, $save_breaker, $report_state );
			return new WP_Error( 'tfwp_bad_json', $message );
		}

		if ( $save_breaker ) {
			$save_breaker( array() );
		} else {
			self::breaker_reset( $bucket );
		}
		return $decoded;
	}

	/**
	 * Build the error for a non-2xx answer and tell the breaker about it.
	 *
	 * The message says what to do, because "HTTP 403" on a status screen sends
	 * people looking at the network when the fix is one line in wp-config.
	 *
	 * @param int    $code
	 * @param array  $response
	 * @param string $bucket
	 * @param string $body
	 * @param string $code_prefix
	 * @return WP_Error
	 */
	private static function http_error( $code, $response, $bucket, $body = '', $code_prefix = 'tfwp_http_', $save_breaker = null, $report_state = null, $touch_breaker = true ) {
		$detail      = 'feed' === $bucket ? self::detail_from_body( $body ) : '';
		$retry_after = self::retry_after( $response );

		if ( 401 === $code ) {
			$message = 'Threatfeed rejected the API key (HTTP 401). Check ' . TFWP_Settings::api_key_place() . '.';
		} elseif ( 403 === $code ) {
			$message = 'Threatfeed refused this key (HTTP 403). The key is inactive, or the client is not allowed this feed. Check the client in the Threatfeed admin portal.';
		} elseif ( 429 === $code ) {
			$wait    = $retry_after > 0 ? $retry_after : self::DEFAULT_RETRY_AFTER;
			$message = sprintf( 'Threatfeed is rate limiting this site (HTTP 429). Trying again in about %s.', self::human_wait( $wait ) );
		} elseif ( $code >= 300 && $code < 400 ) {
			$message = sprintf( 'Threatfeed answered with a redirect (HTTP %d), which is not followed because the request carries the API key. Set %s to the final address.', $code, TFWP_Settings::api_url_place() );
		} elseif ( $code >= 500 ) {
			$message = sprintf( 'Threatfeed is having trouble (HTTP %d). Nothing here needs changing; it will be retried.', $code );
		} else {
			$message = sprintf( 'Threatfeed API returned HTTP %d.', $code );
		}

		if ( '' !== $detail && 401 !== $code ) {
			$message .= ' Server said: ' . $detail;
		}

		if ( $touch_breaker ) {
			if ( 429 === $code || ( 503 === $code && $retry_after > 0 ) ) {
				// Told to wait: wait exactly that long, and do not count it as a fault.
				self::breaker_pause( $bucket, $retry_after > 0 ? $retry_after : self::DEFAULT_RETRY_AFTER, $message, $save_breaker, $report_state );
			} else {
				self::breaker_fail( $bucket, $message, $save_breaker, $report_state );
			}
		}

		$data = array(
			'status'      => $code,
			'retry_after' => $retry_after,
		);
		if ( 'feed' === $bucket ) {
			$data['body'] = substr( $body, 0, 500 );
		}
		return new WP_Error( $code_prefix . $code, $message, $data );
	}

	/**
	 * Seconds the server asked us to wait, or 0.
	 *
	 * Retry-After is either a number of seconds or an HTTP date.
	 */
	private static function retry_after( $response ) {
		$raw = trim( (string) wp_remote_retrieve_header( $response, 'retry-after' ) );
		if ( '' === $raw ) {
			return 0;
		}
		if ( ctype_digit( $raw ) ) {
			return min( DAY_IN_SECONDS, (int) $raw );
		}
		$when = strtotime( $raw );
		if ( false === $when ) {
			return 0;
		}
		return max( 0, min( DAY_IN_SECONDS, $when - time() ) );
	}

	/**
	 * The server's own explanation, when it sent one as JSON.
	 */
	private static function detail_from_body( $body ) {
		$decoded = json_decode( (string) $body, true );
		if ( ! is_array( $decoded ) || ! isset( $decoded['detail'] ) ) {
			return '';
		}
		$detail = $decoded['detail'];
		if ( is_array( $detail ) ) {
			$detail = isset( $detail['message'] ) ? $detail['message'] : ( isset( $detail['error'] ) ? $detail['error'] : wp_json_encode( $detail ) );
		}
		return substr( wp_strip_all_tags( (string) $detail ), 0, 200 );
	}

	private static function human_wait( $seconds ) {
		$seconds = (int) $seconds;
		if ( $seconds < 120 ) {
			return $seconds . ' seconds';
		}
		return (int) ceil( $seconds / 60 ) . ' minutes';
	}

	private static function url( $path, array $query = array() ) {
		$base = TFWP_Settings::api_url();
		if ( '' === $base ) {
			$problem = TFWP_Settings::api_url_problem();
			return new WP_Error(
				'tfwp_not_configured',
				'' !== $problem ? $problem : 'The Threatfeed server address is not set.'
			);
		}
		if ( '' === TFWP_Settings::api_key() ) {
			return new WP_Error( 'tfwp_not_configured', TFWP_Settings::configuration_problem() );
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
		if ( ! $host ) {
			return 'unknown';
		}

		// The sites of a subdirectory network share one host name, and the
		// server keeps heartbeats, block counts and findings per name: without
		// the path they would overwrite each other.
		if ( function_exists( 'is_multisite' ) && is_multisite() && ! ( function_exists( 'is_subdomain_install' ) && is_subdomain_install() ) ) {
			$path = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
			if ( '' !== $path ) {
				return substr( $host . '/' . $path, 0, 255 );
			}
		}

		return (string) $host;
	}

	/* ---------------------------------------------------------------- breaker */

	private static function breaker_key( $bucket ) {
		return 'tfwp_breaker_' . $bucket;
	}

	public static function breaker_open( $bucket, $report_state = null ) {
		$state = self::breaker_state( $bucket, $report_state );
		return ! empty( $state['open_until'] ) && $state['open_until'] > time();
	}

	public static function breaker_state( $bucket, $report_state = null ) {
		// A report worker publishes breaker and status in the same guarded
		// write. Honour a pre-upgrade transient until the first such outcome.
		$report = $report_state ?? ( 'report' === $bucket && class_exists( 'TFWP_Reporter' ) ? TFWP_Reporter::state() : array() );
		if ( isset( $report['report_breaker'] ) ) {
			$state = $report['report_breaker'];
			// An explicit Retry-After can outlast the ordinary failure history.
			if ( ! is_array( $state ) || ( ( $state['open_until'] ?? 0 ) <= time() && ( $state['last_fail'] ?? 0 ) + self::BREAKER_MAX * 2 <= time() ) ) {
				$state = array();
			} else {
				$state['last_error'] = $report['last_error'] ?? '';
			}
		} else {
			$state = get_transient( self::breaker_key( $bucket ) );
		}
		$defaults = array(
			'failures'   => 0,
			'open_until' => 0,
			'last_fail'  => 0,
			'last_error' => '',
		);
		return is_array( $state ) ? array_merge( $defaults, $state ) : $defaults;
	}

	/**
	 * The error to hand back while the breaker is open.
	 *
	 * Carries the failure that opened it. "Paused after repeated failures" alone
	 * hid the cause for up to half an hour, which is exactly when someone is
	 * looking at the screen trying to work out what is wrong.
	 *
	 * @param string $bucket
	 * @param string $what   Start of the sentence, e.g. "Feed requests are paused".
	 * @param array|null $report_state Durable status when called by the queue worker.
	 * @return WP_Error
	 */
	public static function breaker_error( $bucket, $what, $report_state = null ) {
		$state   = self::breaker_state( $bucket, $report_state );
		$wait    = max( 0, (int) $state['open_until'] - time() );
		$message = sprintf( '%s for another %s.', $what, self::human_wait( max( 1, $wait ) ) );
		if ( '' !== (string) $state['last_error'] ) {
			$message .= ' Last error: ' . $state['last_error'];
		}
		return new WP_Error( 'tfwp_breaker_open', $message, array( 'retry_after' => $wait ) );
	}

	private static function store_breaker( $bucket, $save_breaker, $state ) {
		if ( $save_breaker ) {
			$save_breaker( $state );
		} else {
			$ttl = max( self::BREAKER_MAX * 2, (int) $state['open_until'] - time() );
			set_transient( self::breaker_key( $bucket ), $state, $ttl );
		}
	}

	private static function breaker_fail( $bucket, $message = '', $save_breaker = null, $report_state = null ) {
		$state    = self::breaker_state( $bucket, $report_state );
		$failures = (int) $state['failures'] + 1;

		$open_until = 0;
		if ( $failures >= self::BREAKER_THRESHOLD ) {
			$over       = $failures - self::BREAKER_THRESHOLD;
			$backoff    = min( self::BREAKER_MAX, self::BREAKER_BASE * ( 2 ** min( $over, 3 ) ) );
			$open_until = time() + $backoff;
		}

		self::store_breaker(
			$bucket,
			$save_breaker,
			array(
				'failures'   => $failures,
				'open_until' => $open_until,
				'last_fail'  => time(),
				'last_error' => substr( (string) $message, 0, 300 ),
			)
		);
	}

	/**
	 * Hold off for as long as the server asked, without counting a failure.
	 *
	 * A 429 is the server working as intended. Counting it toward the breaker
	 * would turn a short throttle into a half-hour outage of our own making.
	 */
	private static function breaker_pause( $bucket, $seconds, $message = '', $save_breaker = null, $report_state = null ) {
		$state   = self::breaker_state( $bucket, $report_state );
		$seconds = max( 1, min( DAY_IN_SECONDS, (int) $seconds ) );

		self::store_breaker(
			$bucket,
			$save_breaker,
			array(
				'failures'   => (int) $state['failures'],
				'open_until' => max( (int) $state['open_until'], time() + $seconds ),
				'last_fail'  => time(),
				'last_error' => substr( (string) $message, 0, 300 ),
			)
		);
	}

	private static function breaker_reset( $bucket ) {
		delete_transient( self::breaker_key( $bucket ) );
	}
}
