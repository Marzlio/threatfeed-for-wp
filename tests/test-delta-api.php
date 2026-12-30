<?php
// Real TFWP_API delta requests, breaker isolation, and encoded URLs.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-delta-api.php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );

$GLOBALS['cache']    = array();
$GLOBALS['requests'] = array();
$GLOBALS['queue']    = array();

class TFWP_Settings {
	public static function api_url() {
		return 'https://api.example.test';
	}
	public static function api_url_problem() {
		return '';
	}
	public static function api_key() {
		return 'client-key';
	}
	public static function api_key_place() {
		return 'the API key';
	}
	public static function api_url_place() {
		return 'TFWP_API_URL';
	}
	public static function configuration_problem() {
		return '';
	}
	public static function min_confidence() {
		return 90;
	}
}
class WP_Error {
	public $code;
	public $message;
	public $data;
	public function __construct( $code, $message = '', $data = null ) {
		$this->code    = $code;
		$this->message = $message;
		$this->data    = $data;
	}
	public function get_error_code() {
		return $this->code;
	}
	public function get_error_message() {
		return $this->message;
	}
	public function get_error_data() {
		return $this->data;
	}
}
function is_wp_error( $value ) {
	return $value instanceof WP_Error;
}
function add_query_arg( $query, $url ) {
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $query );
}
function apply_filters( $name, $value ) {
	return $value;
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
function wp_strip_all_tags( $value ) {
	return strip_tags( $value );
}
function get_transient( $key ) {
	return array_key_exists( $key, $GLOBALS['cache'] ) ? $GLOBALS['cache'][ $key ] : false;
}
function delete_transient( $key ) {
	unset( $GLOBALS['cache'][ $key ] );
	return true;
}
function set_transient( $key, $value, $ttl ) {
	$GLOBALS['cache'][ $key ] = $value;
	return true;
}
function wp_remote_get( $url, $args ) {
	$GLOBALS['requests'][] = array( $url, $args );
	if ( empty( $GLOBALS['queue'] ) ) {
		return new WP_Error( 'http_request_failed', 'no fixture' );
	}
	return array_shift( $GLOBALS['queue'] );
}
function wp_remote_retrieve_body( $response ) {
	return isset( $response['body'] ) ? $response['body'] : '';
}
function wp_remote_retrieve_response_code( $response ) {
	return isset( $response['response']['code'] ) ? $response['response']['code'] : 0;
}
function wp_remote_retrieve_header( $response, $key ) {
	$key = strtolower( $key );
	return isset( $response['headers'][ $key ] ) ? $response['headers'][ $key ] : '';
}

require dirname( __DIR__ ) . '/includes/class-tfwp-api.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

function fixture( $code, $body = '', array $headers = array() ) {
	return array(
		'response' => array( 'code' => $code ),
		'body'     => $body,
		'headers'  => $headers,
	);
}

echo "== encoded delta URL ==\n";
$GLOBALS['queue'][] = fixture(
	200,
	wp_json_encode(
		array(
			'contract' => 'threatfeed.feed.delta.v1',
			'mode'     => 'unchanged',
			'etag'     => '"e2"',
			'cursor'   => 'next',
			'since'    => 'a b/c+d',
		)
	)
);
$decoded = TFWP_API::fetch_delta( 'bad_ip_list', 'a b/c+d', 90 );
$url     = $GLOBALS['requests'][0][0];
check( 'the delta request succeeds', is_array( $decoded ) && 'unchanged' === $decoded['mode'] );
check( 'since is rawurlencoded', false !== strpos( $url, 'since=a%20b%2Fc%2Bd' ) );
check( 'the key is not in the query', false === strpos( $url, 'client-key' ) && false === strpos( $url, 'token=' ) );
check( 'the path is /delta', false !== strpos( $url, '/api/client/feed/bad_ip_list/delta?' ) );

echo "== breaker isolation ==\n";
$GLOBALS['cache'] = array(
	'tfwp_breaker_feed' => array(
		'failures'   => 4,
		'open_until' => 0,
		'last_fail'  => time(),
		'last_error' => 'earlier',
	),
);
$GLOBALS['queue'][] = fixture( 503, '{"detail":"busy"}', array( 'retry-after' => '30' ) );
$delta              = TFWP_API::fetch_delta( 'bad_ip_list', 'cursor-1', 90 );
check( 'a delta 503 is an error', is_wp_error( $delta ) );
check( 'a delta 503 with Retry-After pauses the feed breaker', TFWP_API::breaker_open( 'feed' ) );
check( 'the failure count is unchanged after a 503 Retry-After', 4 === (int) TFWP_API::breaker_state( 'feed' )['failures'] );

$GLOBALS['cache'] = array();
for ( $i = 0; $i < 5; $i++ ) {
	$GLOBALS['queue'][] = fixture( 500, 'nope' );
	TFWP_API::fetch_delta( 'bad_ip_list', 'cursor-1', 90 );
}
check( 'repeated delta 500s do not open the feed breaker', ! TFWP_API::breaker_open( 'feed' ) );

$GLOBALS['queue'][] = fixture( 429, 'slow', array( 'retry-after' => '20' ) );
$limited            = TFWP_API::fetch_delta( 'bad_ip_list', 'cursor-1', 90 );
check( 'a delta 429 still pauses the feed breaker', is_wp_error( $limited ) && TFWP_API::breaker_open( 'feed' ) );

echo "== successful delta resets the breaker ==\n";
$GLOBALS['cache'] = array(
	'tfwp_breaker_feed' => array(
		'failures'   => 4,
		'open_until' => time() + 600,
		'last_fail'  => time(),
		'last_error' => 'earlier',
	),
);
$GLOBALS['queue'][] = fixture(
	200,
	wp_json_encode(
		array(
			'contract' => 'threatfeed.feed.delta.v1',
			'mode'     => 'unchanged',
			'etag'     => '"e4"',
			'cursor'   => 'next',
			'since'    => 'cursor-1',
		)
	)
);
$ok = TFWP_API::fetch_delta( 'bad_ip_list', 'cursor-1', 90, true );
check( 'a successful delta is decoded', is_array( $ok ) );
check( 'a successful delta clears earlier feed failures', ! TFWP_API::breaker_open( 'feed' ) && 0 === (int) TFWP_API::breaker_state( 'feed' )['failures'] );

$GLOBALS['requests'] = array();
$dest                = tempnam( sys_get_temp_dir(), 'tfwp' );
$GLOBALS['queue'][]  = fixture( 200, "203.0.113.10\n# end count=1\n", array( 'etag' => '"e5"' ) );
TFWP_API::fetch_feed( 'bad_ip_list', $dest, '', 90 );
$sent = $GLOBALS['requests'][0][1]['headers'];
check( 'a full download opts in with X-Feed-Want-Delta', isset( $sent['X-Feed-Want-Delta'] ) && '1' === $sent['X-Feed-Want-Delta'] );
unlink( $dest );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
