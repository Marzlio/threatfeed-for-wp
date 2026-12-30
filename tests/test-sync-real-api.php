<?php
// TFWP_Sync::run(false) with the real TFWP_API and a stubbed wp_remote_get.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-sync-real-api.php
define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-real-abs/' );
define( 'TFWP_DATA_DIR', sys_get_temp_dir() . '/tfwp-real-data-' . getmypid() );
define( 'DAY_IN_SECONDS', 86400 );
define( 'MINUTE_IN_SECONDS', 60 );

@mkdir( ABSPATH );
@mkdir( TFWP_DATA_DIR, 0700, true );

$GLOBALS['tfwp_options'] = array();
$GLOBALS['tfwp_cache']   = array();
$GLOBALS['requests']     = array();
$GLOBALS['queue']        = array();

class WP_Error {
	public $code;
	public $message;
	public $data;
	public function __construct( $code = '', $message = '', $data = null ) {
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
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['tfwp_options'] ) ? $GLOBALS['tfwp_options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['tfwp_options'][ $name ] = $value;
	return true;
}
function get_transient( $key ) {
	return array_key_exists( $key, $GLOBALS['tfwp_cache'] ) ? $GLOBALS['tfwp_cache'][ $key ] : false;
}
function set_transient( $key, $value, $ttl = 0 ) {
	$GLOBALS['tfwp_cache'][ $key ] = $value;
	return true;
}
function delete_transient( $key ) {
	unset( $GLOBALS['tfwp_cache'][ $key ] );
	return true;
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
function wp_strip_all_tags( $value ) {
	return strip_tags( $value );
}
function wp_salt() {
	return 'salt';
}
function wp_rand( $min, $max ) {
	return $min;
}
function wp_next_scheduled() {
	return true;
}
function wp_schedule_single_event() {}
function apply_filters( $tag, $value ) {
	return $value;
}
function trailingslashit( $path ) {
	return rtrim( (string) $path, '/\\' ) . '/';
}
function wp_normalize_path( $path ) {
	return $path;
}
function wp_upload_dir() {
	return array(
		'basedir' => sys_get_temp_dir() . '/tfwp-real-uploads',
		'error'   => '',
	);
}
function add_query_arg( $query, $url ) {
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $query );
}
function wp_remote_get( $url, $args ) {
	$GLOBALS['requests'][] = array( $url, $args );
	if ( empty( $GLOBALS['queue'] ) ) {
		return new WP_Error( 'http_request_failed', 'no fixture' );
	}
	$response = array_shift( $GLOBALS['queue'] );
	if ( is_wp_error( $response ) ) {
		return $response;
	}
	if ( ! empty( $args['stream'] ) && ! empty( $args['filename'] ) ) {
		file_put_contents( $args['filename'], $response['body'] );
	}
	return $response;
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

class TFWP_Failsafe {
	public static function is_disabled() {
		return false;
	}
}
class TFWP_Settings {
	public static function configuration_problem() {
		return '';
	}
	public static function min_confidence() {
		return 90;
	}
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
}
class TFWP_Lock {
	public static function acquire( $name = '', $ttl = 0 ) {
		return 'lock';
	}
	public static function release( $name = '', $token = '' ) {}
	public static function extend( $name = '', $token = '', $ttl = 0 ) {
		return true;
	}
}
class TFWP_Store {
	const MERGED_OPTION = 'tfwp_blocklist_merged';
	public static function table_count() {
		return 3;
	}
	public static function prepare_import() {
		return true;
	}
	public static function insert_import_batch( array $rows ) {
		return count( $rows );
	}
	public static function merge_import() {
		return 0;
	}
	public static function swap_import() {
		return true;
	}
	public static function discard_import() {}
	public static function flush_count() {}
}
class TFWP_IP {
	public static function prefix_of( $value ) {
		return null;
	}
	public static function bounds( $value ) {
		return array( $value, $value );
	}
}
class TFWP_WP_Day {
	public static function sync( $status = '' ) {}
}

require __DIR__ . '/../includes/class-tfwp-api.php';
require __DIR__ . '/../includes/class-tfwp-sync.php';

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

function seed_cache() {
	$cache = TFWP_Sync::cache_path( trailingslashit( TFWP_DATA_DIR ) );
	file_put_contents( $cache, "203.0.113.10\n198.51.100.0/24\n192.0.2.8\n# end count=3\n" );
	$hash = hash_file( 'sha256', $cache );
	file_put_contents(
		TFWP_Sync::cache_meta_path( trailingslashit( TFWP_DATA_DIR ) ),
		wp_json_encode(
			array(
				'etag'   => '"etag-1"',
				'floor'  => 90,
				'sha256' => $hash,
			)
		)
	);
	update_option(
		TFWP_Sync::STATE_OPTION,
		array(
			'etag'        => '"etag-1"',
			'cursor'      => 'cursor-1',
			'cache_etag'  => '"etag-1"',
			'cache_hash'  => $hash,
			'cache_floor' => 90,
			'floor'       => 90,
			'rows'        => 3,
			'entries'     => 3,
			'last_run'    => time(),
		)
	);
}

function breaker_at_four() {
	$GLOBALS['tfwp_cache']['tfwp_breaker_feed'] = array(
		'failures'   => 4,
		'open_until' => 0,
		'last_fail'  => time(),
		'last_error' => 'earlier',
	);
}

function full_fixture() {
	$body = "203.0.113.10\n198.51.100.0/24\n192.0.2.8\n# end count=3\n";
	$file = tempnam( sys_get_temp_dir(), 'tfwph' );
	file_put_contents( $file, $body );
	$hash = TFWP_Sync::membership_hash( $file );
	unlink( $file );
	return fixture(
		200,
		$body,
		array(
			'etag'                   => '"etag-full"',
			'x-feed-trailer'         => '1',
			'x-feed-cursor'          => 'cursor-full',
			'x-feed-generation'      => '9',
			'x-feed-membership-hash' => $hash,
		)
	);
}

echo "== 503 Retry-After backs off ==\n";
seed_cache();
breaker_at_four();
$GLOBALS['requests'] = array();
$GLOBALS['queue']    = array(
	fixture( 503, '{"detail":"busy"}', array( 'retry-after' => '15' ) ),
	full_fixture(),
);
$result = TFWP_Sync::run( false );
$state  = TFWP_Sync::state();
check( '503 backs off without a full download', isset( $result['status'] ) && 'error' === $result['status'] && 1 === count( $GLOBALS['requests'] ) );
check( '503 keeps the current list cursor', 'cursor-1' === $state['cursor'] && '"etag-1"' === $state['etag'] );
check( '503 with Retry-After pauses the feed breaker', TFWP_API::breaker_open( 'feed' ) );

echo "== transport timeout falls back ==\n";
seed_cache();
breaker_at_four();
$GLOBALS['requests'] = array();
$GLOBALS['queue']    = array(
	new WP_Error( 'http_request_failed', 'cURL error 28: timeout' ),
	full_fixture(),
);
$result = TFWP_Sync::run( false );
check( 'timeout fallback ends ok', isset( $result['status'] ) && 'ok' === $result['status'] );
check( 'timeout made one delta call and one full call', 2 === count( $GLOBALS['requests'] ) && false !== strpos( $GLOBALS['requests'][0][0], '/delta?' ) );
check( 'timeout recovery omitted If-None-Match', empty( $GLOBALS['requests'][1][1]['headers']['If-None-Match'] ) );
check( 'timeout recovery opted in to delta', isset( $GLOBALS['requests'][1][1]['headers']['X-Feed-Want-Delta'] ) && '1' === $GLOBALS['requests'][1][1]['headers']['X-Feed-Want-Delta'] );

echo "== opted-in response without a cursor ==\n";
seed_cache();
$old_cache = (string) file_get_contents( TFWP_Sync::cache_path( trailingslashit( TFWP_DATA_DIR ) ) );
$new_body  = "203.0.113.99\n198.51.100.0/24\n192.0.2.8\n# end count=3\n";
$tmp       = tempnam( sys_get_temp_dir(), 'tfwph' );
file_put_contents( $tmp, $new_body );
$new_hash = TFWP_Sync::membership_hash( $tmp );
unlink( $tmp );
$GLOBALS['requests'] = array();
$GLOBALS['queue']    = array(
	fixture(
		200,
		$new_body,
		array(
			'etag'                   => '"etag-new"',
			'x-feed-trailer'         => '1',
			'x-feed-contract'        => 'threatfeed.feed.delta.v1',
			'x-feed-membership-hash' => $new_hash,
		)
	),
);
$result = TFWP_Sync::run( true );
$state  = TFWP_Sync::state();
$cache  = (string) file_get_contents( TFWP_Sync::cache_path( trailingslashit( TFWP_DATA_DIR ) ) );
check( 'a 200 without a cursor installs the new body', isset( $result['status'] ) && 'ok' === $result['status'] && false !== strpos( $cache, '203.0.113.99' ) && $old_cache !== $cache );
check( 'a 200 without a cursor stores the new ETag', '"etag-new"' === $state['etag'] );
check( 'a 200 without a cursor clears the old cursor', '' === (string) $state['cursor'] );
check( 'a 200 without a cursor clears the old membership hash', '' === (string) $state['membership_hash'] );

$kept_cache = $cache;
$GLOBALS['requests'] = array();
$GLOBALS['queue']    = array(
	fixture(
		304,
		'',
		array(
			'etag'            => '"etag-new"',
			'x-feed-contract' => 'threatfeed.feed.delta.v1',
		)
	),
);
$result = TFWP_Sync::run( false );
$state  = TFWP_Sync::state();
check( 'a 304 without a cursor keeps the list', isset( $result['status'] ) && 'unchanged' === $result['status'] );
check( 'a 304 without a cursor keeps the installed body', $kept_cache === (string) file_get_contents( TFWP_Sync::cache_path( trailingslashit( TFWP_DATA_DIR ) ) ) );
check( 'the next poll without a cursor uses the full feed', 1 === count( $GLOBALS['requests'] ) && false === strpos( $GLOBALS['requests'][0][0], '/delta?' ) );
check( 'that full poll still opts in', isset( $GLOBALS['requests'][0][1]['headers']['X-Feed-Want-Delta'] ) );
check( 'a 304 without a cursor keeps the ETag', '"etag-new"' === $state['etag'] );

echo "== mode=full recovery still opts in ==\n";
seed_cache();
$GLOBALS['requests'] = array();
$GLOBALS['queue']    = array(
	fixture(
		200,
		wp_json_encode(
			array(
				'contract'  => 'threatfeed.feed.delta.v1',
				'feed_type' => 'bad_ip_list',
				'mode'      => 'full',
				'fallback'  => 'full',
				'reason'    => 'cursor_invalid',
				'etag'      => null,
			)
		)
	),
	full_fixture(),
);
$result = TFWP_Sync::run( false );
check( 'mode=full recovery ends ok', isset( $result['status'] ) && 'ok' === $result['status'] );
check( 'mode=full recovery omitted If-None-Match', empty( $GLOBALS['requests'][1][1]['headers']['If-None-Match'] ) );
check( 'mode=full recovery opted in to delta', isset( $GLOBALS['requests'][1][1]['headers']['X-Feed-Want-Delta'] ) && '1' === $GLOBALS['requests'][1][1]['headers']['X-Feed-Want-Delta'] );

echo "== 401, 429 and 503 do not fall back ==\n";
foreach ( array( 401, 429, 503 ) as $code ) {
	seed_cache();
	breaker_at_four();
	$GLOBALS['requests'] = array();
	$GLOBALS['queue']    = array( fixture( $code, 'no', array( 'retry-after' => '10' ) ) );
	$result              = TFWP_Sync::run( false );
	check( 'HTTP ' . $code . ' does not download the full feed', isset( $result['status'] ) && 'error' === $result['status'] && 1 === count( $GLOBALS['requests'] ) );
}

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
