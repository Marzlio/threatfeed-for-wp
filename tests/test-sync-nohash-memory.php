<?php
// A 0.3.1-style full feed with no membership hash must import under 64 MB.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php -d memory_limit=64M tests/test-sync-nohash-memory.php
ini_set( 'memory_limit', '64M' );

define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-mem-abs/' );
define( 'TFWP_DATA_DIR', sys_get_temp_dir() . '/tfwp-mem-data-' . getmypid() );
define( 'DAY_IN_SECONDS', 86400 );
define( 'MINUTE_IN_SECONDS', 60 );

@mkdir( ABSPATH );
@mkdir( TFWP_DATA_DIR, 0700, true );

// Realistic WordPress baseline, about 24 MB.
$GLOBALS['wp_baseline'] = str_repeat( 'W', 24 * 1024 * 1024 );

$GLOBALS['tfwp_options'] = array();
$GLOBALS['tfwp_cache']   = array();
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
		'basedir' => sys_get_temp_dir() . '/tfwp-mem-uploads',
		'error'   => '',
	);
}
function add_query_arg( $query, $url ) {
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $query );
}
function wp_remote_get( $url, $args ) {
	if ( empty( $GLOBALS['queue'] ) ) {
		return new WP_Error( 'http_request_failed', 'no fixture' );
	}
	$response = array_shift( $GLOBALS['queue'] );
	if ( ! empty( $args['stream'] ) && ! empty( $args['filename'] ) ) {
		copy( $response['file'], $args['filename'] );
	}
	return $response;
}
function wp_remote_retrieve_body( $response ) {
	return '';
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
	public static $releases = 0;
	public static function acquire( $name = '', $ttl = 0 ) {
		return 'lock';
	}
	public static function release( $name = '', $token = '' ) {
		++self::$releases;
	}
	public static function extend( $name = '', $token = '', $ttl = 0 ) {
		return true;
	}
}
class TFWP_Store {
	const MERGED_OPTION = 'tfwp_blocklist_merged';
	public static function table_count() {
		return 0;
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

$feed = tempnam( sys_get_temp_dir(), 'tfwpfeed' );
$out  = fopen( $feed, 'wb' );
$count = 400000;
for ( $i = 0; $i < $count; $i++ ) {
	fwrite( $out, '10.' . ( ( $i >> 16 ) & 255 ) . '.' . ( ( $i >> 8 ) & 255 ) . '.' . ( $i & 255 ) . "\n" );
}
fwrite( $out, '# end count=' . $count . "\n" );
fclose( $out );

$GLOBALS['queue'][] = array(
	'response' => array( 'code' => 200 ),
	'file'     => $feed,
	'headers'  => array(
		'etag'           => '"etag-plain"',
		'x-feed-trailer' => '1',
	),
);

$result = TFWP_Sync::run( true );
check( 'a large feed with no membership hash imports', isset( $result['status'] ) && 'ok' === $result['status'] );
check( 'the import stayed under 64 MB', memory_get_peak_usage( true ) < 64 * 1024 * 1024 );
check( 'the sync lock was released', TFWP_Lock::$releases >= 1 );
check( 'no membership hash was stored', '' === (string) TFWP_Sync::state()['membership_hash'] );

unlink( $feed );
echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
