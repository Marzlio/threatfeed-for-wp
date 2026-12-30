<?php
// A 400,000-line feed with a membership hash must import and poll under 64 MB.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php -d memory_limit=64M tests/test-sync-hash-memory.php
ini_set( 'memory_limit', '64M' );

define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-hashmem-abs/' );
define( 'TFWP_DATA_DIR', sys_get_temp_dir() . '/tfwp-hashmem-data-' . getmypid() );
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
		'basedir' => sys_get_temp_dir() . '/tfwp-hashmem-uploads',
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
	if ( ! empty( $args['stream'] ) && ! empty( $args['filename'] ) && isset( $response['file'] ) ) {
		copy( $response['file'], $args['filename'] );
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
	public static $rows = 0;
	public static function table_count() {
		return self::$rows;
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

function write_feed( $path, $count, $skip_first = false, $extra = '' ) {
	$out = fopen( $path, 'wb' );
	$written = 0;
	for ( $i = 0; $i < $count; $i++ ) {
		if ( $skip_first && 0 === $i ) {
			continue;
		}
		fwrite( $out, '10.' . ( ( $i >> 16 ) & 255 ) . '.' . ( ( $i >> 8 ) & 255 ) . '.' . ( $i & 255 ) . "\n" );
		++$written;
	}
	if ( '' !== $extra ) {
		fwrite( $out, $extra . "\n" );
		++$written;
	}
	fwrite( $out, '# end count=' . $written . "\n" );
	fclose( $out );
	return $written;
}

$count = 400000;
$feed  = tempnam( sys_get_temp_dir(), 'tfwpfeed' );
write_feed( $feed, $count );
$hash = TFWP_Sync::membership_hash( $feed );

$GLOBALS['queue'][] = array(
	'response' => array( 'code' => 200 ),
	'file'     => $feed,
	'headers'  => array(
		'etag'                   => '"etag-hash"',
		'x-feed-trailer'         => '1',
		'x-feed-cursor'          => 'cursor-hash',
		'x-feed-membership-hash' => $hash,
	),
);

$result = TFWP_Sync::run( true );
TFWP_Store::$rows = $count;
check( 'a large hashed feed imports', isset( $result['status'] ) && 'ok' === $result['status'] );
check( 'the hashed import stored the membership hash', $hash === (string) TFWP_Sync::state()['membership_hash'] );

$GLOBALS['queue'][] = array(
	'response' => array( 'code' => 200 ),
	'body'     => wp_json_encode(
		array(
			'contract'         => 'threatfeed.feed.delta.v1',
			'feed_type'        => 'bad_ip_list',
			'mode'             => 'unchanged',
			'etag'             => '"etag-hash"',
			'cursor'           => 'cursor-hash-2',
			'since'            => 'cursor-hash',
			'membership_hash'  => $hash,
			'entry_count'      => null,
		)
	),
	'headers'  => array(),
);
$result = TFWP_Sync::run( false );
check( 'an unchanged poll of the large hashed feed succeeds', isset( $result['status'] ) && 'unchanged' === $result['status'] );

$patched = tempnam( sys_get_temp_dir(), 'tfwppatch' );
write_feed( $patched, $count, true, '203.0.113.10' );
$next_hash = TFWP_Sync::membership_hash( $patched );
unlink( $patched );

$GLOBALS['queue'][] = array(
	'response' => array( 'code' => 200 ),
	'body'     => wp_json_encode(
		array(
			'contract'         => 'threatfeed.feed.delta.v1',
			'feed_type'        => 'bad_ip_list',
			'mode'             => 'delta',
			'etag'             => '"etag-hash-3"',
			'cursor'           => 'cursor-hash-3',
			'since'            => 'cursor-hash-2',
			'membership_hash'  => $next_hash,
			'added'            => array( '203.0.113.10' ),
			'removed'          => array( '10.0.0.0' ),
			'added_count'      => 1,
			'removed_count'    => 1,
			'entry_count'      => $count,
		)
	),
	'headers'  => array(),
);
$result = TFWP_Sync::run( false );
check( 'a delta poll of the large hashed feed succeeds', isset( $result['status'] ) && 'ok' === $result['status'] );
check( 'the hashed polls stayed under 64 MB', memory_get_peak_usage( true ) < 64 * 1024 * 1024 );
check( 'the sync lock was released', TFWP_Lock::$releases >= 3 );

unlink( $feed );
echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
