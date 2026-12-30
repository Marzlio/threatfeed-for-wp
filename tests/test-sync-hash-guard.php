<?php
// Full-feed hash is checked before swap; unchanged relies on the hash; no hash skips hashing.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-sync-hash-guard.php
define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-hash-abs/' );
define( 'TFWP_DATA_DIR', sys_get_temp_dir() . '/tfwp-hash-data-' . getmypid() );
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
		'basedir' => sys_get_temp_dir() . '/tfwp-hash-uploads',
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
	public static $swaps     = 0;
	public static $discards  = 0;
	public static $live_rows = 3;
	public static function table_count() {
		return self::$live_rows;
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
		++self::$swaps;
		return true;
	}
	public static function discard_import() {
		++self::$discards;
	}
	public static function flush_count() {}
}
class TFWP_IP {
	public static function prefix_of( $value ) {
		if ( preg_match( '#/(\d+)$#', $value, $match ) ) {
			return (int) $match[1];
		}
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

$cache_body = "203.0.113.10\n198.51.100.0/24\n192.0.2.8\n0.0.0.0/0\n# end count=4\n";
$cache      = TFWP_Sync::cache_path( trailingslashit( TFWP_DATA_DIR ) );
file_put_contents( $cache, $cache_body );
$file_hash = hash_file( 'sha256', $cache );
$mem_hash  = TFWP_Sync::membership_hash( $cache );
file_put_contents(
	TFWP_Sync::cache_meta_path( trailingslashit( TFWP_DATA_DIR ) ),
	wp_json_encode(
		array(
			'etag'            => '"etag-1"',
			'floor'           => 90,
			'sha256'          => $file_hash,
			'membership_hash' => $mem_hash,
		)
	)
);
update_option(
	TFWP_Sync::STATE_OPTION,
	array(
		'etag'            => '"etag-1"',
		'cursor'          => 'cursor-1',
		'cache_etag'      => '"etag-1"',
		'cache_hash'      => $file_hash,
		'cache_floor'     => 90,
		'membership_hash' => $mem_hash,
		'floor'           => 90,
		'rows'            => 3,
		'entries'         => 3,
		'last_run'        => time(),
	)
);

echo "== wrong full-feed hash does not swap ==\n";
$before = TFWP_Sync::state();
$GLOBALS['queue'] = array(
	fixture(
		200,
		"203.0.113.10\n198.51.100.0/24\n192.0.2.8\n# end count=3\n",
		array(
			'etag'                   => '"etag-bad"',
			'x-feed-trailer'         => '1',
			'x-feed-cursor'          => 'cursor-bad',
			'x-feed-membership-hash' => str_repeat( '0', 64 ),
		)
	),
);
TFWP_Store::$swaps    = 0;
TFWP_Lock::$releases  = 0;
$result               = TFWP_Sync::run( true );
$after                = TFWP_Sync::state();
check( 'a wrong hash is refused', isset( $result['status'] ) && 'error' === $result['status'] );
check( 'the live table was not swapped', 0 === TFWP_Store::$swaps && 3 === TFWP_Store::$live_rows );
check( 'the ETag is unchanged', '"etag-1"' === $after['etag'] );
check( 'the cursor is unchanged', 'cursor-1' === $after['cursor'] );
check( 'the row count is unchanged', 3 === (int) $after['rows'] && 3 === (int) $after['entries'] );
check( 'the cache file is unchanged', $cache_body === (string) file_get_contents( $cache ) );
check( 'the stored membership hash is unchanged', $mem_hash === $after['membership_hash'] );
check( 'the sync lock was released', TFWP_Lock::$releases >= 1 );
check( 'the previous etag in the snapshot is the same', $before['etag'] === $after['etag'] );

echo "== unchanged with a skipped line relies on the hash ==\n";
$GLOBALS['queue'] = array(
	fixture(
		200,
		wp_json_encode(
			array(
				'contract'         => 'threatfeed.feed.delta.v1',
				'feed_type'        => 'bad_ip_list',
				'mode'             => 'unchanged',
				'etag'             => '"etag-2"',
				'cursor'           => 'cursor-2',
				'since'            => 'cursor-1',
				'membership_hash'  => $mem_hash,
				'entry_count'      => 4,
			)
		)
	),
);
$result = TFWP_Sync::run( false );
$state  = TFWP_Sync::state();
check( 'unchanged succeeds when a skipped line makes entries differ', isset( $result['status'] ) && 'unchanged' === $result['status'] );
check( 'the new etag is stored after the hash matches', '"etag-2"' === $state['etag'] );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
