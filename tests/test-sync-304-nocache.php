<?php
// Repeated 304 polls when no private cache can be kept.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-sync-304-nocache.php
if ( empty( $argv[1] ) ) {
	$php = PHP_BINARY;
	passthru( escapeshellarg( $php ) . ' ' . escapeshellarg( __FILE__ ) . ' uploads', $uploads );
	passthru( escapeshellarg( $php ) . ' ' . escapeshellarg( __FILE__ ) . ' inside', $inside );
	exit( ( 0 === (int) $uploads && 0 === (int) $inside ) ? 0 : 1 );
}

$mode = (string) $argv[1];
$root = sys_get_temp_dir() . '/tfwp-304-' . $mode . '-' . getmypid();
@mkdir( $root, 0700, true );

if ( 'uploads' === $mode ) {
	$uploads = $root . '/uploads';
	@mkdir( $uploads . '/threatfeed-wp', 0700, true );
	define( 'ABSPATH', $root . '/abs/' );
	define( 'WP_CONTENT_DIR', $uploads );
	define( 'TFWP_DATA_DIR', $uploads . '/threatfeed-wp' );
} else {
	define( 'ABSPATH', $root . '/abs/' );
	define( 'TFWP_DATA_DIR', $root . '/abs/tfwp-data' );
}
@mkdir( ABSPATH, 0700, true );
@mkdir( TFWP_DATA_DIR, 0700, true );
define( 'DAY_IN_SECONDS', 86400 );
define( 'MINUTE_IN_SECONDS', 60 );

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
	$basedir = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ( ABSPATH . 'uploads' );
	return array(
		'basedir' => $basedir,
		'error'   => '',
	);
}
function wp_mkdir_p( $dir ) {
	return is_dir( $dir ) || mkdir( $dir, 0700, true );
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
	if ( ! empty( $args['stream'] ) && ! empty( $args['filename'] ) && ! is_wp_error( $response ) ) {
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

$body = "203.0.113.10\n198.51.100.0/24\n192.0.2.8\n# end count=3\n";
$tmp  = tempnam( sys_get_temp_dir(), 'tfwph' );
file_put_contents( $tmp, $body );
$hash = TFWP_Sync::membership_hash( $tmp );
unlink( $tmp );

echo '== ' . $mode . " ==\n";
check( 'no private cache directory is available', '' === TFWP_Sync::cache_dir() );

update_option(
	TFWP_Sync::STATE_OPTION,
	array(
		'etag'            => '"etag-1"',
		'cursor'          => '',
		'membership_hash' => $hash,
		'floor'           => 90,
		'rows'            => 3,
		'entries'         => 3,
		'last_run'        => time(),
	)
);

$headers = array(
	'etag'                   => '"etag-1"',
	'x-feed-membership-hash' => $hash,
	'x-feed-contract'        => 'threatfeed.feed.delta.v1',
);

for ( $i = 1; $i <= 2; $i++ ) {
	$GLOBALS['requests'] = array();
	$GLOBALS['queue']    = array( fixture( 304, '', $headers ) );
	$result              = TFWP_Sync::run( false );
	check( $mode . ' poll ' . $i . ' accepts the 304', isset( $result['status'] ) && 'unchanged' === $result['status'] );
	check( $mode . ' poll ' . $i . ' made one request', 1 === count( $GLOBALS['requests'] ) );
	check( $mode . ' poll ' . $i . ' kept If-None-Match', ! empty( $GLOBALS['requests'][0][1]['headers']['If-None-Match'] ) );
}

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
