<?php
// TFWP_Sync::run() applies a Central JSON delta through run_locked().
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-sync-delta-run.php
define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-sync-abs/' );
define( 'TFWP_DATA_DIR', sys_get_temp_dir() . '/tfwp-sync-data-' . getmypid() );
define( 'DAY_IN_SECONDS', 86400 );

@mkdir( ABSPATH );
@mkdir( TFWP_DATA_DIR, 0700, true );

$GLOBALS['tfwp_options']  = array();
$GLOBALS['delta_calls']   = 0;
$GLOBALS['full_calls']    = 0;
$GLOBALS['full_etags']    = array();
$GLOBALS['imported']      = '';
$GLOBALS['delta_payload'] = array(
	'contract'      => 'threatfeed.feed.delta.v1',
	'feed_type'     => 'bad_ip_list',
	'mode'          => 'delta',
	'generation'    => 43,
	'etag'          => '"etag-2"',
	'cursor'        => 'cursor-2',
	'added'         => array( '203.0.113.11' ),
	'removed'       => array( '192.0.2.8' ),
	'added_count'   => 1,
	'removed_count' => 1,
	'entry_count'   => 3,
);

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
function wp_json_encode( $value ) {
	return json_encode( $value );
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
	return array( 'basedir' => sys_get_temp_dir() . '/tfwp-uploads', 'error' => '' );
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
	public static $rows = 3;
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
class TFWP_API {
	const FEED_CONTRACT = 'threatfeed.feed.delta.v1';
	public static function fetch_delta( $feed, $since, $floor, $manual ) {
		++$GLOBALS['delta_calls'];
		$payload          = $GLOBALS['delta_payload'];
		$payload['since'] = $since;
		return $payload;
	}
	public static function fetch_feed( $feed, $file, $etag, $floor, $manual ) {
		++$GLOBALS['full_calls'];
		$GLOBALS['full_etags'][] = $etag;
		file_put_contents( $file, "203.0.113.10\n198.51.100.0/24\n203.0.113.11\n# end count=3\n" );
		return array(
			'status'     => 200,
			'etag'       => '"etag-full"',
			'trailer'    => true,
			'generation' => '44',
			'cursor'     => 'cursor-full',
		);
	}
}

require __DIR__ . '/../includes/class-tfwp-sync.php';

function payload_hash( array $payload, $contents ) {
	$file = tempnam( sys_get_temp_dir(), 'tfwph' );
	file_put_contents( $file, $contents );
	$payload['membership_hash'] = TFWP_Sync::membership_hash( $file );
	unlink( $file );
	return $payload;
}

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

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
		'etag'       => '"etag-1"',
		'cursor'     => 'cursor-1',
		'cache_etag' => '"etag-1"',
		'cache_hash' => $hash,
		'cache_floor'=> 90,
		'floor'      => 90,
		'rows'       => 3,
		'entries'    => 3,
		'last_run'   => time(),
	)
);

echo "== run_locked delta ==\n";
$GLOBALS['delta_payload'] = payload_hash( $GLOBALS['delta_payload'], "203.0.113.10\n198.51.100.0/24\n203.0.113.11\n" );
$result = TFWP_Sync::run( false, true, false );
check( 'the sync succeeds from a delta', isset( $result['status'] ) && 'ok' === $result['status'] );
check( 'the delta endpoint was used', 1 === $GLOBALS['delta_calls'] );
check( 'the full feed was not downloaded', 0 === $GLOBALS['full_calls'] );
$state = TFWP_Sync::state();
check( 'the new etag and cursor are stored', '"etag-2"' === $state['etag'] && 'cursor-2' === $state['cursor'] );
check( 'the private cache was rewritten', is_readable( $cache ) && false !== strpos( (string) file_get_contents( $cache ), '203.0.113.11' ) );
check( 'the uploads directory was not used for the cache', ! file_exists( sys_get_temp_dir() . '/tfwp-uploads/threatfeed-wp/blocklist-feed-1.cache' ) );

echo "== unchanged with a new ETag, then a second delta ==\n";
$GLOBALS['delta_payload'] = payload_hash(
	array(
		'contract'    => 'threatfeed.feed.delta.v1',
		'feed_type'   => 'bad_ip_list',
		'mode'        => 'unchanged',
		'generation'  => 43,
		'etag'        => '"etag-3"',
		'cursor'      => 'cursor-3',
		'entry_count' => null,
	),
	(string) file_get_contents( $cache )
);
$GLOBALS['delta_calls'] = 0;
$GLOBALS['full_calls']  = 0;
$result                 = TFWP_Sync::run( false, true, false );
$state                  = TFWP_Sync::state();
$meta                   = json_decode( (string) file_get_contents( TFWP_Sync::cache_meta_path( trailingslashit( TFWP_DATA_DIR ) ) ), true );
check( 'unchanged succeeds', isset( $result['status'] ) && 'unchanged' === $result['status'] );
check( 'state and cache metadata take the new ETag together', '"etag-3"' === $state['etag'] && '"etag-3"' === $state['cache_etag'] && '"etag-3"' === $meta['etag'] );
check( 'the verified hash is kept', $state['cache_hash'] === $meta['sha256'] && TFWP_Sync::cache_ready( '"etag-3"', 90, $state ) );

$GLOBALS['delta_payload'] = payload_hash(
	array(
		'contract'      => 'threatfeed.feed.delta.v1',
		'feed_type'     => 'bad_ip_list',
		'mode'          => 'delta',
		'generation'    => 45,
		'etag'          => '"etag-4"',
		'cursor'        => 'cursor-4',
		'added'         => array( '203.0.113.12' ),
		'removed'       => array( '203.0.113.11' ),
		'added_count'   => 1,
		'removed_count' => 1,
		'entry_count'   => 3,
	),
	"203.0.113.10\n198.51.100.0/24\n203.0.113.12\n"
);
$result = TFWP_Sync::run( false, true, false );
check( 'the next poll still uses a delta after unchanged', isset( $result['status'] ) && 'ok' === $result['status'] && 0 === $GLOBALS['full_calls'] );

echo "== refused and mode=full go on to a full download ==\n";
$GLOBALS['delta_payload'] = array(
	'contract' => 'other',
	'mode'     => 'delta',
);
$GLOBALS['full_calls'] = 0;
$GLOBALS['full_etags'] = array();
$result                = TFWP_Sync::run( false, true, false );
check( 'a refused payload downloads the full feed', isset( $result['status'] ) && 'ok' === $result['status'] && 1 === $GLOBALS['full_calls'] );
check( 'the recovery download omits If-None-Match', isset( $GLOBALS['full_etags'][0] ) && '' === $GLOBALS['full_etags'][0] );

$GLOBALS['delta_payload'] = array(
	'contract'  => 'threatfeed.feed.delta.v1',
	'feed_type' => 'bad_ip_list',
	'mode'      => 'full',
	'fallback'  => 'full',
	'reason'    => 'cursor_invalid',
	'etag'      => '"should-not-store"',
);
$GLOBALS['full_calls'] = 0;
$GLOBALS['full_etags'] = array();
$result                = TFWP_Sync::run( false, true, false );
$state                 = TFWP_Sync::state();
check( 'mode=full downloads the full feed', isset( $result['status'] ) && 'ok' === $result['status'] && 1 === $GLOBALS['full_calls'] );
check( 'mode=full does not keep the JSON ETag', '"should-not-store"' !== $state['etag'] && '"etag-full"' === $state['etag'] );
check( 'mode=full recovery omits If-None-Match', isset( $GLOBALS['full_etags'][0] ) && '' === $GLOBALS['full_etags'][0] );

echo "== cache is refused under uploads ==\n";
check( 'TFWP_DATA_DIR outside uploads can hold a cache', '' !== TFWP_Sync::cache_dir() );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
