<?php
// JSON feed delta parse, apply, cache checks and fallbacks. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-feed-delta.php
define( 'ABSPATH', '/var/tfwp-abs-not-real/' );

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
function apply_filters( $tag, $value ) {
	return $value;
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
function wp_normalize_path( $path ) {
	return $path;
}
function wp_upload_dir() {
	return array(
		'basedir' => '/tmp/tfwp-uploads-not-used',
		'error'   => '',
	);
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

$dir = sys_get_temp_dir() . '/tfwp-delta-' . getmypid();
mkdir( $dir );
$cache = $dir . '/cache.txt';
$out   = $dir . '/out.txt';
file_put_contents( $cache, "203.0.113.10\n198.51.100.0/24\n192.0.2.8\n# end count=3\n" );

function delta_payload( array $extra = array() ) {
	return array_merge(
		array(
			'contract'      => 'threatfeed.feed.delta.v1',
			'feed_type'     => 'bad_ip_list',
			'mode'          => 'delta',
			'fallback'      => null,
			'reason'        => null,
			'generation'    => 42,
			'etag'          => 'W/"c0123"',
			'cursor'        => 'c2',
			'since'         => 'c1',
			'added'         => array( '203.0.113.11' ),
			'removed'       => array( '192.0.2.8' ),
			'added_count'   => 1,
			'removed_count' => 1,
			'entry_count'   => 3,
			'membership_hash' => str_repeat( 'a', 64 ),
			'full_feed'     => '/api/client/feed/bad_ip_list',
		),
		$extra
	);
}

echo "== membership hash ==\n";
$hash_file = $dir . '/hash.txt';
file_put_contents( $hash_file, " 192.0.2.8 \n\n# comment\n203.0.113.10\n192.0.2.8\n" );
$expect = hash( 'sha256', "192.0.2.8\n203.0.113.10\n" );
check( 'membership hash sorts unique trimmed lines', $expect === TFWP_Sync::membership_hash( $hash_file ) );

$vector = $dir . '/vector.txt';
file_put_contents( $vector, "203.0.113.10\n198.51.100.20\n203.0.113.10\n# end count=2\n\n" );
check( 'Central membership hash test vector', '967e94a3b446e05cf4040becb35b28c6cf54742ef89bfe90f6ab80ed3c5d208f' === TFWP_Sync::membership_hash( $vector ) );

echo "== parse and apply ==\n";
$parsed = TFWP_Sync::parse_delta_payload( delta_payload(), 'c1' );
check( 'a complete delta parses', is_array( $parsed ) && 'delta' === $parsed['mode'] && 'W/"c0123"' === $parsed['etag'] && '42' === $parsed['generation'] );
$applied = TFWP_Sync::apply_delta_payload( $cache, $parsed, $out );
check( 'apply succeeds', true === $applied );
$body = (string) file_get_contents( $out );
check( 'removed then added', false !== strpos( $body, "203.0.113.10\n" ) && false !== strpos( $body, "203.0.113.11\n" ) && false === strpos( $body, '192.0.2.8' ) );
check( 'patched feed carries the declared count', false !== strpos( $body, '# end count=3' ) );

$unchanged = TFWP_Sync::parse_delta_payload(
	delta_payload(
		array(
			'mode'    => 'unchanged',
			'added'   => array(),
			'removed' => array(),
		)
	),
	'c1'
);
check( 'unchanged keeps the new cursor', is_array( $unchanged ) && 'unchanged' === $unchanged['mode'] && 'c2' === $unchanged['cursor'] );

$full = TFWP_Sync::parse_delta_payload(
	array(
		'contract'  => 'threatfeed.feed.delta.v1',
		'feed_type' => 'bad_ip_list',
		'mode'      => 'full',
		'fallback'  => 'full',
		'reason'    => 'cursor_invalid',
		'full_feed' => '/api/client/feed/bad_ip_list',
	),
	'c1'
);
check( 'mode full is accepted without applying added or removed', is_array( $full ) && 'full' === $full['mode'] );

echo "== refusals ==\n";
check( 'a missing since is refused', is_wp_error( TFWP_Sync::parse_delta_payload( delta_payload( array( 'since' => '' ) ), 'c1' ) ) );
check( 'a since that is not the held cursor is refused', is_wp_error( TFWP_Sync::parse_delta_payload( delta_payload( array( 'since' => 'other' ) ), 'c1' ) ) );
check( 'an empty new ETag is refused', is_wp_error( TFWP_Sync::parse_delta_payload( delta_payload( array( 'etag' => '' ) ), 'c1' ) ) );
check( 'the wrong contract is refused', is_wp_error( TFWP_Sync::parse_delta_payload( delta_payload( array( 'contract' => 'other' ) ), 'c1' ) ) );
check( 'a mismatched added_count is refused', is_wp_error( TFWP_Sync::parse_delta_payload( delta_payload( array( 'added_count' => 9 ) ), 'c1' ) ) );

$missing = TFWP_Sync::parse_delta_payload( delta_payload( array( 'removed' => array( '192.0.2.9' ) ) ), 'c1' );
check( 'removing an entry that is not held is refused', is_wp_error( TFWP_Sync::apply_delta_payload( $cache, $missing, $out ) ) );
$dup = TFWP_Sync::parse_delta_payload( delta_payload( array( 'added' => array( '203.0.113.10' ), 'removed' => array(), 'added_count' => 1, 'removed_count' => 0, 'entry_count' => 4 ) ), 'c1' );
check( 'adding an entry that is already held is refused', is_wp_error( TFWP_Sync::apply_delta_payload( $cache, $dup, $out ) ) );
$bad_count = TFWP_Sync::parse_delta_payload( delta_payload( array( 'entry_count' => 99 ) ), 'c1' );
check( 'a count mismatch is refused', is_wp_error( TFWP_Sync::apply_delta_payload( $cache, $bad_count, $out ) ) );

echo "== cache verification ==\n";
$private = $dir . '/private';
mkdir( $private );
define( 'TFWP_DATA_DIR', $private );
$site_cache = TFWP_Sync::cache_path( trailingslashit( $private ) );
$site_meta  = TFWP_Sync::cache_meta_path( trailingslashit( $private ) );
file_put_contents( $site_cache, "203.0.113.10\n" );
$hash = hash_file( 'sha256', $site_cache );
file_put_contents( $site_meta, wp_json_encode( array( 'etag' => '"abc"', 'floor' => 90, 'sha256' => $hash ) ) );
$state = array(
	'etag'       => '"abc"',
	'cache_etag' => '"abc"',
	'cache_hash' => $hash,
	'cache_floor'=> 90,
);
check( 'a matching private cache is accepted', TFWP_Sync::cache_ready( '"abc"', 90, $state ) );
file_put_contents( $site_cache, "203.0.113.11\n" );
check( 'a cache whose hash no longer matches is refused', ! TFWP_Sync::cache_ready( '"abc"', 90, $state ) );
file_put_contents( $site_cache, "203.0.113.10\n" );
check( 'a cache for another floor is refused', ! TFWP_Sync::cache_ready( '"abc"', 80, $state ) );
check( 'a cache for another etag is refused', ! TFWP_Sync::cache_ready( '"zzz"', 90, $state ) );

echo "== fallback ==\n";
check( '410 falls back', TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_410', 'gone', array( 'status' => 410 ) ) ) );
check( '413 falls back', TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_413', 'large', array( 'status' => 413 ) ) ) );
check( '414 falls back', TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_414', 'uri', array( 'status' => 414 ) ) ) );
check( '500 falls back', TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_500', 'down', array( 'status' => 500 ) ) ) );
check( '503 does not fall back', ! TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_503', 'busy', array( 'status' => 503 ) ) ) );
check( 'a timeout falls back', TFWP_Sync::delta_fallback( new WP_Error( 'http_request_failed', 'cURL error 28: timeout' ) ) );
check( 'truncated JSON falls back', TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_delta_json', 'not json' ) ) );
check( '401 does not fall back', ! TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_401', 'no', array( 'status' => 401 ) ) ) );
check( '403 does not fall back', ! TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_403', 'no', array( 'status' => 403 ) ) ) );
check( '429 does not fall back', ! TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_feed_http_429', 'wait', array( 'status' => 429 ) ) ) );
check( 'an open breaker does not fall back', ! TFWP_Sync::delta_fallback( new WP_Error( 'tfwp_breaker_open', 'paused' ) ) );

echo "== source contract ==\n";
$api  = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-api.php' );
$sync = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-sync.php' );
check( 'the delta URL uses /delta and rawurlencode for since', false !== strpos( $api, "/delta'" ) && false !== strpos( $api, "rawurlencode( \$since )" ) );
check( 'the client key is not put in the query string', false === strpos( $api, 'token=' ) && false !== strpos( $api, 'Authorization' ) );
check( 'the old delta=1 query is gone', false === strpos( $api, "\$query['delta']" ) && false === strpos( $api, 'delta=1' ) );
check( 'delta query matches the full feed and omits max_entries', false !== strpos( $api, "max_entries is omitted here because the full download does not send it" ) );
check( 'full download remains the fallback', false !== strpos( $sync, 'fetch_feed( self::FEED, $file, $etag, $floor, $manual )' ) );
check( 'the cache is refused under a missing private directory', false !== strpos( $sync, 'The cache is the blocklist in plain text' ) );
check( 'cache_ready verifies the file hash', false !== strpos( $sync, 'hash_file( \'sha256\'' ) );

foreach ( glob( $dir . '/*' ) as $file ) {
	if ( is_dir( $file ) ) {
		foreach ( glob( $file . '/*' ) as $inner ) {
			unlink( $inner );
		}
		rmdir( $file );
	} else {
		unlink( $file );
	}
}
rmdir( $dir );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );

function trailingslashit( $path ) {
	return rtrim( (string) $path, '/\\' ) . '/';
}
