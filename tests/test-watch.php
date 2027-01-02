<?php
// The watch list: never refused for being listed, and its download can never
// hurt the blocklist. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-watch.php
define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-watch-abs/' );
define( 'TFWP_DATA_DIR', sys_get_temp_dir() . '/tfwp-watch-data-' . getmypid() );
define( 'DAY_IN_SECONDS', 86400 );
@mkdir( ABSPATH );
@mkdir( TFWP_DATA_DIR, 0700, true );

$options    = array();
$transients = array();
function get_option( $name, $fallback = false ) {
	global $options;
	return array_key_exists( $name, $options ) ? $options[ $name ] : $fallback;
}
function update_option( $name, $value ) {
	global $options;
	$options[ $name ] = $value;
	return true;
}
function delete_option( $name ) {
	global $options;
	unset( $options[ $name ] );
}
function get_transient( $name ) {
	global $transients;
	return isset( $transients[ $name ] ) ? $transients[ $name ] : false;
}
function set_transient( $name, $value ) {
	global $transients;
	$transients[ $name ] = $value;
}
function delete_transient( $name ) {
	global $transients;
	unset( $transients[ $name ] );
}
function apply_filters( $tag, $value ) {
	return $value;
}
function wp_salt() {
	return 'salt';
}
function wp_normalize_path( $path ) {
	return $path;
}
function trailingslashit( $path ) {
	return rtrim( (string) $path, '/\\' ) . '/';
}
function wp_upload_dir() {
	return array( 'basedir' => sys_get_temp_dir() . '/tfwp-uploads', 'error' => '' );
}
function wp_unslash( $value ) {
	return $value;
}
function sanitize_key( $value ) {
	return strtolower( (string) $value );
}
function wp_parse_url( $url, $part = -1 ) {
	return parse_url( $url, $part );
}

class WP_Error {
	private $code;
	private $data;
	public function __construct( $code = '', $message = '', $data = null ) {
		$this->code = $code;
		$this->data = $data;
	}
	public function get_error_code() {
		return $this->code;
	}
	public function get_error_message() {
		return $this->code;
	}
	public function get_error_data() {
		return $this->data;
	}
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

class TFWP_Settings {
	public static $watch = 1;
	public static $url   = 'https://one.example';
	public static function get( $name, $fallback = null ) {
		return 'watch_enabled' === $name ? self::$watch : $fallback;
	}
	public static function api_url() {
		return self::$url;
	}
	public static function api_key() {
		return 'test-key';
	}
	public static function min_confidence() {
		return 90;
	}
	public static function is_enforcing() {
		return true;
	}
	public static function trusted_proxies() {
		return array();
	}
	public static function client_ip_header() {
		return '';
	}
}
class TFWP_Failsafe {
	public static function is_disabled() {
		return false;
	}
	public static function is_allowlisted() {
		return false;
	}
	public static function log() {}
}
class TFWP_Lock {
	public static function extend() {
		return true;
	}
}
class TFWP_Install {
	public static function table( $name ) {
		return 'wp_tfwp_' . $name;
	}
	public static function table_exists() {
		return true;
	}
}
// The store, in memory. Its SQL is checked against a real database by
// tests/wp-watch.php.
class TFWP_Store {
	const WATCH_OPTION = 'tfwp_watch_entries';
	public static $blocked = array();
	public static $list    = array(); // The watch table: single addresses.
	public static $staged  = array();
	public static function is_blocked( $ip ) {
		return in_array( $ip, self::$blocked, true );
	}
	public static function is_watched( $ip ) {
		return get_option( self::WATCH_OPTION ) && TFWP_Settings::get( 'watch_enabled', 1 ) && in_array( $ip, self::$list, true );
	}
	public static function local_ban() {
		return null;
	}
	public static function forget_lookups() {}
	public static function table_count() {
		return count( self::$list );
	}
	public static function can_update_in_place() {
		return false;
	}
	public static function prepare_import() {
		self::$staged = array();
		return true;
	}
	public static function insert_import_batch( array $rows, $list = 'blocklist' ) {
		if ( 'watchlist' !== $list ) {
			throw new RuntimeException( 'the blocklist was written' );
		}
		foreach ( $rows as $row ) {
			self::$staged[] = TFWP_IP::from_binary_for_test( $row[0] );
		}
		return count( $rows );
	}
	public static function swap_import( $list = 'blocklist' ) {
		self::$list = self::$staged;
		return true;
	}
	public static function discard_import() {}
}
class TFWP_Stats {
	public static $seen      = array();
	public static $forgotten = 0;
	public static function record() {}
	public static function record_watch( $ip ) {
		self::$seen[] = $ip;
	}
	public static function forget_watch_pending() {
		++self::$forgotten;
	}
}
class TFWP_Country {
	public static function verdict() {
		return '';
	}
	public static function covers_form_request() {
		return false;
	}
}
class TFWP_Crawlers {
	public static function verdict() {
		return '';
	}
}
class TFWP_Lookup {
	public static $cached = null;
	public static $live   = null;
	public static function cached() {
		return self::$cached;
	}
	public static function check() {
		return self::$live;
	}
}
class TFWP_API {
	public static $answer  = null; // WP_Error, 304, or a feed body.
	public static $trailer = true;
	public static $calls   = array();
	public static function breaker_open() {
		return false;
	}
	public static function fetch_feed( $feed, $file, $etag, $floor, $manual, $bucket ) {
		self::$calls[] = array( $feed, $etag, $bucket );
		if ( self::$answer instanceof WP_Error ) {
			return self::$answer;
		}
		if ( 304 === self::$answer ) {
			return array( 'status' => 304, 'etag' => $etag, 'trailer' => false );
		}
		file_put_contents( $file, self::$answer );
		return array( 'status' => 200, 'etag' => '"w' . count( self::$calls ) . '"', 'trailer' => self::$trailer );
	}
}

$wpdb = new class() {
	public function query() {
		TFWP_Store::$list = array();
		return 1;
	}
};

// from_binary_for_test() is the only thing added to the real class.
$source = file_get_contents( __DIR__ . '/../includes/class-tfwp-ip.php' );
$source = preg_replace( '/class TFWP_IP \{/', "class TFWP_IP {\n\tpublic static function from_binary_for_test( \$b ) {\n\t\treturn 0 === strncmp( \$b, self::V4_PREFIX, 12 ) ? inet_ntop( substr( \$b, 12 ) ) : inet_ntop( \$b );\n\t}", $source, 1 );
eval( substr( $source, 5 ) );
require __DIR__ . '/../includes/class-tfwp-sync.php';
require __DIR__ . '/../includes/class-tfwp-watch.php';
require __DIR__ . '/../includes/class-tfwp-firewall.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
function feed( array $lines ) {
	return implode( "\n", $lines ) . "\n# end count=" . count( $lines ) . "\n";
}

echo "== download ==\n";
TFWP_Store::$blocked = array( '203.0.113.9' );
TFWP_API::$answer    = feed( array( '196.25.1.7', '196.25.1.8' ) );
check( 'a first list is stored', 'ok' === TFWP_Watch::sync( false, false, 'l' ) && array( '196.25.1.7', '196.25.1.8' ) === TFWP_Store::$list );
check( 'it asks for its own feed, with its own breaker', array( 'watch_ip_list', '', 'watch' ) === TFWP_API::$calls[0] );
check( 'entries and time are known', 2 === TFWP_Watch::entries() && TFWP_Watch::synced_at() > 0 );

TFWP_API::$answer = 304;
check( 'an unchanged list is not downloaded again', 'unchanged' === TFWP_Watch::sync( false, false, 'l' ) && '"w1"' === TFWP_API::$calls[1][1] && 2 === TFWP_Watch::entries() );

$held = TFWP_Store::$list;
$at   = TFWP_Watch::synced_at();
foreach ( array(
	'an outage'              => new WP_Error( 'http_request_failed' ),
	'a server error'         => new WP_Error( 'tfwp_feed_http_503', '', array( 'status' => 503 ) ),
	'a cut-off list'         => "196.25.1.9\n",
	'a list that miscounts'  => "196.25.1.9\n# end count=2\n",
	'a list of nonsense'     => "<html>\n# end count=1\n",
) as $what => $answer ) {
	TFWP_API::$answer = $answer;
	check( "$what keeps the previous list", 'error' === TFWP_Watch::sync( false, false, 'l' ) && $held === TFWP_Store::$list && 2 === TFWP_Watch::entries() && $at === TFWP_Watch::synced_at() );
}
TFWP_API::$answer = "0.0.0.0/0\n196.25.1.7\n196.25.1.8\n# end count=3\n";
TFWP_Watch::sync( true, false, 'l' );
check( 'a range covering everyone is left out of the watch list', $held === TFWP_Store::$list );

echo "== a server without the feed ==\n";
foreach ( array( 404, 403 ) as $code ) {
	delete_transient( TFWP_Watch::UNSUPPORTED_KEY );
	TFWP_API::$answer = new WP_Error( 'tfwp_feed_http_' . $code, '', array( 'status' => $code ) );
	$before           = count( TFWP_API::$calls );
	$first            = TFWP_Watch::sync( false, false, 'l' );
	$second           = TFWP_Watch::sync( false, false, 'l' );
	$expected_status = 404 === $code ? 'unsupported' : 'skipped';
	$expected_calls  = 404 === $code ? 2 : 1;
	check( "HTTP $code keeps the list and follows its retry policy", 'unsupported' === $first && $expected_status === $second && count( TFWP_API::$calls ) === $before + $expected_calls && $held === TFWP_Store::$list );
}
check( 'a person asking is not held back', 'unsupported' === TFWP_Watch::sync( true, true, 'l' ) );
delete_transient( TFWP_Watch::UNSUPPORTED_KEY );

echo "== an empty list and a new server ==\n";
TFWP_API::$answer = feed( array() );
check( 'no excluded country is an empty list, not a fault', 'ok' === TFWP_Watch::sync( true, false, 'l' ) && array() === TFWP_Store::$list && 0 === TFWP_Watch::entries() && TFWP_Watch::synced_at() > 0 );
TFWP_API::$answer = feed( array( '196.25.1.7' ) );
TFWP_Watch::sync( true, false, 'l' );
TFWP_Settings::$url = 'https://two.example';
TFWP_Store::$list   = array( '196.25.1.7' );
TFWP_API::$answer   = new WP_Error( 'http_request_failed' );
TFWP_Watch::sync( false, false, 'l' );
check( 'another server\'s list is dropped at once', 0 === TFWP_Watch::entries() && null === TFWP_Watch::synced_at() );
TFWP_API::$answer = feed( array( '196.25.1.7', '203.0.113.9' ) );
TFWP_Watch::sync( false, false, 'l' );

echo "== requests, enforcing ==\n";
$run = static function ( $ip ) {
	$reset = static function () {
		TFWP_IP::reset();
		foreach ( array( 'ran' => false, 'decision' => null ) as $name => $value ) {
			$property = new ReflectionProperty( 'TFWP_Firewall', $name );
			$property->setAccessible( true );
			$property->setValue( null, $value );
		}
	};
	$reset();
	$_SERVER['REMOTE_ADDR'] = $ip;
	return TFWP_Firewall::evaluate( $ip );
};
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['REQUEST_URI']    = '/wp-login.php';

check( 'a watched address is not refused', ! $run( '196.25.1.7' )['block'] );
check( 'an address on both lists is not refused', ! $run( '203.0.113.9' )['block'] );
TFWP_Store::$blocked = array( '203.0.113.9', '198.51.100.4' );
check( 'a listed address from elsewhere still is', 'blocklist' === $run( '198.51.100.4' )['source'] );
TFWP_Lookup::$cached = true;
check( 'a cached lookup does not refuse a watched address', ! $run( '196.25.1.7' )['block'] );
check( 'and still refuses any other', 'lookup_cache' === $run( '198.51.100.77' )['source'] );
TFWP_Lookup::$cached = null;
TFWP_Lookup::$live   = true;
check( 'nor does a live lookup on a sign-in', ! $run( '196.25.1.7' )['block'] );
check( 'which still refuses any other', 'lookup' === $run( '198.51.100.77' )['source'] );
TFWP_Lookup::$live = null;

// run() itself, which exits when it refuses, so only let-through requests here.
$_SERVER['REMOTE_ADDR'] = '196.25.1.7';
TFWP_IP::reset();
TFWP_Firewall::run();
check( 'a watched request is counted', array( '196.25.1.7' ) === TFWP_Stats::$seen && null === TFWP_Firewall::last_decision() );

echo "== switched off ==\n";
TFWP_Settings::$watch = 0;
TFWP_Stats::$seen     = array();
$property             = new ReflectionProperty( 'TFWP_Firewall', 'ran' );
$property->setAccessible( true );
$property->setValue( null, false );
TFWP_Firewall::run();
check( 'nothing is counted', array() === TFWP_Stats::$seen );
check( 'the check-in says no list', 0 === TFWP_Watch::entries() && null === TFWP_Watch::synced_at() );
$before = count( TFWP_API::$calls );
check( 'the next sync downloads nothing and drops what was held', 'off' === TFWP_Watch::sync( false, false, 'l' ) && count( TFWP_API::$calls ) === $before && ! get_option( 'tfwp_watch_entries' ) && 1 === TFWP_Stats::$forgotten );

echo "== wiring ==\n";
$sync = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-sync.php' );
check( 'the watch list syncs after the blocklist, without changing its result', 1 === preg_match( '/\$result = self::run_locked\(.*?TFWP_Watch::sync\(.*?return \$result;/s', $sync ) );

array_map( 'unlink', glob( TFWP_DATA_DIR . '/*' ) );
echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
