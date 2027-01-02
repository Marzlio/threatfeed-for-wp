<?php
// A failed heartbeat is retried once; a missing endpoint is not. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-heartbeat-retry.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_VERSION', '0.3.2' );
define( 'DAY_IN_SECONDS', 86400 );

$options     = array();
$transients  = array();
$heartbeats  = 0;
$fail_times  = 1;
$fail_status = 0;
$fail_text   = 'cURL error 28: timeout';
$asked       = array();

class WP_Error {
	public $code;
	public $message;
	public $data;
	public function __construct( $code = '', $message = '', $data = null ) {
		$this->code    = $code;
		$this->message = $message;
		$this->data    = $data;
	}
	public function get_error_data() {
		return $this->data;
	}
	public function get_error_message() {
		return $this->message;
	}
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function apply_filters( $tag, $value ) {
	if ( 'tfwp_heartbeat_retry_delay' === $tag ) {
		return 0;
	}
	return $value;
}
function get_option( $key, $default = false ) {
	global $options;
	return array_key_exists( $key, $options ) ? $options[ $key ] : $default;
}
function update_option( $key, $value, $autoload = true ) {
	global $options;
	$options[ $key ] = $value;
	return true;
}
function get_transient( $key ) {
	global $transients;
	return array_key_exists( $key, $transients ) ? $transients[ $key ] : false;
}
function set_transient( $key, $value, $ttl = 0 ) {
	global $transients;
	$transients[ $key ] = $value;
	return true;
}
function wp_installing() {
	return false;
}
function wp_next_scheduled() {
	return true;
}
function add_action() {}
function wp_schedule_event() {}

class TFWP_Install {
	public static function maybe_upgrade() {}
	// No tables: the jail counts are not what this file tests.
	public static function table() {
		return '';
	}
	public static function table_exists() {
		return true;
	}
}
class TFWP_Fake_DB {
	public function suppress_errors() {
		return false;
	}
}
$wpdb = new TFWP_Fake_DB();
class TFWP_Settings {
	public static function configured() {
		return true;
	}
	public static function mode() {
		return 'monitor';
	}
	public static function min_confidence() {
		return 90;
	}
	public static function get( $key, $default = null ) {
		return $default;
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
}
class TFWP_API {
	public static function heartbeat( $payload, &$attempt = null, $ipv4 = true ) {
		global $heartbeats, $fail_times, $fail_status, $fail_text, $asked;
		++$heartbeats;
		$asked[] = $ipv4;
		$attempt = array(
			'errno'      => $heartbeats <= $fail_times ? 28 : '-',
			'elapsed_ms' => 12,
			'timeout_s'  => 10,
			'connect_s'  => 8,
			'ip_resolve' => 'ipv4',
			'family'     => 'ipv4',
			'bytes'      => 917,
			'token'      => 'must-not-be-stored',
		);
		if ( $heartbeats <= $fail_times ) {
			if ( $fail_status ) {
				return new WP_Error( 'tfwp_heartbeat_http_' . $fail_status, 'HTTP ' . $fail_status, array( 'status' => $fail_status ) );
			}
			return new WP_Error( 'http_request_failed', $fail_text );
		}
		return array( 'ok' => true );
	}
	public static function source_host() {
		return 'site.test';
	}
	public static function breaker_open() {
		return false;
	}
}
class TFWP_Sync {
	public static function state() {
		return array(
			'rows'        => 1,
			'last_status' => 'ok',
			'failures'    => 0,
			'verified'    => 1,
			'last_error'  => '',
		);
	}
	public static function feed_age() {
		return 10;
	}
	public static function is_stale() {
		return false;
	}
}
class TFWP_Reporter {
	public static function week_counts() {
		return array(
			'queued'   => 0,
			'accepted' => 0,
		);
	}
	public static function state() {
		return array(
			'last_success' => 0,
			'last_error'   => '',
		);
	}
	public static function is_enabled() {
		return true;
	}
	public static function queue_size() {
		return 0;
	}
	public static function held() {
		return array();
	}
}
class TFWP_Stats {
	public static function totals() {
		return array(
			'blocked'     => 0,
			'would_block' => 0,
		);
	}
	public static function address_count() {
		return 0;
	}
	public static function reporting_enabled() {
		return false;
	}
}

function wp_json_encode( $value ) {
	return json_encode( $value );
}
function wp_unslash( $v ) {
	return $v;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}
function home_url() {
	return 'https://site.test/';
}

require __DIR__ . '/../includes/class-tfwp-heartbeat.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

echo "== retry once ==\n";
$heartbeats  = 0;
$fail_times  = 1;
$fail_status = 0;
$result      = TFWP_Heartbeat::send();
check( 'a timeout is retried and can succeed', ! empty( $result['sent'] ) && 2 === $heartbeats );

$heartbeats  = 0;
$fail_times  = 2;
$result      = TFWP_Heartbeat::send();
check( 'two failures stop after the retry', empty( $result['sent'] ) && 2 === $heartbeats );

$heartbeats  = 0;
$fail_times  = 1;
$fail_status = 404;
$transients  = array();
$result      = TFWP_Heartbeat::send();
check( 'a missing endpoint is not retried', empty( $result['sent'] ) && 1 === $heartbeats );
check( 'and is remembered for a day', ! empty( $transients['tfwp_heartbeat_unsupported'] ) );

foreach ( array( 401, 403, 429 ) as $code ) {
	$heartbeats  = 0;
	$fail_times  = 1;
	$fail_status = $code;
	$transients  = array();
	$result      = TFWP_Heartbeat::send();
	check( 'HTTP ' . $code . ' is not retried', empty( $result['sent'] ) && 1 === $heartbeats );
}

$heartbeats  = 0;
$fail_times  = 0;
$fail_status = 0;
$transients  = array();
$result      = TFWP_Heartbeat::send();
check( 'a first-attempt success is not retried', ! empty( $result['sent'] ) && 1 === $heartbeats );

echo "== the log ==\n";
$options     = array();
$heartbeats  = 0;
$fail_times  = 1;
$fail_status = 0;
TFWP_Heartbeat::send();
$state   = TFWP_Heartbeat::state();
$history = $state['history'];
$columns = array( 'utc', 'outcome', 'retry', 'errno', 'elapsed_ms', 'timeout_s', 'connect_s', 'ip_resolve', 'family', 'bytes' );
check( 'each attempt has its own row', 2 === count( $history ) );
check( 'every row has the same columns', $columns === array_keys( $history[0] ) && $columns === array_keys( $history[1] ) );
check( 'the first try is not marked as a retry', 'no' === $history[0]['retry'] && 28 === $history[0]['errno'] && 'timeout' === $history[0]['outcome'] );
check( 'the second try is marked as a retry', 'yes' === $history[1]['retry'] && '-' === $history[1]['errno'] && 'sent' === $history[1]['outcome'] );
check( 'the measurements are kept', 12 === $history[1]['elapsed_ms'] && 10 === $history[1]['timeout_s'] && 8 === $history[1]['connect_s'] && 'ipv4' === $history[1]['family'] && 917 === $history[1]['bytes'] );
check( 'unlisted fields are dropped', false === strpos( json_encode( $state ), 'must-not-be-stored' ) );
check( 'the summary fields remain', $state['last_attempt'] > 0 && $state['last_success'] > 0 && 'Heartbeat sent.' === $state['last_message'] );
for ( $i = 0; $i < 40; $i++ ) {
	TFWP_Heartbeat::send();
}
check( 'the history stays at 32 rows', 32 === count( TFWP_Heartbeat::state()['history'] ) );

echo "== address choice ==\n";
foreach ( array( 6, 7, 28, 35, 52 ) as $errno ) {
	$heartbeats = 0;
	$fail_times = 1;
	$asked      = array();
	$fail_text  = "cURL error $errno: x";
	TFWP_Heartbeat::send();
	check( "after cURL error $errno the retry " . ( 52 === $errno ? 'stays on IPv4' : 'may use any address' ), array( true, 52 === $errno ) === $asked );
}

echo "== messages ==\n";
require __DIR__ . '/../includes/class-tfwp-diagnostics.php';
$secrets = 'https://user:hunter2@proxy.internal/api?key=sk-live-123 Authorization: Bearer abc.def';
function exported() {
	$state = TFWP_Heartbeat::state();
	return json_encode( $state ) . TFWP_Diagnostics::render(
		array(
			'Recent heartbeats' => array( 'table' => array_reverse( (array) ( $state['history'] ?? array() ) ) ),
			'Server contact'    => array( 'Heartbeat last message' => (string) $state['last_message'] ),
		)
	);
}
function leaks( $text ) {
	return (bool) preg_match( '/hunter2|sk-live|abc\.def|Bearer|proxy\.internal/', $text );
}

$options    = array();
$heartbeats = 0;
$fail_times = 2;
$fail_text  = 'cURL error 7: Failed to connect to ' . $secrets;
$result     = TFWP_Heartbeat::send();
$wanted     = 'Heartbeat failed: could not connect (cURL error 7).';
check( 'the stored message is a fixed summary', $wanted === $options['tfwp_heartbeat_state']['last_message'] && $wanted === $result['message'] );
check( 'nothing from the transport is stored or exported', ! leaks( json_encode( $options ) . exported() ) && false !== strpos( exported(), $wanted ) );

$heartbeats = 0;
$fail_text  = 'Proxy refused: ' . $secrets;
TFWP_Heartbeat::send();
check( 'an error with no number is not copied', ! leaks( json_encode( $options ) . exported() ) && TFWP_Heartbeat::MESSAGE_FAILED === TFWP_Heartbeat::state()['last_message'] );

foreach (
	array(
		'cURL error 56: ' . $secrets => 'Heartbeat failed: the request failed (cURL error 56).',
		'HTTP 502 from ' . $secrets  => 'Heartbeat was answered with HTTP 502.',
		$secrets                     => TFWP_Heartbeat::MESSAGE_FAILED,
		'Heartbeat sent.'            => 'Heartbeat sent.',
	) as $stored => $shown
) {
	$options['tfwp_heartbeat_state'] = array( 'last_message' => $stored );
	check( 'an older stored message is shown as: ' . $shown, $shown === TFWP_Heartbeat::state()['last_message'] && ! leaks( exported() ) );
}

$source = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-heartbeat.php' );
$main   = (string) file_get_contents( __DIR__ . '/../threatfeed-wp.php' );
check( 'retry stays inside send(), off the request path', false !== strpos( $source, 'retried once after a failed attempt' ) );
check( 'send is only hooked on the cron event', false !== strpos( $source, "add_action( self::HOOK, array( __CLASS__, 'send' ) )" ) );
check( 'the request path does not call heartbeat send', false === strpos( $main, 'TFWP_Heartbeat::send' ) );
check( 'boot does not send a heartbeat', false === strpos( $source, 'self::send()' ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
