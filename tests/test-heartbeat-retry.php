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
}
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
	public static function heartbeat( $payload ) {
		global $heartbeats, $fail_times, $fail_status;
		++$heartbeats;
		if ( $heartbeats <= $fail_times ) {
			if ( $fail_status ) {
				return new WP_Error( 'tfwp_heartbeat_http_' . $fail_status, 'HTTP ' . $fail_status, array( 'status' => $fail_status ) );
			}
			return new WP_Error( 'http_request_failed', 'cURL error 28: timeout' );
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

$source = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-heartbeat.php' );
$main   = (string) file_get_contents( __DIR__ . '/../threatfeed-wp.php' );
check( 'retry stays inside send(), off the request path', false !== strpos( $source, 'retried once after a failed attempt' ) );
check( 'send is only hooked on the cron event', false !== strpos( $source, "add_action( self::HOOK, array( __CLASS__, 'send' ) )" ) );
check( 'the request path does not call heartbeat send', false === strpos( $main, 'TFWP_Heartbeat::send' ) );
check( 'boot does not send a heartbeat', false === strpos( $source, 'self::send()' ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
