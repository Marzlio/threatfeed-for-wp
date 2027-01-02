<?php
// Test connection and Save connection keep a fixed summary of a failure, never
// the transport's own text. Both are driven through the real form handler. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-admin-connection.php
define( 'ABSPATH', '/tmp/' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'DAY_IN_SECONDS', 86400 );

const SECRETS = 'via https://user:hunter2@proxy.internal:3128 Proxy-Authorization: Basic c2VjcmV0';

$transients = array();
$replies    = array();
$asked      = array();

class WP_Error {
	private $message;
	private $data;
	public function __construct( $code = '', $message = '', $data = null ) {
		$this->message = $message;
		$this->data    = $data;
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
function wp_unslash( $value ) {
	return $value;
}
function sanitize_key( $value ) {
	return $value;
}
function sanitize_text_field( $value ) {
	return $value;
}
function current_user_can() {
	return true;
}
function check_admin_referer() {}
function get_current_user_id() {
	return 1;
}
function set_transient( $key, $value ) {
	global $transients;
	$transients[ $key ] = $value;
}
function admin_url( $path = '' ) {
	return 'https://site.test/wp-admin/' . $path;
}
function add_query_arg( $key, $value, $url = '' ) {
	return $url;
}
// The handler ends with a redirect and exit; stop it there.
class Redirected extends Exception {}
function wp_safe_redirect() {
	throw new Redirected();
}

class TFWP_Settings {
	public static function configured() {
		return true;
	}
	public static function api_url_source() {
		return 'saved';
	}
	public static function api_key_source() {
		return 'saved';
	}
	public static function check_api_url() {
		return '';
	}
	public static function flush() {}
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
	public static function api_key_place() {
		return 'the API key';
	}
}
// What the check-in payload is built from.
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}
function home_url() {
	return 'https://site.test/';
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
class TFWP_Sync {
	public static function state() {
		return array(
			'rows'        => 0,
			'last_status' => '',
			'failures'    => 0,
			'verified'    => 0,
			'last_error'  => '',
		);
	}
	public static function feed_age() {
		return null;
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
		return false;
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
class TFWP_Connection {
	public static function available() {
		return true;
	}
	public static function get() {
		return array( 'key' => '' );
	}
	public static function save() {
		return true;
	}
}
class TFWP_Failsafe {
	public static function audit() {}
}
class TFWP_API {
	public static function source_host() {
		return 'site.test';
	}
	public static function breaker_open() {
		return false;
	}
	public static function heartbeat( $payload, &$attempt = null, $ipv4 = true ) {
		global $replies, $asked;
		$asked[] = $ipv4;
		return array_shift( $replies );
	}
}

require __DIR__ . '/../includes/class-tfwp-heartbeat.php';
require __DIR__ . '/../includes/class-tfwp-admin.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

/** Post one admin action and return the notices it stored. */
function press( $action, array $answers ) {
	global $transients, $replies, $asked;
	$transients = array();
	$replies    = $answers;
	$asked      = array();
	$_POST      = array(
		'tfwp_action'  => $action,
		'tfwp_api_url' => 'https://feed.test',
		'tfwp_api_key' => 'dummy-key-not-a-real-one',
	);
	try {
		TFWP_Admin::init();
	} catch ( Redirected $done ) {
		return $transients['tfwp_admin_result_1']['notices'];
	}
	return array();
}

$refused = new WP_Error( 'http_request_failed', 'cURL error 7: Failed to connect ' . SECRETS );
$proxy   = new WP_Error( 'http_request_failed', 'cURL error 56: Received HTTP code 407 from proxy ' . SECRETS );
$unknown = new WP_Error( 'http_request_failed', 'Proxy refused ' . SECRETS );

foreach ( array( 'test_connection', 'save_connection' ) as $action ) {
	echo "== $action ==\n";
	foreach (
		array(
			'a failed retry'            => array( array( $refused, $proxy ), 'Heartbeat failed: the request failed (cURL error 56).', array( true, false ) ),
			'a failure without a retry' => array( array( $unknown ), TFWP_Heartbeat::MESSAGE_FAILED, array( true ) ),
		) as $case => list( $answers, $summary, $tries )
	) {
		$notices = press( $action, $answers );
		$last    = end( $notices );
		$stored  = json_encode( $transients );
		check( "$case is made as expected", $tries === $asked );
		check( "$case stores the fixed summary", 'error' === $last['type'] && 'Could not reach the server. ' . $summary === $last['text'] );
		check( "$case stores no transport text", ! preg_match( '/hunter2|proxy\.internal|c2VjcmV0|Proxy-Authorization/', $stored ) );
	}
}

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
