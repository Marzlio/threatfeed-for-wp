<?php
// The heartbeat request itself: timeouts, IPv4 and what is measured. A real cURL
// handle is driven through the two hooks WordPress fires around it. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-heartbeat-request.php
// The IPv6-only case needs a name with no IPv4 address, else it is skipped:
//   docker network create --ipv6 --subnet fd00:7f57::/64 tfwp-v6
//   docker run --rm --network tfwp-v6 --ip6 fd00:7f57::10 --add-host v6only.test=fd00:7f57::10 \
//     -e TFWP_TEST_V6_ADDR=fd00:7f57::10 -v "$PWD":/app -w /app php:8.3-cli php tests/test-heartbeat-request.php
//   docker network rm tfwp-v6
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_VERSION', '0.3.2' );

$hooks   = array();
$filters = array();
$seen    = array();
$fire    = true; // False stands for a transport other than cURL.
$base    = '';

class WP_Error {
	private $code;
	private $message;
	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}
	public function get_error_data() {
		return null;
	}
	public function get_error_message() {
		return $this->message;
	}
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function apply_filters( $tag, $value ) {
	global $filters;
	return array_key_exists( $tag, $filters ) ? $filters[ $tag ] : $value;
}
function add_action( $tag, $callback ) {
	global $hooks;
	$hooks[ $tag ][] = $callback;
}
function remove_action( $tag, $callback ) {
	global $hooks;
	$hooks[ $tag ] = array_filter(
		$hooks[ $tag ] ?? array(),
		static function ( $other ) use ( $callback ) {
			return $other !== $callback;
		}
	);
}
function wp_remote_post( $url, $args ) {
	global $hooks, $seen, $fire;
	$seen = $args;
	if ( ! $fire ) {
		return new WP_Error( 'http_request_failed', 'cURL error 6: no such host' );
	}
	$handle = curl_init( $url );
	curl_setopt( $handle, CURLOPT_POSTFIELDS, $args['body'] );
	curl_setopt( $handle, CURLOPT_RETURNTRANSFER, true );
	curl_setopt( $handle, CURLOPT_TIMEOUT, $args['timeout'] );
	foreach ( $hooks['http_api_curl'] ?? array() as $callback ) {
		$callback( $handle, $args, $url );
	}
	$body = curl_exec( $handle );
	foreach ( $hooks['requests-curl.after_send'] ?? array() as $callback ) {
		$callback();
	}
	if ( curl_errno( $handle ) ) {
		return new WP_Error( 'http_request_failed', 'cURL error ' . curl_errno( $handle ) . ': ' . curl_error( $handle ) );
	}
	return array(
		'body' => (string) $body,
		'code' => (int) curl_getinfo( $handle, CURLINFO_RESPONSE_CODE ),
	);
}
function wp_remote_retrieve_response_code( $response ) {
	return $response['code'];
}
function wp_remote_retrieve_body( $response ) {
	return $response['body'];
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
function add_query_arg( $query, $url ) {
	return $url . '?' . http_build_query( $query );
}
class TFWP_Settings {
	public static function api_url() {
		global $base;
		return $base;
	}
	public static function api_key() {
		return 'secret-client-key';
	}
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

// What the scheduled send needs around the request.
define( 'DAY_IN_SECONDS', 86400 );
$options = array();
function get_option( $key, $default = false ) {
	global $options;
	return array_key_exists( $key, $options ) ? $options[ $key ] : $default;
}
function update_option( $key, $value ) {
	global $options;
	$options[ $key ] = $value;
	return true;
}
function get_transient() {
	return false;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}
function wp_unslash( $value ) {
	return $value;
}
function home_url() {
	return 'https://site.test/';
}
class TFWP_Install {
	public static function maybe_upgrade() {}
}
class TFWP_Failsafe {
	public static function is_disabled() {
		return false;
	}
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

require __DIR__ . '/../includes/class-tfwp-api.php';
require __DIR__ . '/../includes/class-tfwp-heartbeat.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

// Listens but never answers, so the connection is made and the request times out.
$server  = stream_socket_server( 'tcp://127.0.0.1:0' );
$port    = (int) substr( strrchr( stream_socket_get_name( $server, false ), ':' ), 1 );
$payload = array( 'instance' => 'private-site' );

echo "== defaults ==\n";
$base = 'http://127.0.0.1:1';
$got  = TFWP_API::heartbeat( $payload, $attempt );
check( 'the timeout is 10 seconds', 10 === $seen['timeout'] && 10 === $attempt['timeout_s'] );
check( 'the connect timeout is 8 seconds', 8 === $attempt['connect_s'] );
check( 'IPv4 is asked for', 'ipv4' === $attempt['ip_resolve'] );
check( 'a refused connection records cURL error 7', is_wp_error( $got ) && 7 === $attempt['errno'] );
check( 'with no address the family is unknown', 'unknown' === $attempt['family'] );
check( 'the payload size is in bytes', strlen( json_encode( $payload ) ) === $attempt['bytes'] );
check( 'elapsed time is whole milliseconds', is_int( $attempt['elapsed_ms'] ) && $attempt['elapsed_ms'] >= 0 );
check( 'no key or payload is in the record', false === strpos( json_encode( $attempt ), 'secret-client-key' ) && false === strpos( json_encode( $attempt ), 'private-site' ) );
check( 'the hooks are removed afterwards', empty( $hooks['http_api_curl'] ) && empty( $hooks['requests-curl.after_send'] ) );

echo "== a connection that is made ==\n";
$base    = 'http://127.0.0.1:' . $port;
$filters = array( 'tfwp_heartbeat_timeout' => 1 );
TFWP_API::heartbeat( $payload, $attempt );
check( 'the address family is recorded', 'ipv4' === $attempt['family'] );
check( 'a timeout records cURL error 28', 28 === $attempt['errno'] );
check( 'the elapsed time covers the wait', $attempt['elapsed_ms'] >= 900 );
check( 'the connect timeout never exceeds the timeout', 1 === $attempt['connect_s'] );

echo "== filters ==\n";
$base    = 'http://127.0.0.1:1';
$filters = array(
	'tfwp_heartbeat_timeout'         => 20,
	'tfwp_heartbeat_connect_timeout' => 6,
	'tfwp_heartbeat_ipv4'            => false,
);
TFWP_API::heartbeat( $payload, $attempt );
check( 'both timeouts can be changed', 20 === $attempt['timeout_s'] && 6 === $attempt['connect_s'] );
check( 'IPv4 can be turned off', 'any' === $attempt['ip_resolve'] );

echo "== an IPv6-only server ==\n";
// A name, not a literal address: cURL applies the preference only when it resolves.
// glibc answers an IPv4 lookup of an ::1 name with 127.0.0.1, hence a second address.
$v6addr = (string) getenv( 'TFWP_TEST_V6_ADDR' );
$v6name = 'v6only.test';
if ( '' === $v6addr ) {
	echo "SKIP  TFWP_TEST_V6_ADDR is not set; see the top of this file\n";
} else {
	check( 'the name has no IPv4 address', gethostbyname( $v6name ) === $v6name );
	$probe = stream_socket_server( "tcp://[$v6addr]:0" );
	$port6 = (int) substr( strrchr( stream_socket_get_name( $probe, false ), ':' ), 1 );
	fclose( $probe );
	$router = tempnam( sys_get_temp_dir(), 'tfwp' );
	file_put_contents( $router, '<?php echo "{}";' );
	$web = proc_open( array( PHP_BINARY, '-S', "[$v6addr]:$port6", $router ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes );
	// Also on a fatal, or the server outlives the test and holds its output open.
	register_shutdown_function( 'proc_terminate', $web );
	for ( $i = 0; $i < 50 && ! @fsockopen( "[$v6addr]", $port6 ); $i++ ) {
		usleep( 100000 );
	}

	$base    = "http://$v6name:$port6";
	$filters = array( 'tfwp_heartbeat_retry_delay' => 0 );
	$options = array();
	$result  = TFWP_Heartbeat::send();
	$rows    = TFWP_Heartbeat::state()['history'];
	check( 'the scheduled send succeeds', ! empty( $result['sent'] ) );
	check( 'within two attempts', 2 === count( $rows ) );
	check( 'the first asked for IPv4 and failed', 'ipv4' === $rows[0]['ip_resolve'] && 'sent' !== $rows[0]['outcome'] );
	check( 'the retry got through over IPv6', 'any' === $rows[1]['ip_resolve'] && 'ipv6' === $rows[1]['family'] && 'sent' === $rows[1]['outcome'] );
	unlink( $router );
}

echo "== without cURL ==\n";
$filters = array();
$fire    = false;
TFWP_API::heartbeat( $payload, $attempt );
check( 'the error number comes from the message', 6 === $attempt['errno'] );
check( 'nothing is claimed about the handle', '-' === $attempt['connect_s'] && '-' === $attempt['ip_resolve'] );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
