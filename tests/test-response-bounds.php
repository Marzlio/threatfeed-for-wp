<?php
// Standalone PHP 7.4+ fixture. Run php tests/test-response-bounds.php.
define( 'ABSPATH', __DIR__ . '/' );
define( 'DAY_IN_SECONDS', 86400 );

class TFWP_IP {
	public static function is_public( $ip ) { return true; }
	public static function is_valid( $ip ) { return false !== filter_var( $ip, FILTER_VALIDATE_IP ); }
}
class TFWP_Settings {
	public static $floor = 90;
	public static function min_confidence() { return self::$floor; }
	public static function get( $key, $default ) { return $default; }
	public static function configured() { return true; }
	public static function api_url() { return 'https://api.invalid'; }
	public static $tenant = 'fixture';
	public static function api_key() { return self::$tenant; }
}
class WP_Error {
	public $code, $message, $data;
	public function __construct( $code, $message = '', $data = null ) {
		$this->code = $code;
		$this->message = $message;
		$this->data = $data;
	}
	public function get_error_code() { return $this->code; }
	public function get_error_message() { return $this->message; }
	public function get_error_data() { return $this->data; }
}
function is_wp_error( $value ) { return $value instanceof WP_Error; }
function home_url() { return 'https://site.invalid'; }
function wp_parse_url( $url, $part = -1 ) { return parse_url( $url, $part ); }
function add_query_arg( $query, $url ) { return $url . '?' . http_build_query( $query ); }
function apply_filters( $name, $value ) { return $value; }
function add_action() {}
function remove_action() {}
function wp_json_encode( $value ) { return json_encode( $value ); }
function wp_strip_all_tags( $value ) { return strip_tags( $value ); }
function get_transient( $key ) { return $GLOBALS['cache'][ $key ] ?? false; }
function delete_transient( $key ) { unset( $GLOBALS['cache'][ $key ] ); return true; }
function set_transient( $key, $value, $ttl ) {
	$GLOBALS['writes'][] = $value;
	$GLOBALS['cache'][ $key ] = $value;
	return true;
}

function fixture_response( $verb, $args ) {
	global $requests, $status, $body;
	$requests[] = array( $verb, $args );
	// Simulate transport truncation without a Content-Length header.
	$limit = $args['limit_response_size'] ?? strlen( $body );
	return array( 'response' => array( 'code' => $status ), 'body' => substr( $body, 0, $limit ) );
}
function wp_remote_get( $url, $args ) { $GLOBALS['target'] = $url; return fixture_response( 'GET', $args ); }
function wp_remote_post( $url, $args ) { return fixture_response( 'POST', $args ); }
function wp_remote_retrieve_body( $response ) { return $response['body']; }
function wp_remote_retrieve_response_code( $response ) { return $response['response']['code']; }
function wp_remote_retrieve_header( $response, $key ) { return ''; }

require dirname( __DIR__ ) . '/includes/class-tfwp-api.php';

$failures = 0;
function check( $ok, $label ) {
	if ( ! $ok ) {
		++$GLOBALS['failures'];
		fwrite( STDERR, "FAIL $label\n" );
	}
}

$ip = '192.0.2.1';
$row = array( 'value' => $ip );
$marker = 'PRIVATE_BODY_MARKER';
$decoded = array( 'detail' => $marker, 'results' => array( $row ), 'accepted' => 1 );
$json = json_encode( $decoded );
foreach ( array( 'lookup', 'report', 'heartbeat', 'blocks', 'vulnerabilities' ) as $method ) {
	$lookup = 'lookup' === $method;
	$input = $lookup ? array( $ip ) : array( $row );
	$expected = $lookup ? array( $ip => $row ) : $decoded;
	foreach ( array( array( 200, 1048576 ), array( 200, 1048577 ), array( 200, 2097152 ), array( 400, 1048577 ) ) as $case ) {
		list( $status, $size ) = $case;
		$label = "$method HTTP $status $size bytes";
		// Trailing spaces keep the JSON valid even after truncation.
		$body = str_pad( $json, $size );
		$requests = $writes = $cache = array();
		ob_start();
		$result = TFWP_API::$method( $input );
		$output = ob_get_clean();
		check( 1 === count( $requests ), "$label request count" );
		list( $verb, $args ) = $requests[0] ?? array( '', array() );
		check( ( $lookup ? 'GET' : 'POST' ) === $verb, "$label verb" );
		check( 1048577 === ( $args['limit_response_size'] ?? null ), "$label transport limit" );
		check( 0 === ( $args['redirection'] ?? null ), "$label redirects" );
		check( false === ( $args['stream'] ?? false ), "$label non-streaming" );
		if ( 1048576 === $size ) {
			check( $expected === $result, "$label decoded result" );
		} else {
			check( is_wp_error( $result ), "$label rejection" );
			$names = array( 'heartbeat' => 'heartbeat_', 'blocks' => 'blocks_', 'vulnerabilities' => 'vuln_' );
			$code = 400 === $status ? 'tfwp_' . ( $names[ $method ] ?? '' ) . 'http_400' : 'tfwp_response_too_large';
			check( is_wp_error( $result ) && $code === $result->get_error_code(), "$label error classification" );
			if ( 'report' === $method && is_wp_error( $result ) ) {
				check( ( 400 === $status ) === TFWP_API::is_payload_error( $result ), "$label report retry classification" );
			}
			check( false === strpos( serialize( array( $result, $writes, $output ) ), $marker ), "$label body disclosure" );
		}
	}
}
require_once dirname( __DIR__ ) . '/includes/class-tfwp-lookup.php';
$status = 200;
$requests = $writes = $cache = array();
foreach ( array( 90, 75, 0 ) as $floor ) {
	TFWP_Settings::$floor = $floor;
	$listed = $floor <= 75;
	$body = json_encode( array( 'results' => array( array( 'value' => $ip, 'listed' => $listed ) ) ) );
	check( null === TFWP_Lookup::cached( $ip ), "isolated floor $floor" );
	check( $listed === TFWP_Lookup::check( $ip ), "verdict $floor" );
	parse_str( parse_url( $target, PHP_URL_QUERY ), $query );
	check( 0 === $floor ? ! isset( $query['min_confidence'] ) : (string) $floor === $query['min_confidence'], "query floor $floor" );
	check( $listed === TFWP_Lookup::cached( $ip ), "cached floor $floor" );
}
TFWP_Settings::$tenant = 'second-fixture';
check( null === TFWP_Lookup::cached_details( $ip ), 'tenant isolation' );
$body = json_encode( array( 'results' => array( array( 'value' => $ip, 'listed' => false ) ) ) );
check( false === TFWP_Lookup::check( $ip ) && 4 === count( $requests ), 'new tenant verdict' );
TFWP_Lookup::forget( $ip );
TFWP_Settings::$tenant = 'fixture';
TFWP_Settings::$floor = 90;
check( null === TFWP_Lookup::cached( $ip ), 'forget across scopes' );
check( false === TFWP_Lookup::check( $ip ) && 5 === count( $requests ), 'fresh stricter verdict' );
echo "20 response cases and lookup floor checks, $failures failed checks\n";
exit( $failures ? 1 : 0 );
