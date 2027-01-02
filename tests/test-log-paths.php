<?php
/**
 * The activity log says what kind of request it was, never which.
 *
 *   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-log-paths.php
 */
define( 'ABSPATH', '/tmp/' );

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS  ' : 'FAIL  ' ) . $label . "\n";
	$fail += $cond ? 0 : 1;
}

$GLOBALS['opts'] = array();
function get_option( $key, $default = false ) { return $GLOBALS['opts'][ $key ] ?? $default; }
function update_option( $key, $value ) { $GLOBALS['opts'][ $key ] = $value; return true; }
function apply_filters( $hook, $value ) { return $value; }
function wp_unslash( $value ) { return $value; }
function wp_parse_url( $url, $part = -1 ) { return parse_url( $url, $part ); }
function current_user_can() { return false; }
function get_current_user_id() { return 0; }

class TFWP_Settings {
	public static function mode() { return 'monitor'; }
	public static function is_enforcing() { return false; }
	public static function allowlist() { return array(); }
	public static function get( $key, $default = null ) { return $default; }
}
class TFWP_IP {
	public static function client_ip() { return '203.0.113.9'; }
	public static function is_valid( $ip ) { return true; }
	public static function in_ranges( $ip, $ranges ) { return false; }
}
class TFWP_Store {
	public static function local_ban( $ip ) {
		return array( 'jail' => 'path_scan', 'reason' => 'probing', 'expires_at' => time() + 600 );
	}
}
class TFWP_Stats { public static function record() {} }
class TFWP_WP_Day { public static function decision() {} }

require dirname( __DIR__ ) . '/includes/class-tfwp-failsafe.php';
require dirname( __DIR__ ) . '/includes/class-tfwp-firewall.php';

$cases = array(
	'/shop/wp-login.php?action=rp&key=SECRET&login=jane'   => 'sign-in page',
	'/xmlrpc.php'                                          => 'XML-RPC',
	'/wp-json/wp/v2/users/jane@example.com'                => 'REST API',
	'/?rest_route=/wp/v2/users/jane'                       => 'REST API',
	'/wp-admin/admin-ajax.php?email=jane@example.com'      => 'admin area',
	'/wp-comments-post.php'                                => 'comment form',
	'/members/jane-doe/reset/SECRET-token'                 => 'other page',
);
foreach ( $cases as $uri => $kind ) {
	$GLOBALS['opts']           = array();
	$_SERVER['REQUEST_URI']    = $uri;
	$_SERVER['REQUEST_METHOD'] = 'GET';
	$_SERVER['QUERY_STRING']   = (string) parse_url( $uri, PHP_URL_QUERY );
	$_GET                      = array();
	$ran                       = new ReflectionProperty( 'TFWP_Firewall', 'ran' );
	$ran->setAccessible( true );
	$ran->setValue( null, false );
	TFWP_Firewall::run();
	$entry = $GLOBALS['opts'][ TFWP_Failsafe::LOG_OPTION ][0] ?? array();
	check( "a refused $kind request is logged as that", 'would-block' === ( $entry['action'] ?? '' ) && $kind === ( $entry['uri'] ?? null ) );
	check( "$kind: nothing from the request is kept", ! preg_match( '/jane|SECRET|wp-|\.php|\?/', (string) json_encode( $entry ) ) );
}

$GLOBALS['opts']        = array();
$_SERVER['REQUEST_URI'] = '/members/jane-doe/reset/SECRET-token';
TFWP_Failsafe::log( 'challenge_unverified', array( 'ip' => '203.0.113.9' ) );
check( 'any other entry records no path', '' === $GLOBALS['opts'][ TFWP_Failsafe::LOG_OPTION ][0]['uri'] );

echo $fail ? "$fail FAILED\n" : "OK\n";
exit( $fail ? 1 : 0 );
