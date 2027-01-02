<?php
// The "Turn off XML-RPC" setting. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-xmlrpc-off.php
define( 'ABSPATH', '/tmp/' );

$GLOBALS['filters'] = array();
function add_filter( $hook, $callback, $priority = 10 ) {
	$GLOBALS['filters'][ $hook ][] = $callback;
}
function add_action() {}
function apply_filters( $hook, $value ) {
	foreach ( isset( $GLOBALS['filters'][ $hook ] ) ? $GLOBALS['filters'][ $hook ] : array() as $callback ) {
		$value = call_user_func( $callback, $value );
	}
	return $value;
}
function __return_false() {
	return false;
}

class TFWP_Settings {
	public static $values = array();
	public static function get( $key, $default = null ) {
		return array_key_exists( $key, self::$values ) ? self::$values[ $key ] : $default;
	}
}
class TFWP_Failsafe {
	public static $disabled = false;
	public static function is_disabled() {
		return self::$disabled;
	}
}

require __DIR__ . '/../includes/class-tfwp-login.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
// boot() runs once per request, so reset it between cases.
function boot( array $settings, $disabled = false ) {
	$GLOBALS['filters']      = array();
	TFWP_Settings::$values   = $settings;
	TFWP_Failsafe::$disabled = $disabled;
	$booted                  = new ReflectionProperty( 'TFWP_Login', 'booted' );
	$booted->setAccessible( true );
	$booted->setValue( null, false );
	TFWP_Login::boot();
}

boot( array() );
check( 'default: XML-RPC is left alone', ! isset( $GLOBALS['filters']['xmlrpc_enabled'] ) && apply_filters( 'xmlrpc_enabled', true ) );
check( 'default: and is reported as open', TFWP_Login::xmlrpc_open() );

boot( array( 'xmlrpc_off' => 1 ) );
check( 'switched on: xmlrpc_enabled answers false', false === apply_filters( 'xmlrpc_enabled', true ) );
check( 'switched on: nothing left to report', ! TFWP_Login::xmlrpc_open() );

boot( array( 'xmlrpc_off' => 1 ), true );
check( 'the kill switch leaves XML-RPC alone', apply_filters( 'xmlrpc_enabled', true ) && TFWP_Login::xmlrpc_open() );

boot( array() );
add_filter( 'xmlrpc_enabled', '__return_false' );
check( 'another plugin turning it off counts: no finding', ! TFWP_Login::xmlrpc_open() );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
