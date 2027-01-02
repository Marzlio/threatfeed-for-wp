<?php
// The two-factor marker and the overdue lines on the Overview. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-overview.php
define( 'ABSPATH', '/tmp/' );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );

$users   = array( 1, 2, 3 );
$enabled = array( 1 );
$asked   = array();

function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_attr( $text ) {
	return esc_html( $text );
}
function wp_roles() {
	return (object) array(
		'roles' => array(
			'administrator' => array( 'capabilities' => array( 'manage_options' => true ) ),
			'site_manager'  => array( 'capabilities' => array( 'manage_options' => true ) ),
			'editor'        => array( 'capabilities' => array() ),
		),
	);
}
function get_users( $args ) {
	global $users, $asked;
	$asked = $args['role__in'];
	return array_map( 'strval', $users );
}
function get_user_meta( $id ) {
	global $enabled;
	return in_array( (int) $id, $enabled, true ) ? '1' : '';
}
function is_multisite() {
	return false;
}

require __DIR__ . '/../includes/class-tfwp-login.php';
require __DIR__ . '/../includes/class-tfwp-admin.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
function call( $name ) {
	$method = new ReflectionMethod( 'TFWP_Admin', $name );
	if ( PHP_VERSION_ID < 80100 ) {
		$method->setAccessible( true );
	}
	return $method->invoke( null );
}

echo "== two-factor ==\n";
$pill = call( 'two_factor_pill' );
check( 'one of three is amber with the count', false !== strpos( $pill, 'is-warn' ) && false !== strpos( $pill, '1 of 3 administrators' ) );
check( 'every role with manage_options is asked for', array( 'administrator', 'site_manager' ) === $asked );
$enabled = array( 1, 2, 3 );
$pill    = call( 'two_factor_pill' );
check( 'all three is green', false !== strpos( $pill, 'is-on' ) && false !== strpos( $pill, 'All administrators' ) );
$enabled = array( 9 );
check( 'an enrolled non-administrator does not turn it green', false !== strpos( call( 'two_factor_pill' ), '0 of 3' ) );

echo "== overdue tasks ==\n";
$crons = array();
function _get_cron_array() {
	global $crons;
	return $crons;
}
require __DIR__ . '/../includes/class-tfwp-cron.php';
$event = array( array( 'args' => array(), 'schedule' => false ) );
$crons = array(
	time() - 7200 => array( 'tfwp_sync' => $event, 'another_plugins_hook' => $event ),
	time() - 3000 => array( 'tfwp_sync' => $event ),
	time() - 60   => array( 'tfwp_heartbeat' => $event ),
);
$lines = call( 'overdue_problems' );
check( 'one line for the late task, by its oldest event', 1 === count( $lines ) && 0 === strpos( $lines[0]['text'], 'Blocklist download is overdue by' ) && 'warn' === $lines[0]['level'] );
$crons = array( time() + 60 => array( 'tfwp_sync' => $event ) );
check( 'nothing when everything is on time', array() === call( 'overdue_problems' ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
