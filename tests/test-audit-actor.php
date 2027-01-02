<?php
// Who acted, on the activity-log rows. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-audit-actor.php
define( 'ABSPATH', '/tmp/' );
define( 'ARRAY_A', 'ARRAY_A' );

$GLOBALS['user']    = 0;
$GLOBALS['log']     = array();
$GLOBALS['options'] = array();

function get_current_user_id() {
	return $GLOBALS['user'];
}
function wp_get_current_user() {}
function current_user_can() {
	return false;
}
function did_action() {
	return 1;
}
function get_option( $key, $default = false ) {
	return 'tfwp_decision_log' === $key ? $GLOBALS['log'] : $default;
}
function update_option( $key, $value ) {
	if ( 'tfwp_decision_log' === $key ) {
		$GLOBALS['log'] = $value;
	}
}
function apply_filters( $hook, $value ) {
	return $value;
}
function do_action() {}
function get_transient() {
	return false;
}
function set_transient() {}
function delete_transient() {}
function wp_unslash( $value ) {
	return $value;
}

class TFWP_Settings {
	public static function mode() {
		return 'enforce';
	}
	public static function allowlist() {
		return array();
	}
	public static function trusted_proxies() {
		return array();
	}
	public static function client_ip_header() {
		return '';
	}
}
class TFWP_Install {
	public static function table( $short ) {
		// No log table, so rows land in the option and can be read here.
		return 'log' === $short ? '' : 'wp_tfwp_' . $short;
	}
}
$wpdb = new class() {
	public function prepare( $sql ) {
		return $sql;
	}
	public function query() {
		return 1;
	}
	public function get_row() {
		return null;
	}
};

$root = dirname( __DIR__ ) . '/includes/';
require $root . 'class-tfwp-ip.php';
require $root . 'class-tfwp-failsafe.php';
require $root . 'class-tfwp-jail-manager.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
function last() {
	return end( $GLOBALS['log'] );
}
$_SERVER['REMOTE_ADDR'] = '198.51.100.7';

echo "== ban ==\n";
$GLOBALS['user'] = 3;
TFWP_Jail_Manager::ban( '203.0.113.9', 'manual', 'spam', 600 );
check( 'a manual ban names the user', 'manual_ban' === last()['action'] && 'spam (by user 3)' === last()['reason'] );
check( 'and keeps the banned address', '203.0.113.9' === last()['ip'] );
TFWP_Jail_Manager::ban( '203.0.113.9', 'login_fail', 'login_fail: weight 5', 600 );
check( 'an automatic ban says system, even with a user signed in', 'jail_ban' === last()['action'] && 'login_fail: weight 5 (by system)' === last()['reason'] );
TFWP_Jail_Manager::ban( '203.0.113.9', 'manual', str_repeat( 'x', 300 ), 600 );
check( 'a long reason is cut, not the name', 255 === strlen( last()['reason'] ) && ' (by user 3)' === substr( last()['reason'], -12 ) );

echo "== unban ==\n";
$empty = new ReflectionProperty( 'TFWP_Jail_Manager', 'jails' );
$empty->setAccessible( true );
$empty->setValue( null, array() );
TFWP_Jail_Manager::unban( '203.0.113.9' );
check( 'names the user', 'unban' === last()['action'] && 'Unbanned (by user 3)' === last()['reason'] && '203.0.113.9' === last()['ip'] );
$GLOBALS['user'] = 0;
TFWP_Jail_Manager::unban( '203.0.113.9' );
check( 'with nobody signed in it says system', 'Unbanned (by system)' === last()['reason'] );

echo "== audit ==\n";
TFWP_Failsafe::audit( 'settings_changed', 'Changed mode' );
check( 'nobody signed in: system', 'Changed mode (by system)' === last()['reason'] && '' === last()['ip'] );
define( 'WP_CLI', true );
check( 'the command line with no user: WP-CLI', 'WP-CLI' === TFWP_Failsafe::actor() );

echo "== two-factor and cron ==\n";
$login = file_get_contents( $root . 'class-tfwp-login.php' );
check( 'switching two-factor on names who did it', false !== strpos( $login, 'Two-factor switched on for user %d by user %d' ) );
check( 'new backup codes are logged, with who made them', false !== strpos( $login, "log( '2fa_backup_codes_regenerated', array( 'reason' => sprintf( 'New backup codes made for user %d by user %d'" ) );
check( 'a failed scheduled task says system', false !== strpos( file_get_contents( $root . 'class-tfwp-cron.php' ), "substr( \$e->getMessage(), 0, 200 ), 'system' )" ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
