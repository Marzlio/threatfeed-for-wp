<?php
// The request that trips a jail is refused, not only the next one. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-jail-deny.php
// A refusal ends the request with exit, so every case runs in a process of its
// own: "SERVED" is printed only when the request survived the jail.
define( 'ABSPATH', '/tmp/' );
define( 'WP_CONTENT_DIR', __DIR__ . '/nothing-here' );

$case = isset( $argv[1] ) ? $argv[1] : '';

if ( '' === $case ) {
	$fail = 0;
	function check( $label, $cond ) {
		global $fail;
		echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
		if ( ! $cond ) {
			++$fail;
		}
	}
	function run_case( $name ) {
		return (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' ' . $name . ' 2>&1' );
	}
	function refused( $out ) {
		return false !== strpos( $out, '403 Forbidden' ) && false === strpos( $out, 'SERVED' );
	}
	function served( $out ) {
		return false === strpos( $out, '403 Forbidden' ) && false !== strpos( $out, 'SERVED' );
	}

	echo "== the tripping request ==\n";
	$out = run_case( 'enforce' );
	check( 'enforce: refused', refused( $out ) );
	check( 'enforce: refused on the third strike, not before', false !== strpos( $out, 'strikes=3' ) );
	check( 'enforce: the ban was written, reported and logged as a block', false !== strpos( $out, 'bans=1 reports=1 log=block' ) );
	check( 'below the threshold: served', served( run_case( 'below' ) ) );

	echo "== nothing is refused ==\n";
	$out = run_case( 'monitor' );
	check( 'monitor mode', served( $out ) && false !== strpos( $out, 'bans=0 reports=1' ) );
	check( 'a jail pinned to monitor', served( run_case( 'jail-monitor' ) ) );
	check( 'the kill switch', served( run_case( 'killed' ) ) );
	check( 'an allowlisted address', served( run_case( 'allowlisted' ) ) );
	check( 'a signed-in administrator', served( run_case( 'admin' ) ) );
	check( 'cron', served( run_case( 'cron' ) ) );
	check( 'a ban refused for a private address', served( run_case( 'private' ) ) );
	check( 'an address other than the visitor\'s', served( run_case( 'other-ip' ) ) );
	check( 'a count made at shutdown', served( run_case( 'shutdown' ) ) );
	check( 'an override through tfwp_should_block', served( run_case( 'override' ) ) );

	echo "== XML-RPC calls spread over requests ==\n";
	check( 'enforce: the request that reaches the threshold is refused', refused( run_case( 'xmlrpc' ) ) );
	$out = run_case( 'xmlrpc-monitor' );
	check( 'monitor: still counted at the end of the request', served( $out ) && false !== strpos( $out, 'before-shutdown=0 after-shutdown=1' ) );

	echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
	exit( $fail ? 1 : 0 );
}

// ------------------------------------------------------------------ one case.

$GLOBALS['state'] = array(
	'events'  => 0,
	'rows'    => 0,
	'bans'    => array(),
	'reports' => 0,
	'log'     => array(),
	'actions' => array(),
	'doing'   => '',
);

function get_option( $key, $default = false ) {
	return 'tfwp_decision_log' === $key ? $GLOBALS['state']['log'] : $default;
}
function update_option( $key, $value ) {
	if ( 'tfwp_decision_log' === $key ) {
		$GLOBALS['state']['log'] = $value;
	}
}
function get_transient() {
	return false;
}
function set_transient() {}
function apply_filters( $hook, $value ) {
	if ( 'tfwp_should_block' === $hook && 'override' === $GLOBALS['case'] ) {
		return false;
	}
	return $value;
}
function do_action() {}
function add_action( $hook, $callback ) {
	$GLOBALS['state']['actions'][ $hook ][] = $callback;
}
function doing_action( $hook ) {
	return $hook === $GLOBALS['state']['doing'];
}
function wp_doing_cron() {
	return 'cron' === $GLOBALS['case'];
}
function wp_installing() {
	return false;
}
function wp_unslash( $value ) {
	return $value;
}
function sanitize_key( $value ) {
	return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', $value ) );
}
function wp_parse_url( $url, $part = -1 ) {
	return parse_url( $url, $part );
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text );
}
function is_user_logged_in() {
	return 'admin' === $GLOBALS['case'];
}
function current_user_can() {
	return 'admin' === $GLOBALS['case'];
}
function wp_get_current_user() {}
function did_action() {
	return 1;
}

class TFWP_Settings {
	public static function mode() {
		return 'monitor' === $GLOBALS['case'] || 'xmlrpc-monitor' === $GLOBALS['case'] ? 'monitor' : 'enforce';
	}
	public static function is_enforcing() {
		return 'enforce' === self::mode();
	}
	public static function jail( $name, array $defaults ) {
		$defaults['threshold']    = 'xmlrpc_abuse' === $name ? 5 : 3;
		$defaults['monitor_only'] = 'jail-monitor' === $GLOBALS['case'] ? 1 : 0;
		return $defaults;
	}
	public static function get( $key, $default = null ) {
		return $default;
	}
	public static function allowlist() {
		return 'allowlisted' === $GLOBALS['case'] ? array( '203.0.113.9' ) : array();
	}
	public static function trusted_proxies() {
		return array();
	}
	public static function client_ip_header() {
		return '';
	}
}

class TFWP_Jail_Manager {
	public static function record_event( $ip, $jail, $weight ) {
		$GLOBALS['state']['events'] += $weight;
		++$GLOBALS['state']['rows'];
		return true;
	}
	public static function weight_since() {
		return $GLOBALS['state']['events'];
	}
	public static function clear_events() {
		$GLOBALS['state']['events'] = 0;
	}
	public static function active_ban() {
		return null;
	}
	public static function strikes() {
		return 0;
	}
	public static function ban( $ip, $jail, $reason, $ttl ) {
		if ( 'private' === $GLOBALS['case'] ) {
			return null;
		}
		$row = array(
			'ip_text'    => $ip,
			'jail'       => $jail,
			'reason'     => $reason,
			'expires_at' => time() + $ttl,
		);
		$GLOBALS['state']['bans'][ $ip ] = $row;
		return $row;
	}
}
class TFWP_Store {
	public static function local_ban( $ip ) {
		$bans = $GLOBALS['state']['bans'];
		return isset( $bans[ $ip ] ) ? $bans[ $ip ] : null;
	}
}
class TFWP_Reporter {
	const CATEGORIES = array( 'login_fail', 'xmlrpc_abuse' );
	public static function queue() {
		++$GLOBALS['state']['reports'];
	}
}
class TFWP_WP_Day {
	public static function trip() {}
	public static function decision() {}
}
class TFWP_Stats {
	public static function record() {}
}

$root = dirname( __DIR__ ) . '/includes/';
require $root . 'class-tfwp-ip.php';
require $root . 'class-tfwp-failsafe.php';
require $root . 'class-tfwp-firewall.php';
require $root . 'jails/class-tfwp-jail.php';
require $root . 'jails/class-tfwp-jail-login-fail.php';
require $root . 'jails/class-tfwp-jail-xmlrpc-abuse.php';

if ( 'killed' === $case ) {
	define( 'TFWP_DISABLE', true );
}

$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
$GLOBALS['strikes']     = 0;

function summary() {
	$state = $GLOBALS['state'];
	$last  = end( $state['log'] );
	printf( "strikes=%d bans=%d reports=%d log=%s\n", $GLOBALS['strikes'], count( $state['bans'] ), $state['reports'], $last ? $last['action'] : '' );
}
// Runs after exit too, so a refused request still says what happened.
register_shutdown_function( 'summary' );

class Test_Jail extends TFWP_Jail_Login_Fail {
	public function hit( $ip = '' ) {
		return $this->record_hit( $ip );
	}
}

if ( 0 === strpos( $case, 'xmlrpc' ) ) {
	// Four points counted by earlier requests; one more call reaches five.
	$GLOBALS['state']['events'] = 4;
	$jail                       = new TFWP_Jail_XMLRPC_Abuse();
	$jail->on_call( 'wp.getPost' );
	$before = $GLOBALS['state']['rows'];
	foreach ( (array) ( $GLOBALS['state']['actions']['shutdown'] ?? array() ) as $callback ) {
		$GLOBALS['state']['doing'] = 'shutdown';
		$callback();
	}
	printf( "before-shutdown=%d after-shutdown=%d\n", $before, $GLOBALS['state']['rows'] );
	echo "SERVED\n";
	exit;
}

$jail = new Test_Jail();
if ( 'shutdown' === $case ) {
	$GLOBALS['state']['doing'] = 'shutdown';
}
$hits = 'below' === $case ? 2 : 3;
for ( $i = 0; $i < $hits; $i++ ) {
	++$GLOBALS['strikes'];
	$jail->hit( 'other-ip' === $case ? '198.51.100.20' : '' );
}
echo "SERVED\n";
