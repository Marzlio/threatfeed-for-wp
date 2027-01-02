<?php
// Standalone security-fix checks. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-fixes.php
define( 'ABSPATH', '/tmp/' );

// --- Minimal WordPress stubs -------------------------------------------------
function wp_unslash( $v ) { return $v; }

// Test double standing in for the real TFWP_Settings; only class-tfwp-ip.php
// is loaded, so this is the definition it binds to.
class TFWP_Settings {
	public static $proxies = array();
	public static $header  = 'X_FORWARDED_FOR';
	public static function trusted_proxies() { return self::$proxies; }
	public static function client_ip_header() { return self::$header; }
}

require __DIR__ . '/../includes/class-tfwp-ip.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) { $fail++; }
}
function resolve( $remote, $xff, array $proxies ) {
	TFWP_IP::reset();
	TFWP_Settings::$proxies = $proxies;
	$_SERVER['REMOTE_ADDR'] = $remote;
	if ( null === $xff ) {
		unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
	} else {
		$_SERVER['HTTP_X_FORWARDED_FOR'] = $xff;
	}
	return TFWP_IP::client_ip();
}

echo "== is_public: IPv4-mapped IPv6 ==\n";
check( 'plain private is not public', false === TFWP_IP::is_public( '10.0.0.1' ) );
check( 'mapped private is not public', false === TFWP_IP::is_public( '::ffff:10.0.0.1' ) );
check( 'mapped RFC1918 192.168 is not public', false === TFWP_IP::is_public( '::ffff:192.168.1.1' ) );
check( 'mapped RFC1918 172.16 is not public', false === TFWP_IP::is_public( '::ffff:172.16.0.1' ) );
check( 'mapped loopback is not public', false === TFWP_IP::is_public( '::ffff:127.0.0.1' ) );
check( 'mapped link-local is not public', false === TFWP_IP::is_public( '::ffff:169.254.1.1' ) );
check( 'hex-form mapped private is not public', false === TFWP_IP::is_public( '::ffff:a00:1' ) );
check( 'plain public is public', true === TFWP_IP::is_public( '8.8.8.8' ) );
check( 'mapped public is public', true === TFWP_IP::is_public( '::ffff:8.8.8.8' ) );
check( 'native IPv6 public is public', true === TFWP_IP::is_public( '2001:4860:4860::8888' ) );
check( 'native IPv6 ULA is not public', false === TFWP_IP::is_public( 'fd00::1' ) );

echo "== to_binary storage unchanged ==\n";
check(
	'mapped and plain IPv4 pack to the same 16 bytes',
	TFWP_IP::to_binary( '::ffff:10.0.0.1' ) === TFWP_IP::to_binary( '10.0.0.1' )
);
check(
	'to_binary of mapped private is 16 bytes',
	16 === strlen( TFWP_IP::to_binary( '::ffff:10.0.0.1' ) )
);

echo "== client_ip: all-trusted chain falls back to socket peer ==\n";
$edge = array( '10.0.0.0/8' );
check(
	'rightmost untrusted hop wins',
	'203.0.113.9' === resolve( '10.0.0.2', '203.0.113.9, 10.0.0.1', $edge )
);
check(
	'all-trusted chain uses REMOTE_ADDR, not leftmost',
	'10.0.0.2' === resolve( '10.0.0.2', '203.0.113.9, 10.0.0.1', array( '0.0.0.0/0' ) )
);
check(
	'all-trusted with client inside the range uses REMOTE_ADDR',
	'10.0.0.2' === resolve( '10.0.0.2', '10.0.0.99, 10.0.0.1', $edge )
);
check(
	'untrusted peer ignores the header',
	'203.0.113.50' === resolve( '203.0.113.50', '1.2.3.4', $edge )
);
check(
	'empty header uses REMOTE_ADDR',
	'10.0.0.2' === resolve( '10.0.0.2', '', $edge )
);
check(
	'no proxies declared uses REMOTE_ADDR',
	'203.0.113.50' === resolve( '203.0.113.50', '1.2.3.4', array() )
);

echo "== prefix_of ==\n";
check( 'bare IPv4 has no prefix', null === TFWP_IP::prefix_of( '8.8.8.8' ) );
check( 'bare IPv6 has no prefix', null === TFWP_IP::prefix_of( '2001:db8::1' ) );
check( 'IPv4 /0', 0 === TFWP_IP::prefix_of( '0.0.0.0/0' ) );
check( 'IPv4 /8', 8 === TFWP_IP::prefix_of( '10.0.0.0/8' ) );
check( 'IPv4 /24', 24 === TFWP_IP::prefix_of( '192.0.2.0/24' ) );
check( 'IPv6 /0', 0 === TFWP_IP::prefix_of( '::/0' ) );
check( 'IPv6 /20', 20 === TFWP_IP::prefix_of( '2001:db8::/20' ) );
check( 'IPv6 /32', 32 === TFWP_IP::prefix_of( '2001:db8::/32' ) );
check( 'unparseable empty', null === TFWP_IP::prefix_of( '' ) );
check( 'unparseable junk', null === TFWP_IP::prefix_of( 'not-an-ip' ) );
check( 'slash without prefix', null === TFWP_IP::prefix_of( '10.0.0.0/' ) );
check( 'does not validate the network part', 8 === TFWP_IP::prefix_of( 'not-an-ip/8' ) );

require __DIR__ . '/../includes/class-tfwp-reporter.php';

$items = array(
	array( 'value' => '203.0.113.9', 'category' => 'login_fail', 'reason' => '5 failed logins' ),
);

echo "== compose_flush_alert ==\n";
$submitted = TFWP_Reporter::compose_flush_alert(
	'example.com',
	'0.1.8',
	array( 'failed' => 0, 'error' => '', 'rejected' => 0 ),
	$items,
	array( 'accepted' => 1, 'rejected' => 0 )
);
check( 'accepted flush has a subject', is_array( $submitted ) && false !== strpos( $submitted['subject'], 'submitted 1 IP' ) );
check( 'accepted body names the IP', is_array( $submitted ) && false !== strpos( $submitted['body'], '203.0.113.9' ) );

$rejected = TFWP_Reporter::compose_flush_alert(
	'example.com',
	'0.1.8',
	array( 'failed' => 0, 'error' => '', 'rejected' => 1 ),
	$items,
	array(
		'accepted'         => 0,
		'rejected'         => 1,
		'rejected_details' => array( array( 'value' => '203.0.113.9', 'reason' => 'private address' ) ),
	)
);
check( 'all-rejected flush is labelled rejected', is_array( $rejected ) && false !== strpos( $rejected['subject'], 'flush rejected' ) );
check( 'rejected body points to the log, without quoting the reply', is_array( $rejected ) && false === strpos( $rejected['body'], 'private address' ) && false !== strpos( $rejected['body'], 'activity log' ) );

$failed = TFWP_Reporter::compose_flush_alert(
	'example.com',
	'0.1.8',
	array( 'failed' => 1, 'error' => 'Threatfeed API returned HTTP 401.', 'rejected' => 0 ),
	$items,
	null
);
check( 'transport failure is labelled failed', is_array( $failed ) && false !== strpos( $failed['subject'], 'flush failed' ) );
check( 'failure body includes the error', is_array( $failed ) && false !== strpos( $failed['body'], 'HTTP 401' ) );

check(
	'empty outcome produces no mail',
	null === TFWP_Reporter::compose_flush_alert(
		'example.com',
		'0.1.8',
		array( 'failed' => 0, 'error' => '', 'rejected' => 0 ),
		$items,
		array( 'accepted' => 0, 'rejected' => 0 )
	)
);

echo "\n";
if ( $fail ) {
	echo "FAILED: $fail assertion(s)\n";
	exit( 1 );
}
echo "OK\n";
