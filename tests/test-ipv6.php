<?php
// IPv6 actor grouping. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-ipv6.php
define( 'ABSPATH', '/tmp/' );

function wp_unslash( $v ) { return $v; }

$tfwp_prefix = 64;
function apply_filters( $tag, $value ) {
	global $tfwp_prefix;
	return ( 'tfwp_ipv6_prefix' === $tag ) ? $tfwp_prefix : $value;
}

class TFWP_Settings {
	public static function trusted_proxies() { return array(); }
	public static function client_ip_header() { return ''; }
}

require __DIR__ . '/../includes/class-tfwp-ip.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) { $fail++; }
}

echo "== actor: who is held responsible ==\n";
check( 'IPv4 is its own actor', '185.220.101.7' === TFWP_IP::actor( '185.220.101.7' ) );
check( 'IPv4 written as IPv6 is not grouped', '::ffff:185.220.101.7' === TFWP_IP::actor( '::ffff:185.220.101.7' ) );
check( 'IPv6 is grouped to its /64', '2a01:4f8:aa:bb::' === TFWP_IP::actor( '2a01:4f8:aa:bb:1234:5678:9abc:def0' ) );
check( 'two addresses in one /64 are one actor', TFWP_IP::actor( '2a01:4f8:aa:bb::1' ) === TFWP_IP::actor( '2a01:4f8:aa:bb:ffff:ffff:ffff:ffff' ) );
check( 'the next /64 is a different actor', TFWP_IP::actor( '2a01:4f8:aa:bb::1' ) !== TFWP_IP::actor( '2a01:4f8:aa:bc::1' ) );
check( 'the actor of an actor is itself', '2a01:4f8:aa:bb::' === TFWP_IP::actor( '2a01:4f8:aa:bb::' ) );
check( 'the actor is a valid address', TFWP_IP::is_valid( TFWP_IP::actor( '2a01:4f8:aa:bb::1' ) ) );
check( 'the actor packs to 16 bytes', 16 === strlen( TFWP_IP::to_binary( TFWP_IP::actor( '2a01:4f8:aa:bb::1' ) ) ) );
check( 'nonsense passes through untouched', 'not-an-ip' === TFWP_IP::actor( 'not-an-ip' ) );
check( 'empty passes through untouched', '' === TFWP_IP::actor( '' ) );

echo "== is_native_v6 ==\n";
check( 'native IPv6', true === TFWP_IP::is_native_v6( '2a01:4f8::1' ) );
check( 'IPv4 is not', false === TFWP_IP::is_native_v6( '185.220.101.7' ) );
check( 'IPv4-mapped is not', false === TFWP_IP::is_native_v6( '::ffff:185.220.101.7' ) );
check( 'garbage is not', false === TFWP_IP::is_native_v6( 'x' ) );

echo "== label: how a ban is shown ==\n";
check( 'an IPv6 network shows its prefix', '2a01:4f8:aa:bb::/64' === TFWP_IP::label( '2a01:4f8:aa:bb::' ) );
check( 'a single IPv6 address is shown as it is', '2a01:4f8:aa:bb::1' === TFWP_IP::label( '2a01:4f8:aa:bb::1' ) );
check( 'IPv4 is shown as it is', '185.220.101.7' === TFWP_IP::label( '185.220.101.7' ) );

echo "== the actor is still inside ranges that contain the address ==\n";
check( 'actor falls inside its own /64', TFWP_IP::in_range( TFWP_IP::actor( '2a01:4f8:aa:bb::9' ), '2a01:4f8:aa:bb::/64' ) );
check( 'actor falls inside a wider allowlisted /48', TFWP_IP::in_range( TFWP_IP::actor( '2a01:4f8:aa:bb::9' ), '2a01:4f8:aa::/48' ) );

echo "== the prefix can be changed or switched off ==\n";
$tfwp_prefix = 56;
check( 'a /56 groups the neighbouring /64 too', TFWP_IP::actor( '2a01:4f8:aa:bb00::1' ) === TFWP_IP::actor( '2a01:4f8:aa:bbff::1' ) );
check( '  and is labelled /56', '2a01:4f8:aa:bb00::/56' === TFWP_IP::label( TFWP_IP::actor( '2a01:4f8:aa:bb12::1' ) ) );
$tfwp_prefix = 128;
check( '128 turns grouping off', '2a01:4f8:aa:bb::1' === TFWP_IP::actor( '2a01:4f8:aa:bb::1' ) );
check( '  and nothing gets a prefix label', '2a01:4f8:aa:bb::' === TFWP_IP::label( '2a01:4f8:aa:bb::' ) );
$tfwp_prefix = 4;
check( 'an absurd prefix falls back to 64', '2a01:4f8:aa:bb::' === TFWP_IP::actor( '2a01:4f8:aa:bb::1' ) );

echo "== report_prefix: what the server is told ==\n";
require_once __DIR__ . '/../includes/class-tfwp-reporter.php';
$tfwp_prefix = 64;
check( 'IPv4 carries no prefix', null === TFWP_Reporter::report_prefix( '185.220.101.7' ) );
check( 'a /64 network is reported as 64', 64 === TFWP_Reporter::report_prefix( '2a01:4f8:aa:bb::' ) );
check( 'a single address under /64 grouping carries no prefix', null === TFWP_Reporter::report_prefix( '2a01:4f8:aa:bb::1' ) );
$tfwp_prefix = 128;
check( 'grouping off: no prefix, the server takes the /64', null === TFWP_Reporter::report_prefix( '2a01:4f8:aa:bb::1' ) );
$tfwp_prefix = 96;
check( 'narrower than /64: no prefix, never the unsupported 96', null === TFWP_Reporter::report_prefix( '2a01:4f8:aa:bb:1:2::' ) );
$tfwp_prefix = 56;
check( 'wider than /64 is not reported: it does not name a /64', false === TFWP_Reporter::report_prefix( '2a01:4f8:aa:b00::' ) );
check( 'IPv4 is still reported with a wide IPv6 prefix', null === TFWP_Reporter::report_prefix( '185.220.101.7' ) );
$tfwp_prefix = 64;

echo "\n";
if ( $fail ) {
	echo "FAILED: $fail assertion(s)\n";
	exit( 1 );
}
echo "OK\n";
