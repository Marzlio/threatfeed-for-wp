<?php
// Two-factor code checks against the RFC 6238 test vectors. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-login.php
define( 'ABSPATH', '/tmp/' );

// --- Minimal WordPress stubs -------------------------------------------------
function wp_salt( $scheme = 'auth' ) { return 'unit-test-salt-' . $scheme; }
function wp_rand( $min, $max ) { return mt_rand( $min, $max ); }

require __DIR__ . '/../includes/class-tfwp-login.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) { $fail++; }
}

echo "== base32 ==\n";
check( 'encodes the RFC 4648 vector', 'MZXW6YTBOI======' === str_pad( TFWP_Login::base32_encode( 'foobar' ), 16, '=' ) );
check( 'decodes it back', 'foobar' === TFWP_Login::base32_decode( 'MZXW6YTBOI' ) );
check( 'ignores spaces and case', 'foobar' === TFWP_Login::base32_decode( 'mzxw 6ytb oi' ) );
$random = random_bytes( 20 );
check( 'round-trips 20 random bytes', $random === TFWP_Login::base32_decode( TFWP_Login::base32_encode( $random ) ) );

echo "== codes (RFC 6238 appendix B, SHA-1, last six digits) ==\n";
$secret = TFWP_Login::base32_encode( '12345678901234567890' );
$vectors = array(
	59          => '287082',
	1111111109  => '081804',
	1111111111  => '050471',
	1234567890  => '005924',
	2000000000  => '279037',
	20000000000 => '353130',
);
foreach ( $vectors as $time => $code ) {
	check( "t=$time gives $code", $code === TFWP_Login::code_at( $secret, (int) floor( $time / 30 ) ) );
}

echo "== matching ==\n";
$now  = 1111111109;
$step = (int) floor( $now / 30 );
check( 'the current code matches its own step', $step === TFWP_Login::matching_step( $secret, '081804', $now ) );
check( 'spaces in what was typed are ignored', $step === TFWP_Login::matching_step( $secret, '081 804', $now ) );
check( 'the previous code is accepted', $step - 1 === TFWP_Login::matching_step( $secret, TFWP_Login::code_at( $secret, $step - 1 ), $now ) );
check( 'the next code is accepted', $step + 1 === TFWP_Login::matching_step( $secret, TFWP_Login::code_at( $secret, $step + 1 ), $now ) );
check( 'a code two steps old is not', 0 === TFWP_Login::matching_step( $secret, TFWP_Login::code_at( $secret, $step - 2 ), $now ) );
check( 'a wrong code is not', 0 === TFWP_Login::matching_step( $secret, '000000', $now ) );
check( 'five digits are not', 0 === TFWP_Login::matching_step( $secret, '81804', $now ) );
check( 'an empty secret matches nothing', 0 === TFWP_Login::matching_step( '', '081804', $now ) );

echo "== storage ==\n";
$fresh  = TFWP_Login::new_secret();
$sealed = TFWP_Login::seal( $fresh );
check( 'a new secret is 32 base32 characters', 1 === preg_match( '/^[A-Z2-7]{32}$/', $fresh ) );
check( 'the stored form does not contain the secret', false === strpos( $sealed, $fresh ) );
check( 'it reads back', $fresh === TFWP_Login::unseal( $sealed ) );
check( 'two seals of one secret differ', $sealed !== TFWP_Login::seal( $fresh ) );
check( 'a damaged value reads as nothing', '' === TFWP_Login::unseal( substr( $sealed, 0, -4 ) . 'AAAA' ) );
check( 'rubbish reads as nothing', '' === TFWP_Login::unseal( 'not-a-secret' ) );

echo $fail ? "\n$fail FAILED\n" : "\nOK\n";
exit( $fail ? 1 : 0 );
