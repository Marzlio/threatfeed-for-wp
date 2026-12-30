<?php
// Real TFWP_Settings::release_channel(), including the saved value and the constant.
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-release-channel.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_DIR', dirname( __DIR__ ) . '/' );

$GLOBALS['tfwp_options'] = array();
$GLOBALS['tfwp_site']    = array();
$GLOBALS['multisite']    = false;

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['tfwp_options'] ) ? $GLOBALS['tfwp_options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['tfwp_options'][ $name ] = $value;
	return true;
}
function get_site_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['tfwp_site'] ) ? $GLOBALS['tfwp_site'][ $name ] : $default;
}
function update_site_option( $name, $value ) {
	$GLOBALS['tfwp_site'][ $name ] = $value;
	return true;
}
function is_multisite() {
	return ! empty( $GLOBALS['multisite'] );
}

$mode = isset( $argv[1] ) ? $argv[1] : 'saved';
if ( 'constant' === $mode ) {
	define( 'TFWP_RELEASE_CHANNEL', 'prerelease' );
}

require __DIR__ . '/../includes/class-tfwp-connection.php';
require __DIR__ . '/../includes/class-tfwp-settings.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

if ( 'constant' === $mode ) {
	TFWP_Settings::set_release_channel( 'full' );
	TFWP_Settings::flush();
	check( 'the constant wins over the saved channel', 'prerelease' === TFWP_Settings::release_channel() );
	check( 'the saved channel stays full while the constant is set', 'full' === TFWP_Settings::saved_release_channel() );
	echo "DONE constant\n";
	exit( $fail ? 1 : 0 );
}

echo "== saved channel ==\n";
check( 'the default saved channel is full', 'full' === TFWP_Settings::saved_release_channel() );
check( 'the default effective channel is full', 'full' === TFWP_Settings::release_channel() );
TFWP_Settings::set_release_channel( 'prerelease' );
TFWP_Settings::flush();
check( 'a saved pre-release channel is read back', 'prerelease' === TFWP_Settings::saved_release_channel() && 'prerelease' === TFWP_Settings::release_channel() );
TFWP_Settings::set_release_channel( 'full' );
TFWP_Settings::flush();
check( 'saving full returns the site to full', 'full' === TFWP_Settings::release_channel() );

echo "== multisite ==\n";
$GLOBALS['multisite'] = true;
TFWP_Settings::set_release_channel( 'prerelease' );
check( 'multisite stores one network channel', 'prerelease' === get_site_option( TFWP_Settings::CHANNEL_OPTION ) );
check( 'multisite reads the network channel', 'prerelease' === TFWP_Settings::saved_release_channel() );

$out = (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' constant' );
echo $out;
$fail += substr_count( $out, "\nFAIL" ) + ( 0 === strpos( $out, 'FAIL' ) ? 1 : 0 );
check( 'constant case ran', false !== strpos( $out, 'DONE constant' ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
