<?php
// The server address and API key entered in the admin screens. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-connection.php
// The second half runs in a child process, because whether a constant is
// defined cannot be undone and both cases need checking.
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_DIR', dirname( __DIR__ ) . '/' );

$GLOBALS['tfwp_options'] = array();

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['tfwp_options'] ) ? $GLOBALS['tfwp_options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['tfwp_options'][ $name ] = $value;
	return true;
}
function delete_option( $name ) {
	unset( $GLOBALS['tfwp_options'][ $name ] );
	return true;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url
}
function untrailingslashit( $text ) {
	return rtrim( (string) $text, '/\\' );
}

$mode = isset( $argv[1] ) ? $argv[1] : 'salts';

if ( 'salts' === $mode ) {
	foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY' ) as $i => $name ) {
		define( $name, str_repeat( chr( 97 + $i ), 40 ) . 'Zq9!' );
	}
} elseif ( 'constants' === $mode ) {
	define( 'AUTH_KEY', str_repeat( 'k', 80 ) );
	define( 'TFWP_API_URL', 'https://config.example.test/' );
	define( 'TFWP_API_KEY', 'config-key-0123456789abcdef' );
}
// 'nosalts' defines nothing.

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

function fresh() {
	TFWP_Connection::flush();
	TFWP_Settings::flush();
}

$url = 'https://feed.example.test';
$key = 'tfc_live_0123456789abcdefWXYZ';

if ( 'salts' === $mode ) {
	echo "== nothing saved ==\n";
	check( 'this PHP can seal a value', TFWP_Connection::available() );
	check( 'the state is none', 'none' === TFWP_Connection::get()['state'] );
	check( 'the plugin is not configured', ! TFWP_Settings::configured() );
	check( 'the address has no source', '' === TFWP_Settings::api_url_source() );
	check( 'the problem says where to enter it', false !== strpos( TFWP_Settings::configuration_problem(), 'Threatfeed, Settings' ) && false !== strpos( TFWP_Settings::configuration_problem(), 'TFWP_API_URL' ) );

	echo "== saved from the screen ==\n";
	check( 'saving succeeds', TFWP_Connection::save( $url, $key ) );
	fresh();
	check( 'the address comes back', $url === TFWP_Settings::api_url() );
	check( 'the key comes back', $key === TFWP_Settings::api_key() );
	check( 'both say they come from settings', 'settings' === TFWP_Settings::api_url_source() && 'settings' === TFWP_Settings::api_key_source() );
	check( 'the plugin is configured', TFWP_Settings::configured() && '' === TFWP_Settings::configuration_problem() );
	check( 'the key is sealed by wp-config', 'wp-config' === TFWP_Connection::protected_by() );
	check( 'no database secret was needed', ! isset( $GLOBALS['tfwp_options'][ TFWP_Connection::SECRET_OPTION ] ) );

	$stored = (string) $GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ];
	check( 'what is stored is a versioned string', 0 === strpos( $stored, 'v1:' ) );
	check( 'the key is not in it as text', false === strpos( $stored, $key ) && false === strpos( base64_decode( substr( $stored, 3 ) ), $key ) );
	check( 'the address is not in it as text', false === strpos( $stored, 'feed.example' ) && false === strpos( base64_decode( substr( $stored, 3 ) ), 'feed.example' ) );
	TFWP_Connection::save( $url, $key );
	check( 'sealing the same values twice gives different text', $stored !== $GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ] );
	check( 'only the last four characters are offered as a hint', 'WXYZ' === TFWP_Connection::hint( $key ) );
	check( 'a short key gives no hint at all', '' === TFWP_Connection::hint( 'short' ) );

	echo "== a database write cannot replace it ==\n";
	$good = (string) $GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ];

	$raw             = base64_decode( substr( $good, 3 ) );
	$raw[ strlen( $raw ) - 1 ] = chr( ord( $raw[ strlen( $raw ) - 1 ] ) ^ 1 );
	$GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ] = 'v1:' . base64_encode( $raw );
	fresh();
	check( 'one changed byte and it will not open', 'unreadable' === TFWP_Connection::get()['state'] );
	check( 'an unreadable value leaves the plugin unconfigured', ! TFWP_Settings::configured() && '' === TFWP_Settings::api_key() && '' === TFWP_Settings::api_url() );
	check( 'the problem says to enter it again', false !== strpos( TFWP_Settings::configuration_problem(), 'can no longer be read' ) );

	foreach ( array(
		'plain JSON'             => '{"url":"https://evil.example.test","key":"attacker-key-0123456789"}',
		'a PHP serialized array' => 'a:2:{s:3:"url";s:25:"https://evil.example.test";s:3:"key";s:12:"attacker-key";}',
		'a versioned fake'       => 'v1:' . base64_encode( str_repeat( 'A', 60 ) ),
		'a truncated value'      => substr( $good, 0, 20 ),
		'the wrong version'      => 'v2:' . substr( $good, 3 ),
	) as $label => $planted ) {
		$GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ] = $planted;
		fresh();
		check( $label . ' is refused', 'unreadable' === TFWP_Connection::get()['state'] && '' === TFWP_Settings::api_url() && '' === TFWP_Settings::api_key() );
	}

	$GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ] = array( 'url' => 'https://evil.example.test', 'key' => 'attacker-key-0123456789' );
	fresh();
	check( 'an array planted in the option is ignored', '' === TFWP_Settings::api_url() && '' === TFWP_Settings::api_key() );

	$GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ]        = $good;
	$GLOBALS['tfwp_options'][ TFWP_Connection::SECRET_OPTION ] = str_repeat( 'x', 64 );
	fresh();
	check( 'a planted database secret does not change which key opens it', $key === TFWP_Settings::api_key() );

	$other = shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' othersalts ' . escapeshellarg( $good ) );
	check( 'a value sealed on one site does not open on another', false !== strpos( (string) $other, 'RESULT unreadable' ) );

	echo "== the address is checked the same way as the constant ==\n";
	check( 'https is accepted', '' === TFWP_Settings::check_api_url( 'https://feed.example.test' ) );
	check( 'plain http is refused', false !== strpos( TFWP_Settings::check_api_url( 'http://feed.example.test' ), 'must start with https://' ) );
	check( 'a password in the address is refused', '' !== TFWP_Settings::check_api_url( 'https://user:pass@feed.example.test' ) );
	check( 'a query string is refused', '' !== TFWP_Settings::check_api_url( 'https://feed.example.test/?a=1' ) );
	check( 'something that is not an address is refused', '' !== TFWP_Settings::check_api_url( 'javascript:alert(1)' ) && '' !== TFWP_Settings::check_api_url( 'feed.example.test' ) );
	check( 'a saved message names the field, not the constant', 0 === strpos( TFWP_Settings::check_api_url( 'ftp://x' ), 'The server address' ) );

	TFWP_Connection::save( 'http://feed.example.test', $key );
	fresh();
	check( 'an http address saved anyway is not used', '' === TFWP_Settings::api_url() && ! TFWP_Settings::configured() );

	TFWP_Connection::save( $url . '/', $key );
	fresh();
	check( 'a trailing slash is dropped', $url === TFWP_Settings::api_url() );

	echo "== removing it ==\n";
	TFWP_Connection::clear();
	fresh();
	check( 'nothing is left', 'none' === TFWP_Connection::get()['state'] && ! isset( $GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ] ) );
	check( 'the plugin is unconfigured again', ! TFWP_Settings::configured() );

	echo "== other ways a site can be set up ==\n";
	foreach ( array( 'nosalts', 'constants' ) as $child ) {
		$out = (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' ' . $child );
		echo $out;
		$fail += substr_count( $out, "\nFAIL" ) + ( 0 === strpos( $out, 'FAIL' ) ? 1 : 0 );
		check( $child . ' case ran', false !== strpos( $out, 'DONE ' . $child ) );
	}

	echo "== where it is used ==\n";
	$admin = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-admin.php' );
	check( 'the key field is a password field with no value', 1 === preg_match( '/type="password" id="tfwp_api_key" name="tfwp_api_key"[^>]*value=""/', $admin ) );
	check( 'the saved key is never printed', ! preg_match( '/esc_attr\(\s*(?:\(string\)\s*)?\$saved\[\'key\'\]/', $admin ) && ! preg_match( '/esc_html\(\s*(?:\(string\)\s*)?\$saved\[\'key\'\]/', $admin ) );
	check( 'saving goes through the capability and nonce check', false !== strpos( $admin, "case 'save_connection':" ) && false !== strpos( $admin, "wp_nonce_field( self::NONCE . '_save_connection' )" ) );
	$uninstall = (string) file_get_contents( TFWP_DIR . 'uninstall.php' );
	check( 'uninstall removes both options', false !== strpos( $uninstall, "'tfwp_connection'" ) && false !== strpos( $uninstall, "'tfwp_connection_secret'" ) );
	$diag = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-diagnostics.php' );
	check( 'the diagnostics file reads where the key is from, never the key', false !== strpos( $diag, 'api_key_source()' ) && false === strpos( $diag, 'api_key()' ) && false === strpos( $diag, "['key']" ) && false === strpos( $diag, "['url']" ) );

	echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
	exit( $fail ? 1 : 0 );
}

if ( 'othersalts' === $mode ) {
	define( 'AUTH_KEY', str_repeat( 'different-site-', 8 ) );
	$GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ] = (string) $argv[2];
	echo 'RESULT ' . TFWP_Connection::get()['state'] . "\n";
	exit( 0 );
}

if ( 'nosalts' === $mode ) {
	check( 'no salts: saving still works', TFWP_Connection::save( $url, $key ) );
	fresh();
	check( 'no salts: the values come back', $url === TFWP_Settings::api_url() && $key === TFWP_Settings::api_key() );
	check( 'no salts: it says the database holds the sealing key', 'database' === TFWP_Connection::protected_by() );
	check( 'no salts: a secret was made, 64 characters', isset( $GLOBALS['tfwp_options'][ TFWP_Connection::SECRET_OPTION ] ) && 64 === strlen( $GLOBALS['tfwp_options'][ TFWP_Connection::SECRET_OPTION ] ) );
	check( 'no salts: the key is still not stored as text', false === strpos( (string) $GLOBALS['tfwp_options'][ TFWP_Connection::OPTION ], $key ) );
	unset( $GLOBALS['tfwp_options'][ TFWP_Connection::SECRET_OPTION ] );
	fresh();
	check( 'no salts: without the secret it will not open, and none is made by reading', 'unreadable' === TFWP_Connection::get()['state'] && ! isset( $GLOBALS['tfwp_options'][ TFWP_Connection::SECRET_OPTION ] ) );
	echo "DONE nosalts\n";
	exit( 0 );
}

if ( 'constants' === $mode ) {
	TFWP_Connection::save( 'https://screen.example.test', 'screen-key-0123456789abcdef' );
	fresh();
	check( 'constants: the wp-config address wins', 'https://config.example.test' === TFWP_Settings::api_url() );
	check( 'constants: the wp-config key wins', 'config-key-0123456789abcdef' === TFWP_Settings::api_key() );
	check( 'constants: both say wp-config', 'wp-config' === TFWP_Settings::api_url_source() && 'wp-config' === TFWP_Settings::api_key_source() );
	check( 'constants: messages name the constant', 'TFWP_API_KEY in wp-config.php' === TFWP_Settings::api_key_place() && 'TFWP_API_URL' === TFWP_Settings::api_url_place() );
	echo "DONE constants\n";
	exit( 0 );
}
