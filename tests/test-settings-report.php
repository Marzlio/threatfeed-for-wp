<?php
// The settings map on the heartbeat and the waiting updates on the daily
// software check. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-settings-report.php
// Constants cannot be undefined, so the wp-config.php cases run in a child.
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_VERSION', '0.3.2' );
define( 'TFWP_FILE', '/plugins/threatfeed-wp/threatfeed-wp.php' );
define( 'DAY_IN_SECONDS', 86400 );

$mode = isset( $argv[1] ) ? $argv[1] : 'main';
if ( 'constants' === $mode ) {
	define( 'TFWP_RELEASE_CHANNEL', 'prerelease' );
	define( 'TFWP_TURNSTILE_SITE_KEY', 'site-key-canary' );
	define( 'TFWP_TURNSTILE_SECRET', 'secret-canary' );
	define( 'AUTOMATIC_UPDATER_DISABLED', true );
}

$options    = array();
$site       = array();
$transients = array();
$plugins    = array();
$themes     = array();

function get_option( $name, $fallback = false ) {
	global $options;
	return array_key_exists( $name, $options ) ? $options[ $name ] : $fallback;
}
function get_site_option( $name, $fallback = false ) {
	global $site;
	return array_key_exists( $name, $site ) ? $site[ $name ] : $fallback;
}
function get_site_transient( $name ) {
	global $transients;
	return array_key_exists( $name, $transients ) ? $transients[ $name ] : false;
}
function is_multisite() {
	return false;
}
function apply_filters( $tag, $value ) {
	return $value;
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
function plugin_basename( $file ) {
	return 'threatfeed-wp/threatfeed-wp.php';
}
function wp_strip_all_tags( $text ) {
	return strip_tags( $text ); // phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags
}
if ( ! function_exists( 'mb_substr' ) ) {
	function mb_substr( $text, $start, $length ) {
		return substr( $text, $start, $length );
	}
}
function get_plugins() {
	global $plugins;
	return $plugins;
}
function wp_get_themes() {
	global $themes;
	return $themes;
}
class Fake_Theme {
	private $data;
	public function __construct( $data ) {
		$this->data = $data;
	}
	public function get( $key ) {
		return $this->data[ $key ] ?? '';
	}
}
class TFWP_Failsafe {
	public static function is_disabled() {
		return false;
	}
}

$includes = __DIR__ . '/../includes/';
foreach ( array( 'settings', 'country', 'crawlers', 'login', 'jail-manager', 'heartbeat', 'vulnerabilities' ) as $name ) {
	require $includes . "class-tfwp-$name.php";
}
require $includes . 'jails/class-tfwp-jail.php';
foreach ( array( 'login-fail', 'xmlrpc-abuse', 'path-scan', 'user-enum', 'rest-abuse', 'rate-limit' ) as $name ) {
	require $includes . "jails/class-tfwp-jail-$name.php";
}

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

function settings_are( array $stored ) {
	global $options;
	$options['tfwp_settings'] = $stored;
	TFWP_Settings::flush();
}

const KEYS = array( 'country_mode', 'country_scope', 'countries', 'crawler_groups', 'rate_limit', 'login_challenge', 'two_factor_required', 'release_channel', 'auto_update' );

if ( 'constants' === $mode ) {
	echo "== wp-config.php wins ==\n";
	settings_are(
		array(
			'release_channel' => 'full',
			'login_challenge' => 1,
		)
	);
	$site['auto_update_plugins'] = array( 'threatfeed-wp/threatfeed-wp.php' );
	$got                         = TFWP_Heartbeat::settings();
	check( 'the release channel constant wins', 'prerelease' === $got['release_channel'] );
	check( 'a ticked challenge with both keys is on', true === $got['login_challenge'] );
	check( 'a disabled updater means no auto-update', false === $got['auto_update'] );
	check( 'no key or secret is in the map', false === strpos( (string) json_encode( $got ), 'canary' ) );
	exit( $fail ? 1 : 0 );
}

echo "== defaults ==\n";
$got = TFWP_Heartbeat::settings();
check( 'exactly the contract keys', KEYS === array_keys( $got ) );
check( 'an empty country list is off', 'off' === $got['country_mode'] && array() === $got['countries'] );
check( 'the scope is login', 'login' === $got['country_scope'] );
check( 'no crawler groups', array() === $got['crawler_groups'] );
check(
	'the rate limit is off with its defaults',
	array(
		'enabled'        => false,
		'requests'       => 240,
		'window_seconds' => 60,
	) === $got['rate_limit']
);
check( 'two-factor requirement is null', null === $got['two_factor_required'] );
check( 'the full channel is reported as stable', 'stable' === $got['release_channel'] );
check( 'challenge and auto-update are off', false === $got['login_challenge'] && false === $got['auto_update'] );

echo "== stored settings ==\n";
settings_are(
	array(
		'country_mode'      => 'allow',
		'country_scope'     => 'site',
		'allowed_countries' => array( 'ZA', 'na' ),
		'blocked_countries' => array( 'CN' ),
		'crawler_groups'    => array( 'seo', 'ai', 'search', 'invented' ),
		'login_challenge'   => 1,
		'release_channel'   => 'prerelease',
	)
);
$site['auto_update_plugins'] = array( 'threatfeed-wp/threatfeed-wp.php' );
$got                         = TFWP_Heartbeat::settings();
check( 'the allow list is the one sent', 'allow' === $got['country_mode'] && array( 'ZA', 'NA' ) === $got['countries'] && 'site' === $got['country_scope'] );
check( 'known crawler groups only', array( 'seo', 'ai', 'search' ) === $got['crawler_groups'] );
check( 'a ticked challenge without keys does nothing, so off', false === $got['login_challenge'] );
check( 'pre-release and auto-update', 'prerelease' === $got['release_channel'] && true === $got['auto_update'] );

settings_are( array( 'blocked_countries' => array( 'CN' ) ) );
check( 'a block list is block', 'block' === TFWP_Heartbeat::settings()['country_mode'] );

echo "== caps and limits ==\n";
$many = array();
for ( $a = 'A'; 'AA' !== $a && count( $many ) < 300; $a++ ) {
	foreach ( range( 'A', 'Z' ) as $b ) {
		$many[] = $a . $b;
	}
}
settings_are( array( 'blocked_countries' => $many ) );
$got = TFWP_Heartbeat::settings();
check( 'countries are capped at 250 (of ' . count( $many ) . ')', 250 === count( $got['countries'] ) );

$status = array( 'mode' => 'monitor' );
check( 'settings are added to a small status', TFWP_Heartbeat::fit_settings( $status, $got )['settings'] === $got );
$full = array_fill_keys( range( 1, TFWP_Heartbeat::STATUS_MAX_KEYS ), 1 );
check( 'no room under the key limit leaves them out', $full === TFWP_Heartbeat::fit_settings( $full, $got ) );
$fat = array( 'x' => str_repeat( 'a', 3500 ) );
check( 'no room under 4096 bytes leaves them out', $fat === TFWP_Heartbeat::fit_settings( $fat, $got ) );

echo "== waiting updates ==\n";
$wp_version = '6.5';
settings_are( array( 'vuln_exclude' => array( 'secret-plugin', 'secret-theme' ) ) );
$plugins = array(
	'akismet/akismet.php'      => array(
		'Name'    => 'Akismet <b>Anti-spam</b>',
		'Version' => '5.0',
	),
	'hello.php'                => array(
		'Name'    => 'Hello Dolly',
		'Version' => '1.7',
	),
	'secret-plugin/secret.php' => array(
		'Name'    => 'Secret',
		'Version' => '1.0',
	),
	'private/private.php'      => array(
		'Name'      => 'Private',
		'Version'   => '1.0',
		'UpdateURI' => 'https://vendor.example/updates',
	),
	'current/current.php'      => array(
		'Name'    => 'Current',
		'Version' => '2.0',
	),
);
$themes  = array(
	'Astra'        => new Fake_Theme(
		array(
			'Name'    => 'Astra',
			'Version' => '4.0',
		)
	),
	'secret-theme' => new Fake_Theme(
		array(
			'Name'    => 'Secret theme',
			'Version' => '1.0',
		)
	),
);
$inventory = TFWP_Vulnerabilities::inventory();
check( 'no update data at all is null, not none', null === TFWP_Vulnerabilities::pending_items( $inventory ) );

$offer      = static function ( $version ) {
	return (object) array( 'new_version' => $version );
};
$transients = array(
	'update_core'    => (object) array(
		'updates' => array(
			(object) array(
				'response' => 'upgrade',
				'current'  => '6.6',
			),
			(object) array(
				'response' => 'autoupdate',
				'current'  => '6.5.9',
			),
		),
	),
	'update_plugins' => (object) array(
		'response' => array(
			'akismet/akismet.php'      => $offer( '5.1' ),
			'hello.php'                => $offer( '1.8' ),
			'secret-plugin/secret.php' => $offer( '2.0' ),
			'private/private.php'      => $offer( '2.0' ),
			// Stale: already installed.
			'current/current.php'      => $offer( '2.0' ),
			'gone/gone.php'            => $offer( '9.0' ),
		),
	),
	'update_themes'  => (object) array(
		'response' => array(
			'Astra'        => array( 'new_version' => '4.1' ),
			'secret-theme' => array( 'new_version' => '2.0' ),
		),
	),
);
$got        = TFWP_Vulnerabilities::pending_items( $inventory );
check(
	'core, plugins then themes, with the five contract keys',
	array( 'core|wordpress|6.5|6.6', 'plugin|akismet|5.0|5.1', 'plugin|hello|1.7|1.8', 'theme|astra|4.0|4.1' ) === array_map(
		static function ( $row ) {
			return "{$row['kind']}|{$row['slug']}|{$row['version']}|{$row['new_version']}";
		},
		$got
	) && array( 'kind', 'slug', 'name', 'version', 'new_version' ) === array_keys( $got[0] )
);
check( 'names are plain text', 'Akismet Anti-spam' === $got[1]['name'] );
check( 'excluded and elsewhere-updated items are left out', false === stripos( (string) json_encode( $got ), 'secret' ) && false === stripos( (string) json_encode( $got ), 'private' ) );

$transients['update_plugins']->response = array();
$transients['update_themes']->response  = array();
$transients['update_core']->updates     = array();
check( 'nothing waiting is an empty list', array() === TFWP_Vulnerabilities::pending_items( $inventory ) );

$plugins = array();
for ( $i = 0; $i < 250; $i++ ) {
	$plugins[ "p$i/p.php" ]                               = array(
		'Name'    => "P $i",
		'Version' => '1.0',
	);
	$transients['update_plugins']->response[ "p$i/p.php" ] = $offer( '1.1' );
}
$got = TFWP_Vulnerabilities::pending_items( TFWP_Vulnerabilities::inventory() );
check( 'the list is capped at 200', 200 === count( $got ) );

echo "\n";
passthru( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' constants', $status_code );
if ( $status_code ) {
	++$fail;
}
echo $fail ? "$fail FAILED\n" : "All passed.\n";
exit( $fail ? 1 : 0 );
