<?php
// Where the country rule reads a visitor's country from. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-country.php
// The wp-config constant is checked in a second process, because a constant
// cannot be undefined again:
//   php tests/test-country.php locked
define( 'ABSPATH', '/tmp/' );

$locked = isset( $argv[1] ) && 'locked' === $argv[1];
if ( $locked ) {
	define( 'TFWP_COUNTRY_HEADER', 'CF-IPCountry' );
}

class TFWP_Settings {
	public static $values = array();
	public static function get( $key, $default = null ) {
		return array_key_exists( $key, self::$values ) ? self::$values[ $key ] : $default;
	}
}

require __DIR__ . '/../includes/class-tfwp-country.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

if ( $locked ) {
	echo "== wp-config constant wins ==\n";
	TFWP_Settings::$values = array(
		'country_source' => 'server',
		'country_header' => 'TF_COUNTRY',
	);
	$_SERVER = array(
		'HTTP_CF_IPCOUNTRY' => 'ZA',
		'TF_COUNTRY'        => 'NL',
	);
	$source  = TFWP_Country::source();
	check( 'the constant decides the source', 'cloudflare' === $source['kind'] && 'CF-IPCountry' === $source['name'] );
	check( 'and it is reported as locked', true === $source['locked'] );
	check( 'the stored choice is ignored', 'ZA' === TFWP_Country::from_server() );
} else {
	echo "== default: Threatfeed only ==\n";
	TFWP_Settings::$values = array();
	$_SERVER               = array( 'HTTP_CF_IPCOUNTRY' => 'ZA' );
	$source                = TFWP_Country::source();
	check( 'source is threatfeed', 'threatfeed' === $source['kind'] && '' === $source['name'] && false === $source['locked'] );
	check( 'a header that happens to be present is not believed', '' === TFWP_Country::from_server() );
	check( 'not every request is covered', false === TFWP_Country::covers_every_request() );

	echo "== Cloudflare chosen ==\n";
	TFWP_Settings::$values = array( 'country_source' => 'cloudflare' );
	check( 'reads CF-IPCountry', 'ZA' === TFWP_Country::from_server() );
	check( 'every request is covered', true === TFWP_Country::covers_every_request() );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'XX' );
	check( 'XX (unknown) is not a country', '' === TFWP_Country::from_server() );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'T1' );
	check( 'T1 (Tor) is not a country', '' === TFWP_Country::from_server() );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'za ' );
	check( 'case and spaces are tidied', 'ZA' === TFWP_Country::from_server() );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'ZAF' );
	check( 'anything but two letters is refused', '' === TFWP_Country::from_server() );
	$_SERVER = array();
	check( 'no header, no country', '' === TFWP_Country::from_server() );

	echo "== web server chosen ==\n";
	TFWP_Settings::$values = array(
		'country_source' => 'server',
		'country_header' => 'TF_COUNTRY',
	);
	$_SERVER = array(
		'TF_COUNTRY'        => 'NL',
		'HTTP_CF_IPCOUNTRY' => 'ZA',
	);
	check( 'a server variable is read as named', 'NL' === TFWP_Country::from_server() );
	$_SERVER = array( 'HTTP_TF_COUNTRY' => 'DE' );
	check( 'falling back to a header of that name', 'DE' === TFWP_Country::from_server() );
	TFWP_Settings::$values['country_header'] = 'X-Country-Code';
	$_SERVER                                 = array( 'HTTP_X_COUNTRY_CODE' => 'FR' );
	check( 'a header name with hyphens works', 'FR' === TFWP_Country::from_server() );

	echo "== bad names ==\n";
	TFWP_Settings::$values['country_header'] = 'bad name; drop';
	$source                                  = TFWP_Country::source();
	check( 'an unusable name falls back to threatfeed', 'threatfeed' === $source['kind'] );
	check( 'clean_name refuses spaces', '' === TFWP_Country::clean_name( 'a b' ) );
	check( 'clean_name refuses a leading digit', '' === TFWP_Country::clean_name( '1abc' ) );
	check( 'clean_name accepts GEOIP2_COUNTRY_CODE', 'GEOIP2_COUNTRY_CODE' === TFWP_Country::clean_name( ' GEOIP2_COUNTRY_CODE ' ) );
	TFWP_Settings::$values = array( 'country_source' => 'nonsense' );
	$source                = TFWP_Country::source();
	check( 'an unknown source falls back to threatfeed', 'threatfeed' === $source['kind'] );
}

echo "\n";
if ( $fail ) {
	echo "FAILED: $fail assertion(s)\n";
	exit( 1 );
}
echo "OK\n";
