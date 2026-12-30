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
	public static $values  = array();
	public static $proxies = array( '198.51.100.1' );
	public static function get( $key, $default = null ) {
		return array_key_exists( $key, self::$values ) ? self::$values[ $key ] : $default;
	}
	public static function trusted_proxies() {
		return self::$proxies;
	}
}

// The visitor's address and what a lookup said about it, as the rule sees them.
class TFWP_IP {
	public static $client = '203.0.113.9';
	public static $remote = '198.51.100.1';
	public static function client_ip() {
		return self::$client;
	}
	public static function remote_addr() {
		return self::$remote;
	}
	public static function in_ranges( $ip, array $ranges ) {
		return in_array( $ip, $ranges, true );
	}
	public static function is_public( $ip ) {
		return 0 !== strpos( $ip, '10.' ) && 0 !== strpos( $ip, '127.' );
	}
}
class TFWP_Lookup {
	public static $country = '';
	public static function cached_details( $ip ) {
		return '' === self::$country ? null : array( 'country' => self::$country );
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

	echo "== a header is only believed from a declared proxy ==\n";
	TFWP_Settings::$values = array( 'country_source' => 'cloudflare' );
	$_SERVER               = array( 'HTTP_CF_IPCOUNTRY' => 'ZA' );
	TFWP_IP::$remote       = '203.0.113.9';
	check( 'a visitor reaching the server directly cannot state a country', '' === TFWP_Country::from_server() );
	check( 'and the front end is still expected to state it', true === TFWP_Country::covers_every_request() );
	TFWP_IP::$remote        = '198.51.100.1';
	TFWP_Settings::$proxies = array();
	check( 'with no proxy declared the header is ignored', '' === TFWP_Country::from_server() );
	check( 'and it is not counted as covering every request', false === TFWP_Country::covers_every_request() );
	TFWP_Settings::$values = array(
		'allowed_countries' => array( 'ZA' ),
		'country_mode'      => 'allow',
		'country_unknown'   => 'block',
		'country_source'    => 'cloudflare',
		'country_scope'     => 'site',
	);
	check( 'so strict cannot turn everyone away', false === TFWP_Country::strict() && '' === TFWP_Country::verdict( TFWP_IP::$client, true ) );
	TFWP_Settings::$values = array(
		'country_source' => 'server',
		'country_header' => 'TF_COUNTRY',
	);
	$_SERVER = array( 'TF_COUNTRY' => 'NL' );
	check( 'a server variable needs no proxy', 'NL' === TFWP_Country::from_server() && true === TFWP_Country::covers_every_request() );
	$_SERVER = array( 'HTTP_TF_COUNTRY' => 'NL' );
	check( 'the header of the same name does', '' === TFWP_Country::from_server() && false === TFWP_Country::covers_every_request() );
	TFWP_Settings::$proxies = array( '198.51.100.1' );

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

	$ip = TFWP_IP::$client;

	echo "== the listed countries are turned away ==\n";
	TFWP_Settings::$values = array(
		'blocked_countries' => array( 'RU', 'CN' ),
		'country_source'    => 'cloudflare',
		'country_scope'     => 'site',
	);
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'RU' );
	check( 'a listed country is turned away', 'RU' === TFWP_Country::verdict( $ip, false ) );
	check( 'and the log says which', 'Country rule: RU' === TFWP_Country::reason( 'RU' ) );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'ZA' );
	check( 'an unlisted country is let in', '' === TFWP_Country::verdict( $ip, false ) );
	$_SERVER = array();
	check( 'an unknown country is let in', '' === TFWP_Country::verdict( $ip, false ) );
	TFWP_Settings::$values['country_unknown'] = 'block';
	check( 'even when "country not known" is stored: it belongs to the other mode', '' === TFWP_Country::verdict( $ip, false ) && false === TFWP_Country::strict() );

	echo "== only the listed countries are let in ==\n";
	TFWP_Settings::$values = array(
		'blocked_countries' => array( 'RU', 'CN' ),
		'allowed_countries' => array( 'ZA', 'NA' ),
		'country_mode'      => 'allow',
		'country_source'    => 'cloudflare',
		'country_scope'     => 'site',
	);
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'ZA' );
	check( 'a listed country is let in', '' === TFWP_Country::verdict( $ip, false ) );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'RU' );
	check( 'any other country is turned away', 'RU' === TFWP_Country::verdict( $ip, false ) );
	check( 'and the log says why', 'Country rule: RU is not an allowed country' === TFWP_Country::reason( 'RU' ) );
	$_SERVER = array();
	check( 'an unknown country is let in by default', '' === TFWP_Country::verdict( $ip, false ) );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'CN' );
	check( 'the block list is kept but not used', array( 'RU', 'CN' ) === TFWP_Country::blocked() && array( 'ZA', 'NA' ) === TFWP_Country::active() );
	TFWP_Settings::$values['country_mode'] = 'block';
	$_SERVER                               = array( 'HTTP_CF_IPCOUNTRY' => 'ZA' );
	check( 'switching back uses the block list again, untouched', array( 'RU', 'CN' ) === TFWP_Country::active() && '' === TFWP_Country::verdict( $ip, false ) );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'RU' );
	check( 'and the allow list is not read as a block list', 'RU' === TFWP_Country::verdict( $ip, false ) );
	TFWP_Settings::$values['country_mode']      = 'allow';
	TFWP_Settings::$values['allowed_countries'] = array();
	check( 'an empty allow list is the rule switched off, not "nobody"', '' === TFWP_Country::verdict( $ip, false ) );

	echo "== login paths only ==\n";
	TFWP_Settings::$values = array(
		'allowed_countries' => array( 'ZA' ),
		'country_mode'      => 'allow',
		'country_source'    => 'cloudflare',
	);
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'RU' );
	check( 'a page view from elsewhere is let in', '' === TFWP_Country::verdict( $ip, false ) );
	check( 'a login from elsewhere is turned away', 'RU' === TFWP_Country::verdict( $ip, true ) );

	echo "== country not known ==\n";
	TFWP_Settings::$values = array(
		'allowed_countries' => array( 'ZA' ),
		'country_mode'      => 'allow',
		'country_unknown'   => 'block',
		'country_source'    => 'cloudflare',
		'country_scope'     => 'site',
	);
	$_SERVER = array();
	check( 'strict is on', true === TFWP_Country::strict() );
	check( 'a visitor with no country is turned away', TFWP_Country::UNKNOWN === TFWP_Country::verdict( $ip, false ) );
	check( 'and the log says so', false !== strpos( TFWP_Country::reason( TFWP_Country::UNKNOWN ), 'country not known' ) );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'XX' );
	check( 'Cloudflare saying XX counts as not known', TFWP_Country::UNKNOWN === TFWP_Country::verdict( $ip, false ) );
	$_SERVER = array( 'HTTP_CF_IPCOUNTRY' => 'ZA' );
	check( 'a listed country still gets in', '' === TFWP_Country::verdict( $ip, false ) );
	$_SERVER         = array();
	TFWP_IP::$client = '10.0.0.5';
	check( 'the server talking to itself is never turned away', '' === TFWP_Country::verdict( '10.0.0.5', false ) );
	TFWP_IP::$client = $ip;

	TFWP_Settings::$values['country_source'] = 'threatfeed';
	check( 'with Threatfeed as the source strict is ignored', false === TFWP_Country::strict() && '' === TFWP_Country::verdict( $ip, true ) );
	TFWP_Lookup::$country = 'RU';
	check( 'a country the lookup brought back is still judged', 'RU' === TFWP_Country::verdict( $ip, true ) );
	TFWP_Lookup::$country = 'ZA';
	check( 'and a listed one gets in', '' === TFWP_Country::verdict( $ip, true ) );
	TFWP_Lookup::$country = '';
}

echo "\n";
if ( $fail ) {
	echo "FAILED: $fail assertion(s)\n";
	exit( 1 );
}
echo "OK\n";
