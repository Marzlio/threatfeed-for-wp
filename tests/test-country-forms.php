<?php
// The country rule on comment and contact-form posts. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-country-forms.php
define( 'ABSPATH', '/tmp/' );

function apply_filters( $hook, $value ) {
	return $value;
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

class TFWP_Settings {
	public static $values = array();
	public static function get( $key, $default = null ) {
		return array_key_exists( $key, self::$values ) ? self::$values[ $key ] : $default;
	}
	public static function trusted_proxies() {
		return array( '198.51.100.1' );
	}
}
class TFWP_IP {
	public static function client_ip() {
		return '203.0.113.9';
	}
	public static function remote_addr() {
		return '198.51.100.1';
	}
	public static function in_ranges( $ip, array $ranges ) {
		return in_array( $ip, $ranges, true );
	}
	public static function is_public() {
		return true;
	}
	public static function is_valid() {
		return true;
	}
}
// The server knows the country only after it has been asked.
class TFWP_Lookup {
	public static $asked = 0;
	public static function cached() {
		return null;
	}
	public static function check() {
		++self::$asked;
		return false;
	}
	public static function cached_details() {
		return self::$asked ? array( 'country' => 'RU' ) : null;
	}
}
class TFWP_Store {
	public static function local_ban() {
		return null;
	}
	public static function is_blocked() {
		return false;
	}
	public static function is_watched() {
		return false;
	}
}
class TFWP_Crawlers {
	public static function verdict() {
		return '';
	}
}

require __DIR__ . '/../includes/class-tfwp-country.php';
require __DIR__ . '/../includes/class-tfwp-firewall.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

function request( $method, $uri, array $post = array() ) {
	$_SERVER            = array(
		'REQUEST_METHOD'  => $method,
		'REQUEST_URI'     => $uri,
		'SCRIPT_FILENAME' => '/var/www/html/' . ( false !== strpos( $uri, '.php' ) ? ltrim( strtok( $uri, '?' ), '/' ) : 'index.php' ),
	);
	$_POST              = $post;
	$_REQUEST           = $post;
	TFWP_Lookup::$asked = 0;
}
function decide() {
	return TFWP_Firewall::evaluate( '203.0.113.9' );
}

$base = array( 'blocked_countries' => array( 'RU' ) );

$forms = array(
	'a comment'               => array( '/wp-comments-post.php', array() ),
	'a comment in a subsite'  => array( '/blog/wp-comments-post.php?x=1', array() ),
	'a trackback'             => array( '/wp-trackback.php?p=1', array() ),
	'Contact Form 7, no JS'   => array( '/contact/', array( '_wpcf7' => '5' ) ),
	'WPForms'                 => array( '/contact/', array( 'wpforms' => array( 'id' => '5' ) ) ),
	'Gravity Forms'           => array( '/contact/', array( 'gform_submit' => '1' ) ),
	'Jetpack'                 => array( '/contact/', array( 'contact-form-id' => '1' ) ),
	'Formidable'              => array( '/contact/', array( 'frm_action' => 'create' ) ),
	'Ninja Forms over AJAX'   => array( '/wp-admin/admin-ajax.php', array( 'action' => 'nf_ajax_submit' ) ),
	'Elementor over AJAX'     => array( '/wp-admin/admin-ajax.php', array( 'action' => 'elementor_pro_forms_send_form' ) ),
);

echo "== off by default ==\n";
TFWP_Settings::$values = $base;
foreach ( $forms as $name => $form ) {
	request( 'POST', $form[0], $form[1] );
	$decision = decide();
	check( "$name is not covered and nothing is asked", empty( $decision['block'] ) && 0 === TFWP_Lookup::$asked );
}
request( 'POST', '/wp-login.php' );
$decision = decide();
check( 'a login still is', ! empty( $decision['block'] ) && 'country' === $decision['source'] );

echo "== switched on ==\n";
TFWP_Settings::$values = $base + array( 'country_forms' => 1 );
foreach ( $forms as $name => $form ) {
	request( 'POST', $form[0], $form[1] );
	$decision = decide();
	check( "$name is turned away", ! empty( $decision['block'] ) && 'country' === $decision['source'] && 1 === TFWP_Lookup::$asked );
}
foreach (
	array(
		'a page view'                => array( 'GET', '/contact/', array() ),
		'a search form'              => array( 'POST', '/', array( 's' => 'x' ) ),
		'some other AJAX action'     => array( 'POST', '/wp-admin/admin-ajax.php', array( 'action' => 'heartbeat' ) ),
		'reading the comments script' => array( 'GET', '/wp-comments-post.php', array() ),
	) as $name => $other
) {
	request( $other[0], $other[1], $other[2] );
	$decision = decide();
	check( "$name is let in and nothing is asked", empty( $decision['block'] ) && 0 === TFWP_Lookup::$asked );
}

echo "== with no list, and with the whole-site scope ==\n";
TFWP_Settings::$values = array( 'country_forms' => 1 );
request( 'POST', '/wp-comments-post.php' );
decide();
check( 'an empty list asks nothing', 0 === TFWP_Lookup::$asked );
TFWP_Settings::$values = $base + array(
	'country_forms' => 1,
	'country_scope' => 'site',
);
request( 'POST', '/wp-comments-post.php' );
decide();
check( 'the whole-site scope is unchanged: no lookup of its own', 0 === TFWP_Lookup::$asked );
TFWP_Settings::$values = $base + array(
	'country_forms'  => 1,
	'country_source' => 'cloudflare',
);
request( 'POST', '/wp-comments-post.php' );
$_SERVER['HTTP_CF_IPCOUNTRY'] = 'RU';
$decision                     = decide();
check( 'Cloudflare as the source blocks without asking the server', ! empty( $decision['block'] ) && 0 === TFWP_Lookup::$asked );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
