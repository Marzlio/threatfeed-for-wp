<?php
// What the vulnerability check names, with and without approval, and what it drops. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-inventory.php
define( 'ABSPATH', '/tmp/' );

$settings   = array();
$plugins    = array();
$themes     = array();
$transients = array();

class TFWP_Settings {
	public static function get( $key, $fallback = null ) {
		global $settings;
		return $settings[ $key ] ?? $fallback;
	}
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
function get_plugins() {
	global $plugins;
	return $plugins;
}
function wp_get_themes() {
	global $themes;
	return $themes;
}
function get_site_transient( $name ) {
	global $transients;
	return $transients[ $name ] ?? false;
}
function wp_parse_url( $url, $part ) {
	return parse_url( $url, $part );
}
function wp_strip_all_tags( $text ) {
	return strip_tags( $text );
}
if ( ! function_exists( 'mb_substr' ) ) {
	function mb_substr( $text, $start, $length ) {
		return substr( $text, $start, $length );
	}
}

require __DIR__ . '/../includes/class-tfwp-vulnerabilities.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
function sent( $kind ) {
	return array_column( TFWP_Vulnerabilities::inventory()[ $kind ], 'slug' );
}

$plugins    = array(
	'akismet/akismet.php'   => array( 'Version' => '5.0', 'Name' => 'Akismet' ),
	'premium/premium.php'   => array( 'Version' => '2.0', 'Name' => 'Premium' ),
	'acme-private/main.php' => array( 'Version' => '1.0', 'Name' => 'Acme Private' ),
	'declared/declared.php' => array( 'Version' => '1.0', 'UpdateURI' => 'https://wordpress.org/plugins/declared/' ),
	'elsewhere/else.php'    => array( 'Version' => '1.0', 'UpdateURI' => 'https://updates.example/x' ),
);
$themes     = array(
	'twentytwentyfour' => new Fake_Theme( array( 'Version' => '1.0' ) ),
	'acme-child'       => new Fake_Theme( array( 'Version' => '1.0', 'Name' => 'Acme Child' ) ),
);
$offer      = (object) array( 'new_version' => '9.9', 'id' => 'w.org/plugins/akismet' );
$commercial = (object) array( 'new_version' => '9.9', 'id' => 'vendor/premium' );

$transients = array(
	'update_plugins' => (object) array(
		'response'  => array(
			'akismet/akismet.php' => $offer,
			'premium/premium.php' => $commercial,
		),
		'no_update' => array(),
	),
	'update_themes'  => (object) array(
		'response'  => array( 'acme-child' => array( 'new_version' => '2.0', 'url' => 'https://acme.example/' ) ),
		'no_update' => array( 'twentytwentyfour' => array( 'url' => 'https://wordpress.org/themes/twentytwentyfour/' ) ),
	),
);
$GLOBALS['wp_version'] = '6.8';

check( 'with approval off, as before', array( 'akismet', 'premium', 'acme-private', 'declared' ) === sent( 'plugins' ) && array( 'twentytwentyfour', 'acme-child' ) === sent( 'themes' ) );
check( 'and nothing is held back', array() === TFWP_Vulnerabilities::unapproved() );

$settings['vuln_approval'] = 1;
check( 'approval on: only wordpress.org plugins', array( 'akismet', 'declared' ) === sent( 'plugins' ) );
check( 'approval on: only wordpress.org themes', array( 'twentytwentyfour' ) === sent( 'themes' ) );
check( 'what is held back is listed locally', array( 'premium', 'acme-private', 'acme-child' ) === TFWP_Vulnerabilities::unapproved() );
$pending = TFWP_Vulnerabilities::pending_items( TFWP_Vulnerabilities::inventory() );
check( 'waiting updates follow the same rule', array( 'akismet' ) === array_column( $pending, 'slug' ) );

$settings['vuln_approved'] = array( 'premium', 'acme-child', 'elsewhere' );
check( 'an approved one is sent, one updating elsewhere still is not', array( 'akismet', 'premium', 'declared' ) === sent( 'plugins' ) && in_array( 'acme-child', sent( 'themes' ), true ) );
$settings['vuln_exclude'] = array( 'premium' );
check( 'leaving out wins over approval', array( 'akismet', 'declared' ) === sent( 'plugins' ) );

$settings   = array( 'vuln_approval' => 1 );
$transients = array();
check( 'with no stored update check, only a declared wordpress.org one goes', array( 'declared' ) === sent( 'plugins' ) && array() === sent( 'themes' ) );

$settings = array();
$plugins  = array(
	'ok/ok.php'                 => array( 'Version' => '1' ),
	'noversion/noversion.php'   => array( 'Version' => '' ),
	'bad name/bad.php'          => array( 'Version' => '1' ),
	'private/private.php'       => array( 'Version' => '', 'UpdateURI' => 'https://updates.example/x' ),
);
$themes   = array( 'Bad Theme' => new Fake_Theme( array( 'Version' => '1' ) ) );
check( 'unusable items are counted, deliberate exclusions are not', array( 'over_limit' => 0, 'bad_name' => 2, 'no_version' => 1 ) === TFWP_Vulnerabilities::dropped() );
for ( $i = 0; $i < 311; ++$i ) {
	$plugins[ "p$i/p.php" ] = array( 'Version' => '1' );
}
check( 'those over the limit are counted', 12 === TFWP_Vulnerabilities::dropped()['over_limit'] && 300 === count( sent( 'plugins' ) ) );
check( 'the count is not part of what is sent', array( 'core', 'plugins', 'themes' ) === array_keys( TFWP_Vulnerabilities::inventory() ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
