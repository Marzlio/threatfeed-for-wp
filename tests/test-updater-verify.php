<?php
// Nothing but a verified release is installed over this plugin. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-updater-verify.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_VERSION', '0.3.2' );
define( 'TFWP_FILE', '/plugins/threatfeed-wp/threatfeed-wp.php' );

$routes   = array();
$requests = array();
$log      = array();
$temps    = array();
$hooks    = array();

class WP_Error {
	private $code;
	private $message;
	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}
	public function get_error_code() {
		return $this->code;
	}
	public function get_error_message() {
		return $this->message;
	}
}
class TFWP_Failsafe {
	public static function audit( $action, $detail ) {
		global $log;
		$log[] = "$action $detail";
	}
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function add_filter( $tag, $callback, $priority = 10 ) {
	global $hooks;
	$hooks[ $tag ][ $callback[1] ] = $priority;
}
function plugin_basename( $file ) {
	return 'threatfeed-wp/threatfeed-wp.php';
}
function wp_parse_url( $url, $part = -1 ) {
	return parse_url( $url, $part ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url
}
function wp_tempnam( $name = '' ) {
	global $temps;
	$file    = tempnam( sys_get_temp_dir(), 'tfwp' );
	$temps[] = $file;
	return $file;
}
function wp_delete_file( $file ) {
	unlink( $file );
}
function wp_safe_remote_get( $url, $args = array() ) {
	global $routes, $requests;
	$requests[] = array( $url, $args );
	$route      = $routes[ $url ] ?? array( 404, '' );
	if ( ! empty( $args['stream'] ) ) {
		file_put_contents( $args['filename'], $route[1] );
	}
	return array(
		'code'     => $route[0],
		'body'     => $route[1],
		'location' => $route[2] ?? '',
	);
}
function wp_remote_retrieve_response_code( $response ) {
	return $response['code'];
}
function wp_remote_retrieve_body( $response ) {
	return $response['body'];
}
function wp_remote_retrieve_header( $response, $name ) {
	return 'location' === $name ? $response['location'] : '';
}

require __DIR__ . '/../includes/class-tfwp-updater.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

const OURS  = array( 'plugin' => 'threatfeed-wp/threatfeed-wp.php' );
const THEIRS = array( 'plugin' => 'other/other.php' );
const GOOD  = 'https://github.com/Marzlio/threatfeed-for-wp/releases/download/v0.3.3/threatfeed-wp.zip';
const CDN   = 'https://release-assets.githubusercontent.com/github-production-release-asset/1/abc?sig=a%2Fb&se=1';

function release_is( $zip = 'release bytes', $location = CDN ) {
	global $routes, $requests, $log;
	$sum      = hash( 'sha256', 'release bytes' ) . "  threatfeed-wp.zip\n";
	$requests = array();
	$log      = array();
	$routes   = array(
		GOOD             => array( 302, '', $location ),
		GOOD . '.sha256' => array( 302, '', $location . '&f=sum' ),
		$location        => array( 200, $zip ),
		$location . '&f=sum' => array( 200, $sum ),
	);
}
function download( $package = GOOD, $extra = OURS, $reply = false ) {
	return TFWP_Updater::verified_download( $reply, $package, null, $extra );
}
function code( $thing ) {
	return $thing instanceof WP_Error ? $thing->get_error_code() : '';
}
function installs( $extra = OURS ) {
	$pre = TFWP_Updater::guard_install( true, $extra );
	$src = TFWP_Updater::guard_source( '/tmp/unpacked/', '/tmp/', null, $extra );
	return true === $pre && '/tmp/unpacked/' === $src;
}

echo "== hooks ==\n";
TFWP_Updater::boot();
check( 'the download check runs last', PHP_INT_MAX === $hooks['upgrader_pre_download']['verified_download'] );
check( 'the install guard runs before core deactivates the plugin', 1 === $hooks['upgrader_pre_install']['guard_install'] );
check( 'and again after every source filter', PHP_INT_MAX === $hooks['upgrader_source_selection']['guard_source'] );

echo "== the release address ==\n";
release_is();
$file = download();
check( 'the expected address is downloaded and verified', is_string( $file ) && 'release bytes' === file_get_contents( $file ) );
check( 'then installs once', installs() );
check( 'and not a second time without another download', ! installs() );
check( 'no request follows a redirect by itself', array( 0 ) === array_values( array_unique( array_map( static function ( $r ) { return $r[1]['redirection']; }, $requests ) ) ) );
check( 'a pre-release tag is accepted', TFWP_Updater::is_release_url( str_replace( 'v0.3.3', 'v0.3.3-rc.1', GOOD ) ) );

$bad = array(
	'a look-alike host'        => str_replace( 'github.com', 'github.com.evil.test', GOOD ),
	'another look-alike host'  => str_replace( 'github.com', 'githud.com', GOOD ),
	'a different repository'   => str_replace( 'Marzlio/threatfeed-for-wp', 'evil/threatfeed-for-wp', GOOD ),
	'a different path'         => 'https://github.com/Marzlio/threatfeed-for-wp/archive/refs/tags/v0.3.3.zip',
	'a different file'         => str_replace( 'threatfeed-wp.zip', 'other.zip', GOOD ),
	'http'                     => str_replace( 'https:', 'http:', GOOD ),
	'credentials'              => str_replace( '//github.com', '//user:pass@github.com', GOOD ),
	'a host after @'           => str_replace( '//github.com', '//github.com@evil.test', GOOD ),
	'a port'                   => str_replace( 'github.com', 'github.com:8443', GOOD ),
	'a query'                  => GOOD . '?x=1',
	'a fragment'               => GOOD . '#x',
	'dot segments'             => str_replace( 'download/v0.3.3', 'download/../../../../evil/repo/releases/download/v1', GOOD ),
	'a dot-segment tag'        => str_replace( 'v0.3.3', '..', GOOD ),
	'encoded dot segments'     => str_replace( 'v0.3.3', '%2e%2e', GOOD ),
	'an encoded slash'         => str_replace( 'v0.3.3', 'v1%2F..%2F..', GOOD ),
	'an encoded host'          => str_replace( 'github.com', 'github%2ecom', GOOD ),
	'a backslash'              => str_replace( '/releases', '\\releases', GOOD ),
	'a trailing newline'       => GOOD . "\n",
	'the asset host itself'    => CDN,
	'a local file'             => '/tmp/threatfeed-wp.zip',
	'an empty address'         => '',
	'no address'               => false,
);
foreach ( $bad as $label => $url ) {
	release_is();
	$got = download( $url );
	check( "refused: $label", 'tfwp_update_source' === code( $got ) && array() === $requests && 1 === count( $log ) && ! installs() );
}
release_is();
download( str_replace( '//github.com', '//user:secret-token@evil.test', GOOD ) );
check( 'the log names the host and no credentials', false !== strpos( $log[0], 'evil.test' ) && false === strpos( $log[0], 'secret-token' ) );
check( 'the guard logs its own refusals', 0 === strpos( end( $log ), 'update_refused ' ) );

echo "== redirects ==\n";
release_is( 'release bytes', 'https://objects.githubusercontent.com/github-production-release-asset-2e65be/1/abc?x=1' );
check( 'the older asset host is accepted', is_string( download() ) );
$away = array(
	'another host'       => 'https://evil.test/github-production-release-asset/1/abc?x=1',
	'a look-alike host'  => 'https://release-assets.githubusercontent.com.evil.test/github-production-release-asset/1/a?x=1',
	'raw content'        => 'https://raw.githubusercontent.com/evil/repo/main/threatfeed-wp.zip?x=1',
	'http'               => str_replace( 'https:', 'http:', CDN ),
	'credentials'        => str_replace( '//', '//u:p@', CDN ),
	'another path'       => 'https://release-assets.githubusercontent.com/other/1/abc?x=1',
	'dot segments'       => 'https://release-assets.githubusercontent.com/github-production-release-asset/../../x?x=1',
	'back to github.com' => 'https://github.com/evil/repo/releases/download/v1/threatfeed-wp.zip?x=1',
	'a relative address' => '/github-production-release-asset/1/abc?x=1',
);
foreach ( $away as $label => $location ) {
	release_is( 'release bytes', $location );
	$got = download();
	check( "redirect refused: $label", 'tfwp_update_redirect' === code( $got ) && 1 === count( $requests ) && 1 === count( $log ) && ! installs() );
}
release_is();
$routes[ GOOD ] = array( 302, '', 'https://evil.test/x' );
check( 'a redirect of the zip alone is refused', 'tfwp_update_redirect' === code( download() ) && ! installs() );
release_is();
$routes[ CDN ] = array( 302, '', CDN );
check( 'a redirect loop stops', 'tfwp_update_redirect' === code( download() ) && count( $requests ) < 10 );

echo "== verification ==\n";
release_is( 'tampered bytes' );
$temps = array();
check( 'a tampered zip is refused and logged once', 'tfwp_update_verify' === code( download() ) && 1 === count( $log ) && ! installs() );
check( 'and its temporary file removed', 1 === count( $temps ) && ! file_exists( $temps[0] ) );
release_is();
unset( $routes[ GOOD . '.sha256' ] );
check( 'a release without a checksum is refused', 'tfwp_update_checksum' === code( download() ) && ! installs() );

echo "== nothing skips the check ==\n";
release_is( 'tampered bytes' );
check( 'a file from an earlier filter is not trusted', 'tfwp_update_verify' === code( download( GOOD, OURS, '/tmp/theirs.zip' ) ) );
check( 'an earlier refusal stands', 'x' === code( download( GOOD, OURS, new WP_Error( 'x', 'y' ) ) ) && ! installs() );
release_is();
check( 'an install that never downloaded is refused', 'tfwp_update_unverified' === code( TFWP_Updater::guard_install( true, OURS ) ) );
check( 'also after unpacking', 'tfwp_update_unverified' === code( TFWP_Updater::guard_source( '/tmp/s/', '/tmp/', null, OURS ) ) );
download();
download( 'https://evil.test/x.zip' );
check( 'an earlier pass does not carry over to a refused one', ! installs() );

echo "== left alone ==\n";
release_is();
check( "another plugin's update", false === download( 'https://downloads.wordpress.org/plugin/x.zip', THEIRS ) && installs( THEIRS ) );
check( 'another plugin, even from our release', false === download( GOOD, THEIRS ) );
check( 'and a reply for it', '/tmp/theirs.zip' === download( GOOD, THEIRS, '/tmp/theirs.zip' ) );
$manual = array( 'type' => 'plugin', 'action' => 'install' );
check( 'an uploaded zip', false === download( '/var/www/uploads/threatfeed-wp.zip', $manual ) && installs( $manual ) );
check( 'another address an administrator installs from', false === download( 'https://example.com/threatfeed-wp.zip', $manual ) );
check( 'none of these made a request', array() === $requests );
check( 'another plugin does not use up a pass', is_string( download() ) && installs( THEIRS ) && installs() );
check( 'a new install from the release address is verified', is_string( download( GOOD, $manual ) ) && 4 === count( array_slice( $requests, -4 ) ) );
release_is( 'tampered bytes' );
check( 'and refused when tampered', 'tfwp_update_verify' === code( download( GOOD, $manual ) ) );

echo "== the release API answer ==\n";
$release = static function ( $url, $tag = 'v0.3.3' ) {
	return TFWP_Updater::release_from_body(
		array(
			'tag_name' => $tag,
			'assets'   => array(
				array(
					'name'                 => 'threatfeed-wp.zip',
					'browser_download_url' => $url,
				),
			),
		)
	);
};
$log = array();
check( 'its own asset is offered', GOOD === ( $release( GOOD )['zip'] ?? '' ) && array() === $log );
check( 'an asset elsewhere is not offered, and logged', null === $release( 'https://evil.test/threatfeed-wp.zip' ) && 1 === count( $log ) );
check( 'nor another tag\'s asset', null === $release( GOOD, 'v9.9.9' ) );

foreach ( $temps as $temp ) {
	if ( file_exists( $temp ) ) {
		unlink( $temp );
	}
}
echo "\n" . ( $fail ? "FAILED: $fail assertion(s)" : 'OK' ) . "\n";
exit( $fail ? 1 : 0 );
