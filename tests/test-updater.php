<?php
// Standalone updater checks. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-updater.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_VERSION', '0.1.5' );
define( 'TFWP_FILE', '/var/www/html/wp-content/plugins/threatfeed-wp/threatfeed-wp.php' );

$transients = array();
$http_calls = 0;
$http_urls  = array();
$http_list  = null;
$http_body  = array(
	'tag_name'   => 'v0.1.6',
	'html_url'   => 'https://github.com/Marzlio/threatfeed-for-wp/releases/tag/v0.1.6',
	'body'       => 'notes',
	'assets'     => array(
		array(
			'name'                 => 'threatfeed-wp.zip',
			'browser_download_url' => 'https://github.com/Marzlio/threatfeed-for-wp/releases/download/v0.1.6/threatfeed-wp.zip',
		),
	),
);

class TFWP_Settings {
	public static $channel = 'full';
	public static function release_channel() {
		return ( 'prerelease' === self::$channel ) ? 'prerelease' : 'full';
	}
}

function plugin_basename( $file ) {
	return 'threatfeed-wp/threatfeed-wp.php';
}
function plugins_url( $path, $file ) {
	return "https://site.test/wp-content/plugins/threatfeed-wp/" . $path;
}
function add_filter() {}
function get_site_transient( $key ) {
	global $transients;
	return array_key_exists( $key, $transients ) ? $transients[ $key ] : false;
}
function set_site_transient( $key, $value, $ttl = 0 ) {
	global $transients;
	// WordPress runs this filter whenever its update record is saved.
	if ( 'update_plugins' === $key ) {
		$value = TFWP_Updater::inject( $value );
	}
	$transients[ $key ] = $value;
	return true;
}
function wp_json_encode( $data ) {
	return json_encode( $data );
}
function delete_site_transient( $key ) {
	global $transients;
	unset( $transients[ $key ] );
	return true;
}
function wp_safe_remote_get( $url, $args = array() ) {
	global $http_calls, $http_body, $http_urls, $http_list;
	++$http_calls;
	$http_urls[] = $url;
	$body        = ( is_array( $http_list ) && false !== strpos( $url, '/releases?' ) ) ? $http_list : $http_body;
	return array( 'body' => json_encode( $body ), 'response' => array( 'code' => 200 ) );
}
function wp_remote_retrieve_response_code( $response ) {
	global $http_fail;
	return empty( $http_fail ) ? 200 : 403;
}
function wp_remote_retrieve_body( $response ) {
	return $response['body'];
}
function is_wp_error( $thing ) {
	return false;
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_url( $url ) {
	return htmlspecialchars( (string) $url, ENT_QUOTES, 'UTF-8' );
}
function esc_attr( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, "UTF-8" );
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

$stale = array(
	'version' => '0.1.5',
	'zip'     => 'https://example.com/old.zip',
	'url'     => 'https://github.com/Marzlio/threatfeed-for-wp/releases',
	'body'    => '',
);
set_site_transient( 'tfwp_github_release', $stale );

$transient = (object) array(
	'response'  => array(),
	'no_update' => array(),
);

echo "== stale cache must not hide a newer GitHub release on a real check ==\n";
$after = TFWP_Updater::inject( $transient );
check( 'GitHub was contacted despite a warm cache', $http_calls >= 1 );
check( 'the default channel asks GitHub for the latest full release', isset( $http_urls[0] ) && false !== strpos( $http_urls[0], '/releases/latest' ) );
check( 'newer release is offered in response', isset( $after->response['threatfeed-wp/threatfeed-wp.php'] ) );
check(
	"the offered update carries the plugin icon",
	isset( $after->response["threatfeed-wp/threatfeed-wp.php"]->icons["svg"] )
	&& false !== strpos( $after->response["threatfeed-wp/threatfeed-wp.php"]->icons["svg"], "assets/brand/mark.svg" )
);
check(
	'offered version is 0.1.6',
	isset( $after->response['threatfeed-wp/threatfeed-wp.php']->new_version )
	&& '0.1.6' === $after->response['threatfeed-wp/threatfeed-wp.php']->new_version
);

echo "== Update URI offer uses version, not only new_version ==\n";
$offer = TFWP_Updater::offer(
	false,
	array( 'UpdateURI' => 'https://github.com/Marzlio/threatfeed-for-wp' ),
	'threatfeed-wp/threatfeed-wp.php'
);
check( 'offer is an array', is_array( $offer ) );
check( 'offer.version is set (WordPress 5.8+ requires this)', is_array( $offer ) && isset( $offer['version'] ) && '0.1.6' === $offer['version'] );
check( 'offer.package is the zip', is_array( $offer ) && false !== strpos( (string) $offer['package'], 'threatfeed-wp.zip' ) );
check( 'other plugin files are ignored', false === TFWP_Updater::offer( false, array(), 'other/other.php' ) );

echo "== page-view read must not wipe a stored update when the cache is cold ==\n";
$transients = array();
$stored     = (object) array(
	'response'  => array(
		'threatfeed-wp/threatfeed-wp.php' => (object) array( 'new_version' => '0.1.6' ),
	),
	'no_update' => array(),
);
$read = TFWP_Updater::inject_on_read( $stored );
check(
	'stored update survives a cache miss',
	isset( $read->response['threatfeed-wp/threatfeed-wp.php'] )
);

echo "== details popup ==\n";
$http_body['body']         = "## What's new\n\n- **Counts.** Every block is counted.\n- Uses `wp tfwp blocks`\n\n<script>alert(1)</script>\n\n**Full Changelog**: https://github.com/Marzlio/threatfeed-for-wp/compare/v0.1.5...v0.1.6\n[docs](https://example.com/a) and [bad](javascript:alert(1))";
$http_body['published_at'] = '2026-12-12T01:00:49Z';
$transients                = array();
$reset                     = new ReflectionProperty( 'TFWP_Updater', 'memo_set' );
$reset->setAccessible( true );
$reset->setValue( null, false );

$info = TFWP_Updater::information( false, 'plugin_information', (object) array( 'slug' => 'threatfeed-wp' ) );
$log  = $info->sections['changelog'];
check( 'other slugs are left alone', 'x' === TFWP_Updater::information( 'x', 'plugin_information', (object) array( 'slug' => 'other' ) ) );
check( 'heading is rendered', false !== strpos( $log, '<h4>What&#039;s new</h4>' ) );
check( 'bullets become a list', false !== strpos( $log, '<ul><li><strong>Counts.</strong> Every block is counted.</li>' ) );
check( 'inline code is rendered', false !== strpos( $log, '<code>wp tfwp blocks</code>' ) );
check( 'markup in the notes is escaped', false === strpos( $log, '<script>' ) && false !== strpos( $log, '&lt;script&gt;' ) );
check( 'bare address becomes a link', false !== strpos( $log, '<a href="https://github.com/Marzlio/threatfeed-for-wp/compare/v0.1.5...v0.1.6">' ) );
check( 'labelled link is rendered', false !== strpos( $log, '<a href="https://example.com/a">docs</a>' ) );
check( 'non-https link is not made clickable', false === strpos( $log, 'href="javascript' ) );
check( 'no raw markdown asterisks left', false === strpos( $log, '**' ) );
check( 'last_updated comes from the release', isset( $info->last_updated ) && '2026-12-12 01:00:49' === $info->last_updated );
check( 'description lists features', false !== strpos( $info->sections['description'], '<li><strong>Jails.</strong>' ) );
check( 'installation section present', false !== strpos( $info->sections['installation'], '<ol>' ) );

echo "== status screen ==\n";
$file       = 'threatfeed-wp/threatfeed-wp.php';
$transients = array();
$reset->setValue( null, false );
$http_body['body'] = "Arrows \u{2192} and \u{201C}quotes\u{201D}";
TFWP_Updater::offer( false, array(), $file );
$status = TFWP_Updater::status();
check( 'status reads it back', '0.1.6' === $status['latest'] && true === $status['newer'] );

$transients = array( 'tfwp_github_release' => $stale );
$status     = TFWP_Updater::status();
check( 'a copy written by an earlier version is still read', '0.1.5' === $status['latest'] && false === $status['newer'] );

$transients = array(
	'update_plugins' => (object) array(
		'response'  => array(
			$file => (object) array(
				'new_version' => '0.1.6',
				'package'     => 'https://example.com/threatfeed-wp.zip',
			),
		),
		'no_update' => array(),
	),
);
$status     = TFWP_Updater::status();
check( 'with no copy of its own, status says what WordPress recorded', '0.1.6' === $status['latest'] && true === $status['newer'] );

$transients = array(
	'update_plugins' => (object) array(
		'response'  => array(),
		'no_update' => array(
			$file => (object) array(
				'new_version' => '0.1.5',
				'package'     => '',
			),
		),
	),
);
$status     = TFWP_Updater::status();
check( 'the never-checked placeholder is not mistaken for an answer', '' === $status['latest'] );

$transients = array();
$status     = TFWP_Updater::status();
check( 'nothing stored anywhere is "not checked yet"', '' === $status['latest'] && false === $status['newer'] );

echo "== Check for an update ==\n";
// WordPress skips its own check when it ran recently. The button must still
// ask GitHub, and must not throw away the last answer when GitHub refuses.
function wp_update_plugins() {}
$transients = array( 'tfwp_github_release' => $stale );
$reset->setValue( null, false );
$http_calls = 0;
$status     = TFWP_Updater::check_now();
check( 'GitHub is asked even though WordPress skipped its check', 1 === $http_calls );
check( 'and the answer is shown', '0.1.6' === $status['latest'] && true === $status['newer'] );
check( 'and WordPress now offers the update', isset( $transients['update_plugins']->response[ $file ] ) && '0.1.6' === $transients['update_plugins']->response[ $file ]->new_version );

$http_fail = true;
$status    = TFWP_Updater::check_now();
check( 'when GitHub refuses, the last answer is kept and the error shown', '0.1.6' === $status['latest'] && '' !== $status['error'] );
check( 'and the update WordPress was offering is still offered', isset( $transients['update_plugins']->response[ $file ] ) );
$http_fail = false;

echo "== a download is checked before it is installed ==\n";
$zip = tempnam( sys_get_temp_dir(), 'tfwp' );
file_put_contents( $zip, 'release bytes' );
$sum = hash( 'sha256', 'release bytes' ) . "  threatfeed-wp.zip\n";
check( 'a matching checksum passes', '' === TFWP_Updater::verify_file( $zip, $sum ) );
check( 'a different checksum is refused', '' !== TFWP_Updater::verify_file( $zip, hash( 'sha256', 'other' ) ) );
check( 'something that is not a checksum is refused', '' !== TFWP_Updater::verify_file( $zip, '<html>Not found</html>' ) );
if ( function_exists( 'sodium_crypto_sign_keypair' ) ) {
	$pair   = sodium_crypto_sign_keypair();
	$public = base64_encode( sodium_crypto_sign_publickey( $pair ) );
	$sig    = base64_encode( sodium_crypto_sign_detached( $sum, sodium_crypto_sign_secretkey( $pair ) ) ) . "\n";
	check( 'a good signature passes', '' === TFWP_Updater::verify_file( $zip, $sum, $sig, $public ) );
	check( 'a missing signature is refused once a key is set', '' !== TFWP_Updater::verify_file( $zip, $sum, '', $public ) );
	$other = base64_encode( sodium_crypto_sign_publickey( sodium_crypto_sign_keypair() ) );
	check( 'a signature from another key is refused', '' !== TFWP_Updater::verify_file( $zip, $sum, $sig, $other ) );
} else {
	echo "SKIP  signature checks: no sodium\n";
}
unlink( $zip );
check( 'a download that is not ours is left to WordPress', false === TFWP_Updater::verified_download( false, 'https://downloads.wordpress.org/plugin/x.zip', null, array( 'plugin' => $file ) ) );
check( 'and so is another plugin from our releases', false === TFWP_Updater::verified_download( false, 'https://github.com/Marzlio/threatfeed-for-wp/releases/download/v9/threatfeed-wp.zip', null, array( 'plugin' => 'other/other.php' ) ) );

echo "== release channel ==\n";
$zip = static function ( $tag ) {
	return array(
		'name'                 => 'threatfeed-wp.zip',
		'browser_download_url' => 'https://github.com/Marzlio/threatfeed-for-wp/releases/download/' . $tag . '/threatfeed-wp.zip',
	);
};
$releases = array(
	array(
		'tag_name'   => 'v0.3.2-rc.1',
		'prerelease' => true,
		'draft'      => false,
		'html_url'   => 'https://github.com/Marzlio/threatfeed-for-wp/releases/tag/v0.3.2-rc.1',
		'assets'     => array( $zip( 'v0.3.2-rc.1' ) ),
	),
	array(
		'tag_name'   => 'v0.3.1',
		'prerelease' => false,
		'draft'      => false,
		'html_url'   => 'https://github.com/Marzlio/threatfeed-for-wp/releases/tag/v0.3.1',
		'assets'     => array( $zip( 'v0.3.1' ) ),
	),
	array(
		'tag_name'   => 'v0.3.3-rc.1',
		'prerelease' => true,
		'draft'      => true,
		'assets'     => array( $zip( 'v0.3.3-rc.1' ) ),
	),
);
$full = TFWP_Updater::pick_release( $releases, 'full' );
$pre  = TFWP_Updater::pick_release( $releases, 'prerelease' );
check( 'the full channel ignores a prerelease', is_array( $full ) && '0.3.1' === $full['version'] );
check( 'the pre-release channel sees the newest candidate', is_array( $pre ) && '0.3.2-rc.1' === $pre['version'] );
check( 'a draft is never chosen', is_array( $pre ) && '0.3.3-rc.1' !== $pre['version'] );

$releases[] = array(
	'tag_name'   => 'v0.3.2',
	'prerelease' => false,
	'draft'      => false,
	'assets'     => array( $zip( 'v0.3.2' ) ),
);
$pre = TFWP_Updater::pick_release( $releases, 'prerelease' );
check( 'a newer full release wins over an older candidate', is_array( $pre ) && '0.3.2' === $pre['version'] );

TFWP_Settings::$channel = 'prerelease';
$http_list              = $releases;
$http_urls              = array();
$http_calls             = 0;
$transients             = array();
$reset->setValue( null, false );
$offer = TFWP_Updater::offer( false, array(), 'threatfeed-wp/threatfeed-wp.php' );
check( 'a pre-release site lists GitHub releases', isset( $http_urls[0] ) && false !== strpos( $http_urls[0], '/releases?' ) );
check( 'and is offered the newest eligible version', is_array( $offer ) && '0.3.2' === $offer['version'] );
TFWP_Settings::$channel = 'full';
$http_list              = null;

echo "== forget_cache clears a stale offer ==\n";
$transients = array(
	'tfwp_github_release' => array(
		'version' => '0.3.2-rc.1',
		'zip'     => 'https://example.com/threatfeed-wp.zip',
		'channel' => 'prerelease',
	),
	'update_plugins'      => (object) array(
		'response'  => array(
			$file => (object) array(
				'new_version' => '0.3.2-rc.1',
				'package'     => 'https://example.com/threatfeed-wp.zip',
			),
		),
		'no_update' => array(),
	),
);
TFWP_Settings::$channel = 'full';
TFWP_Updater::forget_cache();
$cached = get_site_transient( 'tfwp_github_release' );
check( 'the GitHub cache is gone or belongs to the full channel', false === $cached || ( is_array( $cached ) && ( ! isset( $cached['channel'] ) || 'full' === $cached['channel'] ) && '0.3.2-rc.1' !== $cached['version'] ) );
$offered = isset( $transients['update_plugins']->response[ $file ]->new_version ) ? $transients['update_plugins']->response[ $file ]->new_version : '';
check( 'the stale prerelease offer is gone', '0.3.2-rc.1' !== $offered );

echo "== channel change without a settings save ==\n";
$file = 'threatfeed-wp/threatfeed-wp.php';
TFWP_Settings::$channel = 'full';
$transients             = array(
	'tfwp_github_release' => array(
		'version' => '9.9.9-rc.1',
		'zip'     => 'https://example.com/threatfeed-wp.zip',
		'channel' => 'prerelease',
	),
);
$reset->setValue( null, false );
$stored = (object) array(
	'response'  => array(
		$file => (object) array(
			'new_version'  => '9.9.9-rc.1',
			'package'      => 'https://example.com/threatfeed-wp.zip',
			'tfwp_channel' => 'prerelease',
		),
	),
	'no_update' => array(),
);
$read = TFWP_Updater::inject_on_read( $stored );
check( 'a full channel read drops a stored prerelease offer', empty( $read->response[ $file ] ) );
$injected = TFWP_Updater::inject( $stored );
$offered  = isset( $injected->response[ $file ]->new_version ) ? $injected->response[ $file ]->new_version : '';
check( 'a full channel check does not keep offering 9.9.9-rc.1', '9.9.9-rc.1' !== $offered );

echo "== changelog sections ==\n";
$doc = "# Changelog\n\nintro\n\n## 0.2.0\n\n- two\n\n### Changed\n\n- x\n\n## 0.1.9\n\n- one\n";
check( 'section for a version stops at the next version', "- two\n\n### Changed\n\n- x" === TFWP_Updater::section_for( $doc, '0.2.0' ) );
check( 'last section is found', '- one' === TFWP_Updater::section_for( $doc, '0.1.9' ) );
check( 'unknown version gives nothing', '' === TFWP_Updater::section_for( $doc, '9.9.9' ) );
$shipped = TFWP_Updater::section_for( file_get_contents( __DIR__ . '/../CHANGELOG.md' ), '0.2.0' );
check( 'shipped CHANGELOG.md has a 0.2.0 section', '' !== $shipped );
check( 'shipped notes render to a list', false !== strpos( TFWP_Updater::notes_html( $shipped ), '<ul><li>' ) );

echo "\n";
if ( $fail ) {
	echo "FAILED: $fail assertion(s)\n";
	exit( 1 );
}
echo "OK\n";
