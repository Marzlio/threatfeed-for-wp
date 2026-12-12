<?php
// Standalone updater checks. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-updater.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_VERSION', '0.1.5' );
define( 'TFWP_FILE', '/var/www/html/wp-content/plugins/threatfeed-wp/threatfeed-wp.php' );

$transients = array();
$http_calls = 0;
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

function plugin_basename( $file ) {
	return 'threatfeed-wp/threatfeed-wp.php';
}
function add_filter() {}
function get_site_transient( $key ) {
	global $transients;
	return array_key_exists( $key, $transients ) ? $transients[ $key ] : false;
}
function set_site_transient( $key, $value, $ttl = 0 ) {
	global $transients;
	$transients[ $key ] = $value;
	return true;
}
function delete_site_transient( $key ) {
	global $transients;
	unset( $transients[ $key ] );
	return true;
}
function wp_safe_remote_get( $url, $args = array() ) {
	global $http_calls, $http_body;
	++$http_calls;
	return array( 'body' => json_encode( $http_body ), 'response' => array( 'code' => 200 ) );
}
function wp_remote_retrieve_response_code( $response ) {
	return 200;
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
check( 'newer release is offered in response', isset( $after->response['threatfeed-wp/threatfeed-wp.php'] ) );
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
