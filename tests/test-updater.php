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

echo "\n";
if ( $fail ) {
	echo "FAILED: $fail assertion(s)\n";
	exit( 1 );
}
echo "OK\n";
