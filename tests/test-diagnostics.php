<?php
// The diagnostics file: what it prints and what it must never print. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-diagnostics.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_DIR', dirname( __DIR__ ) . '/' );

require __DIR__ . '/../includes/class-tfwp-diagnostics.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

check( 'named download uses a normalised domain', 1 === preg_match( '/^threatfeed-diagnostics-shop\.example\.org-\d{8}-\d{6}\.txt$/', TFWP_Diagnostics::filename( 'Shop.Example.org.' ) ) );
foreach ( array( '', false, null, 'localhost', '192.0.2.3', '[::1]', 'site.example/path', "bad.example\r\nX: value", 'site.example?key=secret' ) as $unsafe ) {
	check( 'private filename fallback', 1 === preg_match( '/^threatfeed-diagnostics-\d{8}-\d{6}\.txt$/', TFWP_Diagnostics::filename( $unsafe ) ) );
}

echo "== addresses ==\n";
check( 'an IPv4 address keeps its first two numbers', '203.0.x.x' === TFWP_Diagnostics::mask_ip( '203.0.113.77' ) );
check( 'an IPv6 address keeps its first two groups', '2001:db8:x' === TFWP_Diagnostics::mask_ip( '2001:db8:85a3::8a2e:370:7334' ) );
check( 'a short IPv6 address is still cut', '0:0:x' === TFWP_Diagnostics::mask_ip( '::1' ) );
check( 'anything else is dropped whole', 'x' === TFWP_Diagnostics::mask_ip( 'not an address' ) );

echo "== free text ==\n";
$error = "cURL error 28: Operation timed out after 10001 ms for https://feed.client-site.example/api/client/feed?token=abc123\n(see /var/www/client-site/wp-content/debug.log, admin@client-site.example)";
$clean = TFWP_Diagnostics::scrub( $error );
check( 'the reason survives', false !== strpos( $clean, 'cURL error 28: Operation timed out after 10001 ms' ) );
check( 'the URL and its token are gone', false === strpos( $clean, 'client-site' ) && false === strpos( $clean, 'abc123' ) );
check( 'the path is gone', false === strpos( $clean, 'wp-content' ) && false !== strpos( $clean, '<path>' ) );
check( 'the email address is gone', false !== strpos( $clean, '<email>' ) );
check( 'it is one line', false === strpos( $clean, "\n" ) );
check( 'a bare host name is replaced', 'Could not resolve host: <host>' === TFWP_Diagnostics::scrub( 'Could not resolve host: feed.client-site.example' ) );
check( 'a host with a port is replaced', false === strpos( TFWP_Diagnostics::scrub( 'connect to db.internal.example:3306 failed' ), 'internal' ) );
check( 'a Windows path is replaced', false === strpos( TFWP_Diagnostics::scrub( 'cannot write C:\\inetpub\\site\\uploads\\tfwp' ), 'inetpub' ) );
check( 'a version number is left alone', '0.2.7' === TFWP_Diagnostics::scrub( '0.2.7' ) && '8.3.14' === TFWP_Diagnostics::scrub( '8.3.14' ) );
check( 'a time is left alone', '2026-12-13 07:04' === TFWP_Diagnostics::scrub( '2026-12-13 07:04' ) );
check( 'a status is left alone', 'ok' === TFWP_Diagnostics::scrub( 'ok' ) && '304 not modified' === TFWP_Diagnostics::scrub( '304 not modified' ) );
check( 'long text is cut', strlen( TFWP_Diagnostics::scrub( str_repeat( 'word ', 200 ) ) ) <= 300 );

echo "== values ==\n";
check( 'true and false read as yes and no', 'yes' === TFWP_Diagnostics::scalar( true ) && 'no' === TFWP_Diagnostics::scalar( false ) );
check( 'a list is joined', 'feed, report' === TFWP_Diagnostics::scalar( array( 'feed', 'report' ) ) );
check( 'no time reads as never', 'never' === TFWP_Diagnostics::utc( 0 ) );
check( 'a time is given in UTC', '2026-12-13 07:04' === TFWP_Diagnostics::utc( gmmktime( 7, 4, 30, 12, 13, 2026 ) ) );

echo "== the file ==\n";
$text = TFWP_Diagnostics::render(
	array(
		'Blocklist sync' => array(
			'Ranges stored' => 556377,
			'Last error'    => 'HTTP 503 from https://feed.client-site.example/api',
			'Stale'         => false,
		),
		'Bans per day'   => array(
			'table' => array(
				array(
					'day'  => '2026-12-12',
					'jail' => 'login_fail',
					'bans' => 3,
				),
				array(
					'day'  => '2026-12-13',
					'jail' => 'path_scan',
					'bans' => 11,
				),
			),
		),
		'Report queue'   => array( 'table' => array() ),
		'Empty'          => array(),
	)
);
check( 'it says what it holds at the top', 0 === strpos( $text, "Threatfeed WP diagnostics\nCounts, settings and timings, and how to identify this site: its hostname, server address and proxy setup.\nNo keys, usernames, request paths or visitor addresses." ) );
check( 'a section has a heading', false !== strpos( $text, "\n== Blocklist sync ==\n" ) );
check( 'keys line up', false !== strpos( $text, "Ranges stored  556377\nLast error     HTTP 503 from <url>\nStale          no\n" ) );
check( 'a table has a header and aligned rows', false !== strpos( $text, "day         jail        bans\n2026-12-12  login_fail  3\n2026-12-13  path_scan   11\n" ) );
check( 'an empty table says so', false !== strpos( $text, "== Report queue ==\n(nothing)\n" ) );
check( 'an empty section says so', false !== strpos( $text, "== Empty ==\n(nothing)\n" ) );
check( 'nothing from the site address is in it', false === strpos( $text, 'client-site' ) );

echo "== what is collected ==\n";
$source = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-diagnostics.php' );
check( 'the API key value is never read into the file', ! preg_match( '/=>\s*(?:\(string\)\s*)?TFWP_API_KEY\b/', $source ) && ! preg_match( '/=>\s*(?:\(string\)\s*)?TFWP_API_URL\b/', $source ) );
check( 'the site address is never read', false === strpos( $source, 'home_url' ) && false === strpos( $source, 'site_url' ) && false === strpos( $source, 'source_host' ) && false === strpos( $source, 'HTTP_HOST' ) );
check( 'no request path, reason or username column is read', ! preg_match( '/SELECT[^;]*\b(uri|context|reason|extra|evidence|user_login)\b/i', $source ) );
check( 'every listed address goes through the mask', 1 === substr_count( $source, "['ip_text']" ) && false !== strpos( $source, "self::mask_ip( \$row['ip_text'] )" ) );
check( 'it writes nothing to the database', ! preg_match( '/\b(INSERT|UPDATE|DELETE|REPLACE)\b\s/', $source ) && false === strpos( $source, 'update_option' ) && false === strpos( $source, 'set_transient' ) );

echo "== settings ==\n";
$shown = TFWP_Diagnostics::settings(
	array(
		'mode'               => 'enforce',
		'min_confidence'     => 90,
		'lookup_ttl_listed'  => '43200',
		'summary_recipients' => 'owner@client-site.example, it@client-site.example',
		'allowlist'          => array( '203.0.113.77', '198.51.100.0/24' ),
		'block_message'      => 'Go away, says client-site.example',
		'blocked_countries'  => array( 'RU', 'KP', 'https://client-site.example' ),
		'crawler_groups'     => array( 'seo', 'ai' ),
		'country_header'     => 'CF-IPCountry',
		'country_source'     => 'see https://client-site.example',
		'export_cf_zone'     => 'abcdef0123456789',
		'something_new'      => array( 'secret-a', 'secret-b', 'secret-c' ),
		'jails'              => array( 'login_fail' => array( 'threshold' => 3 ) ),
	)
);
$flat  = TFWP_Diagnostics::render( array( 'Settings' => $shown ) );
check( 'a fixed choice is shown', 'enforce' === $shown['mode'] && 'CF-IPCountry' === $shown['country_header'] );
check( 'a number is shown, stored as text or not', 90 == $shown['min_confidence'] && '43200' === $shown['lookup_ttl_listed'] );
check( 'country codes and crawler groups are listed', 'RU KP' === $shown['blocked_countries'] && 'seo ai' === $shown['crawler_groups'] );
check( 'the allowlist is a count', '2 entries' === $shown['allowlist'] );
check( 'the recipients are only set or empty', 'set' === $shown['summary_recipients'] );
check( 'the block message is only default or custom', 'custom' === $shown['block_message'] );
check( 'a fixed choice holding something else is not printed', 'set' === $shown['country_source'] );
check( 'a setting nobody listed is not printed', 'set' === $shown['export_cf_zone'] && '3 entries' === $shown['something_new'] );
check( 'jails are left to their own table', ! isset( $shown['jails'] ) );
check( 'no address, name or secret reaches the file', false === strpos( $flat, 'client-site' ) && false === strpos( $flat, '203.0' ) && false === strpos( $flat, 'secret' ) && false === strpos( $flat, 'abcdef' ) );
check( 'a constant is only ever set or not set', false !== strpos( $source, "\$out[ \$name ] = ! ( null === \$held" ) );

echo "== wiring ==\n";
$admin = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-admin.php' );
$main  = (string) file_get_contents( TFWP_DIR . 'threatfeed-wp.php' );
$beat  = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-heartbeat.php' );
check( 'the class is loaded', false !== strpos( $main, "includes/class-tfwp-diagnostics.php" ) );
check( 'the download is an admin action behind the capability and nonce check', false !== strpos( $admin, "case 'download_diagnostics':" ) && strpos( $admin, "case 'download_diagnostics':" ) > strpos( $admin, 'check_admin_referer( self::NONCE' ) );
check( 'the Diagnostics tab has the button', false !== strpos( $admin, "self::action_button( 'download_diagnostics', 'Download diagnostics' )" ) );

// The server keeps at most 48 status keys and 4096 bytes, and drops the rest without a word.
preg_match( '/public static function status\(\).*?\n\t}\n/s', $beat, $m );
preg_match_all( "/^\t\t\t'([a-z0-9_]+)'\s+=>/m", $m[0], $keys );
preg_match( '/public static function host_uptime_from\(.*?\n\t}\n/s', $beat, $uptime );
preg_match_all( "/^\t\t\t'([a-z0-9_]+)'\s+=>/m", $uptime[0], $extra );
$names = array_merge( $keys[1], $extra[1] );
check( 'the heartbeat sends the three jail counts', ! array_diff( array( 'jail_strikes_7d', 'jail_bans_7d', 'reports_queued_7d' ), $names ) );
check( 'the heartbeat can send host uptime and its scope', ! array_diff( array( 'uptime_seconds', 'uptime_scope' ), $names ) );
// One more for the settings map, which is added after these.
check( 'the heartbeat, uptime included, stays within the 42 keys sent (' . ( count( $names ) + 1 ) . ')', count( $names ) > 25 && count( $names ) + 1 <= 42 );
check( 'no heartbeat key is sent twice', count( $names ) === count( array_unique( $names ) ) );
check( 'host uptime is read from /proc/uptime', false !== strpos( $beat, "'/proc/uptime'" ) );
check( 'host uptime is not the age of the PHP request', false === strpos( $beat, 'REQUEST_TIME' ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
