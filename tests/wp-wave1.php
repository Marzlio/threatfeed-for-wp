<?php
/**
 * The blocklist merge, upgrade and admin screens against a real WordPress and
 * MySQL. It rewrites the blocklist, settings and tables, so it runs only on a
 * throwaway site whose address is https://lab.example.com, with the plugin
 * active:
 *
 *   echo '<?php define( "WP_ADMIN", true );' > /tmp/admin.php
 *   wp eval-file tests/wp-wave1.php --require=/tmp/admin.php --user=admin
 */

if ( ! defined( 'ABSPATH' ) || ! class_exists( 'TFWP_Store' ) ) {
	exit( "Run this with wp eval-file on a site with the plugin active.\n" );
}
if ( 'lab.example.com' !== wp_parse_url( home_url(), PHP_URL_HOST ) ) {
	exit( "Refusing to run: this overwrites data and is only for a throwaway lab site.\n" );
}
require_once ABSPATH . 'wp-admin/includes/admin.php';

$GLOBALS['integ_errors'] = array();
set_error_handler(
	function ( $no, $str, $file, $line ) {
		if ( false !== strpos( $file, 'threatfeed-wp' ) ) {
			$GLOBALS['integ_errors'][] = "$str @ " . basename( $file ) . ":$line";
		}
		return false;
	}
);

$GLOBALS['fails'] = 0;
function ok( $name, $pass, $extra = '' ) {
	if ( ! $pass ) {
		++$GLOBALS['fails'];
	}
	echo ( $pass ? 'ok    ' : 'FAIL  ' ) . $name . ( $pass || '' === $extra ? '' : "  [$extra]" ) . "\n";
}

global $wpdb;

echo "== merge and lookup ==\n";
mt_srand( 7 );
$ranges = array();
$add4   = function ( $a, $b ) use ( &$ranges ) {
	$ranges[] = array( TFWP_IP::to_binary( long2ip( $a ) ), TFWP_IP::to_binary( long2ip( $b ) ) );
};
$base = ip2long( '20.0.0.0' );
for ( $i = 0; $i < 14000; $i++ ) {
	$a = $base + mt_rand( 0, 3000000 );
	$w = mt_rand( 0, 9 ) ? mt_rand( 0, 40 ) : mt_rand( 0, 3000 );
	$add4( $a, $a + $w );
	if ( 0 === $i % 50 ) {
		$add4( $a, $a + $w ); // repeat.
		$add4( $a, $a + $w + 5 ); // same start, longer.
	}
}
// 6000 identical rows, so one start spans a page boundary.
for ( $i = 0; $i < 6000; $i++ ) {
	$add4( $base + 1500000, $base + 1500010 );
}
$ranges[] = array( TFWP_IP::to_binary( '2001:db8::' ), TFWP_IP::to_binary( '2001:db8::ffff' ) );
$ranges[] = array( TFWP_IP::to_binary( '2001:db8::10' ), TFWP_IP::to_binary( '2001:db8::1:0' ) );
$brute    = function ( $bin ) use ( $ranges ) {
	foreach ( $ranges as $r ) {
		if ( strcmp( $r[0], $bin ) <= 0 && strcmp( $r[1], $bin ) >= 0 ) {
			return true;
		}
	}
	return false;
};
ok( 'staging table made', TFWP_Store::prepare_import() );
foreach ( array_chunk( $ranges, 2000 ) as $chunk ) {
	TFWP_Store::insert_import_batch( $chunk );
}
$pages   = 0;
$started = microtime( true );
$removed = TFWP_Store::merge_import(
	function () use ( &$pages ) {
		++$pages;
		return true;
	}
);
printf( "      %d rows, %s removed, %d pages, %.2fs\n", count( $ranges ), var_export( $removed, true ), $pages, microtime( true ) - $started );
ok( 'merge succeeds', false !== $removed && $removed > 0 );
ok( 'swap', TFWP_Store::swap_import() );
update_option( TFWP_Store::MERGED_OPTION, 1, true );
$table = TFWP_Install::table( 'blocklist' );
$prev  = null;
$bad   = 0;
foreach ( $wpdb->get_results( "SELECT HEX(ip_start) s, HEX(ip_end) e FROM {$table} ORDER BY ip_start, ip_end" ) as $row ) {
	if ( null !== $prev && strcmp( $row->s, $prev ) <= 0 ) {
		++$bad;
	}
	$prev = $row->e;
}
ok( 'no two stored ranges overlap', 0 === $bad, "$bad overlaps" );
$mismatch = 0;
$hits     = 0;
for ( $i = 0; $i < 1500; $i++ ) {
	$ip   = long2ip( $base + mt_rand( -100, 3003200 ) );
	$want = $brute( TFWP_IP::to_binary( $ip ) );
	$hits += $want ? 1 : 0;
	if ( TFWP_Store::is_blocked( $ip ) !== $want ) {
		++$mismatch;
	}
}
foreach ( array( '2001:db8::', '2001:db8::5', '2001:db8::1:0', '2001:db8::1:1', '2001:db7::1', '1.1.1.1', '255.255.255.255' ) as $ip ) {
	if ( TFWP_Store::is_blocked( $ip ) !== $brute( TFWP_IP::to_binary( $ip ) ) ) {
		++$mismatch;
		echo "      mismatch $ip\n";
	}
}
ok( 'lookup matches a brute-force search', 0 === $mismatch, "$mismatch of 1507, $hits hits" );
$plan = $wpdb->get_row( "EXPLAIN SELECT HEX(ip_end) FROM {$table} WHERE ip_start <= UNHEX('" . str_repeat( 'F', 32 ) . "') ORDER BY ip_start DESC LIMIT 1", ARRAY_A );
echo '      plan: ' . wp_json_encode( array_intersect_key( $plan, array_flip( array( 'type', 'key', 'rows', 'Extra' ) ) ) ) . "\n";

echo "== upgrade from schema 5 ==\n";
$events = TFWP_Install::table( 'events' );
$bans   = TFWP_Install::table( 'bans' );
$log    = TFWP_Install::table( 'log' );
$cols   = $wpdb->get_col( "SHOW COLUMNS FROM {$events}" );
$wpdb->insert( $events, array_intersect_key( array( 'jail' => 'login_fail', 'context' => 'user=hunter2 via=rest', 'ip' => TFWP_IP::to_binary( '9.9.9.9' ), 'ip_text' => '9.9.9.9', 'created_at' => time(), 'weight' => 1 ), array_flip( $cols ) ) );
$wpdb->insert( $bans, array( 'ip' => TFWP_IP::to_binary( '9.9.9.9' ), 'ip_text' => '9.9.9.9', 'jail' => 'login_fail', 'reason' => '5 failed logins [user=hunter2]', 'strikes' => 1, 'created_at' => time(), 'expires_at' => time() + 600 ) );
TFWP_Failsafe::log( 'ban', array( 'ip' => '9.9.9.9', 'reason' => 'x [user=hunter2]' ) );
update_option( 'tfwp_db_version', 5 );
update_option( 'tfwp_sync_state', array( 'etag' => 'W/"abc"' ), false );
delete_option( TFWP_Store::MERGED_OPTION );
update_option( TFWP_Store::MERGED_OPTION, 1 );
$wpdb->last_error = '';
TFWP_Install::maybe_upgrade();
ok( 'version written', TFWP_Install::DB_VERSION === (int) get_option( 'tfwp_db_version' ) );
$left = '';
foreach ( array( $events, $bans, $log ) as $t ) {
	$left .= wp_json_encode( $wpdb->get_results( "SELECT * FROM {$t} WHERE ip_text = '9.9.9.9'", ARRAY_A ), JSON_INVALID_UTF8_SUBSTITUTE );
}
ok( 'no stored username survives', false === strpos( $left, 'hunter2' ) && false !== strpos( $left, 'redacted' ), $left );
ok( 'etag forgotten', '' === get_option( 'tfwp_sync_state' )['etag'] );
ok( 'merged flag cleared until the next import', ! get_option( TFWP_Store::MERGED_OPTION ) );
ok( 'a sync is scheduled', (bool) wp_next_scheduled( 'tfwp_sync', array( 'upgrade' ) ) );

echo "== expired bans ==\n";
$wpdb->insert( $bans, array( 'ip' => TFWP_IP::to_binary( '9.9.9.1' ), 'ip_text' => '9.9.9.1', 'jail' => 'x', 'reason' => 'r', 'strikes' => 1, 'created_at' => 0, 'expires_at' => time() - DAY_IN_SECONDS ) );
$wpdb->insert( $bans, array( 'ip' => TFWP_IP::to_binary( '9.9.9.2' ), 'ip_text' => '9.9.9.2', 'jail' => 'x', 'reason' => 'r', 'strikes' => 1, 'created_at' => 0, 'expires_at' => time() - 8 * DAY_IN_SECONDS ) );
TFWP_Install::cleanup();
$ips = $wpdb->get_col( "SELECT ip_text FROM {$bans}" );
ok( 'a day-old lapsed ban is kept, an 8-day one is not', in_array( '9.9.9.1', $ips, true ) && ! in_array( '9.9.9.2', $ips, true ), wp_json_encode( $ips ) );

echo "== two-factor code check ==\n";
$uid = get_current_user_id();
ok( 'no code is refused', '' !== TFWP_Login::confirm_code( $uid, '' ) );
ok( 'a wrong code is refused', '' !== TFWP_Login::confirm_code( $uid, '000000' ) );
$codes = TFWP_Login::new_backup_codes( $uid );
ok( 'a backup code is accepted', '' === TFWP_Login::confirm_code( $uid, $codes[0] ) );

echo "== vulnerability exclusions ==\n";
$slugs = TFWP_Vulnerabilities::clean_slugs( "Akismet\n premium-thing , bad slug!\n\nakismet" );
echo '      ' . wp_json_encode( $slugs ) . "\n";
ok( 'slugs are cleaned', in_array( 'akismet', $slugs, true ) && in_array( 'premium-thing', $slugs, true ) );

echo "== heartbeat ==\n";
$_SERVER['SERVER_ADDR'] = '203.0.113.9';
define( 'TFWP_TRUSTED_PROXIES', '192.0.2.0/24,2001:db8::/32' );
TFWP_Settings::flush();
$status = TFWP_Heartbeat::status();
$json   = wp_json_encode( $status );
ok( 'at most 42 fields', count( $status ) <= 42, count( $status ) . ' fields' );
ok( 'under 4096 bytes', strlen( $json ) <= 4096, strlen( $json ) . ' bytes' );
ok( 'identity present', '203.0.113.9' === $status['server_addr'] && '' !== $status['site_hostname'] && false !== strpos( $status['proxy_ranges'], '192.0.2.0/24' ) );
printf( "      %d fields, %d bytes\n", count( $status ), strlen( $json ) );
TFWP_Settings::flush();

echo "== admin screens ==\n";
$_SERVER['REMOTE_ADDR'] = '8.8.4.4';
$wpdb->insert( TFWP_Install::table( 'report_queue' ), array( 'ip_text' => '9.9.9.3', 'ip' => TFWP_IP::to_binary( '9.9.9.3' ), 'category' => 'login_fail', 'reason' => 'r', 'evidence' => '{}', 'created_at' => time(), 'sent_at' => 0, 'attempts' => 0 ) );
update_option( 'tfwp_report_held_batch', array( array( 'id' => 'wp-test', 'locks' => array( array( 'id' => 999, 'ip_text' => '9.9.9.3', 'category' => 'login_fail' ) ), 'held_at' => time(), 'reason' => 'HTTP 422' ) ) );
TFWP_Failsafe::audit( 'settings_changed', 'mode' );
$tabs = array( 'overview', 'firewall', 'login', 'vulnerabilities', 'activity', 'server', 'diagnostics', 'docs', 'about' );
foreach ( array( 'no connection', 'connected' ) as $pass ) {
	if ( 'connected' === $pass ) {
		TFWP_Settings::set( 'allowlist', array( '8.8.4.4' ) );
		define( 'TFWP_API_URL', 'https://central.example.com' );
		define( 'TFWP_API_KEY', 'test-key-not-real' );
		TFWP_Settings::flush();
	}
	foreach ( array_merge( $tabs, array( 'SETTINGS', 'WIDGET' ) ) as $tab ) {
		$before = count( $GLOBALS['integ_errors'] );
		$_GET   = array( 'page' => 'threatfeed-wp', 'tab' => $tab );
		ob_start();
		try {
			if ( 'SETTINGS' === $tab ) {
				TFWP_Admin::render_settings();
			} elseif ( 'WIDGET' === $tab ) {
				TFWP_Dashboard::render_widget();
			} else {
				TFWP_Admin::render_status();
			}
			$error = '';
		} catch ( Throwable $e ) {
			$error = $e->getMessage() . ' @ ' . basename( $e->getFile() ) . ':' . $e->getLine();
		}
		$html = ob_get_clean();
		file_put_contents( "/tmp/$pass-$tab.html", $html );
		$new = array_slice( $GLOBALS['integ_errors'], $before );
		ok( "$pass: $tab renders cleanly (" . strlen( $html ) . ' bytes)', '' === $error && ! $new && strlen( $html ) > 100, $error . implode( '; ', array_slice( $new, 0, 4 ) ) );
		if ( 'overview' === $tab ) {
			ok( "$pass: overview does not claim protection with an unverified list", false === strpos( $html, 'This site is protected' ) );
		}
	}
}
ob_start();
TFWP_Login::render_profile( wp_get_current_user() );
ok( 'profile section renders', strlen( ob_get_clean() ) > 100 );

ok( 'no PHP notices from the plugin overall', ! $GLOBALS['integ_errors'], implode( '; ', array_slice( array_unique( $GLOBALS['integ_errors'] ), 0, 8 ) ) );

echo "== who may be a proxy ==\n";
ok( 'a public visitor address with no proxy headers is not', ! TFWP_Install::may_be_proxy( '8.8.4.4' ) );
ok( 'a private address is', TFWP_Install::may_be_proxy( '10.0.0.5' ) );
ok( 'a declared proxy is', TFWP_Install::may_be_proxy( '192.0.2.7' ) );

echo "== a sync from a stand-in feed ==\n";
TFWP_Store::prepare_import();
TFWP_Store::swap_import();
delete_option( 'tfwp_sync_state' );
$feed = "198.51.100.0/24\n198.51.100.7\n198.51.100.7\n198.51.101.1\n";
$fail = false;
add_filter(
	'pre_http_request',
	function ( $pre, $args, $url ) use ( &$feed, &$fail ) {
		if ( $fail || empty( $args['filename'] ) ) {
			return new WP_Error( 'http_request_failed', 'stand-in outage' );
		}
		file_put_contents( $args['filename'], $feed );
		return array(
			'headers'  => array( 'etag' => '"lab"' ),
			'body'     => '',
			'response' => array(
				'code'    => 200,
				'message' => 'OK',
			),
			'cookies'  => array(),
			'filename' => $args['filename'],
		);
	},
	10,
	3
);
$result = TFWP_Sync::run( true, false );
$state  = TFWP_Sync::state();
ok( 'the sync succeeds', 'ok' === $state['last_status'], wp_json_encode( $result ) );
ok( 'overlapping entries are stored once', 2 === (int) $state['rows'] && 4 === (int) $state['entries'], wp_json_encode( array( $state['rows'], $state['entries'] ) ) );
ok( 'the merged list is in use', (bool) get_option( TFWP_Store::MERGED_OPTION ) );
ok( 'an address inside the merged range is blocked', TFWP_Store::is_blocked( '198.51.100.200' ) );
ok( 'its neighbour outside is not', ! TFWP_Store::is_blocked( '198.51.101.2' ) );

echo "== only the difference is written ==\n";
$table = TFWP_Install::table( 'blocklist' );
$rows_by_id = function () use ( $wpdb, $table ) {
	$out = array();
	foreach ( $wpdb->get_results( "SELECT id, HEX(ip_start) s, HEX(ip_end) e FROM {$table} ORDER BY ip_start" ) as $row ) {
		$out[ $row->id ] = "$row->s-$row->e";
	}
	return $out;
};
$line = function ( $n ) {
	return long2ip( ip2long( '20.0.0.0' ) + 10 * $n );
};
$sync = function ( array $lines, $smaller = false ) use ( &$feed ) {
	$feed = implode( "\n", $lines ) . "\n";
	delete_option( 'tfwp_sync_state' );
	TFWP_Sync::run( true, false, $smaller );
	return TFWP_Sync::state();
};
$base_feed = array_map( $line, range( 1, 30000 ) );
$state     = $sync( $base_feed );
ok( 'a large list is stored', 'ok' === $state['last_status'] && 30000 === (int) $state['rows'] && 30000 === TFWP_Store::table_count( 'blocklist' ), wp_json_encode( $state ) );
ok( 'the live table can be updated in place', TFWP_Store::can_update_in_place() );
$before = $rows_by_id();
$next   = array_slice( $base_feed, 3 );
$next[] = $line( 40000 );
$next[] = $line( 40001 );
$state  = $sync( $next );
$after  = $rows_by_id();
ok( 'three removed and two added', 'ok' === $state['last_status'] && 29999 === (int) $state['rows'] && 3 === count( array_diff_key( $before, $after ) ) && 2 === count( array_diff_key( $after, $before ) ), wp_json_encode( array( count( array_diff_key( $before, $after ) ), count( array_diff_key( $after, $before ) ) ) ) );
ok( 'every other row is the same row', array_intersect_key( $before, $after ) === array_intersect_key( $after, $before ) && 29997 === count( array_intersect_key( $after, $before ) ) );
ok( 'lookups follow', ! TFWP_Store::is_blocked( $line( 1 ) ) && TFWP_Store::is_blocked( $line( 40001 ) ) && TFWP_Store::is_blocked( $line( 500 ) ) );
ok( 'no staging table is left', null === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( TFWP_Install::table( 'blocklist_import' ) ) ) ) );
$state = $sync( array_reverse( $next ) );
ok( 'the same list again writes nothing', $rows_by_id() === $after && 29999 === (int) $state['rows'] );
$wider   = $next;
$wider[] = $line( 500 ) . '/29';
$sync( $wider );
$changed = $rows_by_id();
ok( 'a range that grows replaces its row only', 1 === count( array_diff_key( $after, $changed ) ) && 1 === count( array_diff_key( $changed, $after ) ) );

// A write that fails part way must leave the list as it was.
$broken = function ( $query ) use ( $table ) {
	return 0 === strpos( $query, "INSERT INTO {$table} " ) ? 'THIS IS NOT SQL' : $query;
};
add_filter( 'query', $broken );
$wpdb->suppress_errors( true );
$manual = new TFWP_Ranges( get_temp_dir() );
$manual->add( array( array( TFWP_IP::to_binary( '30.0.0.1' ), TFWP_IP::to_binary( '30.0.0.1' ) ) ) );
foreach ( array_chunk( $rows_by_id(), 2000 ) as $chunk ) {
	$manual->add(
		array_map(
			function ( $pair ) {
				return array_map( 'hex2bin', explode( '-', $pair ) );
			},
			array_slice( $chunk, 0 )
		)
	);
}
$manual->close();
$done = TFWP_Store::update_in_place( $manual );
$wpdb->suppress_errors( false );
remove_filter( 'query', $broken );
ok( 'a failed write is rolled back', false === $done && $rows_by_id() === $changed );
unset( $manual );

$state = $sync( array_map( $line, range( 100001, 130000 ) ) );
ok( 'a list that changed too much is swapped in whole', 'ok' === $state['last_status'] && 30000 === (int) $state['rows'] && ! array_intersect( $changed, $rows_by_id() ) && TFWP_Store::is_blocked( $line( 100001 ) ) );
$wpdb->query( "ALTER TABLE {$table} ENGINE=MyISAM" );
$state = $sync( array_map( $line, range( 100002, 130001 ) ) );
ok( 'a table without transactions is swapped, not edited', 'ok' === $state['last_status'] && 30000 === TFWP_Store::table_count( 'blocklist' ) && TFWP_Store::is_blocked( $line( 130001 ) ) );
$wpdb->query( "ALTER TABLE {$table} ENGINE=InnoDB" );
$state = $sync( array( '198.51.100.0/24', '198.51.101.1' ), true );
ok( 'back to a short list', 'ok' === $state['last_status'] && 2 === TFWP_Store::table_count( 'blocklist' ), wp_json_encode( array( $state, TFWP_Store::table_count( 'blocklist' ) ) ) );
ok( 'no work file is left', array() === glob( get_temp_dir() . 'feed-ranges-*' ) && array() === glob( WP_CONTENT_DIR . '/uploads/*/feed-ranges-*' ), wp_json_encode( glob( get_temp_dir() . 'feed-ranges-*' ) ) );

wp_clear_scheduled_hook( 'tfwp_sync', array( 'retry' ) );
$fail = true;
TFWP_Sync::run( true, false );
$next = wp_next_scheduled( 'tfwp_sync', array( 'retry' ) );
ok( 'a failed download is retried within minutes', $next && $next - time() <= 8 * MINUTE_IN_SECONDS, var_export( $next ? $next - time() : $next, true ) );
ok( 'the previous list stays', 2 === TFWP_Store::table_count( 'blocklist' ) );

$fails = $GLOBALS['fails'];
echo "INTEG fails=$fails\n";
exit( $fails ? 1 : 0 );
