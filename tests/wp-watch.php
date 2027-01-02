<?php
/**
 * The watch list against a real WordPress and MySQL. It rewrites the lists,
 * settings and counts, so it runs only on a throwaway site whose address is
 * https://lab.example.com, with the plugin active and no server connection in
 * wp-config.php:
 *
 *   wp eval-file tests/wp-watch.php --user=admin
 */

if ( ! defined( 'ABSPATH' ) || ! class_exists( 'TFWP_Watch' ) ) {
	exit( "Run this with wp eval-file on a site with the plugin active.\n" );
}
if ( 'lab.example.com' !== wp_parse_url( home_url(), PHP_URL_HOST ) ) {
	exit( "Refusing to run: this overwrites data and is only for a throwaway lab site.\n" );
}

define( 'TFWP_API_URL', 'https://central.example.com' );
define( 'TFWP_API_KEY', 'test-key-not-real' );
TFWP_Settings::flush();

$GLOBALS['fails'] = 0;
function ok( $name, $pass, $extra = '' ) {
	if ( ! $pass ) {
		++$GLOBALS['fails'];
	}
	echo ( $pass ? 'ok    ' : 'FAIL  ' ) . $name . ( $pass || '' === $extra ? '' : "  [$extra]" ) . "\n";
}

global $wpdb;

$server = array(
	'bad'   => array(),
	'watch' => array(), // An array of lines, or a status code.
	'sent'  => array(),
);
add_filter(
	'pre_http_request',
	function ( $pre, $args, $url ) use ( &$server ) {
		$answer = static function ( $code, $body = '', array $headers = array() ) {
			return array(
				'headers'  => $headers,
				'body'     => $body,
				'response' => array(
					'code'    => $code,
					'message' => '',
				),
				'cookies'  => array(),
			);
		};
		if ( false !== strpos( $url, '/api/client/blocks' ) ) {
			$server['sent'][] = json_decode( $args['body'], true );
			return $answer( 200, '{"status":"recorded","accepted":1,"rejected":0}' );
		}
		foreach ( array(
			'bad'   => '/feed/bad_ip_list',
			'watch' => '/feed/watch_ip_list',
		) as $name => $path ) {
			if ( false !== strpos( $url, $path ) && ! empty( $args['filename'] ) ) {
				if ( ! is_array( $server[ $name ] ) ) {
					return $answer( $server[ $name ], '{"detail":"no"}' );
				}
				file_put_contents( $args['filename'], implode( "\n", $server[ $name ] ) . "\n# end count=" . count( $server[ $name ] ) . "\n" );
				return $answer( 200, '', array( 'x-feed-trailer' => '1', 'etag' => '"' . md5( implode( ',', $server[ $name ] ) ) . '"' ) );
			}
		}
		return new WP_Error( 'offline', 'stand-in: no such route' );
	},
	10,
	3
);

$sync = static function () {
	return TFWP_Sync::run( true, true, true );
};
$rows = static function ( $short ) use ( $wpdb ) {
	$table = TFWP_Install::table( $short );
	$out   = array();
	foreach ( $wpdb->get_results( "SELECT id, HEX(ip_start) s, HEX(ip_end) e FROM {$table} ORDER BY ip_start" ) as $row ) {
		$out[ $row->id ] = "$row->s-$row->e";
	}
	return $out;
};
$visit = static function ( $ip, $uri = '/', $method = 'GET' ) {
	TFWP_IP::reset();
	TFWP_Store::forget_lookups();
	$_SERVER['REMOTE_ADDR']    = $ip;
	$_SERVER['REQUEST_URI']    = $uri;
	$_SERVER['REQUEST_METHOD'] = $method;
	return TFWP_Firewall::evaluate( $ip );
};

foreach ( array( 'tfwp_sync_state', TFWP_Watch::STATE_OPTION, TFWP_Store::WATCH_OPTION, TFWP_Stats::PENDING_OPTION, TFWP_Stats::WATCH_PENDING_OPTION, TFWP_Stats::DESTINATION_OPTION ) as $option ) {
	delete_option( $option );
}
delete_transient( TFWP_Watch::UNSUPPORTED_KEY );
delete_transient( TFWP_Stats::UNSUPPORTED_KEY );
foreach ( array( 'blocklist', 'watchlist', 'watch_ips', 'block_ips', 'block_days' ) as $short ) {
	$wpdb->query( 'TRUNCATE TABLE ' . TFWP_Install::table( $short ) );
}
TFWP_Settings::set( 'mode', 'enforce' );
TFWP_Settings::set( 'watch_enabled', 1 );
TFWP_Settings::set( 'lookup_enabled', 0 );
TFWP_Settings::set( 'report_enabled', 1 );
TFWP_Settings::set( 'report_blocks', 1 );
TFWP_Settings::set( 'allowlist', array() );

echo "== schema ==\n";
ok( 'version 7', 7 === (int) get_option( 'tfwp_db_version' ) );
ok( 'the new tables exist', TFWP_Install::table_exists( 'watchlist' ) && TFWP_Install::table_exists( 'watch_ips' ) );

echo "== a server without the watch feed ==\n";
$server['bad']   = array( '45.1.1.1', '45.1.1.2', '196.25.1.9' );
$server['watch'] = 404;
$result          = $sync();
ok( 'the blocklist syncs', 'ok' === $result['status'] && 3 === TFWP_Store::table_count( 'blocklist' ), wp_json_encode( $result ) );
ok( 'and blocks', 'blocklist' === $visit( '45.1.1.1' )['source'] );
ok( 'the watch list is marked unsupported and can retry next sync', 'unsupported' === TFWP_Watch::state()['last_status'] && ! get_transient( TFWP_Watch::UNSUPPORTED_KEY ) );
ok( 'nothing of the blocklist is marked failed', 0 === (int) TFWP_Sync::state()['failures'] && ! TFWP_API::breaker_open( 'feed' ) );
$before = $wpdb->num_queries;
TFWP_Store::is_watched( '45.9.9.9' );
ok( 'without a list the check costs no query', $before === $wpdb->num_queries );

echo "== with the feed ==\n";
$server['watch'] = array( '196.25.1.7', '196.25.1.8', '196.25.1.9', '2001:db8:1::5' );
$sync();
ok( 'four entries, confirmed', 4 === TFWP_Watch::entries() && TFWP_Watch::synced_at() > 0 && 4 === TFWP_Store::table_count( 'watchlist' ) );
ok( 'a watched address is not refused while enforcing', ! $visit( '196.25.1.7' )['block'] );
ok( 'one on both lists is not refused', ! $visit( '196.25.1.9' )['block'] );
ok( 'a listed address from elsewhere still is', $visit( '45.1.1.2' )['block'] );
ok( 'an IPv6 entry is recognised', TFWP_Store::is_watched( '2001:db8:1::5' ) && ! TFWP_Store::is_watched( '2001:db8:1::6' ) );
TFWP_Store::forget_lookups();
$before = $wpdb->num_queries;
TFWP_Store::is_watched( '45.9.9.9' );
ok( 'with a list it costs one query', 1 === $wpdb->num_queries - $before );
$plan = $wpdb->get_row( 'EXPLAIN SELECT HEX(ip_end) FROM ' . TFWP_Install::table( 'watchlist' ) . " WHERE ip_start <= UNHEX('" . str_repeat( 'F', 32 ) . "') ORDER BY ip_start DESC LIMIT 1", ARRAY_A );
ok( 'on the index', 'ip_range' === $plan['key'], wp_json_encode( $plan ) );
$wpdb->insert( TFWP_Install::table( 'bans' ), array( 'ip' => TFWP_IP::to_binary( '196.25.1.8' ), 'ip_text' => '196.25.1.8', 'jail' => 'manual', 'reason' => 'r', 'strikes' => 1, 'created_at' => time(), 'expires_at' => time() + 600 ) );
ok( 'a ban still applies to a watched address', 'local_ban' === $visit( '196.25.1.8' )['source'] );
$wpdb->query( 'TRUNCATE TABLE ' . TFWP_Install::table( 'bans' ) );

echo "== counting ==\n";
$heart = TFWP_Heartbeat::status();
ok( 'the check-in carries the two fields', 4 === $heart['watch_entries'] && TFWP_Watch::synced_at() === $heart['watch_synced_at'] );
ok( 'and stays within 42 fields with its settings and host uptime', count( $heart ) <= 42 && isset( $heart['settings'], $heart['uptime_seconds'], $heart['uptime_scope'] ), count( $heart ) );
echo '      heartbeat status: ' . wp_json_encode( $heart ) . "\n";
foreach ( array( '196.25.1.7', '196.25.1.7', '196.25.1.7', '196.25.1.9' ) as $ip ) {
	TFWP_Stats::record_watch( $ip );
}
TFWP_Stats::record( '45.1.1.1', 'blocklist', true );
$today = TFWP_Stats::watch_totals( 1 );
ok( 'one row per address and day', 4 === $today['hits'] && 2 === $today['addresses'] && 2 === TFWP_Store::table_count( 'watch_ips' ) );
$totals = TFWP_Stats::totals( 1 );
ok( 'never part of the blocked figures', 1 === $totals['blocked'] && 0 === $totals['would_block'] && 1 === TFWP_Stats::address_count( 0 ) );
ok( 'waiting to be sent', 5 === TFWP_Stats::pending_hits(), TFWP_Stats::pending_hits() );
$flush = TFWP_Stats::flush();
ok( 'both are sent', '' === $flush['error'] && 5 === $flush['hits'] && 2 === count( $server['sent'] ) && 0 === TFWP_Stats::pending_hits(), wp_json_encode( $flush ) );
$watch_batch = $server['sent'][1] ?? array();
ok( 'watched items say so', array( 'watch', 'watch' ) === array_column( $watch_batch['blocks'] ?? array(), 'source' ) && 'blocklist' === $server['sent'][0]['blocks'][0]['source'] );
echo '      report: ' . wp_json_encode( $watch_batch ) . "\n";

ob_start();
TFWP_Dashboard::render_overview();
$html = ob_get_clean();
ok( 'the overview shows the count', false !== strpos( $html, 'Seen from excluded countries (not blocked)' ) );
ok( 'so does the weekly email', false !== strpos( TFWP_Dashboard::compose_summary()['body'], 'Seen from excluded countries (not blocked): 4 requests' ) );

echo "== only the difference is written ==\n";
$line = static function ( $n ) {
	return long2ip( ip2long( '41.0.0.0' ) + 7 * $n );
};
$server['watch'] = array_map( $line, range( 1, 50000 ) );
$started         = microtime( true );
$sync();
printf( "      50,000 entries imported with the blocklist in %.1fs, peak %d MB\n", microtime( true ) - $started, memory_get_peak_usage( true ) >> 20 );
ok( 'a large list is stored', 50000 === TFWP_Watch::entries() && 50000 === TFWP_Store::table_count( 'watchlist' ) );
$old             = $rows( 'watchlist' );
$server['watch'] = array_merge( array_slice( $server['watch'], 2 ), array( $line( 60000 ) ) );
$sync();
$new = $rows( 'watchlist' );
ok( 'two rows out, one in, the rest untouched', 2 === count( array_diff_key( $old, $new ) ) && 1 === count( array_diff_key( $new, $old ) ) && 49999 === TFWP_Watch::entries() );
TFWP_Store::forget_lookups();
$started = microtime( true );
for ( $i = 0; $i < 500; $i++ ) {
	TFWP_Store::is_watched( $line( 100 + $i * 90 ) );
}
printf( "      lookup in 50,000: %.3f ms each\n", ( microtime( true ) - $started ) * 2 );

echo "== failures ==\n";
$held = $rows( 'watchlist' );
foreach ( array( 500, 503, 429, 404 ) as $code ) {
	$server['watch'] = $code;
	$server['bad']   = array( '45.1.1.1', '45.1.1.' . ( $code % 200 + 3 ) );
	$result          = $sync();
	ok( "HTTP $code: the blocklist still syncs, the watch list stays", 'ok' === $result['status'] && $held === $rows( 'watchlist' ) && 49999 === TFWP_Watch::entries(), wp_json_encode( $result ) );
	delete_transient( 'tfwp_breaker_watch' );
}
ok( 'the feed breaker was not touched', ! TFWP_API::breaker_open( 'feed' ) );

echo "== switches ==\n";
$server['watch'] = array( '196.25.1.7' );
$sync();
$server['sent'] = array();
TFWP_Stats::record_watch( '196.25.1.7' );
TFWP_Preset::apply( 'local' );
ok( 'a preset that sends nothing drops what was waiting', 0 === TFWP_Stats::pending_hits() );
TFWP_Stats::record_watch( '196.25.1.7' );
TFWP_Stats::flush();
ok( 'and counts here without sending', 0 === TFWP_Stats::pending_hits() && array() === $server['sent'] && TFWP_Stats::watch_totals( 1 )['hits'] > 4 );
TFWP_Settings::set( 'report_enabled', 1 );
TFWP_Settings::set( 'report_blocks', 1 );

TFWP_Stats::record_watch( '196.25.1.7' );
update_option( TFWP_Stats::DESTINATION_OPTION, 'another-server' );
TFWP_Stats::flush();
ok( 'a changed server or key discards watched sightings', 0 === TFWP_Stats::pending_hits() && array() === $server['sent'] );

TFWP_Stats::record_watch( '196.25.1.7' );
TFWP_Settings::set( 'watch_enabled', 0 );
TFWP_Watch::switch_off();
$hits = TFWP_Stats::watch_totals( 1 )['hits'];
ok( 'switched off: no list, nothing waiting', 0 === TFWP_Watch::entries() && 0 === TFWP_Store::table_count( 'watchlist' ) && 0 === TFWP_Stats::pending_hits() && ! TFWP_Store::is_watched( '196.25.1.7' ) );
$sync();
$_SERVER['REMOTE_ADDR'] = '196.25.1.7';
ok( 'a later sync downloads none', 0 === TFWP_Store::table_count( 'watchlist' ) && $hits === TFWP_Stats::watch_totals( 1 )['hits'] );
$heart = TFWP_Heartbeat::status();
ok( 'and the check-in says so', 0 === $heart['watch_entries'] && null === $heart['watch_synced_at'] );

TFWP_Settings::set( 'watch_enabled', 1 );
TFWP_Settings::set( 'mode', 'monitor' );
$fails = $GLOBALS['fails'];
echo "WATCH fails=$fails\n";
exit( $fails ? 1 : 0 );
