<?php
// Host uptime on the heartbeat, and the server's 42-key / 4096-byte status limit.
//   php tests/test-heartbeat.php
define( 'ABSPATH', '/tmp/' );

function wp_json_encode( $value ) {
	$json = json_encode( $value );
	return is_string( $json ) ? $json : false;
}

require __DIR__ . '/../includes/class-tfwp-heartbeat.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

echo "== /proc/stat fallback ==\n";
$stat = "cpu  1 2 3 4\nbtime 1700000000\nprocesses 9\n";
$got  = TFWP_Heartbeat::host_uptime_from_stat( $stat, 1700000123 );
check( 'btime becomes host uptime', 123 === ( $got['uptime_seconds'] ?? null ) && 'host' === ( $got['uptime_scope'] ?? '' ) );
check( 'btime without a trailing newline is omitted', array() === TFWP_Heartbeat::host_uptime_from_stat( 'btime 1700000000', 1700000123 ) );
check( 'a truncated btime line is omitted', array() === TFWP_Heartbeat::host_uptime_from_stat( "cpu 1\nbtime 17000", 1700000123 ) );
check( 'a boot time in the future is omitted', array() === TFWP_Heartbeat::host_uptime_from_stat( $stat, 1699999999 ) );
check( 'a missing btime line is omitted', array() === TFWP_Heartbeat::host_uptime_from_stat( "cpu 1 2 3\n", 1700000123 ) );
check( 'an empty stat read is omitted', array() === TFWP_Heartbeat::host_uptime_from_stat( '', 1700000123 ) );
check( 'uptime beyond 32-bit seconds is omitted', array() === TFWP_Heartbeat::host_uptime_from_stat( "btime 1\n", 1 + TFWP_Heartbeat::UPTIME_MAX_SECONDS + 1 ) );

echo "== /proc/uptime ==\n";
$parsed = array(
	"350735.47 234388.90\n" => 350735,
	'0.00 0.00'             => 0,
	'2147483647.99 1.0'     => 2147483647,
	"123\n"                 => 123,
	'0000000005 1'          => 5,
);
foreach ( $parsed as $raw => $seconds ) {
	$got = TFWP_Heartbeat::host_uptime_from( $raw );
	check(
		"parses $seconds seconds",
		$seconds === ( $got['uptime_seconds'] ?? null ) && 'host' === ( $got['uptime_scope'] ?? '' ) && 2 === count( $got )
	);
}

foreach ( array( '', ' 123.0', 'not', '2147483648.00 1', '-1.0 0', '123abc', "123.45.67\n", false, null, 12 ) as $raw ) {
	$label = is_scalar( $raw ) ? (string) $raw : gettype( $raw );
	check( 'omits both for ' . $label, array() === TFWP_Heartbeat::host_uptime_from( $raw ) );
}

$warnings = 0;
set_error_handler(
	static function () use ( &$warnings ) {
		++$warnings;
		return true;
	}
);
$live = TFWP_Heartbeat::host_uptime();
restore_error_handler();
check( 'reading /proc/uptime emits no warning', 0 === $warnings );
if ( array() === $live ) {
	check( 'when no reliable host uptime exists both fields are omitted', ! array_key_exists( 'uptime_seconds', $live ) && ! array_key_exists( 'uptime_scope', $live ) );
} else {
	check(
		'a reliable host reading sends seconds and scope host',
		isset( $live['uptime_seconds'], $live['uptime_scope'] )
		&& 'host' === $live['uptime_scope']
		&& is_int( $live['uptime_seconds'] )
		&& $live['uptime_seconds'] >= 0
		&& $live['uptime_seconds'] <= TFWP_Heartbeat::UPTIME_MAX_SECONDS
		&& 2 === count( $live )
	);
}
check( 'host uptime is not taken from the PHP request clock', false === strpos( (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-heartbeat.php' ), 'REQUEST_TIME' ) );

echo "== limits ==\n";
$uptime = array(
	'uptime_seconds' => 10,
	'uptime_scope'   => 'host',
);
$small  = TFWP_Heartbeat::fit_uptime( array( 'mode' => 'monitor' ), $uptime );
check( 'a small status gains both fields', 10 === $small['uptime_seconds'] && 'host' === $small['uptime_scope'] && 3 === count( $small ) );

$partial = TFWP_Heartbeat::fit_uptime( array( 'mode' => 'monitor' ), array( 'uptime_seconds' => 10 ) );
check( 'seconds without a scope are omitted', array( 'mode' => 'monitor' ) === $partial );

$other = TFWP_Heartbeat::fit_uptime(
	array( 'mode' => 'monitor' ),
	array(
		'uptime_seconds' => 10,
		'uptime_scope'   => 'request',
	)
);
check( 'a scope other than host is omitted', array( 'mode' => 'monitor' ) === $other );

$negative = TFWP_Heartbeat::fit_uptime(
	array( 'mode' => 'monitor' ),
	array(
		'uptime_seconds' => -1,
		'uptime_scope'   => 'host',
	)
);
check( 'a negative uptime is omitted', array( 'mode' => 'monitor' ) === $negative );

$full = array();
for ( $i = 0; $i < TFWP_Heartbeat::STATUS_MAX_KEYS; $i++ ) {
	$full[ 'k' . $i ] = 1;
}
$fitted = TFWP_Heartbeat::fit_uptime( $full, $uptime );
check( 'a full map leaves no room for uptime', $full === $fitted );

$room = array();
for ( $i = 0; $i < TFWP_Heartbeat::STATUS_MAX_KEYS - 2; $i++ ) {
	$room[ 'k' . $i ] = 1;
}
$fitted = TFWP_Heartbeat::fit_uptime( $room, $uptime );
check( 'two short of the limit takes both uptime fields', TFWP_Heartbeat::STATUS_MAX_KEYS === count( $fitted ) && 10 === $fitted['uptime_seconds'] && 'host' === $fitted['uptime_scope'] );

$fat = array( 'sync_last_error' => str_repeat( '"', 5000 ) );
$fitted = TFWP_Heartbeat::fit_uptime( $fat, $uptime );
check( 'an oversized status omits both uptime fields', $fat === $fitted );

$source = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-heartbeat.php' );
preg_match( '/public static function status\(\).*?\n\t}\n/s', $source, $status );
preg_match_all( "/^\t\t\t'([a-z0-9_]+)'\s+=>/m", $status[0], $keys );
$names = array_values( array_unique( array_merge( $keys[1], array( 'uptime_seconds', 'uptime_scope' ) ) ) );
// The settings map is added after these and takes one more.
check( 'shipped status keys, uptime included, leave room for the settings (' . count( $names ) . ')', count( $names ) > 25 && count( $names ) < TFWP_Heartbeat::STATUS_MAX_KEYS && in_array( 'watch_entries', $names, true ) && in_array( 'watch_synced_at', $names, true ) );

$worst = array();
foreach ( $names as $name ) {
	if ( 'uptime_scope' === $name ) {
		$worst[ $name ] = 'host';
	} elseif ( in_array( $name, array( 'sync_last_error', 'report_last_error' ), true ) ) {
		$worst[ $name ] = str_repeat( '"', 200 );
	} elseif ( in_array( $name, array( 'mode', 'sync_last_status', 'breakers_open', 'wp_version', 'php_version' ), true ) ) {
		$worst[ $name ] = str_repeat( 'a', 64 );
	} elseif ( in_array( $name, array( 'sync_stale', 'sync_verified', 'report_enabled', 'lookups', 'proxies_configured', 'mu_loader', 'wp_cron_disabled', 'multisite', 'block_reporting', 'cron_rescued' ), true ) ) {
		$worst[ $name ] = true;
	} else {
		$worst[ $name ] = TFWP_Heartbeat::UPTIME_MAX_SECONDS;
	}
}
$base = $worst;
unset( $base['uptime_seconds'], $base['uptime_scope'] );
$kept  = TFWP_Heartbeat::fit_uptime(
	$base,
	array(
		'uptime_seconds' => 10,
		'uptime_scope'   => 'host',
	)
);
$bytes = strlen( (string) json_encode( $kept ) );
check( 'a full status stays within 4096 bytes (' . $bytes . ')', $bytes > 0 && $bytes <= TFWP_Heartbeat::STATUS_MAX_BYTES && isset( $kept['uptime_seconds'], $kept['uptime_scope'] ) );
$none = TFWP_Heartbeat::fit_uptime( $base, array() );
check( 'an empty read does not invent uptime', $base === $none );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
