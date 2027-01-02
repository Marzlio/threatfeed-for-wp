<?php
/**
 * Offline test for TFWP_Ranges: the on-disk sort and merge the sync compares
 * with the live table. The same list must come out as from a plain merge in
 * memory, and no file may be left behind.
 *
 * Run: php tests/test-ranges.php
 */

define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/includes/class-tfwp-ranges.php';

$dir = sys_get_temp_dir() . '/tfwp-ranges-' . getmypid() . '/';
mkdir( $dir );
$failed = 0;
function check( $label, $ok ) {
	echo ( $ok ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $ok ) {
		++$GLOBALS['failed'];
	}
}
function ip( $number ) {
	return str_repeat( "\x00", 12 ) . pack( 'N', $number );
}
/** @return array<int,array{0:int,1:int}> */
function merge_in_memory( array $rows ) {
	sort( $rows );
	$out = array();
	foreach ( $rows as $row ) {
		$last = count( $out ) - 1;
		if ( $last >= 0 && $row[0] <= $out[ $last ][1] ) {
			$out[ $last ][1] = max( $out[ $last ][1], $row[1] );
		} else {
			$out[] = $row;
		}
	}
	return $out;
}
function read_back( TFWP_Ranges $ranges ) {
	$out = array();
	foreach ( $ranges->merged() as $pair ) {
		$out[] = array( hexdec( substr( $pair[0], 24 ) ), hexdec( substr( $pair[1], 24 ) ) );
	}
	return $out;
}

mt_srand( 7 );
$rows = array();
// More than two runs, shuffled, with duplicates, overlaps and touching ranges.
for ( $i = 0; $i < TFWP_Ranges::RUN * 2 + 500; ++$i ) {
	$start  = mt_rand( 1, 400000 );
	$rows[] = array( $start, $start + ( $i % 7 ? 0 : mt_rand( 0, 30 ) ) );
}
$rows[] = array( 500001, 500005 );
$rows[] = array( 500006, 500009 );
$rows[] = $rows[0];

$ranges = new TFWP_Ranges( $dir );
$taken  = 0;
foreach ( array_chunk( $rows, 2000 ) as $chunk ) {
	$taken += $ranges->add( array_map( static function ( $row ) { return array( ip( $row[0] ), ip( $row[1] ) ); }, $chunk ) );
}
check( 'every range is taken', count( $rows ) === $taken && $ranges->close() );
check( 'several runs were written', count( glob( $dir . '*' ) ) >= 3 );
$expected = merge_in_memory( $rows );
check( 'the merged list is the in-memory merge', read_back( $ranges ) === $expected );
check( 'it can be read a second time', read_back( $ranges ) === $expected );
unset( $ranges );
check( 'no file is left', array() === glob( $dir . '*' ) );

// Hex digits that PHP would read as exponent notation must still sort as text.
$ranges = new TFWP_Ranges( $dir );
$ranges->add( array( array( ip( 0x2e3 ), ip( 0x2e3 ) ) ) );
for ( $i = 0; $i < TFWP_Ranges::RUN; ++$i ) {
	$ranges->add( array( array( ip( 0x1e5 ), ip( 0x1e5 ) ) ) );
}
$ranges->close();
check( 'digits with an e in them are not compared as numbers', read_back( $ranges ) === array( array( 0x1e5, 0x1e5 ), array( 0x2e3, 0x2e3 ) ) );
unset( $ranges );

$ranges = new TFWP_Ranges( $dir . 'missing/' );
$ranges->add( array( array( ip( 1 ), ip( 1 ) ) ) );
check( 'a run that cannot be written is reported', false === $ranges->close() );

rmdir( $dir );
echo $failed ? "FAILED\n" : "OK\n";
exit( $failed ? 1 : 0 );
