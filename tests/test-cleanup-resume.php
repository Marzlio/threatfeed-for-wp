<?php
// The clean-up time moves on only when every prune finished. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-cleanup-resume.php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );

$GLOBALS['options'] = array();
$GLOBALS['single']  = array();
function apply_filters( $hook, $value ) {
	return 'tfwp_block_ips_prune_seconds' === $hook ? 0 : $value;
}
function update_option( $key, $value ) {
	$GLOBALS['options'][ $key ] = $value;
}
function wp_next_scheduled( $hook, $args = array() ) {
	return isset( $GLOBALS['single'][ $hook . wp_json( $args ) ] );
}
function wp_schedule_single_event( $when, $hook, $args = array() ) {
	$GLOBALS['single'][ $hook . wp_json( $args ) ] = $when;
}
function wp_clear_scheduled_hook( $hook, $args = array() ) {
	unset( $GLOBALS['single'][ $hook . wp_json( $args ) ] );
}
function wp_json( $value ) {
	return json_encode( $value );
}
class TFWP_Settings {
	public static function event_retention() {
		return 7 * DAY_IN_SECONDS;
	}
}
class TFWP_Install {
	public static function table( $short ) {
		return 'wp_tfwp_' . $short;
	}
}
$wpdb = new class() {
	public $rows = array();
	public function suppress_errors() {
		return false;
	}
	public function prepare( $sql ) {
		$args = func_get_args();
		return array( $sql, array_slice( $args, 1 ) );
	}
	public function query( $query ) {
		list( $sql, $args ) = $query;
		foreach ( $this->rows as $table => $count ) {
			if ( false !== strpos( $sql, $table . ' ' ) ) {
				if ( null === $count ) {
					return false;
				}
				$deleted              = min( (int) end( $args ), $count );
				$this->rows[ $table ] = $count - $deleted;
				return $deleted;
			}
		}
		return 0;
	}
};

require __DIR__ . '/../includes/class-tfwp-jail-manager.php';
require __DIR__ . '/../includes/class-tfwp-stats.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
// The hook in its order: begin, the jail prunes, the others, finish.
function run( array $rows ) {
	global $wpdb;
	$wpdb->rows         = $rows;
	$GLOBALS['options'] = array();
	TFWP_Jail_Manager::begin_cleanup();
	TFWP_Jail_Manager::cleanup();
	TFWP_Stats::prune();
	TFWP_Jail_Manager::finish_cleanup();
}
function done() {
	return isset( $GLOBALS['options']['tfwp_cleanup_at'] ) && array() === $GLOBALS['single'];
}
function pending() {
	return ! isset( $GLOBALS['options']['tfwp_cleanup_at'] ) && 1 === count( $GLOBALS['single'] );
}

run( array( 'wp_tfwp_events' => 10 ) );
check( 'everything finished: the time moves on and no retry is left', done() );

run( array( 'wp_tfwp_events' => 100000 ) );
check( 'more events than one run takes: not advanced, retry booked', pending() );
run( array( 'wp_tfwp_events' => $wpdb->rows['wp_tfwp_events'] ) );
run( array( 'wp_tfwp_events' => $wpdb->rows['wp_tfwp_events'] ) );
check( 'the retries finish the job', done() && 0 === $wpdb->rows['wp_tfwp_events'] );

run( array( 'wp_tfwp_block_ips' => 12000 ) );
check( 'another prune stopping early holds the time back too', pending() );
$GLOBALS['single'] = array();

run( array( 'wp_tfwp_bans' => null ) );
check( 'a failed delete is not a finished one', pending() );
$GLOBALS['single'] = array();

$GLOBALS['options'] = array();
TFWP_Jail_Manager::begin_cleanup();
check( 'a run that dies after starting has already booked its retry', pending() );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
