<?php
// Old blocked-address rows are removed in batches, with no daily ceiling. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-block-ips-prune.php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );

$GLOBALS['budget'] = null;
function apply_filters( $hook, $value ) {
	return ( 'tfwp_block_ips_prune_seconds' === $hook && null !== $GLOBALS['budget'] ) ? $GLOBALS['budget'] : $value;
}
class TFWP_Install {
	public static function table( $short ) {
		return 'wp_tfwp_' . $short;
	}
}
$wpdb = new class() {
	public $old    = 0;
	public $limits = array();
	public $broken = false;
	public function suppress_errors() {
		return false;
	}
	public function prepare( $sql ) {
		$args = func_get_args();
		return array( $sql, array_slice( $args, 1 ) );
	}
	public function query( $query ) {
		list( $sql, $args ) = $query;
		if ( false === strpos( $sql, 'block_ips' ) ) {
			return 0;
		}
		if ( $this->broken ) {
			return false;
		}
		$limit          = (int) end( $args );
		$this->limits[] = $limit;
		$deleted        = min( $limit, $this->old );
		$this->old     -= $deleted;
		return $deleted;
	}
};

require __DIR__ . '/../includes/class-tfwp-stats.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

$wpdb->old = 52000;
check( 'more than 20,000 old rows are all removed in one run', 52000 === TFWP_Stats::prune() && 0 === $wpdb->old );
check( 'in batches of 5,000', 11 === count( $wpdb->limits ) && array( 5000 ) === array_values( array_unique( $wpdb->limits ) ) );

$wpdb->old    = 100;
$wpdb->limits = array();
check( 'a small site still needs one statement', 100 === TFWP_Stats::prune() && 1 === count( $wpdb->limits ) );

$wpdb->old         = 52000;
$wpdb->limits      = array();
$GLOBALS['budget'] = 0;
check( 'out of time: one batch, and the rest waits', 5000 === TFWP_Stats::prune() && 47000 === $wpdb->old );

$GLOBALS['budget'] = null;
$wpdb->broken      = true;
check( 'a failing delete does not loop', 0 === TFWP_Stats::prune() );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
