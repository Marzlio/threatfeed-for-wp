<?php
// Both clean-ups of the report queue keep reports for the same time. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-report-max-age.php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'HOUR_IN_SECONDS', 3600 );

$GLOBALS['age'] = null;
function apply_filters( $hook, $value ) {
	return ( 'tfwp_report_max_age' === $hook && null !== $GLOBALS['age'] ) ? $GLOBALS['age'] : $value;
}
function add_filter() {}
class TFWP_Settings {
	public static function event_retention() {
		return 7 * DAY_IN_SECONDS;
	}
}
class TFWP_Failsafe {
	public static function prune_log() {}
}
$wpdb = new class() {
	public $prefix  = 'wp_';
	public $cutoffs = array();
	public function esc_like( $value ) {
		return $value;
	}
	public function suppress_errors() {
		return false;
	}
	public function prepare( $sql ) {
		$args = func_get_args();
		return array( $sql, array_slice( $args, 1 ) );
	}
	public function get_var( $query ) {
		return $query[1][0];
	}
	public function query( $query ) {
		if ( false !== strpos( $query[0], 'report_queue WHERE created_at' ) ) {
			$this->cutoffs[] = $query[1][0];
		}
		return 0;
	}
};

require __DIR__ . '/../includes/class-tfwp-install.php';
require __DIR__ . '/../includes/class-tfwp-reporter.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
// How old, in days, each clean-up lets a report get.
function ages() {
	global $wpdb;
	$wpdb->cutoffs = array();
	TFWP_Install::cleanup();
	TFWP_Reporter::prune();
	return array_map(
		static function ( $cutoff ) {
			return (int) round( ( time() - $cutoff ) / DAY_IN_SECONDS );
		},
		$wpdb->cutoffs
	);
}

check( 'by default both keep a week', array( 7, 7 ) === ages() );
$GLOBALS['age'] = 30 * DAY_IN_SECONDS;
check( 'the filter moves both', array( 30, 30 ) === ages() );
$GLOBALS['age'] = 2 * DAY_IN_SECONDS;
check( 'and can shorten both', array( 2, 2 ) === ages() );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
