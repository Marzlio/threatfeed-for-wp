<?php
// Sharing presets change settings only when asked, and the quiet ones send nothing. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-presets.php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );

$options = array();
function get_option( $name, $fallback = false ) {
	global $options;
	return array_key_exists( $name, $options ) ? $options[ $name ] : $fallback;
}
function update_option( $name, $value ) {
	global $options;
	$options[ $name ] = $value;
	return true;
}
function apply_filters( $tag, $value ) {
	return $value;
}

class Fake_Jail {
	private $on;
	public function __construct( $on ) {
		$this->on = $on;
	}
	public function defaults() {
		return array( 'enabled' => $this->on, 'threshold' => 5 );
	}
}
class TFWP_Jail_Manager {
	public static function jails() {
		return array(
			'login_fail' => new Fake_Jail( 1 ),
			'path_scan'  => new Fake_Jail( 1 ),
			'rate_limit' => new Fake_Jail( 0 ),
		);
	}
}
class TFWP_Stats {
	public static $forgotten = 0;
	public static function forget_pending() {
		++self::$forgotten;
	}
}

require __DIR__ . '/../includes/class-tfwp-settings.php';
require __DIR__ . '/../includes/class-tfwp-preset.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
function switches() {
	return array_map(
		static function ( $key ) {
			return (int) TFWP_Settings::get( $key );
		},
		TFWP_Preset::SWITCHES
	);
}

check( 'a new installation is unchanged: everything on', array( 1, 1, 1, 1 ) === switches() && 'full' === TFWP_Preset::current() );
check( 'reading the preset writes nothing', array() === $options );

$options[ TFWP_Settings::OPTION ] = array( 'report_enabled' => 0, 'mode' => 'enforce', 'jails' => array( 'login_fail' => array( 'threshold' => 9 ) ) );
TFWP_Settings::flush();
check( 'an existing mixed setup matches no preset', '' === TFWP_Preset::current() );
$before = $options;
check( 'an unknown preset changes nothing', false === TFWP_Preset::apply( 'nonsense' ) && $before === $options );

check( 'feed only applies', TFWP_Preset::apply( 'feed' ) && 'feed' === TFWP_Preset::current() );
check( 'feed only sends nothing optional', array( 0, 0, 0, 0 ) === switches() );
$jails = TFWP_Settings::get( 'jails' );
check( 'feed only switches every detector off', 0 === $jails['login_fail']['enabled'] && 0 === $jails['path_scan']['enabled'] && 0 === $jails['rate_limit']['enabled'] );
check( 'thresholds and mode are kept', 9 === $jails['login_fail']['threshold'] && 'enforce' === TFWP_Settings::get( 'mode' ) );
check( 'unsent sightings are dropped', 1 === TFWP_Stats::$forgotten );

TFWP_Preset::apply( 'local' );
$jails = TFWP_Settings::get( 'jails' );
check( 'local observation detects and sends nothing optional', 'local' === TFWP_Preset::current() && 1 === $jails['login_fail']['enabled'] && array( 0, 0, 0, 0 ) === switches() );
check( 'local observation leaves the rate limit alone', 0 === $jails['rate_limit']['enabled'] );

TFWP_Preset::apply( 'full' );
check( 'full restores today\'s sharing', 'full' === TFWP_Preset::current() && array( 1, 1, 1, 1 ) === switches() );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
