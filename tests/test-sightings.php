<?php
// Unsent sightings never follow a changed connection, and have their own schedule. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-sightings.php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );

$options = array();
$logged  = array();
function get_option( $name, $fallback = false ) {
	global $options;
	return array_key_exists( $name, $options ) ? $options[ $name ] : $fallback;
}
function update_option( $name, $value ) {
	global $options;
	$options[ $name ] = $value;
	return true;
}
function delete_option( $name ) {
	global $options;
	unset( $options[ $name ] );
}
function delete_transient( $name ) {}
function get_transient( $name ) {
	return false;
}

class TFWP_Settings {
	public static $url = 'https://one.example';
	public static $key = 'first-key-0000000000';
	public static function api_url() {
		return self::$url;
	}
	public static function api_key() {
		return self::$key;
	}
	public static function get( $name, $fallback = null ) {
		return 1;
	}
	public static function configured() {
		return true;
	}
}
class TFWP_Failsafe {
	public static $off = false;
	public static function is_disabled() {
		return self::$off;
	}
	public static function log( $action, $data ) {
		global $logged;
		$logged[] = $action;
	}
}
class TFWP_Install {
	public static function table( $name ) {
		return 'wp_tfwp_' . $name;
	}
}
$wpdb = new class() {
	public $waiting = 7;
	public $broken  = false;
	public function suppress_errors( $on ) {
		return false;
	}
	public function get_var( $sql ) {
		return $this->waiting;
	}
	public function query( $sql ) {
		if ( $this->broken ) {
			return false;
		}
		$this->waiting = 0;
		return 1;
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

check( 'first run adopts the connection and keeps existing counts', TFWP_Stats::bind_destination() && 7 === $wpdb->waiting );
check( 'an unchanged connection keeps them', TFWP_Stats::bind_destination() && 7 === $wpdb->waiting && array() === $logged );
check( 'the stored value does not hold the address or key', false === strpos( json_encode( $options ), 'example' ) && false === strpos( json_encode( $options ), 'first-key' ) );

TFWP_Settings::$url = 'https://two.example';
$wpdb->broken       = true;
$before             = $options;
check( 'if old counts cannot be cleared, nothing is bound to the new server', false === TFWP_Stats::bind_destination() && $before === $options );
$wpdb->broken = false;
check( 'a new server address discards what was waiting', TFWP_Stats::bind_destination() && 0 === $wpdb->waiting && array( 'sightings_discarded' ) === $logged );

$wpdb->waiting      = 3;
TFWP_Settings::$key = 'second-key-000000000';
check( 'so does a new key', TFWP_Stats::bind_destination() && 0 === $wpdb->waiting );

$wpdb->waiting      = 5;
TFWP_Failsafe::$off = true;
TFWP_Settings::$url = 'https://one.example';
$result             = TFWP_Stats::flush();
check( 'the kill switch stops a flush before anything else', '' !== $result['error'] && 0 === $result['sent'] && 5 === $wpdb->waiting );

$hooks     = array();
$scheduled = array();
function add_action( $hook, $callback ) {
	global $hooks;
	$hooks[ $hook ] = $callback;
}
function wp_installing() {
	return false;
}
function wp_next_scheduled( $hook ) {
	global $scheduled;
	return isset( $scheduled[ $hook ] );
}
function wp_schedule_event( $when, $interval, $hook ) {
	global $scheduled;
	$scheduled[ $hook ] = $interval;
}
TFWP_Stats::boot();
check( 'sightings have their own fifteen-minute event', 'tfwp_15min' === ( $scheduled[ TFWP_Stats::HOOK ] ?? '' ) );
check( 'and no longer ride on the heartbeat', ! isset( $hooks['tfwp_heartbeat'] ) && isset( $hooks[ TFWP_Stats::HOOK ] ) );
require __DIR__ . '/../includes/class-tfwp-cron.php';
$install = file_get_contents( __DIR__ . '/../includes/class-tfwp-install.php' );
$removal = file_get_contents( __DIR__ . '/../uninstall.php' );
check( 'rescued, activated and uninstalled like the other events', in_array( TFWP_Stats::HOOK, TFWP_Cron::HOOKS, true ) && false !== strpos( $install, "'tfwp_blocks_flush' =>" ) && false !== strpos( $removal, "'tfwp_blocks_flush'" ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
