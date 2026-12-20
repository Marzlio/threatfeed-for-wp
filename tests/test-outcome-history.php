<?php
// Exercise the same state transitions as a site upgraded without any history.
define( 'ABSPATH', '/tmp/' );
require_once __DIR__ . '/../includes/class-tfwp-wp-day.php';
require_once __DIR__ . '/../includes/class-tfwp-sync.php';
require_once __DIR__ . '/../includes/class-tfwp-reporter.php';

function get_option( $key, $default ) {
	return $GLOBALS['saved'][ $key ] ?? $default;
}
function update_option( $key, $value, $autoload ) {
	$GLOBALS['saved'][ $key ] = $value;
}
function verify_history( $condition ) {
	if ( ! $condition ) {
		throw new RuntimeException( 'Unexpected diagnostic history.' );
	}
}

$finish = new ReflectionMethod( 'TFWP_Sync', 'result' );
$save   = new ReflectionMethod( 'TFWP_Reporter', 'save_state' );
if ( PHP_VERSION_ID < 80100 ) {
	$finish->setAccessible( true );
	$save->setAccessible( true );
}
$error = new class() {
	public function get_error_code() {
		return 'tfwp_feed_http_429';
	}
};
TFWP_Sync::update_state( array( 'rows' => 42, 'etag' => 'old' ) );
for ( $i = 0; $i < 35; ++$i ) {
	TFWP_Sync::update_state( array( 'last_status' => 'unchanged' ) );
	$save->invoke( null, array( 'last_run' => 100 + $i, 'last_success' => 100 + $i, 'last_accepted' => $i, 'last_rejected' => 1 ) );
}
$finish->invoke( null, 'error', 'private-message', 0, microtime( true ), true, 'download', $error );
TFWP_Sync::update_state( array( 'last_status' => 'unchanged', 'last_error' => '' ) );
$sync = TFWP_Sync::state();
verify_history( 32 === count( $sync['sync_history'] ) && 'old' === $sync['etag'] );
verify_history( 'HTTP 429' === $sync['sync_history'][30]['failure'] && 42 === $sync['sync_history'][30]['active_rows'] );
$save->invoke( null, array( 'last_run' => 140, 'last_dropped' => 2, 'failure_code' => 'private-code', 'last_error' => 'private-message' ) );
$save->invoke( null, array( 'last_run' => 141, 'last_success' => 141, 'last_accepted' => 3, 'last_rejected' => 0, 'last_error' => '' ) );
$rows = TFWP_Reporter::state()['flush_history'];
verify_history( 32 === count( $rows ) && 5 === $rows[0]['accepted'] && 1 === $rows[29]['rejected'] );
verify_history( 2 === $rows[30]['dropped'] && '-' === $rows[30]['accepted'] && 3 === $rows[31]['accepted'] );
verify_history( false === strpos( json_encode( array( $rows, $sync['sync_history'] ) ), 'private-' ) );
require_once __DIR__ . '/../includes/class-tfwp-heartbeat.php';
require_once __DIR__ . '/../includes/class-tfwp-install.php';
define( 'TFWP_VERSION', '0.2.11' );
function wp_generate_uuid4() {
	return 'a3198118-3049-4eea-9d20-763e63b569bb';
}
TFWP_Install::observe_version();
$local = get_option( 'tfwp_local_installation', array() );
TFWP_Install::observe_version();
verify_history( $local === get_option( 'tfwp_local_installation', array() ) && TFWP_VERSION === $local['version'] );
$beat = new ReflectionMethod( 'TFWP_Heartbeat', 'result' );
if ( PHP_VERSION_ID < 80100 ) {
	$beat->setAccessible( true );
}
for ( $i = 0; $i < 35; ++$i ) {
	$beat->invoke( null, false, 'private-message', 'timeout' );
}
$beat->invoke( null, true, 'success' );
$history = TFWP_Heartbeat::state()['history'];
verify_history( 32 === count( $history ) && 'timeout' === $history[30]['outcome'] && 'sent' === $history[31]['outcome'] );
verify_history( false === strpos( json_encode( $history ), 'private-' ) );
$save->invoke( null, array( 'last_run' => 142, 'last_success' => 142, 'batch_size' => 4, 'last_accepted' => 3, 'last_rejected' => 1 ) );
$rows = TFWP_Reporter::state()['flush_history'];
verify_history( '-' === $rows[30]['submitted'] && 4 === $rows[31]['submitted'] );
echo "History checks passed.\n";
