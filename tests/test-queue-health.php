<?php
// A failed observation must never look like an empty report queue.
define( 'ABSPATH', __DIR__ );
require dirname( __DIR__ ) . '/includes/class-tfwp-reporter.php';
require dirname( __DIR__ ) . '/includes/class-tfwp-install.php';
function wp_installing() { return false; }
function apply_filters( $key, $value ) { return $value; }
function get_option( $key, $default = null ) { return $default; }
function wp_json_encode( $value ) { return json_encode( $value ); }
function wp_salt() { return 'salt'; }
class TFWP_API { public static function breaker_open( $key ) { return false; } }
class TFWP_Settings {
    public static function get( $key ) { return true; }
    public static function configured() { return true; }
    public static function api_url() { return 'https://api.test'; }
    public static function api_key() { return 'key'; }
}
class TFWP_Failsafe { public static function is_disabled() { return false; } }
$wpdb = new class {
    public $prefix = 'wp_';
    public $exists = true;
    public function esc_like( $value ) { return addcslashes( $value, '_%' ); }
    public function prepare( $sql, $arg ) {
        if ( is_array( $arg ) ) return $sql; // The destination filter's values.
        if ( 'wp\_tfwp\_report\_queue' !== $arg ) throw new RuntimeException( 'Unescaped probe' );
        return $sql;
    }
    public $quiet = false;
    public $count;
    public $reads = 0;
    public function suppress_errors( $quiet ) {
        $was = $this->quiet;
        $this->quiet = $quiet;
        return $was;
    }
    public function get_var( $sql ) {
        if ( $this->quiet && 'SHOW TABLES LIKE %s' === $sql ) {
            return $this->exists ? 'wp_tfwp_report_queue' : null;
        }
        if ( ! $this->quiet || false === strpos( $sql, 'sent_at = 0' ) ) {
            throw new RuntimeException( 'Expected a quiet count of unsent rows' );
        }
        ++$this->reads;
        return $this->count;
    }
};
foreach ( array( false, true ) as $quiet ) {
    $wpdb->quiet = $quiet;
    foreach ( array( array( '0', 0 ), array( '9', 9 ), array( null, null ), array( false, null ) ) as $case ) {
        $wpdb->count = $case[0];
        if ( TFWP_Reporter::queue_size() !== $case[1] || $wpdb->quiet !== $quiet ) {
            throw new RuntimeException( 'Incorrect queue count or leaked database error setting' );
        }
    }
}
$wpdb->quiet = false;
$wpdb->count = null;
TFWP_Reporter::maybe_flush_on_shutdown();
if ( $wpdb->quiet || 9 !== $wpdb->reads ) throw new RuntimeException( 'Shutdown read failed' );
$wpdb->exists = false;
TFWP_Reporter::maybe_flush_on_shutdown();
if ( null !== TFWP_Reporter::queue_size() || 9 !== $wpdb->reads ) {
    throw new RuntimeException( 'Missing queue should be unavailable without a count query' );
}
echo "Queue health passed\n";
