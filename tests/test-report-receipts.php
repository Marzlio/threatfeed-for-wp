<?php
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'ARRAY_A', 'ARRAY_A' );
function get_option( $k, $default = null ) { return $GLOBALS['opts'][ $k ] ?? $default; }
function wp_salt() { return 'synthetic'; }
function wp_json_encode( $v ) { return json_encode( $v ); }
function maybe_serialize( $v ) { return serialize( $v ); }
function wp_cache_delete() {}
function maybe_unserialize( $v ) { return $v; }
function update_option( $k, $v ) { $GLOBALS['opts'][ $k ] = $v; }
function absint( $n ) { return abs( (int) $n ); }
class TFWP_Settings {
 public static function get( $k ) { return true; }
 public static function api_url() { return 'https://api.test'; }
 public static function api_key() { return 'first'; }
 public static function report_option_hashes() { return array(); }
 public static function configured() { return true; }
}
class TFWP_Failsafe { public static function is_disabled() { return false; } }
class TFWP_API { public static function source_host() { return 'wp.test'; } public static function breaker_open( $key ) { return false; } }
class TFWP_Install { public static function table( $key ) { return $key; } }
$wpdb = new class {
 public $options = 'wp_options';
 public function esc_like( $v ) { return $v; }
 public function prepare( $q, $args ) { return str_replace( '%s', is_array( $args ) ? 'guard' : $args, $q ); }
 public $last_result = array();
 public function query( $q ) {
  if ( false !== strpos( $q, 'tfwp_report_state' ) ) { $this->last_result = array(); return 0; }
  if ( false !== strpos( $q, 'SELECT option_value' ) ) {
   $this->last_result = array( (object) array( 'option_value' => $GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ] ) );
   return 1;
  }
  $this->last_result = array( (object) array( 'id' => 1 ) );
  return 1;
 }
};
require __DIR__ . '/../includes/class-tfwp-reporter.php';
$r = array( 'status'=>'recorded', 'accepted'=>1, 'rejected'=>0, 'batch_id'=>'abc' );
$v = $r + array( 'receipt_version'=>2, 'duplicates'=>1 );
foreach ( array(
 array( $r, 1, true ), array( $r, 2, false ), array( $v, 2, true ),
 array( $v + array( 'duplicate'=>true ), 2, true ),
 array( array_replace( $r, array( 'accepted'=>0, 'rejected'=>1 ) ), 1, true ),
 array( array_replace( $r, array( 'batch_id'=>'other' ) ), 1, false ),
 array( array_replace( $r, array( 'batch_id'=>null ) ), 1, false ),
 array( array_replace( $v, array( 'duplicates'=>'1' ) ), 2, false ),
 array( array_replace( $v, array( 'duplicates'=>-1 ) ), 0, false ),
 array( array_replace( $v, array( 'receipt_version'=>3 ) ), 2, false )
) as list( $response, $count, $expect ) ) {
 if ( TFWP_Reporter::matches_batch( $response, 'abc', $count ) !== $expect ) throw new Exception('Receipt mismatch');
}
$key = TFWP_Reporter::PENDING_BATCH_OPTION;
$opts[$key] = array( 'created'=>time()-90000, 'id'=>'abc', 'ids'=>array(1) );
$pending = new ReflectionMethod( TFWP_Reporter::class, 'pending_batch' );
$pending->setAccessible(true);
if ( 'abc' !== $pending->invoke(null)['id'] ) throw new Exception('Lost ID');
$flush = new ReflectionMethod( TFWP_Reporter::class, 'flush_locked' );
$flush->setAccessible(true);
if ( !$flush->invoke(new TFWP_Reporter(),10,array(2),false,'lock')['error'] ) throw new Exception('Overwrote pending');
$opts[$key]['created'] = time()-172800;
class TFWP_Lock { const PREFIX = 'tfwp_lock_'; public static function extend( $name, $token, $ttl ) { return true; } }
if ( 1 !== $flush->invoke(new TFWP_Reporter(),10,array(),false,'lock')['failed'] || 'abc' !== $opts[$key]['id'] ) throw new Exception('Expired retry');
echo "13 receipt checks passed\n";
