<?php
// Exercise the real serializer with an intercepted HTTP transport.
define( 'ABSPATH', '/tmp/' );
require __DIR__ . '/../includes/class-tfwp-api.php';
class TFWP_Settings {
 public static function api_url() { return 'https://central.example'; }
 public static function api_key() { return 'fixture'; }
}
function get_transient( $name ) { return false; }
function wp_parse_url( $url, $part ) { return parse_url( $url, $part ); }
function home_url() { return 'https://first.example'; }
function is_wp_error( $v ) { return false; }
function apply_filters( $name, $v ) { return $v; }
function wp_json_encode( $v ) { return json_encode( $v ); }
function wp_remote_post( $url, $args ) {
 $payload = json_decode( $args['body'], true );
 if ( 'https://central.example/api/client/report' !== $url || 0 !== $args['redirection'] ||
      'first.example' !== $payload['source_host'] || 'fixture-batch-0001' !== $payload['batch_id'] ||
      false !== strpos( $args['body'], 'sensitive' ) ||
      $payload['reports'][0]['evidence'] !== array( 'jail'=>'login_fail', 'threshold'=>3, 'mode'=>'monitor' ) ) {
  throw new Exception( 'Unexpected report fields' );
 }
 echo $args['body'], PHP_EOL;
 exit(0);
}
TFWP_API::report( array( array(
 'value'=>'185.220.101.214', 'value_type'=>'ip', 'category'=>'login_fail',
 'reason'=>'sensitive admin note', 'request'=>'sensitive path',
 'evidence'=>array( 'jail'=>'login_fail', 'threshold'=>3, 'mode'=>'monitor',
 'context'=>'sensitive username', 'weight'=>'sensitive data', 'extra'=>array('sensitive') ),
) ), 'fixture-batch-0001' );
throw new Exception( 'No request' );
