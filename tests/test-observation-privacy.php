<?php
// Exercise the real serializer with an intercepted HTTP transport.
define( 'ABSPATH', '/tmp/' );
require __DIR__ . '/../includes/class-tfwp-api.php';
class TFWP_Settings {
 public static function get( $key, $default = null ) { return $default; }
 public static function jail( $name, array $defaults ) { return $defaults; }
 public static function is_enforcing() { return false; }
 public static function trusted_proxies() { return array(); }
 public static function client_ip_header() { return ''; }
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
// What the jails store on the site: a kind of event, never the request.
require __DIR__ . '/../includes/class-tfwp-ip.php';
require __DIR__ . '/../includes/class-tfwp-reporter.php';
require __DIR__ . '/../includes/jails/class-tfwp-jail.php';
foreach ( array( 'path-scan', 'user-enum', 'rest-abuse', 'xmlrpc-abuse' ) as $jail ) {
 require __DIR__ . "/../includes/jails/class-tfwp-jail-$jail.php";
}
class TFWP_Failsafe {
 public static $log = array();
 public static function is_disabled() { return false; }
 public static function is_allowlisted( $ip ) { return false; }
 public static function log( $action, $data = array() ) { self::$log[] = $data; }
}
class TFWP_Jail_Manager {
 public static $stored = array();
 public static function record_event( $ip, $jail, $weight, $context ) { self::$stored[] = $context; return true; }
 public static function weight_since() { return 1000; }
 public static function strikes() { return 0; }
 public static function active_ban() { return null; }
 public static function ban( $ip, $jail, $reason ) { self::$stored[] = $reason; }
 public static function clear_events() {}
}
class TFWP_WP_Day { public static function trip() {} }
class WP_REST_Request {
 public function get_route() { return '/wp/v2/users/sensitive'; }
}
class WP_HTTP_Response {
 public function get_status() { return 401; }
 public function get_data() { return array( 'code' => 'rest_cannot_sensitive' ); }
}
function set_transient() {}
function do_action() {}
function add_action() {}
function is_user_logged_in() { return false; }
function is_404() { return true; }
function get_option() { return '/%postname%/'; }
function wp_unslash( $v ) { return $v; }
function sanitize_key( $v ) { return strtolower( $v ); }
define( 'REST_REQUEST', true );
$_SERVER['REMOTE_ADDR']    = '2a01:4f8:1:2::abcd';
$_SERVER['REQUEST_URI']    = '/.env.sensitive?token=sensitive';
$_SERVER['REQUEST_METHOD'] = 'POST';
$_GET['author']            = '4711';
$scan = new TFWP_Jail_Path_Scan();
$scan->on_request();
$enum = new TFWP_Jail_User_Enum();
$enum->on_author_probe();
$enum->on_rest_request( null, null, new WP_REST_Request() );
( new TFWP_Jail_REST_Abuse() )->on_dispatch( new WP_HTTP_Response(), null, new WP_REST_Request() );
$xml = new TFWP_Jail_XMLRPC_Abuse();
$xml->on_call( 'sensitive.method' );
$xml->flush();
$kept = json_encode( array( TFWP_Jail_Manager::$stored, TFWP_Failsafe::$log ) );
foreach ( array( 'sensitive', 'addr=', 'abcd', '4711', 'POST', 'wp/v2', 'env', 'token' ) as $needle ) {
 if ( false !== stripos( $kept, $needle ) ) { throw new Exception( "Stored jail context quotes the request: $needle" ); }
}
foreach ( array( 'probe=configuration', 'probe=author-archive', 'probe=rest-users', 'refused=write', 'calls=1 kind=other' ) as $needle ) {
 if ( false === strpos( $kept, $needle ) ) { throw new Exception( "Missing description: $needle" ); }
}
foreach ( TFWP_Failsafe::$log as $entry ) {
 if ( '' !== ( $entry['uri'] ?? null ) ) { throw new Exception( 'A jail log entry would record the path' ); }
}
$kinds = array( '/x/.git/head' => 'version-control', '/phpmyadmin/' => 'database-tool', '/site-backup.zip' => 'backup-file', '/old/db.sql.gz' => 'backup-file', '/jane.doe.php' => 'script', '/jane.doe' => 'other' );
foreach ( $kinds as $path => $kind ) {
 if ( $scan->kind( $path ) !== $kind ) { throw new Exception( "Wrong kind for $path" ); }
}
$mail = TFWP_Reporter::compose_flush_alert( 'first.example', '0', array(), array( array(
 'value' => '185.220.101.214', 'category' => 'path_scan', 'reason' => 'sensitive path' ) ),
 array( 'accepted' => 1, 'rejected' => 1, 'rejected_details' => array( array( 'value' => '185.220.101.214', 'reason' => 'sensitive reply' ) ) ) );
if ( false !== strpos( $mail['body'], 'sensitive' ) || false === strpos( $mail['body'], 'probing for files' ) ) {
 throw new Exception( 'Alert mail quotes request detail' );
}
TFWP_API::report( array( array(
 'value'=>'185.220.101.214', 'value_type'=>'ip', 'category'=>'login_fail',
 'reason'=>'sensitive admin note', 'request'=>'sensitive path',
 'evidence'=>array( 'jail'=>'login_fail', 'threshold'=>3, 'mode'=>'monitor',
 'context'=>'sensitive username', 'weight'=>'sensitive data', 'extra'=>array('sensitive') ),
) ), 'fixture-batch-0001' );
throw new Exception( 'No request' );
