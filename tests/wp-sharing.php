<?php
// WP-CLI eval-file on disposable wp.test only. See RC notes for fixture keys.
if ( ! defined( 'WP_CLI' ) || ! WP_CLI || 'wp.test' !== wp_parse_url( home_url(), PHP_URL_HOST ) || ! WP_HTTP_BLOCK_EXTERNAL ) {
	exit( 1 );
}
function rc_check( $ok, $message ) {
	if ( ! $ok ) {
		WP_CLI::error( $message );
	}
}
wp_set_current_user( 1 );
$requests = array();
$mode = 'pending';
add_filter(
	'pre_http_request',
	static function ( $pre, $args, $url ) use ( &$requests, &$mode ) {
		$base = 'https://api.test/api/client/diagnostics/';
		if ( 0 !== strpos( $url, $base ) ) {
			return new WP_Error( 'offline' );
		}
		$route = substr( $url, strlen( $base ) );
		$id = str_repeat( 'f', 32 );
		rc_check( in_array( $route, array( 'manual', 'poll', $id ), true ), 'Route' );
		rc_check( 0 === $args['redirection'] && 4097 === $args['limit_response_size'] && 5 === $args['timeout'], 'Transport' );
		rc_check( 'Bearer ' . str_repeat( 'a', 64 ) === $args['headers']['Authorization'], 'Client' );
		$body = json_decode( $args['body'], true );
		$site = TFWP_API::source_host();
		rc_check( $args['headers']['X-Diagnostics-Key'] === str_repeat( 'wp.test' === $site ? 'b' : 'c', 64 ), 'Site key' );
		rc_check( $site === $body['instance'] && 'wordpress' === $body['kind'], 'Identity' );
		rc_check( count( $body ) === ( $id === $route ? 3 : 2 ), 'Envelope' );
		if ( $id === $route ) {
			rc_check( array_keys( $body['report'] ) === array( 'blocklist_rows', 'sync_failures', 'report_queue', 'sync_stale', 'sync_verified' ), 'Fields' );
			rc_check( array_map( 'gettype', array_values( $body['report'] ) ) === array( 'integer', 'integer', 'integer', 'boolean', 'boolean' ), 'Types' );
		}
		$requests[] = $args['body'];
		$data = array(
			'status' => $id === $route ? 'received' : $mode,
			'request_id' => $id,
			'expires_at' => time() + 300,
		);
		if ( 'wrong' === $mode ) {
			$data['status'] = $route === $id ? 'received' : 'pending';
			$data['request_id'] = $route === $id ? str_repeat( 'e', 32 ) : $id;
		}
		return array(
			'response' => array( 'code' => is_int( $mode ) ? $mode : 200 ),
			'body' => 'oversize' === $mode ? str_repeat( ' ', 4097 ) . wp_json_encode( $data ) : wp_json_encode( $data ),
		);
	},
	10,
	3
);
function rc_preview() {
	ob_start();
	TFWP_Sharing::render(
		static function ( $action, $label, $fields = array() ) {
			if ( isset( $fields['tfwp_preview'] ) ) {
				$_POST['tfwp_preview'] = $fields['tfwp_preview'];
			}
		}
	);
	$html = ob_get_clean();
	rc_check( false === strpos( $html, str_repeat( 'b', 64 ) ), 'Credential disclosure' );
	rc_check( preg_match( '#<pre[^>]*>(.*?)</pre>#', $html, $match ), 'Preview' );
	return html_entity_decode( $match[1], ENT_QUOTES, 'UTF-8' );
}
delete_option( TFWP_Sharing::OPTION );
wp_clear_scheduled_hook( TFWP_Sharing::HOOK );
TFWP_Sharing::schedule();
do_action( TFWP_Sharing::HOOK );
rc_check( ! $requests && ! wp_next_scheduled( TFWP_Sharing::HOOK ), 'Default off' );
$preview = rc_preview();
rc_check( 'received' === TFWP_Sharing::run( 'manual' ) && 2 === count( $requests ) && $preview === end( $requests ), 'Manual' );
$_POST['tfwp_preview'] = 'invalid';
TFWP_Sharing::run( 'manual' );
rc_check( 2 === count( $requests ), 'Preview integrity' );
TFWP_Sharing::run( 'enable' );
rc_check( wp_next_scheduled( TFWP_Sharing::HOOK ), 'Schedule' );
do_action( TFWP_Sharing::HOOK );
rc_check( 3 === count( $requests ), 'No automatic upload' );
$preview = rc_preview();
rc_check( 'received' === TFWP_Sharing::run( 'approve' ) && $preview === end( $requests ), 'Approve' );
TFWP_Sharing::run( 'approve' );
rc_check( 4 === count( $requests ), 'Duplicate' );
TFWP_Sharing::run( 'enable' );
do_action( TFWP_Sharing::HOOK );
rc_preview();
TFWP_Sharing::run( 'disable' );
TFWP_Sharing::run( 'approve' );
rc_check( 5 === count( $requests ) && ! wp_next_scheduled( TFWP_Sharing::HOOK ), 'Revoked' );
foreach ( array( 302, 403, 'oversize', 'wrong', 'expired' ) as $mode ) {
	rc_preview();
	rc_check( ( 'expired' === $mode ? 'expired' : 'failed' ) === TFWP_Sharing::run( 'manual' ), 'Reject ' . $mode );
}
$mode = 404;
TFWP_Sharing::run( 'enable' );
rc_check( 'unsupported' === TFWP_Sharing::run( 'poll' ) && 'skipped' === TFWP_Sharing::run( 'poll' ), 'Backoff' );
for ( $i = 0; $i < 21; ++$i ) {
	TFWP_Sharing::run( 'disable' );
}
rc_check( 20 === count( get_option( TFWP_Sharing::OPTION )['history'] ), 'Retention' );
TFWP_Sharing::run( 'clear' );
rc_check( ! get_option( TFWP_Sharing::OPTION )['history'], 'Clear' );
// After receipt or lapse the server keeps answering a poll with the closed request. That is idle, not a failure,
// and the hourly idle polls must not push the other activity out of the 20 retained lines.
TFWP_Sharing::run( 'enable' );
foreach ( array( 'received', 'expired' ) as $closed ) {
	$mode = $closed;
	for ( $i = 0; $i < 25; ++$i ) {
		$state = get_option( TFWP_Sharing::OPTION );
		$state['next'] = 0;
		update_option( TFWP_Sharing::OPTION, $state, false );
		rc_check( 'idle' === TFWP_Sharing::run( 'poll' ), 'Closed request is idle: ' . $closed );
	}
	$lines = get_option( TFWP_Sharing::OPTION )['history'];
	rc_check( 1 === count( array_filter( $lines, static function ( $l ) { return false !== strpos( $l, 'poll — idle' ); } ) ), 'Idle polls collapse: ' . $closed );
	rc_check( false === strpos( implode( "\n", $lines ), 'failed' ) && false !== strpos( implode( "\n", $lines ), 'enable — enabled' ), 'Earlier activity kept: ' . $closed );
}
WP_CLI::success( 'Sharing checks passed on ' . TFWP_API::source_host() );
