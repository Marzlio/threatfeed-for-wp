<?php
// The heartbeat sends a code for a sync or report error, never its text. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-error-codes.php
define( 'ABSPATH', '/tmp/' );
require __DIR__ . '/../includes/class-tfwp-heartbeat.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

$cases = array(
	array( '', '', '' ),
	array( 'Threatfeed refused this key (HTTP 403). secret', 'tfwp_feed_http_403', 'auth' ),
	array( 'HTTP 429 rate limiting', '', 'rate_limited' ),
	array( 'Threatfeed is having trouble (HTTP 502).', 'tfwp_http_502', 'server_error' ),
	array( 'Threatfeed API returned HTTP 418.', 'tfwp_http_418', 'http_error' ),
	array( 'cURL error 28: Operation timed out to https://secret.example', 'http_request_failed', 'timeout' ),
	array( 'cURL error 6: Could not resolve secret.example', '', 'dns' ),
	array( 'cURL error 52: empty reply', '', 'network' ),
	array( 'paused after HTTP 500', 'tfwp_breaker_open', 'paused' ),
	array( 'The feed was cut off.', 'tfwp_feed_truncated', 'feed_invalid' ),
	array( 'Writing failed. Database said: secret', 'tfwp_import_insert', 'storage' ),
	array( 'Could not create /var/secret.', 'storage', 'storage' ),
	array( 'The Threatfeed API key is not set.', 'configuration', 'config' ),
	array( 'Unable to read the queue.', 'local', 'local' ),
	array( 'Anything an older version stored, secret', '', 'other' ),
);
foreach ( $cases as $case ) {
	$code = TFWP_Heartbeat::error_code( $case[0], $case[1] );
	check( ( '' === $case[2] ? 'no error' : $case[2] ) . ' from ' . ( $case[1] ? $case[1] : 'text' ), $case[2] === $code && ( '' === $code || in_array( $code, TFWP_Heartbeat::ERROR_CODES, true ) ) );
}

$source = (string) file_get_contents( __DIR__ . '/../includes/class-tfwp-heartbeat.php' );
check( 'no stored error text reaches the status', false === strpos( $source, "substr( (string) \$sync['last_error']" ) && false === strpos( $source, "substr( self::report_error" ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
