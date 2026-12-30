<?php
// A durable feed cache must not live under uploads, even if TFWP_DATA_DIR points there.
//   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-cache-uploads.php
$uploads = sys_get_temp_dir() . '/tfwp-uploads-' . getmypid();
@mkdir( $uploads . '/threatfeed-wp', 0700, true );
define( 'ABSPATH', sys_get_temp_dir() . '/tfwp-abs-' . getmypid() . '/' );
define( 'WP_CONTENT_DIR', $uploads );
define( 'TFWP_DATA_DIR', $uploads . '/threatfeed-wp' );
@mkdir( ABSPATH );

function wp_upload_dir() {
	global $uploads;
	return array(
		'basedir' => $uploads,
		'error'   => '',
	);
}
function wp_normalize_path( $path ) {
	return $path;
}
function trailingslashit( $path ) {
	return rtrim( (string) $path, '/\\' ) . '/';
}
function wp_salt() {
	return 'salt';
}

require __DIR__ . '/../includes/class-tfwp-sync.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

check( 'TFWP_DATA_DIR under uploads is refused for the durable cache', '' === TFWP_Sync::cache_dir() );
$work = TFWP_Sync::working_dir();
check( 'the temporary download directory can still be the uploads folder', is_string( $work ) && false !== strpos( $work, 'threatfeed-wp' ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
