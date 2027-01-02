<?php
// The must-use loader loads nothing from an incomplete copy. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-mu-loader.php
// Each case runs in a process of its own, because a loaded class stays loaded.
define( 'ABSPATH', '/tmp/' );

$root = dirname( __DIR__ );

if ( isset( $argv[1] ) ) {
	// A copy of the plugin whose files only say that they were loaded.
	$dir = $argv[1];
	define( 'WP_PLUGIN_DIR', $dir );
	function get_option() {
		return array( 'threatfeed-wp/threatfeed-wp.php' );
	}
	require $root . '/mu-plugin/tfwp-loader.php';
	echo defined( 'TFWP_FIREWALL_RAN' ) ? 'RAN' : 'SKIPPED';
	exit;
}

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

preg_match_all( "/require_once \\\$dir \. '([a-z0-9-]+\.php)';/", file_get_contents( $root . '/includes/loader.php' ), $found );
$required = array_merge( array( 'loader.php' ), $found[1] );
preg_match( '/\$needed = array\((.*?)\);/s', file_get_contents( $root . '/mu-plugin/tfwp-loader.php' ), $list );
preg_match_all( "/'([a-z0-9-]+\.php)'/", $list[1], $needed );
sort( $required );
$checked = $needed[1];
sort( $checked );
check( 'the loader checks exactly what tfwp_load_core() requires', count( $required ) > 10 && $required === $checked );

$base = sys_get_temp_dir() . '/tfwp-loader-test-' . getmypid();
$copy = $base . '/threatfeed-wp/';
mkdir( $copy . 'includes', 0700, true );
$stub = "<?php\n";
foreach ( $required as $file ) {
	file_put_contents( $copy . 'includes/' . $file, $stub );
}
file_put_contents( $copy . 'includes/loader.php', "<?php\nfunction tfwp_load_core() {\n\tforeach ( glob( __DIR__ . '/class-*.php' ) as \$f ) {\n\t\trequire_once \$f;\n\t}\n}\n" );
file_put_contents( $copy . 'includes/class-tfwp-firewall.php', "<?php\nclass TFWP_Firewall {\n\tpublic static function run() {}\n}\n" );
file_put_contents( $copy . 'threatfeed-wp.php', $stub );

function run_loader( $base ) {
	return (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' ' . escapeshellarg( $base ) . ' 2>&1' );
}

check( 'a complete copy runs the firewall', 'RAN' === run_loader( $base ) );
$bad = array();
foreach ( array_merge( array_map( static function ( $f ) {
	return 'includes/' . $f;
}, $required ), array( 'threatfeed-wp.php' ) ) as $file ) {
	rename( $copy . $file, $base . '/aside' );
	if ( 'SKIPPED' !== run_loader( $base ) ) {
		$bad[] = $file;
	}
	rename( $base . '/aside', $copy . $file );
}
check( 'any one file missing and nothing is loaded, without an error' . ( $bad ? ': ' . implode( ', ', $bad ) : '' ), ! $bad );

array_map( 'unlink', array_merge( glob( $copy . 'includes/*.php' ), array( $copy . 'threatfeed-wp.php' ) ) );
rmdir( $copy . 'includes' );
rmdir( $copy );
rmdir( $base );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
