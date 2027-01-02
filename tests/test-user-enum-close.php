<?php
// The "Close username listings" setting. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-user-enum-close.php
define( 'ABSPATH', '/tmp/' );
define( 'REST_REQUEST', true );

$GLOBALS['hooks']     = array();
$GLOBALS['signed_in'] = false;
function add_filter( $hook, $callback, $priority = 10 ) {
	$GLOBALS['hooks'][ $hook ][ $priority ][] = $callback;
}
function add_action( $hook, $callback, $priority = 10 ) {
	add_filter( $hook, $callback, $priority );
}
function is_user_logged_in() {
	return $GLOBALS['signed_in'];
}
function nocache_headers() {}
function wp_die( $message, $title, $args ) {
	throw new RuntimeException( (string) $args['response'] );
}
class WP_REST_Request {
	private $method;
	private $route;
	public function __construct( $method, $route ) {
		$this->method = $method;
		$this->route  = $route;
	}
	public function get_method() {
		return $this->method;
	}
	public function get_route() {
		return $this->route;
	}
}
class WP_Error {
	public $code;
	public function __construct( $code ) {
		$this->code = $code;
	}
}

class TFWP_Settings {
	public static $values = array();
	public static function get( $key, $default = null ) {
		return array_key_exists( $key, self::$values ) ? self::$values[ $key ] : $default;
	}
}
class TFWP_Failsafe {
	public static $disabled = false;
	public static function is_disabled() {
		return self::$disabled;
	}
}

require __DIR__ . '/../includes/class-tfwp-login.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}
function boot( array $settings, $disabled = false ) {
	$GLOBALS['hooks']        = array();
	TFWP_Settings::$values   = $settings;
	TFWP_Failsafe::$disabled = $disabled;
	$booted                  = new ReflectionProperty( 'TFWP_Login', 'booted' );
	$booted->setAccessible( true );
	$booted->setValue( null, false );
	TFWP_Login::boot();
}
function author( array $get, array $post = array() ) {
	$_GET  = $get;
	$_POST = $post;
	try {
		TFWP_Login::close_author_probe();
	} catch ( RuntimeException $e ) {
		return (int) $e->getMessage();
	}
	return 0;
}
function rest( $method, $route ) {
	$result = TFWP_Login::close_user_list( null, null, new WP_REST_Request( $method, $route ) );
	return $result instanceof WP_Error ? $result->code : '';
}

echo "== off by default ==\n";
boot( array() );
check( 'nothing is hooked', ! isset( $GLOBALS['hooks']['template_redirect'] ) && ! isset( $GLOBALS['hooks']['rest_pre_dispatch'] ) );

echo "== switched on ==\n";
boot( array( 'close_user_enum' => 1 ) );
check( 'hooked after the jail and before redirect_canonical', isset( $GLOBALS['hooks']['template_redirect'][2] ) && isset( $GLOBALS['hooks']['rest_pre_dispatch'][11] ) );
check( '?author=1 is not found', 404 === author( array( 'author' => '1' ) ) );
check( 'so is ?author=1x, which WordPress reads as 1', 404 === author( array( 'author' => '1x' ) ) );
check( 'and a list, an array and a POST', 404 === author( array( 'author' => '1,2' ) ) && 404 === author( array( 'author' => array( '1' ) ) ) && 404 === author( array(), array( 'author' => '1' ) ) );
check( 'no author asked for: nothing happens', 0 === author( array() ) );
check( 'a name in an "author" field is not an ID', 0 === author( array(), array( 'author' => 'Sam' ) ) );
check( 'the users listing is refused', 'tfwp_user_list_closed' === rest( 'GET', '/wp/v2/users' ) );
check( 'one user, and any letter case', 'tfwp_user_list_closed' === rest( 'GET', '/wp/v2/users/1' ) && 'tfwp_user_list_closed' === rest( 'HEAD', '/WP/V2/Users/' ) );
check( 'other routes are left alone', '' === rest( 'GET', '/wp/v2/posts' ) && '' === rest( 'GET', '/wp/v2/users/me' ) );
check( 'writes are left to WordPress', '' === rest( 'POST', '/wp/v2/users' ) );
$GLOBALS['signed_in'] = true;
check( 'a signed-in user is not affected', 0 === author( array( 'author' => '1' ) ) && '' === rest( 'GET', '/wp/v2/users' ) );
$GLOBALS['signed_in'] = false;

echo "== the kill switch ==\n";
boot( array( 'close_user_enum' => 1 ), true );
check( 'nothing is hooked', ! isset( $GLOBALS['hooks']['template_redirect'] ) && ! isset( $GLOBALS['hooks']['rest_pre_dispatch'] ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
