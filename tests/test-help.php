<?php
// The country list and the "i" beside each setting. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-help.php
// These are the checks that keep the documentation honest: a setting whose
// default or recommended value changes in the code fails here until
// docs/configuration.md says the same, and so does a country added to the
// list but not to docs/country-codes.md.
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_DIR', dirname( __DIR__ ) . '/' );

function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_attr( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_url( $url ) {
	return str_replace( '&', '&#038;', (string) $url );
}
function wp_strip_all_tags( $text ) {
	return trim( strip_tags( (string) $text ) );
}
function add_query_arg( $key, $value, $url ) {
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . $key . '=' . rawurlencode( $value );
}

// Only what button() needs from the admin class.
class TFWP_Admin {
	public static function docs_url( $page = '' ) {
		return 'https://site.test/wp-admin/admin.php?page=threatfeed-wp&tab=docs&doc=' . $page;
	}
}

require __DIR__ . '/../includes/class-tfwp-docs.php';
require __DIR__ . '/../includes/class-tfwp-countries.php';
require __DIR__ . '/../includes/class-tfwp-help.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

function read( $file ) {
	return str_replace( "\r\n", "\n", (string) file_get_contents( TFWP_DIR . $file ) );
}

echo "== countries ==\n";
$names = TFWP_Countries::names();
check( '250 codes: the ISO list and XK', 250 === count( $names ) );

$bad = array();
foreach ( $names as $code => $name ) {
	if ( ! preg_match( '/^[A-Z]{2}$/', (string) $code ) || '' === trim( $name ) ) {
		$bad[] = $code;
	}
}
check( 'every code is two capital letters with a name' . ( $bad ? ': ' . implode( ', ', $bad ) : '' ), ! $bad );
check( 'no name is used twice', count( $names ) === count( array_unique( $names ) ) );

$sorted = array_keys( $names );
sort( $sorted );
check( 'the list is in code order', array_keys( $names ) === $sorted );

check( 'the codes Cloudflare uses for unknown and Tor are not countries', ! TFWP_Countries::known( 'XX' ) && ! TFWP_Countries::known( 'T1' ) );
check( 'UK is not a code, and GB is suggested for it', ! TFWP_Countries::known( 'UK' ) && 'GB' === TFWP_Countries::suggestion( 'UK' ) );
check( 'a code nobody could mean has no suggestion', '' === TFWP_Countries::suggestion( 'QQ' ) );
check( 'label gives the name and the code', 'Russia (RU)' === TFWP_Countries::label( 'RU' ) && 'QQ' === TFWP_Countries::label( 'QQ' ) );

$stray = array();
foreach ( TFWP_Countries::aliases() as $alias => $code ) {
	if ( ! isset( $names[ $code ] ) || strtolower( $alias ) !== $alias ) {
		$stray[] = $alias;
	}
}
check( 'every alias is lower case and leads to a real code' . ( $stray ? ': ' . implode( ', ', $stray ) : '' ), ! $stray );

echo "== country codes guide ==\n";
$guide = read( 'docs/country-codes.md' );
$lost  = array();
foreach ( $names as $code => $name ) {
	if ( false === strpos( $guide, "| `$code` | $name |" ) || false === strpos( $guide, "| $name | `$code` |" ) ) {
		$lost[] = $code;
	}
}
check( 'every country is in the guide, by name and by code' . ( $lost ? ': ' . implode( ', ', $lost ) : '' ), ! $lost );

preg_match_all( '/^\| `([A-Z0-9]{2})` \| (.+) \|$/m', substr( $guide, strpos( $guide, '## By code' ) ), $rows, PREG_SET_ORDER );
$extra = array();
foreach ( $rows as $row ) {
	if ( ! isset( $names[ $row[1] ] ) ) {
		$extra[] = $row[1];
	}
}
check( 'the guide lists no code the plugin does not accept' . ( $extra ? ': ' . implode( ', ', $extra ) : '' ), 250 === count( $rows ) && ! $extra );
check( 'the guide states the right number of codes', false !== strpos( $guide, 'There are ' . count( $names ) . ' codes' ) );

echo "== help beside each setting ==\n";
$items = TFWP_Help::items();
$pages = TFWP_Docs::pages();
check( 'there is help for the settings', count( $items ) >= 36 );

$thin = array();
$lost = array();
foreach ( $items as $key => $item ) {
	foreach ( array( 'title', 'what', 'recommended', 'why', 'default', 'doc' ) as $part ) {
		if ( ! isset( $item[ $part ] ) || '' === trim( (string) $item[ $part ] ) ) {
			$thin[] = "$key.$part";
		}
	}
	if ( ! isset( $pages[ $item['doc'] ] ) ) {
		$lost[] = "$key -> {$item['doc']}";
	}
}
check( 'every entry says what, recommended, why and default' . ( $thin ? ': ' . implode( ', ', $thin ) : '' ), ! $thin );
check( 'every entry points at a guide that exists' . ( $lost ? ': ' . implode( ', ', $lost ) : '' ), ! $lost );

$html = TFWP_Help::button( 'tfwp_mode' );
check( 'button is a real button that names its setting', false !== strpos( $html, '<button type="button"' ) && false !== strpos( $html, 'aria-label="About this setting: Mode"' ) );
check( 'button controls the panel it opens', 1 === preg_match( '/aria-controls="([^"]+)"/', $html, $m ) && false !== strpos( $html, 'id="' . $m[1] . '"' ) );
check( 'panel carries the recommendation, the default and the guide', false !== strpos( $html, 'Recommended' ) && false !== strpos( $html, 'Default' ) && false !== strpos( $html, 'doc=getting-started' ) );
check( 'a field with no help prints nothing', '' === TFWP_Help::button( 'tfwp_nothing' ) );

echo "== settings screen ==\n";
$admin   = read( 'includes/class-tfwp-admin.php' );
$missing = array();
foreach ( array_keys( $items ) as $key ) {
	$named   = false !== strpos( $admin, "'" . $key . "'" );
	$looped  = 0 === strpos( $key, 'tfwp_jail_' ) && false !== strpos( $admin, "'tfwp_jail_' . \$column" );
	if ( ! $named && ! $looped ) {
		$missing[] = $key;
	}
}
check( 'every entry is used on the Settings screen' . ( $missing ? ': ' . implode( ', ', $missing ) : '' ), ! $missing );

// Every field drawn with a row helper gets its "i" from the field name.
preg_match_all( "/self::row_(?:text|checkbox|select)\(\s*'[^']*',\s*'(tfwp_[a-z0-9_]+)'/", $admin, $fields );
$bare = array_diff( array_unique( $fields[1] ), array_keys( $items ) );
check( 'every field on the Settings screen has help' . ( $bare ? ': ' . implode( ', ', $bare ) : '' ), count( $fields[1] ) > 20 && ! $bare );

echo "== configuration reference ==\n";
$reference = read( 'docs/configuration.md' );
$stale     = array();
foreach ( $items as $key => $item ) {
	$row = '| ' . $item['title'] . ' | ' . $item['default'] . ' | ' . $item['recommended'] . ' | ' . $item['what'] . ' ' . $item['why'] . ' |';
	if ( false === strpos( $reference, $row ) ) {
		$stale[] = $key;
	}
}
check( 'the reference gives the same default, recommendation and wording for every setting' . ( $stale ? ': ' . implode( ', ', $stale ) : '' ), ! $stale );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
