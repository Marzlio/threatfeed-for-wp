<?php
// The guides shown on the Documentation tab. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-docs.php
// Renders every guide and follows every link between them, so a renamed
// heading or file is caught here rather than by a site owner.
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

require __DIR__ . '/../includes/class-tfwp-docs.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

$base = 'https://site.test/wp-admin/admin.php?page=threatfeed-wp&tab=docs';

echo "== renderer ==\n";
$html = TFWP_Docs::to_html( "# Title\n\nOne line\nsame paragraph with `a|b <c>` and **bold** and *soft*.\n", $base );
check( 'top heading becomes h2 with an id', false !== strpos( $html, '<h2 id="title">Title</h2>' ) );
check( 'wrapped lines join into one paragraph', 1 === substr_count( $html, '<p>' ) );
check( 'inline code is escaped', false !== strpos( $html, '<code>a|b &lt;c&gt;</code>' ) );
check( 'bold and emphasis', false !== strpos( $html, '<strong>bold</strong>' ) && false !== strpos( $html, '<em>soft</em>' ) );

$html = TFWP_Docs::to_html( "<script>alert(1)</script> [x](javascript:alert(1)) [y](http://plain.example/)", $base );
check( 'markup in a guide is escaped', false === strpos( $html, '<script' ) );
check( 'only https and guide links become links', false === strpos( $html, '<a ' ) );

$html = TFWP_Docs::to_html( "1. First\n   continues.\n\n   ```sh\n   wp tfwp sync\n   ```\n2. Second\n\nAfter.", $base );
check( 'numbered list keeps both items', 1 === substr_count( $html, '<ol>' ) && 2 === substr_count( $html, '<li>' ) );
check( 'code inside a list item, indentation removed', false !== strpos( $html, "<pre><code>wp tfwp sync</code></pre>" ) );
check( 'text after the list is a paragraph', false !== strpos( $html, '</ol><p>After.</p>' ) );

$html = TFWP_Docs::to_html( "| Name | Meaning |\n|---|---|\n| `A\|B` | one *or* other |\n| C | d |\n", $base );
check( 'table has a header and two rows', 1 === substr_count( $html, '<thead>' ) && 3 === substr_count( $html, '<tr>' ) );
check( 'escaped pipe stays inside its cell', 2 === substr_count( $html, '<th>' ) && 4 === substr_count( $html, '<td>' ) );

$html = TFWP_Docs::to_html( "```php\ndefine( 'A', '<b>' ); // **not bold**\n```\n", $base );
check( 'code block is escaped and left alone', false !== strpos( $html, '&lt;b&gt;' ) && false === strpos( $html, '<strong>' ) );

echo "== links ==\n";
check( 'guide link stays on the tab', $base . '&doc=jails' === TFWP_Docs::href( 'jails.md', $base ) );
check( 'guide link keeps its anchor', $base . '&doc=firewall#the-kill-switch' === TFWP_Docs::href( 'firewall.md#the-kill-switch', $base ) );
check( 'changelog link', $base . '&doc=changelog' === TFWP_Docs::href( '../CHANGELOG.md', $base ) );
check( 'top-level README leads to getting started', $base . '&doc=getting-started' === TFWP_Docs::href( '../README.md#install', $base ) );
check( 'unknown file is not linked', '' === TFWP_Docs::href( 'nope.md', $base ) );
check( 'path tricks are not linked', '' === TFWP_Docs::href( '../../wp-config.php', $base ) && '' === TFWP_Docs::href( 'x/../jails.md', $base ) );
check( 'unknown page falls back to the index', 'index' === TFWP_Docs::clean_page( '../../etc/passwd' ) && 'jails' === TFWP_Docs::clean_page( 'jails' ) );

echo "== every guide ==\n";
$rendered = array();
foreach ( TFWP_Docs::pages() as $key => $info ) {
	$rendered[ $key ] = TFWP_Docs::html( $key, $base );
	check( "$key renders", strlen( $rendered[ $key ] ) > 200 && false !== strpos( $rendered[ $key ], '<h2 id="' ) );
	check( "$key leaves no raw Markdown", ! preg_match( '/```|\]\([^)]*\.md|^\s*\|.*\|\s*$/m', preg_replace( '#<pre>.*?</pre>#s', '', $rendered[ $key ] ) ) );
}

$links  = 0;
$broken = array();
foreach ( $rendered as $key => $html ) {
	preg_match_all( '/<a href="([^"]+)"/', $html, $m );
	foreach ( $m[1] as $href ) {
		$href = html_entity_decode( $href, ENT_QUOTES );
		if ( 0 === strpos( $href, '#' ) ) {
			$target = $key;
			$anchor = substr( $href, 1 );
		} elseif ( 0 === strpos( $href, $base ) ) {
			$rest   = substr( $href, strlen( $base ) );
			$anchor = '';
			if ( false !== strpos( $rest, '#' ) ) {
				list( $rest, $anchor ) = explode( '#', $rest, 2 );
			}
			$target = ( '' === $rest ) ? 'index' : str_replace( '&doc=', '', $rest );
		} else {
			continue;
		}
		++$links;
		if ( ! isset( $rendered[ $target ] ) || ( '' !== $anchor && false === strpos( $rendered[ $target ], 'id="' . $anchor . '"' ) ) ) {
			$broken[] = "$key -> $href";
		}
	}
}
check( "all $links links between guides resolve" . ( $broken ? ': ' . implode( ', ', $broken ) : '' ), $links > 30 && ! $broken );

foreach ( array( 'overview', 'firewall', 'login', 'vulnerabilities', 'activity', 'server', 'diagnostics', 'settings' ) as $tab ) {
	check( "tab $tab has a guide", array_key_exists( TFWP_Docs::page_for_tab( $tab ), TFWP_Docs::pages() ) );
}

// The mark, the wordmark and the menu outline ship with the plugin.
foreach ( array( 'mark.svg', 'wordmark.svg', 'menu-icon.svg', 'icon-128.png', 'icon-256.png', 'banner-772x250.jpg', 'banner-1544x500.jpg' ) as $brand_file ) {
	$brand_path = dirname( __DIR__ ) . '/assets/brand/' . $brand_file;
	check( "brand file $brand_file ships", is_readable( $brand_path ) && filesize( $brand_path ) > 500 );
}
check( 'the About tab has no guide of its own', '' === TFWP_Docs::page_for_tab( 'about' ) );

// Pictures in the guides: each one named must ship, and only those render.
$pictures = 0;
foreach ( glob( dirname( __DIR__ ) . '/docs/*.md' ) as $guide_file ) {
	if ( preg_match_all( '/!\[[^\]]*\]\(([^)\s]+)\)/', (string) file_get_contents( $guide_file ), $found ) ) {
		foreach ( $found[1] as $picture ) {
			++$pictures;
			check( basename( $guide_file ) . " picture $picture ships", is_readable( dirname( __DIR__ ) . '/docs/' . $picture ) );
		}
	}
}
check( 'the guides have pictures', $pictures >= 5 );
check( 'a picture in a guide is rendered', false !== strpos( TFWP_Docs::html( 'firewall', $base ), '<img class="tfwp-doc-img"' ) );
check( 'the README pictures ship', 5 === preg_match_all( '/\]\((docs\/images\/[a-z-]+\.png)\)/', (string) file_get_contents( dirname( __DIR__ ) . '/README.md' ), $readme_pics ) && array() === array_filter( $readme_pics[1], static function ( $p ) { return ! is_readable( dirname( __DIR__ ) . '/' . $p ); } ) );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
