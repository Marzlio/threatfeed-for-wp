<?php
// The crawler rule: who it catches, who it must never catch. Run:
//   docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/test-crawlers.php
define( 'ABSPATH', '/tmp/' );
define( 'TFWP_DIR', dirname( __DIR__ ) . '/' );

function wp_unslash( $value ) {
	return $value;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component ); // phpcs:ignore WordPress.WP.AlternativeFunctions
}
function add_filter() {
}

class TFWP_Settings {
	public static $groups    = array();
	public static $enforcing = true;
	public static function get( $key, $default = null ) {
		return 'crawler_groups' === $key ? self::$groups : $default;
	}
	public static function is_enforcing() {
		return self::$enforcing;
	}
}
class TFWP_Failsafe {
	public static $disabled = false;
	public static function is_disabled() {
		return self::$disabled;
	}
}

require __DIR__ . '/../includes/class-tfwp-crawlers.php';

$fail = 0;
function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS' : 'FAIL' ) . "  $label\n";
	if ( ! $cond ) {
		++$fail;
	}
}

function request( $agent, $uri = '/' ) {
	$_SERVER['HTTP_USER_AGENT'] = $agent;
	$_SERVER['REQUEST_URI']     = $uri;
	return TFWP_Crawlers::verdict();
}

$all = array( 'seo', 'ai', 'search' );

echo "== the lists ==\n";
$groups = TFWP_Crawlers::groups();
check( 'three groups', array( 'seo', 'ai', 'search' ) === array_keys( $groups ) );

$bad  = array();
$seen = array();
foreach ( $groups as $key => $group ) {
	foreach ( $group['agents'] as $piece => $name ) {
		$piece = (string) $piece;
		if ( strtolower( $piece ) !== $piece || strlen( $piece ) < 5 || '' === trim( $name ) || isset( $seen[ $piece ] ) ) {
			$bad[] = $piece;
		}
		$seen[ $piece ] = true;
	}
	if ( empty( $group['robots'] ) || '' === $group['label'] || '' === $group['note'] ) {
		$bad[] = $key;
	}
}
check( 'every piece is lower case, at least five characters and listed once' . ( $bad ? ': ' . implode( ', ', $bad ) : '' ), ! $bad );

echo "== who must never be caught ==\n";
$people = array(
	'Chrome on Windows'  => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
	'Safari on iPhone'   => 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
	'Firefox on Linux'   => 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
	'Edge'               => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
	'Yandex Browser'     => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 YaBrowser/24.10.0.0 Safari/537.36',
	'Yandex search app'  => 'Mozilla/5.0 (Linux; arm_64; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 YandexSearch/24.90 YandexSearchBrowser/24.90 Mobile Safari/537.36',
	'Sogou browser'      => 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 SogouMSE,SogouMobileBrowser/6.2.1',
	'Baidu browser app'  => 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 baiduboxapp/13.50.0.10',
	'Googlebot'          => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
	'Googlebot mobile'   => 'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
	'Google AdsBot'      => 'AdsBot-Google (+http://www.google.com/adsbot.html)',
	'Bingbot'            => 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36',
	'DuckDuckBot'        => 'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)',
	'Applebot'           => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)',
	'Facebook preview'   => 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
	'WordPress itself'   => 'WordPress/6.7; https://example.org',
	'UptimeRobot'        => 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)',
	'curl'               => 'curl/8.5.0',
	'nothing at all'     => '',
);
$caught = array();
foreach ( $people as $who => $agent ) {
	if ( null !== TFWP_Crawlers::match( $agent, $all ) ) {
		$caught[] = $who;
	}
}
check( 'no browser, app, major search engine or monitor is caught with every group on' . ( $caught ? ': ' . implode( ', ', $caught ) : '' ), ! $caught );

echo "== who is caught ==\n";
$crawlers = array(
	'seo'    => array(
		'SemrushBot' => 'Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)',
		'AhrefsBot'  => 'Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)',
		'DotBot'     => 'Mozilla/5.0 (compatible; DotBot/1.2; +https://opensiteexplorer.org/dotbot; help@moz.com)',
		'MJ12bot'    => 'Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)',
	),
	'ai'     => array(
		'GPTBot'     => 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot',
		'ClaudeBot'  => 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)',
		'CCBot'      => 'CCBot/2.0 (https://commoncrawl.org/faq/)',
		'Bytespider' => 'Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)',
	),
	'search' => array(
		'Baiduspider' => 'Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)',
		'Yandex'      => 'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)',
		'Sogou'       => 'Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)',
		'PetalBot'    => 'Mozilla/5.0 (Linux; Android 7.0;) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)',
		'Naver Yeti'  => 'Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)',
	),
);
$missed = array();
$leaked = array();
foreach ( $crawlers as $group => $list ) {
	foreach ( $list as $name => $agent ) {
		$found = TFWP_Crawlers::match( $agent, array( $group ) );
		if ( null === $found || $found['name'] !== $name || $found['group'] !== $group ) {
			$missed[] = $name;
		}
		// With only the other groups on, this crawler is somebody else's business.
		if ( null !== TFWP_Crawlers::match( $agent, array_values( array_diff( $all, array( $group ) ) ) ) ) {
			$leaked[] = $name;
		}
	}
}
check( 'each crawler is caught by its own group, under its own name' . ( $missed ? ': ' . implode( ', ', $missed ) : '' ), ! $missed );
check( 'and by no other group' . ( $leaked ? ': ' . implode( ', ', $leaked ) : '' ), ! $leaked );
check( 'upper and lower case are the same crawler', null !== TFWP_Crawlers::match( 'SEMRUSHBOT/7', array( 'seo' ) ) );
check( 'a name past the length looked at is not found', null === TFWP_Crawlers::match( str_repeat( 'x', 600 ) . ' SemrushBot', array( 'seo' ) ) );

echo "== the rule ==\n";
$semrush = $crawlers['seo']['SemrushBot'];

TFWP_Settings::$groups = array();
check( 'nothing ticked: nobody is turned away', '' === request( $semrush ) );

TFWP_Settings::$groups = array( 'ai' );
check( 'only AI ticked: an SEO crawler is let in', '' === request( $semrush ) );
check( 'only AI ticked: an AI crawler is turned away', 'Crawler rule: GPTBot (AI crawlers)' === request( $crawlers['ai']['GPTBot'] ) );

TFWP_Settings::$groups = array( 'seo' );
check( 'the reason names the crawler from the list, not from the request', 'Crawler rule: SemrushBot (SEO and marketing crawlers)' === request( 'x <script>alert(1)</script> semrushbot' ) );
check( 'robots.txt is always let through', '' === request( $semrush, '/robots.txt' ) && '' === request( $semrush, '/blog/robots.txt?x=1' ) );
check( 'a page that only ends like it is not', '' !== request( $semrush, '/not-robots.txt' ) || '' !== request( $semrush, '/robots.txt/extra' ) );
check( 'a browser is let in', '' === request( $people['Chrome on Windows'] ) );

TFWP_Settings::$groups = array( 'seo', 'made-up', 'SEO', array( 'x' ) );
check( 'a group that does not exist is ignored', array( 'seo' ) === TFWP_Crawlers::clean_groups( array( 'seo', 'made-up', 'SEO' ) ) );

echo "== robots.txt ==\n";
TFWP_Settings::$groups    = array( 'seo', 'ai' );
TFWP_Settings::$enforcing = true;
$robots                   = TFWP_Crawlers::robots_txt( "User-agent: *\nDisallow: /wp-admin/\n" );
check( 'what WordPress wrote is kept', 0 === strpos( $robots, "User-agent: *\nDisallow: /wp-admin/\n" ) );
check( 'the ticked crawlers are asked to stay away', false !== strpos( $robots, "User-agent: SemrushBot\n" ) && false !== strpos( $robots, "User-agent: GPTBot\n" ) && "Disallow: /\n" === substr( $robots, -12 ) );
check( 'the AI names that only exist in robots.txt are there', false !== strpos( $robots, 'User-agent: Google-Extended' ) && false !== strpos( $robots, 'User-agent: Applebot-Extended' ) );
check( 'a group that is not ticked is not', false === strpos( $robots, 'Baiduspider' ) );
check( 'Googlebot and Bingbot are never named', false === stripos( $robots, 'googlebot' ) && false === stripos( $robots, 'bingbot' ) );

TFWP_Settings::$enforcing = false;
check( 'in monitor mode robots.txt is left alone', "x\n" === TFWP_Crawlers::robots_txt( "x\n" ) );
TFWP_Settings::$enforcing = true;
TFWP_Failsafe::$disabled  = true;
check( 'with the kill switch on robots.txt is left alone', "x\n" === TFWP_Crawlers::robots_txt( "x\n" ) );
TFWP_Failsafe::$disabled = false;
TFWP_Settings::$groups   = array();
check( 'with nothing ticked robots.txt is left alone', "x\n" === TFWP_Crawlers::robots_txt( "x\n" ) );

echo "== wiring ==\n";
$loader   = (string) file_get_contents( TFWP_DIR . 'includes/loader.php' );
$firewall = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-firewall.php' );
$stats    = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-stats.php' );
$admin    = (string) file_get_contents( TFWP_DIR . 'includes/class-tfwp-admin.php' );
$docs     = str_replace( "\r\n", "\n", (string) file_get_contents( TFWP_DIR . 'docs/firewall.md' ) );
check( 'the class is loaded with the firewall, so the must-use loader has it', false !== strpos( $loader, 'class-tfwp-crawlers.php' ) );
check( 'the firewall asks it last, after the country rule', strpos( $firewall, 'TFWP_Crawlers::verdict()' ) > strpos( $firewall, 'TFWP_Country::verdict(' ) );
check( 'crawler blocks are counted under their own heading', false !== strpos( $stats, "'crawler'" ) );
check( 'and are not sent to the server as sightings', 1 === preg_match( "/const FEED_SOURCES = array\( 'blocklist', 'lookup' \);/", $stats ) );
check( 'the setting is saved through the list of real groups', false !== strpos( $admin, "TFWP_Settings::set( 'crawler_groups', TFWP_Crawlers::clean_groups(" ) );

$undocumented = array();
foreach ( $groups as $group ) {
	foreach ( array_unique( $group['agents'] ) as $name ) {
		if ( false === strpos( $docs, $name ) ) {
			$undocumented[] = $name;
		}
	}
}
check( 'every crawler is named in the firewall guide' . ( $undocumented ? ': ' . implode( ', ', $undocumented ) : '' ), ! $undocumented );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
