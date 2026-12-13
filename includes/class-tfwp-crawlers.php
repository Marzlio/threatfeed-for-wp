<?php
/**
 * Crawler rule.
 *
 * Some sites want every crawler they can get; others pay for the bandwidth of
 * SEO tools and AI crawlers that send them nothing back. This is a per-site
 * choice, so it is off until someone ticks a group.
 *
 * A crawler is recognised by the name it gives in its User-Agent, and by
 * nothing else. That catches the crawlers that say who they are, which is
 * most of the traffic. One that pretends to be a browser is not caught here:
 * the blocklist, the jails and the rate limit are for those.
 *
 * Google and Bing are in no group and cannot be blocked from the screen. A
 * site that vanishes from both is a far worse outcome than any crawler load.
 *
 * robots.txt is always let through, and when the rule is enforcing it carries
 * a Disallow for every crawler in the chosen groups. A crawler refused its
 * robots.txt commonly reads that as "no rules here"; one that is told to stay
 * away and does so never needs turning away at all.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Crawlers {

	/** Longest User-Agent looked at. Real ones are far shorter. */
	const MAX_AGENT = 512;

	/**
	 * The groups, and the crawlers in each.
	 *
	 * "agents" maps a lower-case piece of the User-Agent to the name shown in
	 * the log. Each piece is specific enough not to appear in a browser's
	 * User-Agent: "yandex.com/bots" and not "yandex", because the Yandex
	 * browser and search app are people. "robots" are the names used in
	 * robots.txt, which include a few that never appear in a User-Agent.
	 *
	 * @return array<string,array{label:string,note:string,agents:array<string,string>,robots:string[]}>
	 */
	public static function groups() {
		return array(
			'seo'    => array(
				'label'  => 'SEO and marketing crawlers',
				'note'   => 'Semrush, Ahrefs, Moz (DotBot), Majestic (MJ12bot) and similar. They build link and keyword databases that their customers pay for. Blocking them does not affect how search engines rank the site.',
				'agents' => array(
					'semrushbot'      => 'SemrushBot',
					'siteauditbot'    => 'SiteAuditBot',
					'ahrefsbot'       => 'AhrefsBot',
					'ahrefssiteaudit' => 'AhrefsSiteAudit',
					'dotbot'          => 'DotBot',
					'rogerbot'        => 'rogerbot',
					'mj12bot'         => 'MJ12bot',
					'blexbot'         => 'BLEXBot',
					'dataforseobot'   => 'DataForSeoBot',
					'seokicks'        => 'SEOkicks',
					'serpstatbot'     => 'serpstatbot',
					'barkrowler'      => 'Barkrowler',
					'megaindex'       => 'MegaIndex',
					'linkdexbot'      => 'linkdexbot',
					'zoominfobot'     => 'ZoominfoBot',
				),
				'robots' => array( 'SemrushBot', 'SiteAuditBot', 'AhrefsBot', 'AhrefsSiteAudit', 'dotbot', 'rogerbot', 'MJ12bot', 'BLEXBot', 'DataForSeoBot', 'SEOkicks', 'serpstatbot', 'Barkrowler', 'MegaIndex', 'linkdexbot', 'ZoominfoBot' ),
			),
			'ai'     => array(
				'label'  => 'AI crawlers',
				'note'   => 'GPTBot, ClaudeBot, CCBot, Bytespider, PerplexityBot and similar. They collect pages to train or feed AI models.',
				'agents' => array(
					'gptbot'             => 'GPTBot',
					'oai-searchbot'      => 'OAI-SearchBot',
					'claudebot'          => 'ClaudeBot',
					'claude-web'         => 'Claude-Web',
					'anthropic-ai'       => 'anthropic-ai',
					'ccbot/'             => 'CCBot',
					'bytespider'         => 'Bytespider',
					'perplexitybot'      => 'PerplexityBot',
					'amazonbot'          => 'Amazonbot',
					'meta-externalagent' => 'meta-externalagent',
					'diffbot'            => 'Diffbot',
					'cohere-ai'          => 'cohere-ai',
					'imagesiftbot'       => 'ImagesiftBot',
					'omgili'             => 'Omgilibot',
					'timpibot'           => 'Timpibot',
					'youbot'             => 'YouBot',
					'ai2bot'             => 'AI2Bot',
				),
				'robots' => array( 'GPTBot', 'OAI-SearchBot', 'ClaudeBot', 'Claude-Web', 'anthropic-ai', 'CCBot', 'Bytespider', 'PerplexityBot', 'Amazonbot', 'meta-externalagent', 'Diffbot', 'cohere-ai', 'ImagesiftBot', 'Omgilibot', 'Timpibot', 'YouBot', 'AI2Bot', 'Google-Extended', 'Applebot-Extended' ),
			),
			'search' => array(
				'label'  => 'Other search engines',
				'note'   => 'Baidu, Yandex, Sogou, Petal, Seznam, Naver and similar. Tick this only if the site has no readers or customers who search with them. Google, Bing and DuckDuckGo are never blocked by this rule.',
				'agents' => array(
					'baiduspider'       => 'Baiduspider',
					'yandex.com/bots'   => 'Yandex',
					'yandexbot'         => 'Yandex',
					'sogou web spider'  => 'Sogou',
					'sogou inst spider' => 'Sogou',
					'sogou spider'      => 'Sogou',
					'petalbot'          => 'PetalBot',
					'seznambot'         => 'SeznamBot',
					'360spider'         => '360Spider',
					'yisouspider'       => 'YisouSpider',
					'coccocbot'         => 'coccocbot',
					'yeti/'             => 'Naver Yeti',
				),
				'robots' => array( 'Baiduspider', 'Yandex', 'Sogou', 'PetalBot', 'SeznamBot', '360Spider', 'YisouSpider', 'coccocbot', 'Yeti' ),
			),
		);
	}

	/**
	 * The groups that are switched on.
	 *
	 * @return string[]
	 */
	public static function enabled() {
		$stored = TFWP_Settings::get( 'crawler_groups', array() );
		return is_array( $stored ) ? self::clean_groups( $stored ) : array();
	}

	/**
	 * Keep only names of groups that exist.
	 *
	 * @param array $groups
	 * @return string[]
	 */
	public static function clean_groups( array $groups ) {
		$known = array_keys( self::groups() );
		$out   = array();
		foreach ( $groups as $group ) {
			$group = strtolower( trim( (string) $group ) );
			if ( in_array( $group, $known, true ) && ! in_array( $group, $out, true ) ) {
				$out[] = $group;
			}
		}
		return $out;
	}

	/**
	 * Which crawler a User-Agent names, among the given groups.
	 *
	 * @param string   $agent  The User-Agent as sent.
	 * @param string[] $groups Group names to look in.
	 * @return array{group:string,name:string}|null
	 */
	public static function match( $agent, array $groups ) {
		$agent = strtolower( substr( (string) $agent, 0, self::MAX_AGENT ) );
		if ( '' === $agent || empty( $groups ) ) {
			return null;
		}

		$all = self::groups();
		foreach ( $groups as $group ) {
			if ( ! isset( $all[ $group ] ) ) {
				continue;
			}
			foreach ( $all[ $group ]['agents'] as $piece => $name ) {
				if ( false !== strpos( $agent, (string) $piece ) ) {
					return array(
						'group' => $group,
						'name'  => $name,
					);
				}
			}
		}

		return null;
	}

	/**
	 * Should this request be turned away as a crawler?
	 *
	 * @return string The sentence for the activity log, or '' when it is let in.
	 */
	public static function verdict() {
		$groups = self::enabled();
		if ( empty( $groups ) ) {
			return '';
		}

		if ( self::is_robots_request() ) {
			return '';
		}

		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only compared against fixed strings, never stored or printed.
		$found = self::match( $agent, $groups );
		if ( null === $found ) {
			return '';
		}

		$all = self::groups();

		// The name comes from the list above, never from the request.
		return 'Crawler rule: ' . $found['name'] . ' (' . $all[ $found['group'] ]['label'] . ')';
	}

	/**
	 * Is this a request for robots.txt?
	 */
	public static function is_robots_request() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return false;
		}

		$path = wp_parse_url( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		return is_string( $path ) && '/robots.txt' === substr( $path, -11 );
	}

	/**
	 * Hook the robots.txt lines in.
	 */
	public static function boot() {
		add_filter( 'robots_txt', array( __CLASS__, 'robots_txt' ), 20, 2 );
	}

	/**
	 * Add a Disallow for every crawler in the chosen groups.
	 *
	 * Only while the site enforces: in monitor mode the plugin changes nothing
	 * a visitor can see. Only reaches a robots.txt that WordPress writes; a
	 * robots.txt file on disk is served by the web server and is left alone.
	 *
	 * @param string $output What WordPress has so far.
	 * @param mixed  $public Whether the site asks to be indexed. Unused.
	 * @return string
	 */
	public static function robots_txt( $output, $public = true ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed, Universal.NamingConventions.NoReservedKeywordParameterNames.publicFound
		$lines = self::robots_lines();
		if ( '' === $lines ) {
			return $output;
		}

		return rtrim( (string) $output ) . "\n\n" . $lines;
	}

	/**
	 * The robots.txt block for the chosen groups, or '' when there is none.
	 *
	 * @return string
	 */
	public static function robots_lines() {
		$groups = self::enabled();
		if ( empty( $groups ) || ! TFWP_Settings::is_enforcing() || TFWP_Failsafe::is_disabled() ) {
			return '';
		}

		$all   = self::groups();
		$lines = array( '# Threatfeed WP: crawlers this site turns away' );
		foreach ( $groups as $group ) {
			foreach ( $all[ $group ]['robots'] as $name ) {
				$lines[] = 'User-agent: ' . $name;
			}
		}
		$lines[] = 'Disallow: /';

		return implode( "\n", $lines ) . "\n";
	}
}
