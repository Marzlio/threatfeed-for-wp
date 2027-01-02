<?php
/**
 * The "i" beside each setting.
 *
 * One entry per field on the Settings screen: what it does, the value to
 * choose and why, the value it starts with, and the guide that says more.
 * Keeping them in one place means the screen and the documentation cannot
 * drift apart quietly: docs/configuration.md carries the same default and
 * recommended value for every entry, and tests/test-help.php fails when it
 * does not.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Help {

	/**
	 * Every setting that has help.
	 *
	 * Keys are the field names used on the Settings screen. "default" and
	 * "recommended" are short enough to sit in a table cell; "why" is the
	 * sentence that makes the recommendation usable.
	 *
	 * @return array<string,array{title:string,what:string,recommended:string,why:string,default:string,doc:string}>
	 */
	public static function items() {
		return array(
			// Enforcement.
			'tfwp_mode'                  => array(
				'title'       => 'Mode',
				'what'        => 'Monitor reaches every decision and records it in the activity log, but turns nobody away. Enforce answers a matching request with a 403 page.',
				'recommended' => 'Monitor first, then Enforce',
				'why'         => 'Leave a new site in Monitor for a few days. Switch to Enforce once the activity log shows only addresses you would want blocked.',
				'default'     => 'Monitor',
				'doc'         => 'getting-started',
			),
			'tfwp_block_message'         => array(
				'title'       => 'Block message',
				'what'        => 'The plain text shown on the 403 page a blocked visitor sees.',
				'recommended' => 'Access denied.',
				'why'         => 'Keep it short and do not say why. A reason tells an attacker which rule to work round.',
				'default'     => 'Access denied.',
				'doc'         => 'firewall',
			),
			'tfwp_min_confidence'        => array(
				'title'       => 'Minimum confidence',
				'what'        => 'Every address on the feed has a confidence from 0 to 100. Only addresses at or above this number are downloaded and blocked.',
				'recommended' => '90',
				'why'         => 'Lower numbers block more attackers and more innocent visitors, and make the download much larger. Go below 90 only if you have checked the result in Monitor mode.',
				'default'     => '90',
				'doc'         => 'firewall',
			),
			'tfwp_sync_interval'         => array(
				'title'       => 'Sync interval',
				'what'        => 'How often the blocklist is downloaded from the Threatfeed server.',
				'recommended' => 'Hourly',
				'why'         => 'Use every 15 minutes while a site is under attack. Daily leaves newly listed addresses unblocked for too long.',
				'default'     => 'Hourly',
				'doc'         => 'operations',
			),
			'tfwp_release_channel'       => array(
				'title'       => 'Release channel',
				'what'        => 'Which GitHub releases this site is offered. Full release is the latest stable version. Pre-release also sees candidate versions.',
				'recommended' => 'Full release',
				'why'         => 'Most sites should stay on full releases. Use pre-release only on a site that is meant to try a candidate before it is published as stable. Auto-updates are a separate switch on the Plugins screen.',
				'default'     => 'Full release',
				'doc'         => 'operations',
			),

			// Live lookups and reporting.
			'tfwp_lookup_enabled'        => array(
				'title'       => 'Live lookups',
				'what'        => 'Asks the server about an address the downloaded list does not cover. Only done for logins, XML-RPC and REST writes, never for page views.',
				'recommended' => 'On',
				'why'         => 'Without it a login from an address listed below your confidence floor is not checked, and a country rule that uses the Threatfeed server learns nothing.',
				'default'     => 'On',
				'doc'         => 'firewall',
			),
			'tfwp_lookup_ttl_listed'     => array(
				'title'       => 'Cache a listed verdict for',
				'what'        => 'How many seconds a "this address is listed" answer is remembered before the server is asked again.',
				'recommended' => '43200 (12 hours)',
				'why'         => 'An address that is attacking usually keeps attacking, so a long cache costs little and saves many requests.',
				'default'     => '43200',
				'doc'         => 'firewall',
			),
			'tfwp_lookup_ttl_clean'      => array(
				'title'       => 'Cache a clean verdict for',
				'what'        => 'How many seconds a "this address is not listed" answer is remembered.',
				'recommended' => '7200 (2 hours)',
				'why'         => 'Longer means an address listed after it was checked is missed for longer. Shorter means more requests to the server.',
				'default'     => '7200',
				'doc'         => 'firewall',
			),
			'tfwp_report_enabled'        => array(
				'title'       => 'Report attackers upstream',
				'what'        => 'Sends the addresses the jails ban on this site to the Threatfeed server, batched every few minutes.',
				'recommended' => 'On',
				'why'         => 'This is what makes a detection here protect your other sites. Switched off, this site is still protected but contributes nothing.',
				'default'     => 'On',
				'doc'         => 'data-and-privacy',
			),
			'tfwp_report_blocks'         => array(
				'title'       => 'Report blocked requests',
				'what'        => 'Every fifteen minutes, tells the server which listed addresses this site turned away and how many times. Addresses and counts only.',
				'recommended' => 'On',
				'why'         => 'It shows the server which listed addresses are still active. Needs "Report attackers upstream" to be on.',
				'default'     => 'On',
				'doc'         => 'data-and-privacy',
			),

			'tfwp_watch_enabled'         => array(
				'title'       => 'Watch excluded countries',
				'what'        => 'Downloads the listed addresses your Threatfeed server leaves out of the blocklist because of their country, and counts their visits. They are never blocked for being listed.',
				'recommended' => 'On',
				'why'         => 'You see who from those countries still visits, without turning anyone away.',
				'default'     => 'On',
				'doc'         => 'data-and-privacy',
			),

			// Summary email and history.
			'tfwp_summary_email'         => array(
				'title'       => 'Weekly summary email',
				'what'        => 'One email a week: how many requests were blocked, from how many addresses, and anything that needs attention.',
				'recommended' => 'On',
				'why'         => 'Switch it on for any site you do not open the Overview of every week. It is how a stalled sync gets noticed.',
				'default'     => 'Off',
				'doc'         => 'operations',
			),
			'tfwp_vuln_check'            => array(
				'title'       => 'Check for known vulnerabilities',
				'what'        => 'Once a day, asks the server whether the installed WordPress version, plugins or themes have a published vulnerability. Sends the hostname and the name and version of each plugin and theme, commercial ones included, and for those with an update waiting the display name and new version.',
				'recommended' => 'On',
				'why'         => 'An outdated plugin is the usual way a WordPress site is broken into.',
				'default'     => 'On',
				'doc'         => 'vulnerabilities',
			),
			'tfwp_vuln_exclude'          => array(
				'title'       => 'Leave out of the check',
				'what'        => 'Folder names of plugins and themes that are neither sent to the server nor checked, one per line.',
				'recommended' => 'Only ones whose names must stay here',
				'why'         => 'A vulnerability in a plugin on this list is never reported to you.',
				'default'     => 'None',
				'doc'         => 'vulnerabilities',
			),
			'tfwp_vuln_approval'         => array(
				'title'       => 'Only send approved software',
				'what'        => 'Limits the vulnerability check to WordPress, plugins and themes hosted on wordpress.org and those you approve by folder name.',
				'recommended' => 'On if the names of private software should stay here',
				'why'         => 'What is not approved is not sent, and no vulnerability in it is reported to you.',
				'default'     => 'Off',
				'doc'         => 'vulnerabilities',
			),
			'tfwp_vuln_email'            => array(
				'title'       => 'Email me about new vulnerabilities',
				'what'        => 'Sends one email when something installed is found to have a known vulnerability.',
				'recommended' => 'On',
				'why'         => 'Otherwise a finding waits until somebody opens the Overview.',
				'default'     => 'Off',
				'doc'         => 'vulnerabilities',
			),
			'tfwp_summary_recipients'    => array(
				'title'       => 'Send emails to',
				'what'        => 'Who receives the weekly summary and the vulnerability email. Addresses separated by commas.',
				'recommended' => 'A mailbox somebody reads',
				'why'         => 'Left empty, the emails go to the site administrator address, which on many sites nobody reads.',
				'default'     => 'Site administrator address',
				'doc'         => 'operations',
			),
			'tfwp_log_max_rows'          => array(
				'title'       => 'Activity log size',
				'what'        => 'How many rows the activity log keeps before the oldest are removed. Daily totals are kept for over a year whatever this is.',
				'recommended' => '5000',
				'why'         => 'Raise it, to 20000 for example, if the log on a busy site covers less than a day.',
				'default'     => '5000',
				'doc'         => 'admin-screens',
			),
			'tfwp_event_retention_days'  => array(
				'title'       => 'Keep jail hits for',
				'what'        => 'How many days of jail hits the admin screens can show. The jails themselves only look at the last few minutes.',
				'recommended' => '7 days',
				'why'         => 'It only changes how far back you can look. Longer makes the table larger.',
				'default'     => '7 days',
				'doc'         => 'jails',
			),

			// Allowlist.
			'tfwp_allowlist'             => array(
				'title'       => 'Never blocked',
				'what'        => 'Addresses and ranges that pass every check, whatever the blocklist, the jails or the country rule say. One address or CIDR per line.',
				'recommended' => 'Your fixed addresses only',
				'why'         => 'Add the office address you manage the site from and services that must always get through, such as an uptime monitor. Keep it short: an address on this list skips every check.',
				'default'     => 'Your address at activation, unless it may be a proxy',
				'doc'         => 'firewall',
			),

			// Login protection.
			'tfwp_two_factor'            => array(
				'title'       => 'Two-factor authentication',
				'what'        => 'A six-digit code from an authenticator app, asked for after the password. Each user switches it on for their own account in their profile.',
				'recommended' => 'On for every administrator',
				'why'         => 'A stolen or guessed password is then not enough to sign in. Editors and shop managers should have it too.',
				'default'     => 'Off until a user enrols',
				'doc'         => 'login-security',
			),
			'tfwp_login_plain_errors'    => array(
				'title'       => 'One message for a wrong login',
				'what'        => 'Says "The username or password is incorrect" whichever of the two was wrong.',
				'recommended' => 'On',
				'why'         => 'WordPress otherwise confirms which usernames exist, which is half of what an attacker needs.',
				'default'     => 'On',
				'doc'         => 'login-security',
			),
			'tfwp_login_attempts_notice' => array(
				'title'       => 'Warn before a lockout',
				'what'        => 'After a failed login, says how many attempts are left, and tells a locked-out visitor how long to wait.',
				'recommended' => 'On',
				'why'         => 'It saves real users from locking themselves out and from asking you why they cannot sign in.',
				'default'     => 'On',
				'doc'         => 'login-security',
			),
			'tfwp_login_challenge'       => array(
				'title'       => 'Challenge on the login form',
				'what'        => 'Adds Cloudflare Turnstile to the login, registration and lost-password forms. Needs the two Turnstile keys in wp-config.php.',
				'recommended' => 'On, once the keys are set',
				'why'         => 'It stops automated login attempts that come from thousands of addresses, which no per-address limit can catch. If Cloudflare cannot be reached, the form still works.',
				'default'     => 'Off',
				'doc'         => 'login-security',
			),
			'tfwp_xmlrpc_off'            => array(
				'title'       => 'Turn off XML-RPC',
				'what'        => 'Refuses every XML-RPC method that needs a login, using the WordPress xmlrpc_enabled filter. Jetpack, the WordPress mobile apps and some publishing tools then stop working; pingbacks are still answered.',
				'recommended' => 'On, if nothing uses XML-RPC',
				'why'         => 'Switch it on if nothing you use connects over XML-RPC: it closes a second way to guess passwords. Check Jetpack and your publishing tools first.',
				'default'     => 'Off',
				'doc'         => 'login-security',
			),
			'tfwp_close_user_enum'       => array(
				'title'       => 'Close username listings',
				'what'        => 'Answers a signed-out request for ?author=N with "not found" and refuses signed-out visitors the REST users listing.',
				'recommended' => 'On, if visitors need no author list',
				'why'         => 'Switch it on if the site does not list its authors to visitors. A theme or block that reads the users listing stops showing them, and with plain permalinks the author pages stop working for signed-out visitors.',
				'default'     => 'Off',
				'doc'         => 'login-security',
			),

			// Country rule.
			'tfwp_country_mode'          => array(
				'title'       => 'List in use',
				'what'        => 'Which of the two country lists the rule uses. With the block list, the countries on it are turned away and everyone else is let in. With the allow list, only the countries on it are let in and every other country is turned away. Both lists are kept; only one is used.',
				'recommended' => 'Block list',
				'why'         => 'Choose the allow list when every user is in a few known countries: it stops attacks from everywhere else at once, but anyone travelling is refused until their country is added.',
				'default'     => 'Block list',
				'doc'         => 'country-rule',
			),
			'tfwp_blocked_countries'     => array(
				'title'       => 'Block list',
				'what'        => 'The countries that are turned away while the block list is in use. Start typing a name or a two-letter code to find a country. Empty means nobody is turned away.',
				'recommended' => 'Only countries nobody signs in from',
				'why'         => 'List a country only when you are sure no user, customer or colleague connects from it, including when travelling. Your own country is refused when you save.',
				'default'     => 'Empty',
				'doc'         => 'country-rule',
			),
			'tfwp_allowed_countries'     => array(
				'title'       => 'Allow list',
				'what'        => 'The only countries that are let in while the allow list is in use. Start typing a name or a two-letter code to find a country. Empty means the rule is off, never that nobody is let in.',
				'recommended' => 'Every country your users are in',
				'why'         => 'Include everywhere your users, customers and colleagues connect from, including when travelling. Your own country is added when you save.',
				'default'     => 'Empty',
				'doc'         => 'country-rule',
			),
			'tfwp_country_unknown'       => array(
				'title'       => 'Country not known',
				'what'        => 'Turns away a visitor whose country is not known. Only applies while the allow list is in use, and needs Cloudflare or your web server as the source, with your proxy listed if the country comes in a header.',
				'recommended' => 'Off',
				'why'         => 'Switched on, nobody gets in without a stated country, which is the strictest rule. It also means that if the country stops arriving, every visitor is refused until you fix it or use the kill switch.',
				'default'     => 'Off',
				'doc'         => 'country-rule',
			),
			'tfwp_country_source'        => array(
				'title'       => 'Where the country comes from',
				'what'        => 'What tells the plugin which country a visitor is in: the Threatfeed server, Cloudflare, or a GeoIP module on your web server.',
				'recommended' => 'Cloudflare if the site is behind it',
				'why'         => 'Choose Cloudflare or your web server only when it reads "Seen on this request". A header is only believed from a proxy listed in TFWP_TRUSTED_PROXIES. Otherwise keep Threatfeed server, which needs no setup.',
				'default'     => 'Threatfeed server',
				'doc'         => 'country-rule',
			),
			'tfwp_country_scope'         => array(
				'title'       => 'Applies to',
				'what'        => 'Whether the country rule covers only logins, XML-RPC and REST writes, or every request to the site.',
				'recommended' => 'Logins, XML-RPC and REST writes only',
				'why'         => 'That stops login attacks and still lets people in those countries read the site. Every request also turns away readers and customers there, and needs Cloudflare or your web server as the source.',
				'default'     => 'Logins, XML-RPC and REST writes only',
				'doc'         => 'country-rule',
			),
			'tfwp_country_forms'         => array(
				'title'       => 'Comments and contact forms',
				'what'        => 'While Applies to is the login paths, also applies the country rule to comment and trackback posts and to the submissions of common contact-form plugins.',
				'recommended' => 'Off',
				'why'         => 'Switch it on when spam or abuse through forms comes from countries you already turn away. With the Threatfeed server as the source it asks the server about each address that posts, which also blocks a listed one.',
				'default'     => 'Off',
				'doc'         => 'country-rule',
			),

			// Crawler rule.
			'tfwp_crawler_groups'        => array(
				'title'       => 'Turn away',
				'what'        => 'Turns away crawlers that name themselves, in three groups: SEO and marketing crawlers, AI crawlers, and search engines other than Google, Bing and DuckDuckGo. Each group is ticked on its own.',
				'recommended' => 'Nothing ticked',
				'why'         => 'Tick a group only when those crawlers cost the site more than they bring. SEO and AI crawlers are safe to turn away on most sites. Tick other search engines only if nobody finds the site through them.',
				'default'     => 'Nothing ticked',
				'doc'         => 'firewall',
			),

			// Jails.
			'tfwp_jail_enabled'          => array(
				'title'       => 'Enabled',
				'what'        => 'Switches one detector on or off. A jail that is off counts nothing and bans nobody.',
				'recommended' => 'On, except Request rate',
				'why'         => 'Leave Request rate off until you have watched it in "Monitor only" and set its threshold above your busiest real visitor.',
				'default'     => 'On, except Request rate',
				'doc'         => 'jails',
			),
			'tfwp_jail_monitor_only'     => array(
				'title'       => 'Monitor only',
				'what'        => 'This one jail records what it would have banned and bans nobody, while the rest of the site enforces.',
				'recommended' => 'Off',
				'why'         => 'Tick it for a jail that is banning real visitors on this site, while you adjust its threshold.',
				'default'     => 'Off',
				'doc'         => 'jails',
			),
			'tfwp_jail_threshold'        => array(
				'title'       => 'Threshold',
				'what'        => 'The weighted number of hits from one address, inside the window, that gets it banned.',
				'recommended' => 'Keep the default',
				'why'         => 'Lower is stricter and bans more real visitors who mistype a password. Raise it for a jail that bans people it should not.',
				'default'     => 'Varies by jail',
				'doc'         => 'jails',
			),
			'tfwp_jail_window'           => array(
				'title'       => 'Window (s)',
				'what'        => 'The number of seconds over which hits are added up. Older hits no longer count.',
				'recommended' => 'Keep the default',
				'why'         => 'A longer window catches slow attacks and is harder on real users who try again later.',
				'default'     => 'Varies by jail',
				'doc'         => 'jails',
			),
			'tfwp_jail_ban_ttl'          => array(
				'title'       => 'Ban (s)',
				'what'        => 'How many seconds an address is banned for the first time it passes the threshold.',
				'recommended' => 'Keep the default',
				'why'         => 'Repeat offenders get longer bans through the escalation factor, so the first ban can stay short.',
				'default'     => 'Varies by jail',
				'doc'         => 'jails',
			),
			'tfwp_jail_ban_ttl_max'      => array(
				'title'       => 'Maximum ban (s)',
				'what'        => 'The longest a ban can grow to, however many times the address comes back.',
				'recommended' => '604800 (7 days)',
				'why'         => 'Addresses change hands, so a ban that never ends eventually blocks somebody innocent.',
				'default'     => '604800, Request rate 86400',
				'doc'         => 'jails',
			),
			'tfwp_jail_escalate'         => array(
				'title'       => 'Escalation factor',
				'what'        => 'Each time an address is banned again, its ban is multiplied by this number, up to the maximum.',
				'recommended' => '4',
				'why'         => 'With a one-hour first ban that gives 1 hour, 4 hours, 16 hours and so on. Set 1 to give the same ban every time.',
				'default'     => '4',
				'doc'         => 'jails',
			),

			// Edge export.
			'tfwp_export_targets'        => array(
				'title'       => 'Targets',
				'what'        => 'Also writes the blocklist to an nginx include file, a Cloudflare IP list, or both, so listed addresses are refused before WordPress runs.',
				'recommended' => 'None',
				'why'         => 'Switch a target on only if the site is attacked in volume and you manage the nginx server or the Cloudflare account. Each one needs setup outside WordPress first.',
				'default'     => 'None',
				'doc'         => 'edge-export',
			),
			'tfwp_export_nginx_path'     => array(
				'title'       => 'nginx include path',
				'what'        => 'The file the nginx target writes. It is shown here and set with TFWP_EXPORT_NGINX_PATH in wp-config.php.',
				'recommended' => 'A path outside the web root',
				'why'         => 'The default is under uploads, which the web server will serve to anyone who asks for it.',
				'default'     => 'Under uploads',
				'doc'         => 'edge-export',
			),
			'tfwp_export_nginx_cap'      => array(
				'title'       => 'nginx entry cap',
				'what'        => 'The most entries written to the nginx file. Anything beyond it is counted as skipped.',
				'recommended' => '250000',
				'why'         => 'nginx handles a list this size without trouble. Lower it only if reloads become slow.',
				'default'     => '250000',
				'doc'         => 'edge-export',
			),
			'tfwp_export_cf_cap'         => array(
				'title'       => 'Cloudflare entry cap',
				'what'        => 'The most entries sent to the Cloudflare list.',
				'recommended' => '10000',
				'why'         => 'Cloudflare rejects a list over your plan limit outright, so this must not be above the limit. It is 10,000 on a free plan.',
				'default'     => '10000',
				'doc'         => 'edge-export',
			),
			'tfwp_export_min_prefix_v4'  => array(
				'title'       => 'Shortest IPv4 prefix',
				'what'        => 'Ranges broader than this are never sent to nginx or Cloudflare. A smaller number means a larger range.',
				'recommended' => '8',
				'why'         => 'It stops one bad feed row from blocking a huge part of the internet at the edge, where there is no appeal. A higher number is a stricter guard.',
				'default'     => '8',
				'doc'         => 'edge-export',
			),
			'tfwp_export_min_prefix_v6'  => array(
				'title'       => 'Shortest IPv6 prefix',
				'what'        => 'The same guard for IPv6 ranges.',
				'recommended' => '32',
				'why'         => 'A /32 is one provider\'s whole allocation. Nothing broader should ever be blocked in one row.',
				'default'     => '32',
				'doc'         => 'edge-export',
			),
		);
	}

	/**
	 * One entry, or null when the field has no help.
	 *
	 * @param string $key Field name.
	 * @return array|null
	 */
	public static function item( $key ) {
		$items = self::items();
		return isset( $items[ $key ] ) ? $items[ $key ] : null;
	}

	/**
	 * The "i" button and the panel it opens, as escaped HTML.
	 *
	 * The panel opens on hover and on keyboard focus with no script at all;
	 * assets/admin.js adds opening by click, closing with Escape, and keeps
	 * the panel inside the window.
	 *
	 * @param string $key Field name.
	 * @return string Empty when the field has no help.
	 */
	public static function button( $key ) {
		$item = self::item( $key );
		if ( null === $item ) {
			return '';
		}

		$id  = 'tfwp-help-' . preg_replace( '/[^a-z0-9]+/', '-', strtolower( $key ) );
		$out = '<span class="tfwp-help">';

		$out .= '<button type="button" class="tfwp-help-btn" aria-expanded="false" aria-controls="' . esc_attr( $id ) . '"'
			. ' aria-label="' . esc_attr( 'About this setting: ' . $item['title'] ) . '"><span aria-hidden="true">i</span></button>';

		$out .= '<span class="tfwp-help-pop" id="' . esc_attr( $id ) . '" role="note">';
		$out .= '<strong class="tfwp-help-title">' . esc_html( $item['title'] ) . '</strong>';
		$out .= '<span class="tfwp-help-what">' . esc_html( $item['what'] ) . '</span>';
		$out .= '<span class="tfwp-help-rec"><span class="tfwp-help-key">Recommended</span> <strong>' . esc_html( $item['recommended'] ) . '</strong><br />' . esc_html( $item['why'] ) . '</span>';
		$out .= '<span class="tfwp-help-def"><span class="tfwp-help-key">Default</span> ' . esc_html( $item['default'] ) . '</span>';

		if ( '' !== $item['doc'] && class_exists( 'TFWP_Admin' ) ) {
			$pages = TFWP_Docs::pages();
			if ( isset( $pages[ $item['doc'] ] ) ) {
				$out .= '<a class="tfwp-help-more" href="' . esc_url( TFWP_Admin::docs_url( $item['doc'] ) ) . '">' . esc_html( 'Guide: ' . $pages[ $item['doc'] ]['title'] ) . '</a>';
			}
		}

		$out .= '</span></span>';

		return $out;
	}
}
