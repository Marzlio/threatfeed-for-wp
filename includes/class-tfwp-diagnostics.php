<?php
/**
 * A diagnostics file the site owner can download and hand to support.
 *
 * Most hosts give no shell, so the only way to learn what the plugin's own
 * tables hold is for the plugin to say so. The file is plain text and holds
 * counts, settings and timings only:
 *
 * - no API key, no secret and no wp-config constant value;
 * - no username, email address or request path;
 * - every URL in a stored error message is replaced before it is written;
 * - attacker addresses cut down to their network (first two numbers of an
 *   IPv4 address, first two groups of an IPv6 one).
 *
 * The one section that names the site gives its public hostname, its server
 * address and its trusted-proxy setup, which support needs to allow the site
 * through a firewall of its own.
 *
 * Nothing here writes to the database and nothing is sent anywhere: the file
 * goes to the browser of the administrator who asked for it.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Diagnostics {

	/** How far back the per-day tables go, in days. */
	const DAYS = 30;

	/* ---------------------------------------------------------------- output */

	/**
	 * Keep only DNS labels. Fall back to the private filename for IPs or invalid hosts.
	 *
	 * @param string|false|null $domain Optional configured site domain.
	 * @return string
	 */
	public static function filename( $domain = '' ) {
		$domain = strtolower( rtrim( (string) $domain, '.' ) );
		$label  = '';
		if ( strlen( $domain ) <= 180 && false !== strpos( $domain, '.' ) && ! filter_var( $domain, FILTER_VALIDATE_IP ) && filter_var( $domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME ) ) {
			$label = $domain . '-';
		}
		return 'threatfeed-diagnostics-' . $label . gmdate( 'Ymd-His' ) . '.txt';
	}

	/**
	 * Send the file to the browser and stop.
	 *
	 * @param string|false|null $domain Optional configured site domain.
	 */
	public static function download( $domain = '' ) {
		$sections = self::collect();
		$filename = self::filename( $domain );
		if ( ! preg_match( '/^threatfeed-diagnostics-\d{8}-\d{6}\.txt$/D', $filename ) ) {
			$local = get_option( 'tfwp_local_installation', array() );
			if ( isset( $local['id'] ) && wp_is_uuid( $local['id'], 4 ) ) {
				$sections['Installation']['Local support ID'] = $local['id'];
			}
		}
		$body = self::render( $sections );

		nocache_headers();
		header( 'Content-Type: text/plain; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		header( 'Content-Length: ' . strlen( $body ) );
		header( 'X-Content-Type-Options: nosniff' );

		echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- text/plain attachment, not HTML.
		exit;
	}

	/**
	 * Turn collected sections into the text file.
	 *
	 * @param array $sections title => rows. A row list is either key => value
	 *                        pairs or, under the key 'table', a list of rows
	 *                        that share their keys.
	 * @return string
	 */
	public static function render( array $sections ) {
		$out   = array();
		$out[] = 'Threatfeed WP diagnostics';
		$out[] = 'Counts, settings and timings, and how to identify this site: its hostname, server address and proxy setup.';
		$out[] = 'No keys, usernames, request paths or visitor addresses.';
		$out[] = 'Times are UTC.';

		foreach ( $sections as $title => $rows ) {
			$out[] = '';
			$out[] = '== ' . $title . ' ==';

			if ( ! is_array( $rows ) || empty( $rows ) ) {
				$out[] = '(nothing)';
				continue;
			}

			if ( isset( $rows['table'] ) && is_array( $rows['table'] ) ) {
				foreach ( self::table_lines( $rows['table'] ) as $line ) {
					$out[] = $line;
				}
				continue;
			}

			// Validated values about the site itself, which scrubbing would
			// otherwise remove.
			$verbatim = isset( $rows['verbatim'] ) && is_array( $rows['verbatim'] );
			if ( $verbatim ) {
				$rows = $rows['verbatim'];
			}

			$width = 0;
			foreach ( $rows as $key => $value ) {
				$width = max( $width, strlen( (string) $key ) );
			}
			foreach ( $rows as $key => $value ) {
				$text  = $verbatim ? trim( (string) preg_replace( '/\s+/', ' ', (string) $value ) ) : self::scalar( $value );
				$out[] = str_pad( (string) $key, $width ) . '  ' . ( '' === $text ? '-' : $text );
			}
		}

		return implode( "\n", $out ) . "\n";
	}

	/**
	 * @param array[] $rows
	 * @return string[]
	 */
	private static function table_lines( array $rows ) {
		if ( empty( $rows ) ) {
			return array( '(nothing)' );
		}

		$columns = array_keys( (array) reset( $rows ) );
		$widths  = array();
		foreach ( $columns as $column ) {
			$widths[ $column ] = strlen( (string) $column );
		}

		$cells = array();
		foreach ( $rows as $row ) {
			$line = array();
			foreach ( $columns as $column ) {
				$text              = self::scalar( isset( $row[ $column ] ) ? $row[ $column ] : '' );
				$line[ $column ]   = $text;
				$widths[ $column ] = max( $widths[ $column ], strlen( $text ) );
			}
			$cells[] = $line;
		}

		$lines  = array();
		$header = array();
		foreach ( $columns as $column ) {
			$header[] = str_pad( (string) $column, $widths[ $column ] );
		}
		$lines[] = rtrim( implode( '  ', $header ) );

		foreach ( $cells as $line ) {
			$padded = array();
			foreach ( $columns as $column ) {
				$padded[] = str_pad( $line[ $column ], $widths[ $column ] );
			}
			$lines[] = rtrim( implode( '  ', $padded ) );
		}

		return $lines;
	}

	/**
	 * One value as one line of text, with anything that names a place removed.
	 *
	 * @param mixed $value
	 * @return string
	 */
	public static function scalar( $value ) {
		if ( is_bool( $value ) ) {
			return $value ? 'yes' : 'no';
		}
		if ( null === $value ) {
			return '-';
		}
		if ( is_array( $value ) ) {
			$value = implode( ', ', array_map( 'strval', $value ) );
		}

		return self::scrub( (string) $value );
	}

	/**
	 * Remove URLs, host names, email addresses and file paths from free text
	 * such as a stored error message, and keep it on one line.
	 *
	 * @param string $text
	 * @return string
	 */
	public static function scrub( $text ) {
		$text = preg_replace( '/\s+/', ' ', (string) $text );
		$text = preg_replace( '#[a-z][a-z0-9+.-]*://[^\s"\'<>)]+#i', '<url>', $text );
		$text = preg_replace( '/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i', '<email>', $text );
		$text = preg_replace( '#(?<![\w<])(?:[A-Za-z]:)?(?:[\\\\/][\w.@-]+){2,}[\\\\/]?#', '<path>', $text );
		$text = preg_replace( '/\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,24})\b(?::\d+)?/i', '<host>', $text );

		return trim( substr( (string) $text, 0, 300 ) );
	}

	/**
	 * An address cut down to the network it is in.
	 *
	 * @param string $ip
	 * @return string
	 */
	public static function mask_ip( $ip ) {
		$ip = trim( (string) $ip );

		if ( preg_match( '/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/', $ip, $m ) ) {
			return $m[1] . '.' . $m[2] . '.x.x';
		}
		if ( false !== strpos( $ip, ':' ) ) {
			$groups = explode( ':', $ip );
			$first  = ( '' === $groups[0] ) ? '0' : $groups[0];
			$second = ( isset( $groups[1] ) && '' !== $groups[1] ) ? $groups[1] : '0';
			return $first . ':' . $second . ':x';
		}

		return 'x';
	}

	/**
	 * A Unix time as a UTC date and time, or "never".
	 *
	 * @param int $timestamp
	 * @return string
	 */
	public static function utc( $timestamp ) {
		$timestamp = (int) $timestamp;
		return ( $timestamp > 0 ) ? gmdate( 'Y-m-d H:i', $timestamp ) : 'never';
	}

	/* ------------------------------------------------------------- heartbeat */

	/**
	 * Three figures the server is sent with each check-in, so staff can see
	 * whether the jails on a site are tripping without asking for this file.
	 *
	 * @return array {jail_strikes_7d, jail_bans_7d, reports_queued_7d, reports_accepted_7d}
	 */
	public static function jail_week() {
		global $wpdb;

		$cutoff = time() - 7 * DAY_IN_SECONDS;
		$out    = array(
			'jail_strikes_7d'   => 0,
			'jail_bans_7d'      => 0,
			'reports_queued_7d' => 0,
		);

		$tables = array(
			'jail_strikes_7d'   => TFWP_Install::table( 'events' ),
			'jail_bans_7d'      => TFWP_Install::table( 'bans' ),
			'reports_queued_7d' => TFWP_Install::table( 'report_queue' ),
		);

		$suppress = $wpdb->suppress_errors( true );
		foreach ( $tables as $key => $table ) {
			if ( '' === $table ) {
				continue;
			}
			if ( 'reports_queued_7d' === $key && ! TFWP_Install::table_exists( 'report_queue' ) ) {
				$out[ $key ] = null;
				continue;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- custom table, name from $wpdb->prefix.
			$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE created_at >= %d", $cutoff ) );
			if ( 'reports_queued_7d' === $key && ( null === $count || ! is_numeric( $count ) ) ) {
				$out[ $key ] = null;
				continue;
			}
			$out[ $key ] = (int) $count;
		}
		$wpdb->suppress_errors( $suppress );

		// Sent rows leave the queue, so the table alone reads as zero on a site
		// that reports all week. The daily counter remembers them.
		$week                       = class_exists( 'TFWP_Reporter' ) ? TFWP_Reporter::week_counts() : array(
			'queued'   => 0,
			'accepted' => 0,
		);
		$out['reports_accepted_7d'] = (int) $week['accepted'];
		if ( null !== $out['reports_queued_7d'] ) {
			$out['reports_queued_7d'] = max( $out['reports_queued_7d'], (int) $week['queued'] );
		}

		return $out;
	}

	/* ------------------------------------------------------------ collection */

	/**
	 * Everything the file holds, as sections.
	 *
	 * @return array
	 */
	public static function collect() {
		global $wp_version, $wpdb;

		$sections = array();

		$local                    = get_option( 'tfwp_local_installation', array() );
		$sections['Installation'] = array(
			'Diagnostics schema'     => 2,
			'Version first observed' => ( $local['version'] ?? '' ) === TFWP_VERSION ? self::utc( $local['since'] ?? 0 ) : 'unknown',
			'Generated'              => self::utc( time() ),
			'Plugin version'         => defined( 'TFWP_VERSION' ) ? TFWP_VERSION : '?',
			'WordPress'              => isset( $wp_version ) ? (string) $wp_version : '?',
			'PHP'                    => PHP_VERSION,
			'Database'               => method_exists( $wpdb, 'db_version' ) ? (string) $wpdb->db_version() : '?',
			'Multisite'              => function_exists( 'is_multisite' ) && is_multisite(),
			'Mode'                   => TFWP_Settings::mode(),
			'Confidence floor'       => TFWP_Settings::min_confidence(),
			'Kill switch on'         => TFWP_Failsafe::is_disabled(),
			'API address set'        => '' !== TFWP_Settings::api_url_source(),
			'API key set'            => '' !== TFWP_Settings::api_key_source(),
			'API address from'       => self::place( TFWP_Settings::api_url_source() ),
			'API key from'           => self::place( TFWP_Settings::api_key_source() ),
			'Saved key sealed by'    => 'none' === TFWP_Connection::get()['state'] ? '-' : ( 'unreadable' === TFWP_Connection::get()['state'] ? 'unreadable' : TFWP_Connection::protected_by() ),
			'Must-use loader'        => defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/tfwp-loader.php' ),
			'Trusted proxies set'    => ! empty( TFWP_Settings::trusted_proxies() ),
			'Memory limit'           => (string) ini_get( 'memory_limit' ),
			'Max execution time'     => (string) ini_get( 'max_execution_time' ),
		);

		$sync                       = TFWP_Sync::state();
		$age                        = TFWP_Sync::feed_age();
		$sections['Blocklist sync'] = array(
			'Ranges stored'      => TFWP_Store::count(),
			'Last import'        => self::utc( $sync['last_run'] ),
			'Last checked'       => self::utc( $sync['last_checked'] ),
			'Last successful'    => self::utc( $sync['last_success'] ),
			'Last status'        => (string) $sync['last_status'],
			'Last error'         => (string) $sync['last_error'],
			'Failed in a row'    => (int) $sync['failures'],
			'Feed age (seconds)' => ( null === $age ) ? 'unknown' : (int) $age,
			'Stale'              => TFWP_Sync::is_stale(),
			'Verified'           => (bool) $sync['verified'],
			'Unparseable lines'  => (int) $sync['last_skipped'],
			'Duration (seconds)' => round( (float) $sync['duration'], 2 ),
		);
		if ( class_exists( 'TFWP_Watch' ) ) {
			$watch = TFWP_Watch::state();

			$sections['Blocklist sync']['Watch list entries'] = TFWP_Watch::entries();
			$sections['Blocklist sync']['Watch list status']  = TFWP_Watch::enabled() ? (string) $watch['last_status'] : 'off';
			$sections['Blocklist sync']['Watch list synced']  = self::utc( (int) TFWP_Watch::synced_at() );
			$sections['Blocklist sync']['Watch list error']   = (string) $watch['last_error'];
		}

		$sections['Last successful full import']        = $sync['import_metrics'] ?? array( 'Measurements' => 'pending next full import' );
		$sections['Recent feed checks, UTC (up to 32)'] = array( 'table' => array_reverse( (array) ( $sync['sync_history'] ?? array() ) ) );

		$breakers = array();
		foreach ( array( 'feed', 'lookup', 'report' ) as $bucket ) {
			if ( TFWP_API::breaker_open( $bucket ) ) {
				$breakers[] = $bucket;
			}
		}
		$heartbeat                                     = TFWP_Heartbeat::state();
		$sections['Recent heartbeats, UTC (up to 32)'] = array( 'table' => array_reverse( (array) ( $heartbeat['history'] ?? array() ) ) );
		$sections['Server contact']                    = array(
			'Heartbeat on'           => TFWP_Heartbeat::is_enabled(),
			'Heartbeat last attempt' => self::utc( $heartbeat['last_attempt'] ),
			'Heartbeat last success' => self::utc( $heartbeat['last_success'] ),
			'Heartbeat last message' => (string) $heartbeat['last_message'],
			'Circuit breakers open'  => empty( $breakers ) ? 'none' : implode( ', ', $breakers ),
			'Live lookups on'        => (bool) TFWP_Settings::get( 'lookup_enabled', 1 ),
		);

		$report                                        = TFWP_Reporter::state();
		$oldest                                        = TFWP_Reporter::oldest_pending_age();
		$sections['Reporting']                         = array(
			'Enabled'                           => TFWP_Reporter::is_enabled(),
			'Waiting to send'                   => TFWP_Reporter::queue_size(),
			'Oldest waiting (seconds)'          => ( null === $oldest ) ? '-' : (int) $oldest,
			'Last flush'                        => self::utc( $report['last_run'] ),
			'Last successful flush'             => self::utc( $report['last_success'] ),
			'Sent in last successful flush'     => (int) $report['last_sent'],
			'Accepted in last successful flush' => (int) $report['last_accepted'],
			'Rejected in last successful flush' => (int) $report['last_rejected'],
			'Last error'                        => (string) $report['last_error'],
			'Block counts sent to server'       => TFWP_Stats::reporting_enabled(),
			'Block counts waiting to send'      => TFWP_Stats::pending_hits(),
		);
		$week_jails                                    = self::jail_week();
		$sections['Reporting']['Jail strikes, 7 days'] = (int) $week_jails['jail_strikes_7d'];
		$sections['Reporting']['Jail bans, 7 days']    = (int) $week_jails['jail_bans_7d'];
		$sections['Reporting']['Reports queued, 7 days']   = $week_jails['reports_queued_7d'];
		$sections['Reporting']['Reports accepted, 7 days'] = (int) ( $week_jails['reports_accepted_7d'] ?? 0 );
		$sections['Reporting']['Held report batches']      = count( TFWP_Reporter::held() );

		$sections['Recent report batches, UTC (up to 32)'] = array( 'table' => array_reverse( (array) ( $report['flush_history'] ?? array() ) ) );
		$sections['Report queue by category']              = array( 'table' => self::queue_by_category() );

		$jails = array();
		foreach ( TFWP_Jail_Manager::activity( 7 * DAY_IN_SECONDS ) as $name => $row ) {
			$jails[] = array(
				'jail'      => $name,
				'enabled'   => (bool) $row['enabled'],
				'enforces'  => (bool) $row['enforces'],
				'threshold' => (int) $row['threshold'],
				'window_s'  => (int) $row['window'],
				'ban_s'     => (int) $row['ban_ttl'],
				'strikes'   => (int) $row['hits'],
				'weight'    => (int) $row['weight'],
				'addresses' => (int) $row['addresses'],
				'bans'      => (int) $row['bans'],
				'last_seen' => self::utc( $row['last_seen'] ),
			);
		}
		$sections['Jails, last 7 days'] = array( 'table' => $jails );

		$counts                = TFWP_Jail_Manager::counts();
		$sections['Ban table'] = array(
			'Active now'               => (int) $counts['bans_active'],
			'Made in the last 24 h'    => (int) $counts['bans_24h'],
			'Rows stored'              => (int) $counts['bans_stored'],
			'Strikes in the last 24 h' => (int) $counts['events_24h'],
			'Strikes kept for (days)'  => (int) round( TFWP_Settings::event_retention() / DAY_IN_SECONDS ),
			'Last cleanup'             => self::utc( $counts['last_cleanup'] ),
		);

		$sections['Jail strikes per day (as far back as they are kept)'] = array(
			'table' => self::per_day( 'events', 'jail', 'strikes' ),
		);
		$sections['Bans per day (as far back as they are kept)']         = array(
			'table' => self::per_day( 'bans', 'jail', 'bans' ),
		);

		$blocks = array();
		foreach ( TFWP_Stats::series( self::DAYS ) as $day => $hits ) {
			$day      = (string) $day;
			$blocks[] = array(
				'day'    => substr( $day, 0, 4 ) . '-' . substr( $day, 4, 2 ) . '-' . substr( $day, 6, 2 ),
				'blocks' => (int) $hits,
			);
		}
		$sections[ 'Firewall blocks per day, last ' . self::DAYS . ' days' ] = array( 'table' => $blocks );

		$week                                = TFWP_Stats::totals( 7 );
		$sections['Firewall blocks, 7 days'] = array(
			'Blocked'             => (int) $week['blocked'],
			'Would have blocked'  => (int) $week['would_block'],
			'Different addresses' => TFWP_Stats::address_count( time() - 7 * DAY_IN_SECONDS ),
		);

		$top = array();
		foreach ( TFWP_Stats::top_ips( 15, time() - 7 * DAY_IN_SECONDS ) as $row ) {
			$top[] = array(
				'network'   => self::mask_ip( $row['ip_text'] ),
				'source'    => (string) $row['source'],
				'hits'      => (int) $row['hits'],
				'last_seen' => self::utc( $row['last_seen'] ),
			);
		}
		$sections['Most blocked networks, 7 days'] = array( 'table' => $top );

		$sections['Decision log per day, last 14 days'] = array( 'table' => self::log_per_day() );

		$cron    = TFWP_Cron::state();
		$tasks   = array(
			'WP-Cron disabled in wp-config'     => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
			'Plugin ran its own schedule (24h)' => TFWP_Cron::recently_rescued(),
			'Own schedule last run'             => self::utc( $cron['last_run'] ),
			'Own schedule runs'                 => (int) $cron['runs'],
		);
		$overdue = 0;
		foreach ( TFWP_Cron::HOOKS as $hook ) {
			$next = (int) wp_next_scheduled( $hook );
			if ( $next < 1 ) {
				$tasks[ 'Next ' . $hook ] = 'not scheduled';
			} else {
				$late = time() - $next;
				if ( $late > TFWP_Cron::OVERDUE ) {
					++$overdue;
				}
				$tasks[ 'Next ' . $hook ] = self::utc( $next ) . ( $late > 0 ? ' (overdue by ' . $late . ' s)' : '' );
			}
		}
		$tasks['Tasks overdue by more than 20 minutes'] = $overdue;
		$sections['Scheduled tasks']                    = $tasks;

		$sizes = array();
		foreach ( array_keys( TFWP_Install::TABLES ) as $short ) {
			$sizes[ $short ] = TFWP_Store::table_count( $short );
		}
		$sections['Table rows'] = $sizes;

		$update              = TFWP_Updater::status();
		$sections['Updates'] = array(
			'Installed'       => (string) $update['installed'],
			'Latest release'  => ( '' === (string) $update['latest'] ) ? 'unknown' : (string) $update['latest'],
			'Update waiting'  => (bool) $update['newer'],
			'Updates off'     => (bool) $update['disabled'],
			'Last check note' => (string) $update['error'],
		);

		$findings = class_exists( 'TFWP_Vulnerabilities' ) ? TFWP_Vulnerabilities::findings() : array();
		$severity = array_fill_keys( array( 'critical', 'high', 'medium', 'low', 'unknown' ), 0 );
		foreach ( $findings as $finding ) {
			$key = strtolower( (string) ( $finding['severity'] ?? '' ) );
			++$severity[ isset( $severity[ $key ] ) ? $key : 'unknown' ];
		}
		$sections['Current findings by severity'] = $severity;
		$sections['Other']                        = array(
			'Vulnerable items found' => count( $findings ),
			'Users with two-factor'  => class_exists( 'TFWP_Login' ) ? TFWP_Login::enrolled_count() : 0,
			'Edge export targets'    => empty( TFWP_Export::targets() ) ? 'none' : implode( ', ', TFWP_Export::targets() ),
			'Allowlist entries'      => count( (array) TFWP_Settings::allowlist() ),
		);

		// What support needs to allow this site through a firewall of its own. It
		// is about the site, never about a visitor, and is written as it is.
		$identity                  = TFWP_Heartbeat::identity();
		$sections['Site identity'] = array(
			'verbatim' => array(
				'Public hostname'      => $identity['site_hostname'],
				'Server address'       => $identity['server_addr'],
				'Trusted proxies set'  => empty( TFWP_Settings::trusted_proxies() ) ? 'no' : 'yes',
				'Forwarded header'     => $identity['proxy_header'],
				'Trusted proxy ranges' => $identity['proxy_ranges'],
			),
		);

		$sections['Settings'] = self::settings( TFWP_Settings::all() );

		$rows = array();
		foreach ( TFWP_Jail_Manager::jails() as $name => $jail ) {
			$rows[] = array(
				'jail'         => (string) $name,
				'enabled'      => (bool) $jail->is_enabled(),
				'monitor_only' => (bool) $jail->config( 'monitor_only', 0 ),
				'threshold'    => (int) $jail->threshold(),
				'window_s'     => (int) $jail->window(),
				'ban_s'        => (int) $jail->ban_ttl(),
				'ban_max_s'    => (int) $jail->ban_ttl_max(),
				'escalate'     => (int) $jail->config( 'escalate', 4 ),
			);
		}
		$sections['Jail settings'] = array( 'table' => $rows );

		$sections['Set in wp-config.php'] = self::constants();

		return $sections;
	}

	/** Settings whose value is one of a few fixed words, or a name the administrator chose from a list. */
	const PLAIN_SETTINGS = array( 'mode', 'sync_interval', 'release_channel', 'country_mode', 'country_unknown', 'country_scope', 'country_source', 'country_header' );

	/** Settings that are lists of short codes, safe to print. */
	const CODE_LISTS = array( 'blocked_countries', 'allowed_countries', 'crawler_groups', 'export_targets' );

	/**
	 * The stored settings, as they can be shown.
	 *
	 * Written to refuse by default. A number or an on/off value is printed. A
	 * word is printed only for the settings named above, whose values are fixed
	 * choices. Every other text is reduced to "set" or "empty", and every other
	 * list to how many entries it has: the allowlist holds addresses, the
	 * recipients are people, and a setting added later might hold anything.
	 *
	 * @param array $all TFWP_Settings::all().
	 * @return array<string,mixed>
	 */
	public static function settings( array $all ) {
		$out = array();

		foreach ( $all as $key => $value ) {
			$key = (string) $key;

			if ( 'jails' === $key ) {
				// Has its own table, with the jail's defaults filled in.
				continue;
			}

			if ( in_array( $key, self::CODE_LISTS, true ) ) {
				$codes = array();
				foreach ( is_array( $value ) ? $value : explode( ',', (string) $value ) as $code ) {
					$code = trim( (string) $code );
					if ( preg_match( '/^[A-Za-z0-9_-]{1,20}$/', $code ) ) {
						$codes[] = $code;
					}
				}
				$out[ $key ] = empty( $codes ) ? 'none' : implode( ' ', $codes );
			} elseif ( 'block_message' === $key ) {
				$out[ $key ] = ( 'Access denied.' === (string) $value ) ? 'default' : 'custom';
			} elseif ( is_array( $value ) ) {
				$out[ $key ] = count( $value ) . ( 1 === count( $value ) ? ' entry' : ' entries' );
			} elseif ( is_bool( $value ) || is_int( $value ) || is_float( $value ) || ( is_string( $value ) && preg_match( '/^-?\d{1,12}$/', $value ) ) ) {
				$out[ $key ] = is_bool( $value ) ? $value : (string) $value;
			} elseif ( in_array( $key, self::PLAIN_SETTINGS, true ) && preg_match( '/^[A-Za-z0-9_-]{1,64}$/', (string) $value ) ) {
				$out[ $key ] = (string) $value;
			} else {
				$out[ $key ] = ( '' === trim( (string) $value ) ) ? 'empty' : 'set';
			}
		}

		ksort( $out );

		return $out;
	}

	/**
	 * Where a connection value comes from, in words.
	 *
	 * @param string $source
	 * @return string
	 */
	private static function place( $source ) {
		if ( 'wp-config' === $source ) {
			return 'wp-config.php';
		}
		return 'settings' === $source ? 'settings screen' : '-';
	}

	/**
	 * Which wp-config.php constants are set. Never what they are set to,
	 * except the mode, which is one of two words.
	 *
	 * @return array<string,mixed>
	 */
	public static function constants() {
		$out = array();

		foreach ( array( 'TFWP_MODE', 'TFWP_ALLOWLIST', 'TFWP_TRUSTED_PROXIES', 'TFWP_CLIENT_IP_HEADER', 'TFWP_COUNTRY_HEADER', 'TFWP_COUNTRY_HEADER_TRUSTED', 'TFWP_ALLOW_HTTP_API', 'TFWP_DISABLE', 'TFWP_DISABLE_UPDATES', 'TFWP_UPDATE_PUBLIC_KEY', 'TFWP_DISABLE_2FA', 'TFWP_2FA_KEY', 'TFWP_TURNSTILE_SITE_KEY', 'TFWP_TURNSTILE_SECRET', 'TFWP_REPORT_ALERT_TO', 'TFWP_EXPORT_NGINX_PATH', 'TFWP_DATA_DIR' ) as $name ) {
			$held         = defined( $name ) ? constant( $name ) : null;
			$out[ $name ] = ! ( null === $held || false === $held || '' === $held || array() === $held );
		}

		if ( $out['TFWP_MODE'] ) {
			$out['TFWP_MODE'] = TFWP_Settings::mode();
		}

		return $out;
	}

	/**
	 * @return array[]
	 */
	private static function queue_by_category() {
		global $wpdb;

		$table = TFWP_Install::table( 'report_queue' );
		if ( '' === $table || ! TFWP_Install::table_exists( 'report_queue' ) ) {
			return array();
		}

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- custom table, name from $wpdb->prefix.
		$rows = $wpdb->get_results( "SELECT category, COUNT(*) AS total, SUM(sent_at = 0) AS waiting, SUM(sent_at > 0) AS sent, MAX(attempts) AS most_attempts, MIN(created_at) AS oldest, MAX(created_at) AS newest, MAX(sent_at) AS last_sent FROM {$table} GROUP BY category ORDER BY category", ARRAY_A );
		$wpdb->suppress_errors( $suppress );

		$out = array();
		foreach ( (array) $rows as $row ) {
			$out[] = array(
				'category'      => (string) $row['category'],
				'rows'          => (int) $row['total'],
				'waiting'       => (int) $row['waiting'],
				'sent'          => (int) $row['sent'],
				'most_attempts' => (int) $row['most_attempts'],
				'oldest_queued' => self::utc( $row['oldest'] ),
				'newest_queued' => self::utc( $row['newest'] ),
				'last_sent'     => self::utc( $row['last_sent'] ),
			);
		}

		return $out;
	}

	/**
	 * Rows per UTC day and per group, newest day first.
	 *
	 * @param string $short  Table short name.
	 * @param string $column Column to group by beside the day.
	 * @param string $label  Name of the count column in the output.
	 * @return array[]
	 */
	private static function per_day( $short, $column, $label ) {
		global $wpdb;

		$table = TFWP_Install::table( $short );
		if ( '' === $table || ! in_array( $column, array( 'jail', 'action' ), true ) ) {
			return array();
		}

		$cutoff   = time() - self::DAYS * DAY_IN_SECONDS;
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table from $wpdb->prefix, column from the list above.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT FLOOR(created_at / 86400) AS day, {$column} AS grp, COUNT(*) AS n
				 FROM {$table} WHERE created_at >= %d GROUP BY day, grp ORDER BY day DESC, grp ASC",
				$cutoff
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );

		$out = array();
		foreach ( (array) $rows as $row ) {
			$out[] = array(
				'day'   => gmdate( 'Y-m-d', (int) $row['day'] * 86400 ),
				$column => (string) $row['grp'],
				$label  => (int) $row['n'],
			);
		}

		return $out;
	}

	/**
	 * @return array[]
	 */
	private static function log_per_day() {
		global $wpdb;

		$table = TFWP_Install::table( 'log' );
		if ( '' === $table ) {
			return array();
		}

		$cutoff   = time() - 14 * DAY_IN_SECONDS;
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT FLOOR(created_at / 86400) AS day, action, mode, COUNT(*) AS n
				 FROM {$table} WHERE created_at >= %d GROUP BY day, action, mode ORDER BY day DESC, action ASC, mode ASC",
				$cutoff
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );

		$out = array();
		foreach ( (array) $rows as $row ) {
			$out[] = array(
				'day'    => gmdate( 'Y-m-d', (int) $row['day'] * 86400 ),
				'action' => (string) $row['action'],
				'mode'   => (string) $row['mode'],
				'count'  => (int) $row['n'],
			);
		}

		return $out;
	}
}
