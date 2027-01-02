<?php
/**
 * What the plugin has done, where the site owner will see it.
 *
 * Three views of the same counters TFWP_Stats keeps:
 *
 *   - a summary at the top of the Threatfeed status screen
 *   - a widget on the WordPress dashboard
 *   - an optional weekly email
 *
 * A firewall that works is silent, and a silent plugin is the first one
 * removed. None of this changes what is blocked; it is here so the work is
 * visible.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Dashboard {

	const SUMMARY_HOOK     = 'tfwp_weekly_summary';
	const SUMMARY_SCHEDULE = 'tfwp_weekly';
	const SUMMARY_STATE    = 'tfwp_summary_state';

	const WATCHED_LABEL = 'Seen from excluded countries (not blocked)';

	const SOURCE_LABELS = array(
		'blocklist'  => 'On the Threatfeed list',
		'lookup'     => 'Listed, found by a live lookup',
		'local_ban'  => 'Banned by this site',
		'country'    => 'Country rule',
		'rate_limit' => 'Rate limit',
		'crawler'    => 'Crawler rule',
	);

	public static function boot() {
		add_action( self::SUMMARY_HOOK, array( __CLASS__, 'send_summary' ) );
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'register_widget' ) );

		if ( wp_installing() ) {
			return;
		}

		// Scheduled only while the email is wanted, so a site that never
		// switches it on carries no extra cron entry.
		$scheduled = wp_next_scheduled( self::SUMMARY_HOOK );
		if ( self::summary_enabled() && ! $scheduled ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, self::SUMMARY_SCHEDULE, self::SUMMARY_HOOK );
		} elseif ( ! self::summary_enabled() && $scheduled ) {
			wp_clear_scheduled_hook( self::SUMMARY_HOOK );
		}
	}

	/* ------------------------------------------------------------- numbers */

	/**
	 * Everything the three views show, gathered once.
	 *
	 * @return array
	 */
	public static function summary() {
		$today = TFWP_Stats::totals( 1 );
		$week  = TFWP_Stats::totals( 7 );
		$month = TFWP_Stats::totals( 30 );

		$bans = class_exists( 'TFWP_Jail_Manager' ) ? TFWP_Jail_Manager::counts() : array();

		// Null until a watch list has been received, so a server without the
		// feed does not get a row of zeros.
		$watched = null;
		if ( class_exists( 'TFWP_Watch' ) && TFWP_Watch::available() ) {
			$watched = array(
				'today' => TFWP_Stats::watch_totals( 1 )['hits'],
				'week'  => TFWP_Stats::watch_totals( 7 )['hits'],
				'month' => TFWP_Stats::watch_totals( 30 )['hits'],
			);
		}

		return array(
			'watched'        => $watched,
			'enforcing'      => TFWP_Settings::is_enforcing(),
			'disabled'       => TFWP_Failsafe::is_disabled(),
			'today'          => $today['blocked'] + $today['would_block'],
			'week'           => $week['blocked'] + $week['would_block'],
			'month'          => $month['blocked'] + $month['would_block'],
			'week_blocked'   => $week['blocked'],
			'week_monitored' => $week['would_block'],
			'previous_week'  => TFWP_Stats::total_between( 7, 7 ),
			'by_source'      => $month['by_source'],
			'addresses_week' => TFWP_Stats::address_count( time() - 7 * DAY_IN_SECONDS ),
			'bans_active'    => isset( $bans['bans_active'] ) ? (int) $bans['bans_active'] : 0,
			'bans_24h'       => isset( $bans['bans_24h'] ) ? (int) $bans['bans_24h'] : 0,
			'list_size'      => TFWP_Store::count(),
		);
	}

	/**
	 * "Blocked" when enforcing, and the honest word when not.
	 */
	private static function verb( $enforcing ) {
		return $enforcing ? 'Blocked' : 'Would have blocked';
	}

	/* -------------------------------------------------------- status screen */

	/**
	 * The section at the top of the Threatfeed status screen.
	 */
	public static function render_overview() {
		$s      = self::summary();
		$verb   = self::verb( $s['enforcing'] );
		$series = TFWP_Stats::series( 30 );

		echo '<div class="tfwp-tiles">';
		self::tile( $verb . ' today', number_format_i18n( $s['today'] ) );
		self::tile( $verb . ', last 7 days', number_format_i18n( $s['week'] ), self::change_note( $s['week'], $s['previous_week'] ) );
		self::tile( $verb . ', last 30 days', number_format_i18n( $s['month'] ) );
		self::tile( 'Attacking addresses, 7 days', number_format_i18n( $s['addresses_week'] ) );
		self::tile( 'Bans in force', number_format_i18n( $s['bans_active'] ), number_format_i18n( $s['bans_24h'] ) . ' new in 24 hours' );
		self::tile( 'On the blocklist', number_format_i18n( $s['list_size'] ) );
		if ( null !== $s['watched'] ) {
			self::tile(
				self::WATCHED_LABEL . ', 7 days',
				number_format_i18n( $s['watched']['week'] ),
				sprintf( '%s today, %s in 30 days', number_format_i18n( $s['watched']['today'] ), number_format_i18n( $s['watched']['month'] ) )
			);
		}
		echo '</div>';

		self::chart( $series, $verb );

		$top = TFWP_Stats::top_ips( 10, time() - 7 * DAY_IN_SECONDS );
		if ( ! empty( $s['by_source'] ) || ! empty( $top ) ) {
			echo '<div class="tfwp-grid">';

			echo '<section class="tfwp-card is-flush"><header><h2>Most persistent addresses</h2><span class="tfwp-card-note">Last 7 days</span></header><div class="tfwp-card-body">';
			if ( empty( $top ) ) {
				echo '<div class="tfwp-empty">No address has come back yet.</div>';
			} else {
				echo '<table class="tfwp-table"><thead><tr><th>Address</th><th class="is-num">Requests</th><th>Why</th><th>Last seen</th></tr></thead><tbody>';
				foreach ( $top as $row ) {
					$source = (string) $row['source'];
					printf(
						'<tr><td><code>%s</code></td><td class="is-num">%s</td><td>%s</td><td><span title="%s">%s</span></td></tr>',
						esc_html( (string) $row['ip_text'] ),
						esc_html( number_format_i18n( (int) $row['hits'] ) ),
						esc_html( isset( self::SOURCE_LABELS[ $source ] ) ? self::SOURCE_LABELS[ $source ] : $source ),
						esc_attr( 'First seen ' . self::date( (int) $row['first_seen'] ) ),
						esc_html( self::date( (int) $row['last_seen'] ) )
					);
				}
				echo '</tbody></table>';
			}
			echo '</div><div class="tfwp-card-foot">Request totals are since each address was first seen. An IPv6 entry is the /64 network, counted as one attacker.</div></section>';

			echo '<section class="tfwp-card is-flush"><header><h2>Why requests were stopped</h2><span class="tfwp-card-note">Last 30 days</span></header><div class="tfwp-card-body">';
			if ( empty( $s['by_source'] ) ) {
				echo '<div class="tfwp-empty">Nothing yet.</div>';
			} else {
				echo '<table class="tfwp-table"><tbody>';
				arsort( $s['by_source'] );
				foreach ( $s['by_source'] as $source => $hits ) {
					printf(
						'<tr><td>%s</td><td class="is-num">%s</td></tr>',
						esc_html( isset( self::SOURCE_LABELS[ $source ] ) ? self::SOURCE_LABELS[ $source ] : $source ),
						esc_html( number_format_i18n( (int) $hits ) )
					);
				}
				echo '</tbody></table>';
			}
			echo '</div></section>';

			echo '</div>';
		}
	}

	private static function tile( $label, $value, $note = '' ) {
		echo '<div class="tfwp-tile">';
		echo '<div class="tfwp-tile-label">' . esc_html( $label ) . '</div>';
		echo '<div class="tfwp-tile-value">' . esc_html( $value ) . '</div>';
		if ( '' !== $note ) {
			echo '<div class="tfwp-tile-note">' . esc_html( $note ) . '</div>';
		}
		echo '</div>';
	}

	/**
	 * "12% more than the week before", or nothing when there is no week before.
	 */
	private static function change_note( $now, $before ) {
		$now    = (int) $now;
		$before = (int) $before;
		if ( $before < 1 ) {
			return '';
		}
		if ( $now === $before ) {
			return 'same as the week before';
		}
		$percent = (int) round( abs( $now - $before ) * 100 / $before );
		return sprintf( '%d%% %s than the week before', $percent, $now > $before ? 'more' : 'fewer' );
	}

	/**
	 * Thirty days as bars: one measure, one colour, hover for the figure, and
	 * the same numbers as a table underneath for anyone who cannot use the bars.
	 *
	 * @param array<int,int> $series
	 * @param string         $verb
	 */
	private static function chart( array $series, $verb ) {
		$max = max( 1, max( $series ) );

		echo '<section class="tfwp-card"><header><h2>' . esc_html( $verb . ' per day' ) . '</h2><span class="tfwp-card-note">Last 30 days</span></header><div class="tfwp-card-body">';

		if ( array_sum( $series ) < 1 ) {
			echo '<div class="tfwp-empty"><span class="dashicons dashicons-chart-bar" aria-hidden="true"></span>Nothing yet. Counting started when this version was installed, so the first figures appear with the next blocked request.</div>';
			echo '</div>';
			self::upstream_line();
			echo '</section>';
			return;
		}

		$height = 140;
		$days   = array_keys( $series );

		echo '<div class="tfwp-chart-peak">Peak: ' . esc_html( number_format_i18n( $max ) ) . ' in a day</div>';
		echo '<div class="tfwp-chart" role="img" aria-label="' . esc_attr( $verb . ' requests per day over the last 30 days. The figures are in the table below.' ) . '">';
		foreach ( $series as $day => $hits ) {
			$bar = ( $hits > 0 ) ? max( 2, (int) round( $hits * $height / $max ) ) : 0;
			printf(
				'<div class="tfwp-chart-slot" title="%s"><div class="tfwp-chart-bar" style="height:%dpx"></div></div>',
				esc_attr( self::day_label( $day ) . ': ' . number_format_i18n( $hits ) ),
				(int) $bar
			);
		}
		echo '</div>';
		echo '<div class="tfwp-chart-axis"><span>' . esc_html( self::day_label( $days[0] ) ) . '</span><span>' . esc_html( self::day_label( $days[ count( $days ) - 1 ] ) ) . '</span></div>';

		echo '<details style="margin-top:8px"><summary class="tfwp-chart-peak" style="cursor:pointer">Show as a table</summary>';
		echo '<table class="tfwp-table" style="max-width:320px"><thead><tr><th>Day</th><th class="is-num">Requests</th></tr></thead><tbody>';
		foreach ( array_reverse( $series, true ) as $day => $hits ) {
			printf( '<tr><td>%s</td><td class="is-num">%s</td></tr>', esc_html( self::day_label( $day ) ), esc_html( number_format_i18n( $hits ) ) );
		}
		echo '</tbody></table></details>';
		echo '</div>';
		self::upstream_line();
		echo '</section>';
	}

	/**
	 * Whether the server is being told, in one line.
	 */
	private static function upstream_line() {
		if ( ! TFWP_Stats::reporting_enabled() ) {
			echo '<div class="tfwp-card-foot">Block counts are kept on this site only: reporting them to Threatfeed is switched off.</div>';
			return;
		}

		$state = TFWP_Stats::state();
		if ( (int) $state['last_success'] > 0 ) {
			$line = sprintf(
				'Last told Threatfeed %s: %s addresses, %s requests.',
				self::date( (int) $state['last_success'] ),
				number_format_i18n( (int) $state['last_sent'] ),
				number_format_i18n( (int) $state['last_hits'] )
			);
		} else {
			$line = 'Threatfeed has not been sent any block counts yet.';
		}
		if ( '' !== (string) $state['last_error'] ) {
			$line .= ' Last problem: ' . (string) $state['last_error'];
		}

		echo '<div class="tfwp-card-foot">' . esc_html( $line ) . ' The listed addresses this site turns away are reported with a count, so the list reflects who is still attacking.</div>';
	}

	private static function day_label( $day ) {
		$day = (string) (int) $day;
		if ( 8 !== strlen( $day ) ) {
			return $day;
		}
		$time = gmmktime( 12, 0, 0, (int) substr( $day, 4, 2 ), (int) substr( $day, 6, 2 ), (int) substr( $day, 0, 4 ) );
		return gmdate( 'j M', $time );
	}

	private static function date( $timestamp ) {
		if ( $timestamp < 1 ) {
			return 'never';
		}
		return function_exists( 'wp_date' ) ? (string) wp_date( 'j M H:i', $timestamp ) : gmdate( 'j M H:i', $timestamp );
	}

	/* ----------------------------------------------------- dashboard widget */

	public static function register_widget() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		wp_add_dashboard_widget( 'tfwp_dashboard', 'Threatfeed', array( __CLASS__, 'render_widget' ) );
	}

	public static function render_widget() {
		$s    = self::summary();
		$verb = self::verb( $s['enforcing'] );

		if ( $s['disabled'] ) {
			echo '<p><strong>Switched off.</strong> The kill switch is on, so nothing is blocked.</p>';
		} elseif ( ! $s['enforcing'] ) {
			echo '<p><strong>Monitor mode.</strong> Attacks are recognised and let through.</p>';
		}

		echo '<ul style="margin:0">';
		printf( '<li>%s today: <strong>%s</strong></li>', esc_html( $verb ), esc_html( number_format_i18n( $s['today'] ) ) );
		printf( '<li>%s in the last 7 days: <strong>%s</strong></li>', esc_html( $verb ), esc_html( number_format_i18n( $s['week'] ) ) );
		printf( '<li>Attacking addresses in the last 7 days: <strong>%s</strong></li>', esc_html( number_format_i18n( $s['addresses_week'] ) ) );
		printf( '<li>Bans in force: <strong>%s</strong></li>', esc_html( number_format_i18n( $s['bans_active'] ) ) );
		if ( null !== $s['watched'] ) {
			printf( '<li>%s in the last 7 days: <strong>%s</strong></li>', esc_html( self::WATCHED_LABEL ), esc_html( number_format_i18n( $s['watched']['week'] ) ) );
		}
		echo '</ul>';

		$findings = class_exists( 'TFWP_Vulnerabilities' ) ? count( TFWP_Vulnerabilities::findings() ) : 0;
		if ( $findings > 0 ) {
			printf( '<p><strong>%s</strong></p>', esc_html( sprintf( '%d installed item%s a known vulnerability. Update to fix.', $findings, 1 === $findings ? ' has' : 's have' ) ) );
		}

		printf( '<p><a href="%s">Open Threatfeed</a></p>', esc_url( admin_url( 'admin.php?page=threatfeed-wp' ) ) );
	}

	/* -------------------------------------------------------- weekly email */

	public static function summary_enabled() {
		return (bool) TFWP_Settings::get( 'summary_email', 0 ) && ! empty( self::summary_recipients() );
	}

	/**
	 * Who gets the weekly email. The site's admin address unless others are named.
	 *
	 * @return string[]
	 */
	public static function summary_recipients() {
		$raw = (string) TFWP_Settings::get( 'summary_recipients', '' );
		if ( '' === trim( $raw ) ) {
			$raw = (string) get_option( 'admin_email', '' );
		}

		$found = array();
		foreach ( preg_split( '/[\s,;]+/', $raw ) as $candidate ) {
			$candidate = trim( (string) $candidate );
			if ( '' !== $candidate && is_email( $candidate ) ) {
				$found[] = $candidate;
			}
		}

		return array_values( array_unique( $found ) );
	}

	/**
	 * Subject and body of the weekly email.
	 *
	 * @return array{subject:string,body:string}
	 */
	public static function compose_summary() {
		$s    = self::summary();
		$host = TFWP_API::source_host();
		$verb = self::verb( $s['enforcing'] );

		$lines   = array();
		$lines[] = sprintf( 'Threatfeed on %s, the last 7 days', $host );
		$lines[] = '';

		if ( $s['disabled'] ) {
			$lines[] = 'THE PLUGIN IS SWITCHED OFF. The kill switch is on, so nothing is being blocked.';
			$lines[] = '';
		} elseif ( ! $s['enforcing'] ) {
			$lines[] = 'The plugin is in monitor mode: attacks are recognised and let through.';
			$lines[] = 'Switch to Enforce under Threatfeed > Settings to turn them away.';
			$lines[] = '';
		}

		$change  = self::change_note( $s['week'], $s['previous_week'] );
		$lines[] = sprintf( '%s: %s requests%s', $verb, number_format_i18n( $s['week'] ), '' === $change ? '' : ' (' . $change . ')' );
		$lines[] = sprintf( 'From: %s different addresses', number_format_i18n( $s['addresses_week'] ) );
		if ( null !== $s['watched'] ) {
			$lines[] = sprintf( '%s: %s requests', self::WATCHED_LABEL, number_format_i18n( $s['watched']['week'] ) );
		}
		$lines[] = sprintf( 'Bans in force now: %s', number_format_i18n( $s['bans_active'] ) );
		$lines[] = sprintf( 'Addresses on the list: %s', number_format_i18n( $s['list_size'] ) );

		$week = TFWP_Stats::totals( 7 );
		if ( ! empty( $week['by_source'] ) ) {
			$lines[] = '';
			$lines[] = 'Why they were stopped:';
			arsort( $week['by_source'] );
			foreach ( $week['by_source'] as $source => $hits ) {
				$lines[] = sprintf(
					'  %s: %s',
					isset( self::SOURCE_LABELS[ $source ] ) ? self::SOURCE_LABELS[ $source ] : $source,
					number_format_i18n( (int) $hits )
				);
			}
		}

		$top = TFWP_Stats::top_ips( 5, time() - 7 * DAY_IN_SECONDS );
		if ( ! empty( $top ) ) {
			$lines[] = '';
			$lines[] = 'Most persistent addresses:';
			foreach ( $top as $row ) {
				$lines[] = sprintf( '  %s  %s requests', (string) $row['ip_text'], number_format_i18n( (int) $row['hits'] ) );
			}
		}

		$findings = class_exists( 'TFWP_Vulnerabilities' ) ? TFWP_Vulnerabilities::findings() : array();
		if ( ! empty( $findings ) ) {
			$lines[] = '';
			$lines[] = 'Attention: software on this site has a known vulnerability. Update it:';
			foreach ( array_slice( $findings, 0, 15 ) as $row ) {
				$lines[] = '  ' . TFWP_Vulnerabilities::describe( $row );
			}
		}

		if ( class_exists( 'TFWP_Sync' ) && TFWP_Sync::is_stale() ) {
			$lines[] = '';
			$lines[] = 'Attention: the list has not been refreshed recently. Open the Threatfeed screen to see why.';
		}

		$lines[] = '';
		$lines[] = 'Details: ' . admin_url( 'admin.php?page=threatfeed-wp' );
		$lines[] = 'To stop this email, untick "Weekly summary email" under Threatfeed > Settings.';

		return array(
			'subject' => sprintf( '[Threatfeed] %s: %s requests %s this week', $host, number_format_i18n( $s['week'] ), $s['enforcing'] ? 'blocked' : 'recognised' ),
			'body'    => implode( "\n", $lines ),
		);
	}

	/**
	 * Send the weekly email. Runs on the weekly cron hook.
	 *
	 * @param bool $force Send even when the setting is off (the "send me one now" button).
	 * @return bool
	 */
	public static function send_summary( $force = false ) {
		if ( true !== $force && ! self::summary_enabled() ) {
			return false;
		}

		$to = self::summary_recipients();
		if ( empty( $to ) ) {
			return false;
		}

		$mail = self::compose_summary();
		$sent = (bool) wp_mail( $to, $mail['subject'], $mail['body'] );

		update_option(
			self::SUMMARY_STATE,
			array(
				'last_attempt' => time(),
				'last_sent'    => $sent ? time() : 0,
			),
			false
		);

		return $sent;
	}
}
