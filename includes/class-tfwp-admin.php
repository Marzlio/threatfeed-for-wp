<?php
/**
 * The admin screens.
 *
 * Two pages: a status screen that answers "is this working, and what has it
 * done", and a settings screen. Every number shown here comes from the
 * accessors the other classes expose rather than from a query written locally,
 * so there is one definition of what "blocklist size" or "jail activity" means
 * and the screens cannot drift from the code that enforces.
 *
 * Two states get special treatment because both look like a broken plugin and
 * neither is:
 *
 * - Monitor mode never writes a ban row for a jail trip, because the firewall
 *   reads that table directly and a row in it is a block. An empty ban list on a
 *   monitoring site is usually correct, so it is labelled rather than left to be
 *   interpreted. A manual Block is the exception: it writes a row and 403s even
 *   in monitor mode.
 * - A wrong trusted-proxy configuration resolves every visitor to the proxy's
 *   own private address, which silently disables every jail. That produces
 *   jail_skipped_private in the decision log, and it is raised here as an admin
 *   notice: it is the one misconfiguration that leaves the plugin looking
 *   healthy while doing nothing.
 *
 * Writes are hand-rolled forms rather than the settings API. Half the controls
 * are actions rather than options (sync now, block, unban, dry-run export), the jail
 * configuration is a nested array per jail, and one path that checks the
 * capability and the nonce for every write is easier to audit than a
 * register_setting call per field.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Admin {

	const MENU_SLUG     = 'threatfeed-wp';
	const SETTINGS_SLUG = 'threatfeed-wp-settings';

	/** Both screens and every write. Nothing here is safe for a lesser role. */
	const CAP = 'manage_options';

	const NONCE = 'tfwp_admin';

	/**
	 * Carries the outcome of a button press across the redirect that follows it.
	 *
	 * Every write redirects before rendering, so a refresh cannot resubmit a
	 * sync or an unban, and the result has to survive that hop somewhere.
	 */
	const RESULT_PREFIX = 'tfwp_admin_result_';

	/* ------------------------------------------------------------------ menu */

	public static function menu() {
		add_menu_page(
			'Threatfeed',
			'Threatfeed',
			self::CAP,
			self::MENU_SLUG,
			array( __CLASS__, 'render_status' ),
			'dashicons-shield',
			76
		);

		add_submenu_page( self::MENU_SLUG, 'Threatfeed status', 'Status', self::CAP, self::MENU_SLUG, array( __CLASS__, 'render_status' ) );
		add_submenu_page( self::MENU_SLUG, 'Threatfeed settings', 'Settings', self::CAP, self::SETTINGS_SLUG, array( __CLASS__, 'render_settings' ) );
	}

	/* --------------------------------------------------------------- writes */

	/**
	 * Handle a posted form. Runs on admin_init, before anything is rendered.
	 */
	public static function init() {
		if ( ! isset( $_POST['tfwp_action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked below.
			return;
		}

		$action = sanitize_key( wp_unslash( $_POST['tfwp_action'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

		// Capability first: someone without it has no business learning whether a
		// nonce was valid, and check_admin_referer() dies with a different message.
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html( 'You do not have permission to change Threatfeed.' ), '', array( 'response' => 403 ) );
		}

		check_admin_referer( self::NONCE . '_' . $action );

		switch ( $action ) {
			case 'save_settings':
				self::store_result( self::handle_save_settings() );
				$screen = self::SETTINGS_SLUG;
				break;

			case 'sync_now':
				self::store_result( self::handle_sync_now() );
				$screen = self::MENU_SLUG;
				break;

			case 'sync_accept_smaller':
				self::store_result( self::handle_sync_now( true ) );
				$screen = self::MENU_SLUG;
				break;

			case 'export_dry':
				self::store_result( self::handle_export_dry() );
				$screen = self::MENU_SLUG;
				break;

			case 'test_ip':
				self::store_result( self::handle_test_ip() );
				$screen = self::MENU_SLUG;
				break;

			case 'ban':
				self::store_result( self::handle_ban() );
				$screen = self::MENU_SLUG;
				break;

			case 'unban':
				self::store_result( self::handle_unban() );
				$screen = self::MENU_SLUG;
				break;

			case 'report_now':
				self::store_result( self::handle_report_now() );
				$screen = self::MENU_SLUG;
				break;

			case 'report_flush':
				self::store_result( self::handle_report_flush() );
				$screen = self::MENU_SLUG;
				break;

			case 'clear_report':
				self::store_result( self::handle_clear_report() );
				$screen = self::MENU_SLUG;
				break;

			case 'check_update':
				self::store_result( self::handle_check_update() );
				$screen = self::MENU_SLUG;
				break;

			case 'vuln_check':
				delete_transient( TFWP_Vulnerabilities::UNSUPPORTED_KEY );
				$checked = TFWP_Vulnerabilities::check();
				self::store_result( self::result( $checked['ok'] ? 'success' : 'error', $checked['message'] ) );
				$screen = self::MENU_SLUG;
				break;

			case 'send_summary':
				$sent = TFWP_Dashboard::send_summary( true );
				self::store_result(
					$sent
						? self::result( 'success', 'The summary was handed to WordPress for sending to ' . implode( ', ', TFWP_Dashboard::summary_recipients() ) . '.' )
						: self::result( 'error', 'WordPress could not send the summary. Check that this site can send email at all.' )
				);
				$screen = self::SETTINGS_SLUG;
				break;

			case 'clear_log':
				TFWP_Failsafe::clear_log();
				self::store_result( self::result( 'success', 'The decision log has been cleared.' ) );
				$screen = self::MENU_SLUG;
				break;

			default:
				return;
		}

		wp_safe_redirect( self::page_url( $screen ) );
		exit;
	}

	/**
	 * Save the settings form.
	 *
	 * @return array Result payload for the screen that follows.
	 */
	private static function handle_save_settings() {
		// Verified by check_admin_referer() in init(); every value below is cast or
		// validated before it is stored.
		$post = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

		$notices = array();

		$mode = ( isset( $post['tfwp_mode'] ) && 'enforce' === $post['tfwp_mode'] ) ? 'enforce' : 'monitor';
		TFWP_Settings::set( 'mode', $mode );
		if ( defined( 'TFWP_MODE' ) ) {
			$notices[] = self::notice( 'warning', 'TFWP_MODE is defined in wp-config.php and wins over this setting, so the stored value was saved but has no effect.' );
		}

		TFWP_Settings::set( 'min_confidence', self::clamp( $post, 'tfwp_min_confidence', TFWP_Settings::min_confidence(), 0, 100 ) );

		$intervals = TFWP_Install::sync_intervals();
		$interval  = isset( $post['tfwp_sync_interval'] ) ? (string) $post['tfwp_sync_interval'] : '';
		if ( ! array_key_exists( $interval, $intervals ) ) {
			$interval = 'tfwp_hourly';
		}
		$previous = (string) TFWP_Settings::get( 'sync_interval', 'tfwp_hourly' );
		TFWP_Settings::set( 'sync_interval', $interval );
		if ( $previous !== $interval ) {
			// A scheduled event keeps the interval it was created with. Without this
			// the setting would change and the sync would carry on at the old rate
			// for as long as the event survives.
			TFWP_Install::reschedule_sync( $interval );
			$notices[] = self::notice( 'success', sprintf( 'Sync interval changed to "%s"; the scheduled event has been rebuilt.', $intervals[ $interval ] ) );
		}

		TFWP_Settings::set( 'lookup_enabled', empty( $post['tfwp_lookup_enabled'] ) ? 0 : 1 );
		TFWP_Settings::set( 'lookup_ttl_listed', self::clamp( $post, 'tfwp_lookup_ttl_listed', 43200, 60, 2592000 ) );
		TFWP_Settings::set( 'lookup_ttl_clean', self::clamp( $post, 'tfwp_lookup_ttl_clean', 7200, 60, 2592000 ) );
		TFWP_Settings::set( 'report_enabled', empty( $post['tfwp_report_enabled'] ) ? 0 : 1 );
		TFWP_Settings::set( 'report_blocks', empty( $post['tfwp_report_blocks'] ) ? 0 : 1 );
		if ( empty( $post['tfwp_report_enabled'] ) || empty( $post['tfwp_report_blocks'] ) ) {
			// Switched off means not sent later either.
			TFWP_Stats::forget_pending();
		}

		TFWP_Settings::set( 'summary_email', empty( $post['tfwp_summary_email'] ) ? 0 : 1 );
		$recipients = isset( $post['tfwp_summary_recipients'] ) ? sanitize_text_field( (string) $post['tfwp_summary_recipients'] ) : '';
		TFWP_Settings::set( 'summary_recipients', substr( $recipients, 0, 500 ) );

		TFWP_Settings::set( 'log_max_rows', self::clamp( $post, 'tfwp_log_max_rows', 5000, 100, 200000 ) );
		TFWP_Settings::set( 'event_retention_days', self::clamp( $post, 'tfwp_event_retention_days', 7, 1, 90 ) );

		TFWP_Settings::set( 'vuln_check', empty( $post['tfwp_vuln_check'] ) ? 0 : 1 );
		TFWP_Settings::set( 'vuln_email', empty( $post['tfwp_vuln_email'] ) ? 0 : 1 );
		TFWP_Settings::set( 'login_plain_errors', empty( $post['tfwp_login_plain_errors'] ) ? 0 : 1 );
		TFWP_Settings::set( 'login_attempts_notice', empty( $post['tfwp_login_attempts_notice'] ) ? 0 : 1 );
		TFWP_Settings::set( 'login_challenge', empty( $post['tfwp_login_challenge'] ) ? 0 : 1 );
		if ( ! empty( $post['tfwp_login_challenge'] ) && ! TFWP_Login::challenge_configured() ) {
			$notices[] = self::notice( 'warning', 'The login challenge is ticked but does nothing yet: TFWP_TURNSTILE_SITE_KEY and TFWP_TURNSTILE_SECRET are not both set in wp-config.php.' );
		}

		$notices = array_merge( $notices, self::save_countries( $post ) );

		$message = isset( $post['tfwp_block_message'] ) ? sanitize_text_field( (string) $post['tfwp_block_message'] ) : '';
		TFWP_Settings::set( 'block_message', '' === $message ? 'Access denied.' : substr( $message, 0, 200 ) );

		$allowlist = self::parse_allowlist( isset( $post['tfwp_allowlist'] ) ? $post['tfwp_allowlist'] : '' );
		TFWP_Settings::set( 'allowlist', $allowlist['list'] );
		if ( ! empty( $allowlist['rejected'] ) ) {
			$notices[] = self::notice(
				'error',
				sprintf(
					'%d allowlist entr%s ignored because they are not an address or a CIDR: %s',
					count( $allowlist['rejected'] ),
					( 1 === count( $allowlist['rejected'] ) ) ? 'y was' : 'ies were',
					implode( ', ', array_slice( $allowlist['rejected'], 0, 5 ) )
				)
			);
		}

		$notices = array_merge( $notices, self::save_jails( $post ) );
		$notices = array_merge( $notices, self::save_export( $post ) );

		$notices[] = self::notice( 'success', 'Settings saved.' );

		return array( 'notices' => $notices );
	}

	/**
	 * Save the country rule, refusing to let an administrator block themselves.
	 *
	 * @param array $post
	 * @return array Notices.
	 */
	private static function save_countries( array $post ) {
		$notices = array();

		$raw   = isset( $post['tfwp_blocked_countries'] ) ? (string) $post['tfwp_blocked_countries'] : '';
		$codes = TFWP_Country::clean_codes( (array) preg_split( '/[\s,;]+/', $raw ) );
		$scope = ( isset( $post['tfwp_country_scope'] ) && TFWP_Country::SCOPE_SITE === $post['tfwp_country_scope'] ) ? TFWP_Country::SCOPE_SITE : TFWP_Country::SCOPE_LOGIN;

		if ( ! empty( $codes ) ) {
			// Where is the person pressing Save? Asked fresh, because the rule is
			// about to depend on the answer.
			$ip   = TFWP_IP::client_ip();
			$mine = TFWP_Country::of( $ip );
			if ( '' === $mine && TFWP_IP::is_public( $ip ) && TFWP_Lookup::available() ) {
				TFWP_Lookup::forget( $ip );
				TFWP_Lookup::check( $ip );
				$mine = TFWP_Country::of( $ip );
			}

			if ( '' !== $mine && in_array( $mine, $codes, true ) ) {
				$codes     = array_values( array_diff( $codes, array( $mine ) ) );
				$notices[] = self::notice( 'error', sprintf( '%s was left out of the country rule: it is the country you are connecting from, and the rule would have locked you out.', $mine ) );
			} elseif ( '' === $mine ) {
				$notices[] = self::notice( 'warning', 'The country rule was saved, but the country of your own address could not be worked out, so it could not be checked against the rule. Addresses on the allowlist and signed-in administrators are never blocked by it.' );
			}

			if ( ! TFWP_Settings::get( 'lookup_enabled', 1 ) && ! ( defined( 'TFWP_COUNTRY_HEADER' ) && TFWP_COUNTRY_HEADER ) ) {
				$notices[] = self::notice( 'warning', 'The country rule has nothing to go on: live lookups are off and TFWP_COUNTRY_HEADER is not set, so the plugin never learns a visitor\'s country.' );
			}
		}

		TFWP_Settings::set( 'blocked_countries', $codes );
		TFWP_Settings::set( 'country_scope', $scope );

		return $notices;
	}

	/**
	 * Write the per-jail configuration.
	 *
	 * Only the seven shared keys are touched. The per-jail extras --
	 * unknown_user_weight, the XML-RPC weight map, batch_calls, batch_weight,
	 * high_weight, write_weight -- have no field on this screen, and a save has to
	 * leave whatever is stored for them alone rather than flatten the sub-array.
	 *
	 * @param array $post
	 * @return array Notices.
	 */
	private static function save_jails( array $post ) {
		$stored = TFWP_Settings::get( 'jails', array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		$posted = ( isset( $post['tfwp_jails'] ) && is_array( $post['tfwp_jails'] ) ) ? $post['tfwp_jails'] : array();

		foreach ( TFWP_Jail_Manager::jails() as $name => $jail ) {
			$own   = ( isset( $stored[ $name ] ) && is_array( $stored[ $name ] ) ) ? $stored[ $name ] : array();
			$input = ( isset( $posted[ $name ] ) && is_array( $posted[ $name ] ) ) ? $posted[ $name ] : array();

			$own['enabled']      = empty( $input['enabled'] ) ? 0 : 1;
			$own['monitor_only'] = empty( $input['monitor_only'] ) ? 0 : 1;
			$own['threshold']    = self::clamp( $input, 'threshold', $jail->threshold(), 1, 100000 );
			$own['window']       = self::clamp( $input, 'window', $jail->window(), 30, 86400 );
			$own['ban_ttl']      = self::clamp( $input, 'ban_ttl', $jail->ban_ttl(), 60, 31536000 );
			// The maximum has to sit at or above the base, or escalation would
			// shorten a repeat offender's ban instead of lengthening it.
			$own['ban_ttl_max'] = self::clamp( $input, 'ban_ttl_max', $jail->ban_ttl_max(), $own['ban_ttl'], 31536000 );
			$own['escalate']    = self::clamp( $input, 'escalate', (int) $jail->config( 'escalate', 4 ), 1, 100 );

			$stored[ $name ] = $own;
		}

		TFWP_Settings::set( 'jails', $stored );

		return array();
	}

	/**
	 * @param array $post
	 * @return array Notices.
	 */
	private static function save_export( array $post ) {
		$notices = array();

		$requested = ( isset( $post['tfwp_export_targets'] ) && is_array( $post['tfwp_export_targets'] ) ) ? array_map( 'strval', $post['tfwp_export_targets'] ) : array();
		$targets   = array();
		foreach ( array( TFWP_Export::TARGET_NGINX, TFWP_Export::TARGET_CLOUDFLARE ) as $candidate ) {
			if ( in_array( $candidate, $requested, true ) ) {
				$targets[] = $candidate;
			}
		}
		TFWP_Settings::set( 'export_targets', $targets );

		if ( in_array( TFWP_Export::TARGET_CLOUDFLARE, $targets, true ) && ! TFWP_Export::cloudflare_configured() ) {
			$notices[] = self::notice(
				'warning',
				'The Cloudflare target is enabled but not configured; define ' . implode( ', ', TFWP_Export::cloudflare_missing() ) . ' in wp-config.php.'
			);
		}

		// The nginx include path is no longer a setting: see TFWP_Export::nginx_path().

		TFWP_Settings::set( 'export_nginx_cap', self::clamp( $post, 'tfwp_export_nginx_cap', TFWP_Export::DEFAULT_NGINX_CAP, 1, 2000000 ) );
		TFWP_Settings::set( 'export_cf_cap', self::clamp( $post, 'tfwp_export_cf_cap', TFWP_Export::DEFAULT_CF_CAP, 1, TFWP_Export::CF_MAX_ITEMS ) );
		TFWP_Settings::set( 'export_min_prefix_v4', self::clamp( $post, 'tfwp_export_min_prefix_v4', TFWP_Export::DEFAULT_MIN_PREFIX_V4, 1, 32 ) );
		TFWP_Settings::set( 'export_min_prefix_v6', self::clamp( $post, 'tfwp_export_min_prefix_v6', TFWP_Export::DEFAULT_MIN_PREFIX_V6, 1, 128 ) );

		return $notices;
	}

	private static function handle_sync_now( $accept_smaller = false ) {
		// A full sync is a multi-megabyte download and a few hundred thousand
		// inserts: minutes on a slow host. Run inside this request it outlived
		// the web server's timeout, and the admin got a gateway error for a
		// sync that was in fact still running. So it is handed to WP-Cron and
		// the page comes straight back. Where WP-Cron is switched off there is
		// nothing to hand it to, and it runs here as before.
		$background = ! ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON )
			&& (bool) apply_filters( 'tfwp_sync_now_in_background', true );

		if ( $background ) {
			if ( TFWP_Lock::held( 'sync' ) ) {
				return array(
					'notices' => array( self::notice( 'warning', 'A sync is already running. This page shows the result when it finishes.' ) ),
				);
			}

			$args = array( true, (bool) $accept_smaller );
			wp_clear_scheduled_hook( 'tfwp_sync_now', $args );
			wp_schedule_single_event( time() - 1, 'tfwp_sync_now', $args );
			if ( function_exists( 'spawn_cron' ) ) {
				spawn_cron( time() );
			}

			return array(
				'notices' => array(
					self::notice(
						'success',
						'Sync started in the background. Reload this page in a minute or two: "Last status" and "Last import" under Blocklist and sync show the result.'
					),
				),
			);
		}

		$run = TFWP_Sync::run_manual( true, (bool) $accept_smaller );

		$type = 'success';
		if ( 'error' === $run['status'] ) {
			$type = 'error';
		} elseif ( in_array( $run['status'], array( 'skipped', 'busy' ), true ) ) {
			$type = 'warning';
		}

		return array(
			'notices' => array( self::notice( $type, sprintf( 'Sync %s: %s', $run['status'], $run['message'] ) ) ),
			'rows'    => array(
				'Status'   => $run['status'],
				'Ranges'   => number_format_i18n( (int) $run['rows'] ),
				'Duration' => sprintf( '%.2f s', (float) $run['duration'] ),
			),
		);
	}

	private static function handle_check_update() {
		$status = TFWP_Updater::check_now();

		if ( $status['disabled'] ) {
			return array(
				'notices' => array( self::notice( 'warning', 'Plugin update checks are disabled by TFWP_DISABLE_UPDATES.' ) ),
			);
		}

		if ( '' !== $status['error'] && '' === $status['latest'] ) {
			return array(
				'notices' => array( self::notice( 'error', 'GitHub could not be reached: ' . $status['error'] ) ),
			);
		}

		if ( $status['newer'] ) {
			return array(
				'notices' => array(
					self::notice(
						'success',
						sprintf(
							'Version %s is available (installed %s). Install it from Plugins or Dashboard → Updates.',
							$status['latest'],
							$status['installed']
						)
					),
				),
			);
		}

		return array(
			'notices' => array(
				self::notice(
					'success',
					sprintf( 'Already on the latest GitHub release (%s).', $status['installed'] )
				),
			),
		);
	}

	/**
	 * Run every configured export target without writing anything or calling out.
	 */
	private static function handle_export_dry() {
		$results = TFWP_Export::run( 'all', true );

		$notices = array();
		$rows    = array();
		$lines   = array();

		foreach ( $results as $target => $report ) {
			if ( 'none' === $target ) {
				$notices[] = self::notice( 'warning', (string) $report['error'] );
				continue;
			}

			if ( '' !== (string) $report['error'] ) {
				$notices[] = self::notice( 'warning', sprintf( '%s: %s', $target, $report['error'] ) );
			} else {
				$notices[] = self::notice(
					'success',
					sprintf(
						'%s dry run: %s entries from %s blocklist rows, %s skipped.',
						$target,
						number_format_i18n( (int) $report['exported'] ),
						number_format_i18n( (int) $report['rows'] ),
						number_format_i18n( (int) $report['skipped'] )
					)
				);
			}

			if ( ! empty( $report['path'] ) ) {
				$rows[ $target . ' path' ] = (string) $report['path'];
			}
			if ( ! empty( $report['bytes'] ) ) {
				$rows[ $target . ' size' ] = size_format( (int) $report['bytes'] );
			}
			foreach ( (array) $report['preview'] as $line ) {
				$lines[] = (string) $line;
			}
		}

		return array(
			'notices' => $notices,
			'rows'    => $rows,
			'lines'   => $lines,
		);
	}

	private static function handle_test_ip() {
		$ip = isset( $_POST['tfwp_ip'] ) ? trim( (string) wp_unslash( $_POST['tfwp_ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

		$verdict = self::verdict( $ip );

		if ( ! $verdict['valid'] ) {
			return array( 'notices' => array( self::notice( 'error', 'That is not a valid IP address.' ) ) );
		}

		$rows = array(
			'Address'     => $verdict['ip'],
			'Outcome'     => $verdict['outcome'],
			'Mode'        => $verdict['mode'],
			'Kill switch' => ( '' === $verdict['disabled'] ) ? 'not active' : $verdict['disabled'],
			'Allowlisted' => $verdict['allowlisted'] ? 'yes' : 'no',
			'Matched'     => ( '' === $verdict['source'] ) ? 'nothing' : $verdict['source'],
			'Reason'      => ( '' === $verdict['reason'] ) ? '-' : $verdict['reason'],
		);

		return array(
			'notices' => array( self::notice( $verdict['block'] ? 'warning' : 'success', $verdict['outcome'] ) ),
			'rows'    => $rows,
		);
	}

	private static function handle_ban() {
		$ip     = isset( $_POST['tfwp_ip'] ) ? trim( (string) wp_unslash( $_POST['tfwp_ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$reason = isset( $_POST['tfwp_reason'] ) ? sanitize_text_field( (string) wp_unslash( $_POST['tfwp_reason'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$days   = isset( $_POST['tfwp_days'] ) ? (int) $_POST['tfwp_days'] : 7; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$days   = max( 1, min( 365, $days ) );

		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return array( 'notices' => array( self::notice( 'error', 'That is not a valid IP address.' ) ) );
		}

		if ( TFWP_Failsafe::is_disabled() ) {
			return array( 'notices' => array( self::notice( 'error', 'The kill switch is on, so nothing can be banned.' ) ) );
		}

		if ( TFWP_IP::in_ranges( $ip, TFWP_Settings::allowlist() ) ) {
			return array( 'notices' => array( self::notice( 'error', sprintf( '%s is on the allowlist and cannot be banned. Remove it from the allowlist first.', $ip ) ) ) );
		}

		if ( ! TFWP_IP::is_public( $ip ) ) {
			return array( 'notices' => array( self::notice( 'error', sprintf( '%s is private or reserved and cannot be banned. If that is a visitor, the proxy settings are wrong.', $ip ) ) ) );
		}

		if ( '' === $reason ) {
			$reason = 'Manual ban';
		}

		$row = TFWP_Jail_Manager::ban( $ip, TFWP_Jail_Manager::MANUAL_JAIL, $reason, $days * DAY_IN_SECONDS );
		if ( ! $row ) {
			return array( 'notices' => array( self::notice( 'error', sprintf( 'Could not ban %s.', $ip ) ) ) );
		}

		$already_queued = ! empty( $_POST['tfwp_queued'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! $already_queued ) {
			TFWP_Reporter::queue(
				$ip,
				'other',
				$reason,
				array(
					'jail' => TFWP_Jail_Manager::MANUAL_JAIL,
					'days' => $days,
					'mode' => TFWP_Settings::mode(),
				)
			);
		}

		return array(
			'notices' => array(
				self::notice(
					'success',
					sprintf(
						'Banned %s for %s. This address is turned away with a 403 even while the site is in monitor mode.',
						$ip,
						self::duration( $days * DAY_IN_SECONDS )
					)
				),
			),
		);
	}

	private static function handle_unban() {
		$ip = isset( $_POST['tfwp_ip'] ) ? trim( (string) wp_unslash( $_POST['tfwp_ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return array( 'notices' => array( self::notice( 'error', 'That is not a valid IP address.' ) ) );
		}

		$lifted = TFWP_Jail_Manager::unban( $ip );

		return array(
			'notices' => array(
				$lifted
					? self::notice( 'success', sprintf( 'Unbanned %s and cleared its recorded hits and strikes.', $ip ) )
					: self::notice( 'warning', sprintf( 'No ban row existed for %s; its recorded hits and strikes were cleared anyway.', $ip ) ),
			),
		);
	}

	private static function handle_report_now() {
		$id = isset( $_POST['tfwp_id'] ) ? absint( $_POST['tfwp_id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( $id <= 0 ) {
			return array( 'notices' => array( self::notice( 'error', 'That report is missing.' ) ) );
		}

		return self::flush_result_notices( TFWP_Reporter::flush( 1, array( $id ), true ), true );
	}

	private static function handle_report_flush() {
		return self::flush_result_notices( TFWP_Reporter::flush(), false );
	}

	private static function handle_clear_report() {
		$id = isset( $_POST['tfwp_id'] ) ? absint( $_POST['tfwp_id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( $id <= 0 ) {
			return array( 'notices' => array( self::notice( 'error', 'That report is missing.' ) ) );
		}

		if ( TFWP_Reporter::drop( $id ) ) {
			return array( 'notices' => array( self::notice( 'success', 'Cleared that report from this site. If it was already sent, Threatfeed still has the claim until you Reject it there.' ) ) );
		}

		return array( 'notices' => array( self::notice( 'warning', 'That report is no longer on this list.' ) ) );
	}

	/**
	 * @param array $result TFWP_Reporter::flush() payload.
	 * @param bool  $single True when one queue row was requested.
	 * @return array
	 */
	private static function flush_result_notices( array $result, $single ) {
		if ( '' !== (string) $result['error'] && (int) $result['sent'] === 0 && (int) $result['failed'] === 0 && (int) $result['skipped'] === 0 ) {
			return array( 'notices' => array( self::notice( 'error', (string) $result['error'] ) ) );
		}

		if ( $single && (int) $result['sent'] === 0 && (int) $result['skipped'] === 0 && (int) $result['failed'] === 0 ) {
			return array( 'notices' => array( self::notice( 'warning', 'That report is no longer queued.' ) ) );
		}

		$parts = array();
		if ( (int) $result['sent'] > 0 ) {
			$parts[] = sprintf( '%s sent.', number_format_i18n( (int) $result['sent'] ) );
		}
		if ( (int) $result['rejected'] > 0 ) {
			$parts[] = sprintf( '%s rejected upstream.', number_format_i18n( (int) $result['rejected'] ) );
		}
		if ( (int) $result['skipped'] > 0 ) {
			$parts[] = sprintf( '%s skipped (allowlisted or private).', number_format_i18n( (int) $result['skipped'] ) );
		}
		if ( (int) $result['failed'] > 0 ) {
			$parts[] = sprintf( '%s failed%s.', number_format_i18n( (int) $result['failed'] ), '' !== (string) $result['error'] ? ': ' . $result['error'] : '' );
		}
		if ( (int) $result['dropped'] > 0 ) {
			$parts[] = sprintf( '%s dropped after too many failures.', number_format_i18n( (int) $result['dropped'] ) );
		}

		$message = empty( $parts ) ? 'Nothing was sent.' : implode( ' ', $parts );
		$level   = ( (int) $result['failed'] > 0 ) ? 'error' : ( ( (int) $result['rejected'] > 0 || (int) $result['skipped'] > 0 ) ? 'warning' : 'success' );

		return array( 'notices' => array( self::notice( $level, $message ) ) );
	}

	/* ------------------------------------------------------------- verdicts */

	/**
	 * Would this address be turned away, and why?
	 *
	 * Shared with WP-CLI so both testers answer identically. Deliberately does
	 * not call TFWP_Failsafe::is_allowlisted(): that also returns true for any
	 * caller who can manage_options, which on an admin screen is always the
	 * person using the tester, so every address would come back allowlisted. The
	 * question here is about the address, not about who is asking.
	 *
	 * @param string $ip
	 * @return array
	 */
	public static function verdict( $ip ) {
		$out = array(
			'ip'          => (string) $ip,
			'valid'       => false,
			'disabled'    => TFWP_Failsafe::disabled_reason(),
			'allowlisted' => false,
			'block'       => false,
			'source'      => '',
			'reason'      => '',
			'retry_after' => 0,
			'jail'        => '',
			'mode'        => TFWP_Settings::mode(),
			'outcome'     => 'Not a valid IP address.',
		);

		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return $out;
		}

		$out['valid']       = true;
		$out['allowlisted'] = TFWP_IP::in_ranges( $ip, TFWP_Settings::allowlist() );

		$decision           = TFWP_Firewall::evaluate( $ip );
		$out['block']       = ! empty( $decision['block'] );
		$out['source']      = (string) $decision['source'];
		$out['reason']      = (string) $decision['reason'];
		$out['retry_after'] = (int) $decision['retry_after'];
		$out['jail']        = isset( $decision['jail'] ) ? (string) $decision['jail'] : '';

		if ( '' !== $out['disabled'] ) {
			$out['outcome'] = sprintf( 'Allowed: the kill switch is active (%s), so nothing is enforced.', $out['disabled'] );
		} elseif ( $out['allowlisted'] ) {
			$out['outcome'] = 'Allowed: the address is on the allowlist, which is checked before everything else.';
		} elseif ( ! $out['block'] ) {
			$out['outcome'] = 'Allowed: nothing matched.';
		} elseif ( 'enforce' === $out['mode'] || ( 'local_ban' === $out['source'] && TFWP_Jail_Manager::MANUAL_JAIL === $out['jail'] ) ) {
			$out['outcome'] = sprintf( 'Blocked (%s): %s', $out['source'], $out['reason'] );
		} else {
			$out['outcome'] = sprintf( 'Would be blocked (%s) but this site is in monitor mode: %s', $out['source'], $out['reason'] );
		}

		return $out;
	}

	/* -------------------------------------------------------------- notices */

	/**
	 * The three things that mean the plugin is not doing what its owner thinks.
	 */
	public static function notices() {
		if ( ! current_user_can( self::CAP ) || ! self::on_notice_screen() ) {
			return;
		}

		$reason = TFWP_Failsafe::disabled_reason();
		if ( 'constant' === $reason ) {
			self::print_notice( 'error', 'Threatfeed is switched off: TFWP_DISABLE is set in wp-config.php. Nothing is blocked, no hits are recorded and nothing is reported.' );
		} elseif ( 'file' === $reason ) {
			self::print_notice(
				'error',
				sprintf( 'Threatfeed is switched off by the kill-switch file at %s. Delete it to resume. Nothing is blocked, recorded or reported while it exists.', TFWP_Failsafe::disable_file() )
			);
		}

		if ( ! TFWP_Settings::configured() ) {
			self::print_notice(
				'error',
				'Threatfeed cannot reach its API: ' . TFWP_Settings::configuration_problem()
				. ' Until that is fixed the blocklist cannot sync, lookups are unavailable and nothing is reported upstream.'
			);
		} elseif ( TFWP_Sync::is_stale() ) {
			$sync = TFWP_Sync::state();
			self::print_notice(
				'error',
				sprintf(
					'The Threatfeed blocklist has not synced for %1$s (%2$d failed attempts in a row). The site is still blocking what it knew then, and nothing newer.%3$s',
					self::duration( (int) TFWP_Sync::feed_age() ),
					(int) $sync['failures'],
					( '' !== (string) $sync['last_error'] ) ? ' Last error: ' . (string) $sync['last_error'] : ' Check that WP-Cron is running.'
				)
			);
		}

		$private = self::proxy_symptom();
		if ( null !== $private ) {
			self::print_notice(
				'error',
				sprintf(
					'Threatfeed is resolving visitors to private addresses (most recently %s, %s). That means the trusted-proxy configuration is wrong, and while it is wrong every jail is silently useless: thresholds are reached but nothing can be banned, because the address being counted belongs to your proxy rather than to a visitor. Check TFWP_TRUSTED_PROXIES and TFWP_CLIENT_IP_HEADER against the address in REMOTE_ADDR.',
					isset( $private['ip'] ) ? $private['ip'] : 'unknown',
					self::ago( isset( $private['time'] ) ? (int) $private['time'] : 0 )
				)
			);
		}

		$report_notice = self::report_health_notice();
		if ( null !== $report_notice ) {
			self::print_notice( 'warning', $report_notice );
		}
	}

	/**
	 * Reporting looks healthy on paper but the queue or last success says otherwise.
	 *
	 * @return string|null
	 */
	private static function report_health_notice() {
		if ( ! TFWP_Reporter::is_enabled() ) {
			return null;
		}

		$queue = TFWP_Reporter::queue_size();
		if ( $queue > 0 ) {
			$age = TFWP_Reporter::oldest_pending_age();
			if ( null !== $age && $age >= HOUR_IN_SECONDS ) {
				return sprintf(
					'%d attacker report(s) have been queued for %s without reaching Threatfeed. WP-Cron may not be running: use Threatfeed → Status → Send queued now, or add a system cron entry for `wp tfwp report-flush`.',
					$queue,
					self::duration( $age )
				);
			}
		}

		$counts = TFWP_Jail_Manager::counts();
		$state  = TFWP_Reporter::state();
		$now    = time();

		if ( (int) $counts['events_24h'] > 0 ) {
			$last_success = (int) $state['last_success'];
			if ( $last_success > 0 && ( $now - $last_success ) > ( 7 * DAY_IN_SECONDS ) ) {
				return 'Jails recorded hits in the last 24 hours, but nothing has been reported upstream successfully in over a week. Check the Reporting section on the Status page, the circuit breaker, and TFWP_TRUSTED_PROXIES.';
			}
			if ( 0 === $last_success && (int) $state['last_run'] > 0 && ( $now - (int) $state['last_run'] ) > DAY_IN_SECONDS ) {
				return 'Reporting flush attempts are running but none have succeeded yet. Open Threatfeed → Status and read the last error under Reporting.';
			}
		}

		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON && $queue > 0 ) {
			return sprintf(
				'WP-Cron is disabled and %d report(s) are waiting in the queue. Schedule `wp tfwp report-flush` from system cron.',
				$queue
			);
		}

		return null;
	}

	/**
	 * The decision-log entry that proves a proxy misconfiguration, if there is one.
	 *
	 * jail_skipped_private is written when a jail reaches its threshold for a
	 * non-public address, which only happens when address resolution is wrong.
	 *
	 * @return array|null
	 */
	private static function proxy_symptom() {
		foreach ( TFWP_Failsafe::recent( 100 ) as $entry ) {
			$action = isset( $entry['action'] ) ? (string) $entry['action'] : '';
			if ( 'jail_skipped_private' === $action || 'ban_refused_private' === $action ) {
				return $entry;
			}
		}
		return null;
	}

	/**
	 * Only the plugin's own screens, the dashboard and the plugins list.
	 *
	 * These notices matter, but a permanent banner on every screen in wp-admin
	 * trains people to ignore it.
	 */
	private static function on_notice_screen() {
		if ( ! function_exists( 'get_current_screen' ) ) {
			return false;
		}

		$screen = get_current_screen();
		if ( ! $screen ) {
			return false;
		}

		$id = (string) $screen->id;

		return ( false !== strpos( $id, self::MENU_SLUG ) ) || in_array( $id, array( 'dashboard', 'plugins' ), true );
	}

	private static function print_notice( $type, $text ) {
		printf(
			'<div class="notice notice-%s"><p><strong>Threatfeed:</strong> %s</p></div>',
			esc_attr( $type ),
			esc_html( $text )
		);
	}

	/* --------------------------------------------------------- status screen */

	public static function render_status() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html( 'You do not have permission to view this page.' ), '', array( 'response' => 403 ) );
		}

		echo '<div class="wrap">';
		echo '<h1>Threatfeed</h1>';

		self::render_result();
		self::section_mode();
		TFWP_Dashboard::render_overview();
		self::section_vulnerabilities();
		self::section_updates();
		self::section_actions();
		self::section_sync();
		self::section_jails();
		self::section_bans();
		self::section_reports();
		self::section_export();
		self::section_log();

		echo '</div>';
	}

	private static function section_mode() {
		$reason    = TFWP_Failsafe::disabled_reason();
		$enforcing = TFWP_Settings::is_enforcing();

		if ( '' !== $reason ) {
			echo '<div class="notice notice-error notice-large"><p style="font-size:1.1em"><strong>Enforcement is switched off.</strong> ';
			if ( 'constant' === $reason ) {
				echo 'TFWP_DISABLE is set in wp-config.php.';
			} else {
				echo 'The kill-switch file exists at <code>' . esc_html( TFWP_Failsafe::disable_file() ) . '</code>.';
			}
			echo ' Nothing is blocked, no jail records a hit and nothing is reported upstream.</p></div>';
		} elseif ( $enforcing ) {
			echo '<div class="notice notice-success notice-large"><p style="font-size:1.1em"><strong>Enforcing.</strong> Matching requests are turned away with a 403.</p></div>';
		} else {
			echo '<div class="notice notice-warning notice-large"><p style="font-size:1.1em"><strong>Monitor mode.</strong> '
				. 'Every decision is reached and recorded, and jail trips do not write ban rows (look for <code>jail_would_ban</code> in the decision log). '
				. 'A manual Block still writes a row and is turned away with a 403 even in this mode.</p></div>';
		}

		if ( ! TFWP_Install::table_exists( 'blocklist' ) ) {
			echo '<div class="notice notice-error"><p>The plugin\'s tables do not exist. Deactivate and reactivate the plugin, or visit any admin page to let the upgrade routine create them.</p></div>';
		}
	}

	/**
	 * A warning, on the screens where someone can act on it, that something
	 * installed has a known vulnerability.
	 */
	public static function vulnerability_notice() {
		if ( ! current_user_can( 'update_plugins' ) || ! function_exists( 'get_current_screen' ) ) {
			return;
		}
		$screen = get_current_screen();
		$id     = $screen ? (string) $screen->id : '';
		if ( ! in_array( $id, array( 'dashboard', 'plugins', 'themes', 'update-core' ), true ) ) {
			return;
		}

		$findings = TFWP_Vulnerabilities::findings();
		if ( empty( $findings ) ) {
			return;
		}

		echo '<div class="notice notice-error"><p><strong>Threatfeed:</strong> ';
		echo esc_html( sprintf( '%d installed item%s a known vulnerability.', count( $findings ), 1 === count( $findings ) ? ' has' : 's have' ) );
		echo '</p><ul style="list-style:disc;margin-left:20px">';
		foreach ( array_slice( $findings, 0, 8 ) as $row ) {
			echo '<li>' . esc_html( TFWP_Vulnerabilities::describe( $row ) ) . '</li>';
		}
		echo '</ul><p><a href="' . esc_url( admin_url( 'update-core.php' ) ) . '">Go to Updates</a> &middot; <a href="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">Details</a></p></div>';
	}

	private static function section_vulnerabilities() {
		echo '<h2>Known vulnerabilities</h2>';

		if ( ! TFWP_Settings::get( 'vuln_check', 1 ) ) {
			echo '<p>The daily check is switched off under Settings.</p>';
			return;
		}

		$state    = TFWP_Vulnerabilities::state();
		$findings = TFWP_Vulnerabilities::findings();

		if ( (int) $state['checked_at'] < 1 ) {
			echo '<p>Not checked yet. ' . esc_html( '' !== (string) $state['error'] ? 'Last attempt: ' . $state['error'] : 'The first check runs within a few minutes of activation.' ) . '</p>';
		} elseif ( empty( $findings ) ) {
			echo '<p><strong>None known.</strong> ' . esc_html( sprintf( 'WordPress, %d plugins and themes were checked %s.', max( 0, (int) $state['checked'] - 1 ), self::when( (int) $state['checked_at'] ) ) ) . '</p>';
		} else {
			echo '<table class="widefat striped" style="max-width:980px"><thead><tr><th>Installed</th><th>Version</th><th>Severity</th><th>What</th><th>Do this</th></tr></thead><tbody>';
			foreach ( $findings as $row ) {
				$what = '' !== $row['title'] ? $row['title'] : 'Known vulnerability';
				if ( $row['count'] > 1 ) {
					$what .= sprintf( ' (and %d more)', $row['count'] - 1 );
				}
				$fix = $row['unfixed'] ? 'No fix published. Consider removing it.' : ( '' !== $row['fixed_in'] ? 'Update to ' . $row['fixed_in'] . ' or later.' : 'Update to the latest version.' );
				printf(
					'<tr><td>%s</td><td>%s</td><td><strong>%s</strong></td><td>%s%s</td><td>%s</td></tr>',
					esc_html( 'core' === $row['kind'] ? 'WordPress' : ucfirst( $row['kind'] ) . ': ' . $row['slug'] ),
					esc_html( $row['version'] ),
					esc_html( ucfirst( $row['severity'] ) ),
					esc_html( $what ),
					'' !== $row['link'] ? ' <a href="' . esc_url( $row['link'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( '' !== $row['id'] ? $row['id'] : 'details' ) . '</a>' : '',
					esc_html( $fix )
				);
			}
			echo '</tbody></table>';
			echo '<p class="description">Checked ' . esc_html( self::when( (int) $state['checked_at'] ) ) . '. An entry disappears as soon as the installed version changes.</p>';
		}

		if ( (int) $state['pending'] > 0 ) {
			echo '<p class="description">' . esc_html( sprintf( '%d items have not been answered yet and will be asked about again shortly.', (int) $state['pending'] ) ) . '</p>';
		}

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_vuln_check' );
		echo '<input type="hidden" name="tfwp_action" value="vuln_check" />';
		submit_button( 'Check now', 'secondary', 'submit', false );
		echo '</form>';
		echo '<p class="description">Advisories from the WPVulnerability database, by way of your Threatfeed server. Only the WordPress version and the names and versions of plugins and themes from wordpress.org are sent.</p>';
	}

	private static function section_updates() {
		$status = TFWP_Updater::status();

		if ( $status['disabled'] ) {
			$state = 'disabled by TFWP_DISABLE_UPDATES';
		} elseif ( $status['newer'] ) {
			$state = 'update available';
		} elseif ( '' !== $status['latest'] ) {
			$state = 'up to date';
		} else {
			$state = 'GitHub has not been checked yet';
		}

		$rows = array(
			'Installed'       => $status['installed'],
			'GitHub latest'   => ( '' === $status['latest'] ) ? 'unknown' : $status['latest'],
			'Update state'    => $state,
			'Release channel' => 'https://github.com/Marzlio/threatfeed-for-wp/releases',
		);

		echo '<h2>Plugin updates</h2>';
		self::kv_table( $rows );

		if ( '' !== $status['error'] ) {
			echo '<p><strong>Last GitHub error:</strong> ' . esc_html( $status['error'] ) . '</p>';
		}

		echo '<p class="description">Updates come from the public GitHub Release zip, not wordpress.org. A new version appears only after that repo is tagged; a commit on its own is not enough.</p>';
	}

	private static function section_actions() {
		echo '<h2>Operations</h2>';
		echo '<div style="display:flex;flex-wrap:wrap;gap:2em">';

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_sync_now' );
		echo '<input type="hidden" name="tfwp_action" value="sync_now" />';
		submit_button( 'Sync now', 'primary', 'submit', false );
		echo '<p class="description">Downloads the feed and rebuilds the blocklist. Ignores the stored ETag.</p>';
		echo '</form>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_check_update' );
		echo '<input type="hidden" name="tfwp_action" value="check_update" />';
		submit_button( 'Check for plugin update', 'secondary', 'submit', false );
		echo '<p class="description">Asks GitHub Releases for a newer threatfeed-wp.zip and refreshes the Plugins screen offer. Does not install it.</p>';
		echo '</form>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_export_dry' );
		echo '<input type="hidden" name="tfwp_action" value="export_dry" />';
		submit_button( 'Export (dry run)', 'secondary', 'submit', false );
		echo '<p class="description">Counts what each enabled target would receive and previews the first entries. Writes nothing and calls nothing.</p>';
		echo '</form>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_test_ip' );
		echo '<input type="hidden" name="tfwp_action" value="test_ip" />';
		echo '<label for="tfwp_ip_test">Test an address</label><br />';
		echo '<input type="text" id="tfwp_ip_test" name="tfwp_ip" value="" placeholder="203.0.113.10" class="regular-text" /> ';
		submit_button( 'Check', 'secondary', 'submit', false );
		echo '<p class="description">Answers "would this visitor be blocked, and why" without changing anything. Logged-in administrators are additionally never blocked.</p>';
		echo '</form>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_ban' );
		echo '<input type="hidden" name="tfwp_action" value="ban" />';
		echo '<label for="tfwp_ip_ban">Block an address</label><br />';
		echo '<input type="text" id="tfwp_ip_ban" name="tfwp_ip" value="" placeholder="203.0.113.10" class="regular-text" /> ';
		echo '<input type="number" name="tfwp_days" value="7" min="1" max="365" step="1" style="width:4.5em" title="Days" /> days ';
		echo '<input type="text" name="tfwp_reason" value="" placeholder="Reason (optional)" class="regular-text" /> ';
		submit_button( 'Block', 'secondary', 'submit', false );
		echo '<p class="description">Writes a local ban and 403s that address even in monitor mode. Allowlisted and private addresses are refused. Queues an upstream report as category other.</p>';
		echo '</form>';

		echo '</div>';
	}

	/**
	 * One line on whether the server is hearing from this site.
	 */
	private static function heartbeat_summary() {
		if ( ! TFWP_Heartbeat::is_enabled() ) {
			return 'off';
		}
		$state = TFWP_Heartbeat::state();
		if ( (int) $state['last_success'] > 0 ) {
			return 'last sent ' . self::when( (int) $state['last_success'] );
		}
		if ( '' !== (string) $state['last_message'] ) {
			return 'not sent yet: ' . (string) $state['last_message'];
		}
		return 'not sent yet';
	}

	private static function section_sync() {
		$state = TFWP_Sync::state();

		$rows = array(
			'Blocklist ranges'  => number_format_i18n( TFWP_Store::count() ),
			'Last import'       => self::when( (int) $state['last_run'] ),
			'Last checked'      => self::when( (int) $state['last_checked'] ),
			'Last successful'   => self::when( max( (int) $state['last_success'], (int) $state['last_run'] ) ),
			'Failed in a row'   => number_format_i18n( (int) $state['failures'] ),
			'Download verified' => ( (int) $state['last_run'] > 0 )
				? ( (int) $state['verified'] ? 'yes, against the server\'s entry count' : 'no, this server sends no entry count' )
				: '-',
			'Last status'       => ( '' === $state['last_status'] ) ? 'never run' : (string) $state['last_status'],
			'Ranges imported'   => number_format_i18n( (int) $state['rows'] ),
			'Duration'          => sprintf( '%.2f s', (float) $state['duration'] ),
			'Unparseable lines' => number_format_i18n( (int) $state['last_skipped'] ),
			'Have ETag'         => ( '' === (string) $state['etag'] ) ? 'no' : 'yes',
			'Next scheduled'    => self::when( (int) wp_next_scheduled( 'tfwp_sync' ) ),
			'Confidence floor'  => (string) TFWP_Settings::min_confidence(),
			'Live lookups'      => TFWP_Lookup::available() ? 'available' : 'unavailable',
			'Heartbeat'         => self::heartbeat_summary(),
		);

		echo '<h2>Blocklist and sync</h2>';
		if ( TFWP_Lock::held( 'sync' ) ) {
			echo '<div class="notice notice-info inline"><p><strong>A sync is running now.</strong> Reload to see the result.</p></div>';
		}
		self::kv_table( $rows );

		if ( '' !== (string) $state['last_error'] ) {
			echo '<p><strong>Last error:</strong> ' . esc_html( (string) $state['last_error'] ) . '</p>';

			if ( false !== strpos( (string) $state['last_error'], 'Refused to swap in' ) ) {
				echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
				wp_nonce_field( self::NONCE . '_sync_accept_smaller' );
				echo '<input type="hidden" name="tfwp_action" value="sync_accept_smaller" />';
				submit_button( 'Accept smaller feed', 'secondary', 'submit', false );
				echo '<p class="description">Downloads the feed again and uses it even though it is less than half the size of the stored list. Only do this if you expect the list to have shrunk.</p>';
				echo '</form>';
			}
		}

		foreach ( array( 'feed', 'lookup', 'report' ) as $bucket ) {
			if ( ! TFWP_API::breaker_open( $bucket ) ) {
				continue;
			}
			$breaker = TFWP_API::breaker_state( $bucket );
			printf(
				'<p><strong>%1$s requests are paused</strong> for another %2$s.%3$s Sync now tries straight away regardless.</p>',
				esc_html( ucfirst( $bucket ) ),
				esc_html( self::duration( max( 1, (int) $breaker['open_until'] - time() ) ) ),
				( '' !== (string) $breaker['last_error'] ) ? ' ' . esc_html( 'Cause: ' . (string) $breaker['last_error'] ) : ''
			);
		}

		echo '<p><strong>Background tasks:</strong> ' . esc_html( TFWP_Cron::summary() ) . '</p>';

		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			echo '<p class="description">WP-Cron is disabled in wp-config.php. A real cron entry should drive these events; if none does, the plugin runs them itself when a visit arrives and they are more than 20 minutes late. See the README.</p>';
		} elseif ( 0 === (int) wp_next_scheduled( 'tfwp_sync' ) ) {
			echo '<div class="notice notice-warning inline"><p>No sync is scheduled. Reactivate the plugin, or drive <code>wp tfwp sync</code> from a real cron entry.</p></div>';
		}
	}

	private static function section_jails() {
		$activity = TFWP_Jail_Manager::activity( DAY_IN_SECONDS );
		$counts   = TFWP_Jail_Manager::counts();
		$jails    = TFWP_Jail_Manager::jails();

		echo '<h2>Jails, last 24 hours</h2>';

		printf(
			'<p>%s hits recorded, %s bans in the last 24 hours, %s bans in force, %s rows kept.</p>',
			esc_html( number_format_i18n( (int) $counts['events_24h'] ) ),
			esc_html( number_format_i18n( (int) $counts['bans_24h'] ) ),
			esc_html( number_format_i18n( (int) $counts['bans_active'] ) ),
			esc_html( number_format_i18n( (int) $counts['bans_stored'] ) )
		);

		echo '<table class="widefat striped"><thead><tr>'
			. '<th>Jail</th><th>State</th><th>Threshold</th><th>Window</th><th>Ban</th>'
			. '<th>Hits</th><th>Weight</th><th>Addresses</th><th>Bans</th><th>Last seen</th>'
			. '</tr></thead><tbody>';

		foreach ( $activity as $name => $row ) {
			if ( empty( $row['enabled'] ) ) {
				$state = 'off';
			} elseif ( empty( $row['enforces'] ) ) {
				$state = 'monitoring';
			} else {
				$state = 'enforcing';
			}

			echo '<tr>';
			echo '<td><strong>' . esc_html( (string) $row['label'] ) . '</strong><br /><code>' . esc_html( (string) $name ) . '</code>';
			if ( isset( $jails[ $name ] ) && '' !== $jails[ $name ]->description() ) {
				echo '<br /><span class="description">' . esc_html( $jails[ $name ]->description() ) . '</span>';
			}
			echo '</td>';
			echo '<td>' . esc_html( $state ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( (int) $row['threshold'] ) ) . '</td>';
			echo '<td>' . esc_html( self::duration( (int) $row['window'] ) ) . '</td>';
			echo '<td>' . esc_html( self::duration( (int) $row['ban_ttl'] ) ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( (int) $row['hits'] ) ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( (int) $row['weight'] ) ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( (int) $row['addresses'] ) ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( (int) $row['bans'] ) ) . '</td>';
			echo '<td>' . esc_html( self::when( (int) $row['last_seen'] ) ) . '</td>';
			echo '</tr>';
		}

		echo '</tbody></table>';
	}

	private static function section_bans() {
		$bans      = TFWP_Jail_Manager::recent_bans( 25 );
		$enforcing = TFWP_Settings::is_enforcing();

		echo '<h2>Recent bans</h2>';

		if ( empty( $bans ) ) {
			if ( $enforcing ) {
				echo '<p>Nothing has been banned yet.</p>';
			} else {
				echo '<p>Empty, and that is usually correct: in monitor mode jail trips do not write ban rows. '
					. 'Look for <code>jail_would_ban</code> in the decision log to see what enforcement would have banned. '
					. 'A manual Block still appears here.</p>';
			}
			return;
		}

		echo '<table class="widefat striped"><thead><tr>'
			. '<th>Address</th><th>Jail</th><th>Reason</th><th>Strikes</th><th>Banned</th><th>Expires</th><th></th>'
			. '</tr></thead><tbody>';

		foreach ( $bans as $ban ) {
			echo '<tr>';
			echo '<td><code>' . esc_html( TFWP_IP::label( (string) $ban['ip_text'] ) ) . '</code></td>';
			echo '<td>' . esc_html( (string) $ban['jail'] ) . '</td>';
			echo '<td>' . esc_html( (string) $ban['reason'] ) . '</td>';
			echo '<td>' . esc_html( number_format_i18n( (int) $ban['strikes'] ) ) . '</td>';
			echo '<td>' . esc_html( self::when( (int) $ban['created_at'] ) ) . '</td>';
			echo '<td>' . esc_html(
				empty( $ban['active'] )
					? 'lapsed'
					: 'in ' . self::duration( (int) $ban['expires_in'] )
			) . '</td>';
			echo '<td><form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
			wp_nonce_field( self::NONCE . '_unban' );
			echo '<input type="hidden" name="tfwp_action" value="unban" />';
			echo '<input type="hidden" name="tfwp_ip" value="' . esc_attr( (string) $ban['ip_text'] ) . '" />';
			submit_button( 'Unban', 'small', 'submit', false );
			echo '</form></td>';
			echo '</tr>';
		}

		echo '</tbody></table>';
		echo '<p class="description">Unbanning also clears the address\'s recorded hits and its strike count, so it does not walk straight back into the same threshold.</p>';
	}

	private static function section_reports() {
		$state   = TFWP_Reporter::state();
		$pending = TFWP_Reporter::pending( 10 );

		echo '<h2>Reporting</h2>';

		self::kv_table(
			array(
				'Enabled'         => TFWP_Reporter::is_enabled() ? 'yes' : 'no',
				'Queued'          => number_format_i18n( TFWP_Reporter::queue_size() ),
				'Last flush'      => self::when( (int) $state['last_run'] ),
				'Last successful' => self::when( (int) $state['last_success'] ),
				'Last sent'       => number_format_i18n( (int) $state['last_sent'] ),
				'Last accepted'   => number_format_i18n( (int) $state['last_accepted'] ),
				'Last rejected'   => number_format_i18n( (int) $state['last_rejected'] ),
				'Next scheduled'  => self::when( (int) wp_next_scheduled( TFWP_Reporter::FLUSH_HOOK ) ),
				'Flush emails'    => self::report_alert_label(),
			)
		);

		if ( '' !== (string) $state['last_error'] ) {
			echo '<p><strong>Last error:</strong> ' . esc_html( (string) $state['last_error'] ) . '</p>';
		}

		$queue_size = TFWP_Reporter::queue_size();
		if ( $queue_size > 0 ) {
			$age = TFWP_Reporter::oldest_pending_age();
			echo '<div class="notice notice-warning inline"><p>'
				. esc_html(
					sprintf(
						'%d address(es) waiting to be reported%s. Use Send queued now if WP-Cron is slow.',
						$queue_size,
						null === $age ? '' : ' (oldest ' . self::duration( $age ) . ')'
					)
				)
				. '</p></div>';
		}

		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			echo '<p class="description">WP-Cron is disabled: schedule <code>wp tfwp report-flush</code> from system cron, or rely on the shutdown flush when traffic hits the site.</p>';
		}

		// A flush that sent rows the API then threw away looks like success
		// everywhere else, and the queue rows are already gone.
		if ( (int) $state['last_rejected'] > 0 ) {
			echo '<div class="notice notice-warning inline"><p>'
				. esc_html(
					sprintf(
						'The last flush had %d address(es) rejected upstream. The API refuses private, reserved and protected addresses, so this usually means visitors are resolving to a proxy address rather than their own: check TFWP_TRUSTED_PROXIES. Look for report_rejected in the decision log for the exact reason.',
						(int) $state['last_rejected']
					)
				)
				. '</p></div>';
		}

		echo '<p class="description">Reporting is independent of enforcement: a site in monitor mode is still a useful sensor, and it takes two sites agreeing for an address to reach the shared feed.</p>';

		if ( empty( $pending ) ) {
			return;
		}

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '" style="margin:0.5em 0">';
		wp_nonce_field( self::NONCE . '_report_flush' );
		echo '<input type="hidden" name="tfwp_action" value="report_flush" />';
		submit_button( 'Send queued now', 'secondary', 'submit', false );
		echo ' <span class="description">Does not wait for cron.</span>';
		echo '</form>';

		echo '<table class="widefat striped"><thead><tr><th>Address</th><th>Category</th><th>Reason</th><th>Queued</th><th>Status</th><th></th></tr></thead><tbody>';
		foreach ( $pending as $row ) {
			$ip     = (string) $row['ip_text'];
			$banned = (bool) TFWP_Store::local_ban( $ip );
			$sent   = ! empty( $row['sent_at'] );

			echo '<tr>';
			echo '<td><code>' . esc_html( $ip ) . '</code></td>';
			echo '<td>' . esc_html( (string) $row['category'] ) . '</td>';
			echo '<td>' . esc_html( (string) $row['reason'] ) . '</td>';
			echo '<td>' . esc_html( self::when( (int) $row['created_at'] ) ) . '</td>';
			echo '<td>' . esc_html( $sent ? 'Sent ' . self::when( (int) $row['sent_at'] ) : 'Queued' ) . '</td>';
			echo '<td style="white-space:nowrap">';

			if ( ! $sent ) {
				echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '" style="display:inline">';
				wp_nonce_field( self::NONCE . '_report_now' );
				echo '<input type="hidden" name="tfwp_action" value="report_now" />';
				echo '<input type="hidden" name="tfwp_id" value="' . esc_attr( (string) (int) $row['id'] ) . '" />';
				submit_button( 'Report', 'small', 'submit', false );
				echo '</form> ';
			}

			echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '" style="display:inline">';
			wp_nonce_field( self::NONCE . '_clear_report' );
			echo '<input type="hidden" name="tfwp_action" value="clear_report" />';
			echo '<input type="hidden" name="tfwp_id" value="' . esc_attr( (string) (int) $row['id'] ) . '" />';
			submit_button( 'Clear', 'small', 'submit', false );
			echo '</form> ';

			if ( $banned ) {
				echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '" style="display:inline">';
				wp_nonce_field( self::NONCE . '_unban' );
				echo '<input type="hidden" name="tfwp_action" value="unban" />';
				echo '<input type="hidden" name="tfwp_ip" value="' . esc_attr( $ip ) . '" />';
				submit_button( 'Unblock', 'small', 'submit', false );
				echo '</form>';
			} else {
				echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '" style="display:inline">';
				wp_nonce_field( self::NONCE . '_ban' );
				echo '<input type="hidden" name="tfwp_action" value="ban" />';
				echo '<input type="hidden" name="tfwp_ip" value="' . esc_attr( $ip ) . '" />';
				echo '<input type="hidden" name="tfwp_days" value="7" />';
				echo '<input type="hidden" name="tfwp_queued" value="1" />';
				echo '<input type="hidden" name="tfwp_reason" value="' . esc_attr( (string) $row['reason'] ) . '" />';
				submit_button( 'Block', 'small', 'submit', false );
				echo '</form>';
			}

			echo '</td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		echo '<p class="description">Report sends that row upstream and keeps it as Sent so you can still Block or Unblock. Cron still sends queued rows and then removes them. Clear drops the row on this site; if it was already Sent, Reject it on Threatfeed to delete the claim.</p>';
	}

	private static function section_export() {
		$enabled = TFWP_Export::targets();

		echo '<h2>Edge export</h2>';

		if ( empty( $enabled ) ) {
			echo '<p>Off. No target is enabled, which is the default: the plugin blocks in PHP and nothing is pushed to the edge. '
				. 'Turn a target on under Settings if you want nginx or Cloudflare to drop this traffic before it reaches WordPress.</p>';
		}

		echo '<p>Scheduled export: ' . esc_html( self::when( (int) wp_next_scheduled( TFWP_Export::CRON_HOOK ) ) ) . '</p>';

		foreach ( array( TFWP_Export::TARGET_NGINX, TFWP_Export::TARGET_CLOUDFLARE ) as $target ) {
			$status = TFWP_Export::status( $target );
			$on     = in_array( $target, $enabled, true );

			echo '<h3>' . esc_html( $target ) . ' <span class="description">' . esc_html( $on ? 'enabled' : 'disabled' ) . '</span></h3>';

			$rows = array(
				'Last run'  => self::when( (int) $status['last_run'] ),
				'Exported'  => number_format_i18n( (int) $status['exported'] ),
				'Skipped'   => number_format_i18n( (int) $status['skipped'] ),
				'Rows read' => number_format_i18n( (int) $status['rows'] ),
				'Duration'  => sprintf( '%.2f s', (float) $status['duration'] ),
			);

			if ( TFWP_Export::TARGET_NGINX === $target ) {
				$rows['Include path'] = TFWP_Export::nginx_path();
				$rows['Entry cap']    = number_format_i18n( TFWP_Export::cap( $target ) );
			} else {
				$rows['Last operation id'] = ( '' === (string) $status['operation_id'] ) ? 'none on record' : (string) $status['operation_id'];
				$rows['Entry cap']         = number_format_i18n( TFWP_Export::cap( $target ) );
			}

			self::kv_table( $rows );

			if ( '' !== (string) $status['error'] ) {
				echo '<p><strong>Last error:</strong> ' . esc_html( (string) $status['error'] ) . '</p>';
			}

			if ( TFWP_Export::TARGET_NGINX === $target ) {
				echo '<p class="description">nginx only re-reads its configuration on reload, so rewriting this file changes nothing on its own. '
					. 'Every export needs a matching <code>nginx -t &amp;&amp; systemctl reload nginx</code>, and the <code>include</code> line has to exist in an http or server block.</p>';
			} else {
				$missing = TFWP_Export::cloudflare_missing();
				if ( ! empty( $missing ) ) {
					echo '<div class="notice notice-warning inline"><p>Not configured: define '
						. esc_html( implode( ', ', $missing ) ) . ' in wp-config.php. The list and the rule that uses it must already exist in Cloudflare; this only replaces items.</p></div>';
				} else {
					echo '<p class="description">Cloudflare applies bulk list replacements asynchronously, so a successful run means "accepted", not "live". '
						. 'Use <code>wp tfwp export-status --target=cloudflare</code> to ask what became of the operation above.</p>';
				}
			}
		}
	}

	private static function section_log() {
		$entries = TFWP_Failsafe::recent( 50 );

		echo '<h2>Decision log</h2>';
		echo '<p class="description">The last ' . esc_html( (string) TFWP_Failsafe::LOG_MAX ) . ' decisions, newest first. Kept in one bounded option, so it is a debugging aid rather than an audit trail.</p>';

		if ( empty( $entries ) ) {
			echo '<p>Nothing recorded yet.</p>';
			return;
		}

		echo '<table class="widefat striped"><thead><tr><th>When</th><th>Action</th><th>Mode</th><th>Address</th><th>Detail</th><th>Path</th></tr></thead><tbody>';

		foreach ( $entries as $entry ) {
			$detail = array();
			foreach ( array( 'reason', 'note', 'jail', 'source', 'strikes', 'ttl' ) as $key ) {
				if ( isset( $entry[ $key ] ) && '' !== (string) $entry[ $key ] ) {
					$detail[] = ( 'reason' === $key || 'note' === $key )
						? (string) $entry[ $key ]
						: $key . '=' . (string) $entry[ $key ];
				}
			}

			echo '<tr>';
			echo '<td>' . esc_html( self::when( isset( $entry['time'] ) ? (int) $entry['time'] : 0 ) ) . '</td>';
			echo '<td><code>' . esc_html( isset( $entry['action'] ) ? (string) $entry['action'] : '' ) . '</code></td>';
			echo '<td>' . esc_html( isset( $entry['mode'] ) ? (string) $entry['mode'] : '' ) . '</td>';
			echo '<td><code>' . esc_html( isset( $entry['ip'] ) ? (string) $entry['ip'] : '' ) . '</code></td>';
			echo '<td>' . esc_html( implode( ' ', $detail ) ) . '</td>';
			echo '<td>' . esc_html( isset( $entry['uri'] ) ? (string) $entry['uri'] : '' ) . '</td>';
			echo '</tr>';
		}

		echo '</tbody></table>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_clear_log' );
		echo '<input type="hidden" name="tfwp_action" value="clear_log" />';
		submit_button( 'Clear log', 'secondary', 'submit', false );
		echo '</form>';
	}

	/* ------------------------------------------------------- settings screen */

	public static function render_settings() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html( 'You do not have permission to view this page.' ), '', array( 'response' => 403 ) );
		}

		$settings = TFWP_Settings::all();

		echo '<div class="wrap">';
		echo '<h1>Threatfeed settings</h1>';

		self::render_result();

		echo '<p>Credentials, the trusted-proxy list and the kill switch live in <code>wp-config.php</code> rather than here, '
			. 'so a database compromise cannot repoint this plugin at somebody else\'s API or turn enforcement on. See the README for the full constant list.</p>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::SETTINGS_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_save_settings' );
		echo '<input type="hidden" name="tfwp_action" value="save_settings" />';

		echo '<h2>Enforcement</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';

		self::row_select(
			'Mode',
			'tfwp_mode',
			array(
				'monitor' => 'Monitor: record what would have happened, block nothing',
				'enforce' => 'Enforce: turn matching requests away with a 403',
			),
			TFWP_Settings::mode(),
			defined( 'TFWP_MODE' )
				? 'TFWP_MODE is set in wp-config.php and overrides this. Remove it to control the mode from here.'
				: 'Run in monitor mode until the decision log shows the addresses you expect. See the README rollout section.'
		);

		self::row_text( 'Block message', 'tfwp_block_message', (string) $settings['block_message'], 'Shown on the 403 page. Plain text.' );

		self::row_text(
			'Minimum confidence',
			'tfwp_min_confidence',
			(string) TFWP_Settings::min_confidence(),
			'Confidence floor requested from the feed. Lower values mean a much larger download and a broader blocklist.',
			'number',
			array(
				'min' => '0',
				'max' => '100',
			)
		);

		self::row_select( 'Sync interval', 'tfwp_sync_interval', TFWP_Install::sync_intervals(), (string) $settings['sync_interval'], 'Changing this rebuilds the scheduled event, because an existing event keeps the interval it was created with.' );

		echo '</tbody></table>';

		echo '<h2>Live lookups and reporting</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';

		self::row_checkbox( 'Live lookups', 'tfwp_lookup_enabled', ! empty( $settings['lookup_enabled'] ), 'Ask the API about an address the synced subset does not cover. Only ever done for logins, XML-RPC and REST writes, never for page views.' );
		self::row_text(
			'Cache a listed verdict for',
			'tfwp_lookup_ttl_listed',
			(string) (int) $settings['lookup_ttl_listed'],
			'Seconds. Held far longer than a clean verdict: an address that is attacking usually keeps attacking.',
			'number',
			array( 'min' => '60' )
		);
		self::row_text(
			'Cache a clean verdict for',
			'tfwp_lookup_ttl_clean',
			(string) (int) $settings['lookup_ttl_clean'],
			'Seconds. Kept short, because a clean answer going stale means missing an address that was listed five minutes later.',
			'number',
			array( 'min' => '60' )
		);
		self::row_checkbox( 'Report attackers upstream', 'tfwp_report_enabled', ! empty( $settings['report_enabled'] ), 'Batched every few minutes, deduplicated per address and category. This is what makes a detection here protect the other sites.' );
		self::row_checkbox( 'Report blocked requests', 'tfwp_report_blocks', ! empty( $settings['report_blocks'] ), 'Every fifteen minutes, tell Threatfeed which listed addresses this site turned away and how many times. Addresses and counts only: no pages, usernames or visitors who were let through. Needs the setting above.' );

		echo '</tbody></table>';

		echo '<h2>Summary email and history</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';
		self::row_checkbox( 'Weekly summary email', 'tfwp_summary_email', ! empty( $settings['summary_email'] ), 'Once a week: how many requests were blocked, from how many addresses, and anything that needs attention.' );
		self::row_checkbox( 'Check for known vulnerabilities', 'tfwp_vuln_check', ! empty( $settings['vuln_check'] ), 'Once a day, ask Threatfeed whether the installed WordPress version, plugins or themes have a published vulnerability. Sends their names and versions only.' );
		self::row_checkbox( 'Email me about new vulnerabilities', 'tfwp_vuln_email', ! empty( $settings['vuln_email'] ), 'One email when something installed is found to have a known vulnerability. Sent to the addresses below.' );
		self::row_text( 'Send emails to', 'tfwp_summary_recipients', (string) $settings['summary_recipients'], 'Addresses separated by commas. Empty means the site administrator address, ' . (string) get_option( 'admin_email', '' ) . '.' );
		self::row_text(
			'Decision log size',
			'tfwp_log_max_rows',
			(string) TFWP_Settings::log_max_rows(),
			'Rows kept in the decision log. Daily totals are kept for over a year whatever this is set to.',
			'number',
			array(
				'min' => '100',
				'max' => '200000',
			)
		);
		self::row_text(
			'Keep jail hits for',
			'tfwp_event_retention_days',
			(string) (int) ( TFWP_Settings::event_retention() / DAY_IN_SECONDS ),
			'Days. Only affects what the status screen can show; the jails look at the last few minutes.',
			'number',
			array(
				'min' => '1',
				'max' => '90',
			)
		);
		echo '</tbody></table>';

		echo '<h2>Allowlist</h2>';
		echo '<table class="form-table" role="presentation"><tbody><tr><th scope="row"><label for="tfwp_allowlist">Never blocked</label></th><td>';
		printf(
			'<textarea id="tfwp_allowlist" name="tfwp_allowlist" rows="6" class="large-text code">%s</textarea>',
			esc_textarea( implode( "\n", (array) $settings['allowlist'] ) )
		);
		echo '<p class="description">One address or CIDR per line. Checked before everything else, including on wp-login.php. '
			. 'Your own address was added at activation. Logged-in administrators are never blocked or jailed regardless of this list.</p>';

		if ( defined( 'TFWP_ALLOWLIST' ) && TFWP_ALLOWLIST ) {
			$extra = array_diff( TFWP_Settings::allowlist(), (array) $settings['allowlist'] );
			if ( ! empty( $extra ) ) {
				echo '<p class="description">Also allowlisted by TFWP_ALLOWLIST in wp-config.php, and not editable here: <code>'
					. esc_html( implode( ', ', $extra ) ) . '</code></p>';
			}
		}

		echo '</td></tr></tbody></table>';

		self::settings_login();
		self::settings_countries();
		self::settings_jails();
		self::settings_export();

		submit_button( 'Save settings' );
		echo '</form>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::SETTINGS_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_send_summary' );
		echo '<input type="hidden" name="tfwp_action" value="send_summary" />';
		submit_button( 'Send me the summary email now', 'secondary', 'submit', false );
		echo '<p class="description">Sends this week\'s summary once, whether or not the weekly email is switched on.</p>';
		echo '</form>';
		echo '</div>';
	}

	private static function settings_login() {
		$settings = TFWP_Settings::all();

		echo '<h2>Login protection</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';

		$enrolled = TFWP_Login::enrolled_count();
		echo '<tr><th scope="row">Two-factor authentication</th><td>';
		echo esc_html( sprintf( '%d user%s switched it on.', $enrolled, 1 === $enrolled ? ' has' : 's have' ) );
		echo ' Each user sets it up for their own account under <a href="' . esc_url( admin_url( 'profile.php#tfwp-2fa' ) ) . '">Users &gt; Profile</a>, with any authenticator app. The Users list shows who has.';
		if ( ! TFWP_Login::two_factor_active() ) {
			echo '<br /><strong>Codes are not being asked for at the moment:</strong> the kill switch or TFWP_DISABLE_2FA is on.';
		}
		echo '<p class="description">If someone loses their phone and their backup codes, an administrator can switch it off for them on their profile, or run <code>wp tfwp twofactor disable &lt;user&gt;</code>.</p>';
		echo '</td></tr>';

		self::row_checkbox( 'One message for a wrong login', 'tfwp_login_plain_errors', ! empty( $settings['login_plain_errors'] ), 'Say "The username or password is incorrect" instead of which one was wrong. WordPress otherwise confirms which usernames exist.' );
		self::row_checkbox( 'Warn before a lockout', 'tfwp_login_attempts_notice', ! empty( $settings['login_attempts_notice'] ), 'After a failed login, say how many attempts are left; and tell a locked-out visitor how long to wait instead of showing the general block message.' );
		self::row_checkbox(
			'Challenge on the login form',
			'tfwp_login_challenge',
			! empty( $settings['login_challenge'] ),
			TFWP_Login::challenge_configured()
				? 'Cloudflare Turnstile on the login, registration and lost-password forms. If Cloudflare cannot be reached the form still works.'
				: 'Cloudflare Turnstile on the login, registration and lost-password forms. Needs TFWP_TURNSTILE_SITE_KEY and TFWP_TURNSTILE_SECRET in wp-config.php (free from the Cloudflare dashboard); until both are set this does nothing.'
		);

		echo '</tbody></table>';
	}

	private static function settings_countries() {
		$blocked = TFWP_Country::blocked();
		$header  = ( defined( 'TFWP_COUNTRY_HEADER' ) && TFWP_COUNTRY_HEADER ) ? (string) TFWP_COUNTRY_HEADER : '';

		echo '<h2>Country rule</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';

		self::row_text( 'Turn away these countries', 'tfwp_blocked_countries', implode( ', ', $blocked ), 'Two-letter country codes separated by commas, for example: CN, RU, KP. Empty switches the rule off. Your own country is refused. An address whose country is not known is never blocked by this rule.' );
		self::row_select(
			'Applies to',
			'tfwp_country_scope',
			array(
				TFWP_Country::SCOPE_LOGIN => 'Logins, XML-RPC and REST writes only',
				TFWP_Country::SCOPE_SITE  => 'Every request',
			),
			TFWP_Country::scope(),
			'' !== $header
				? 'The country is read from ' . $header . ' (TFWP_COUNTRY_HEADER), so the rule can cover every request.'
				: 'The country comes from Threatfeed with the live lookup, which is only made for logins, XML-RPC and REST writes. To cover every request, have the web server or CDN state the country and name it in TFWP_COUNTRY_HEADER (Cloudflare: CF-IPCountry).'
		);

		echo '</tbody></table>';
	}

	private static function settings_jails() {
		echo '<h2>Jails</h2>';
		echo '<p class="description">A jail counts weighted hits per address and acts when the total passes the threshold inside the window. '
			. 'Weight matters: one XML-RPC multicall can carry hundreds of login attempts, so it is not worth the same as one ordinary call.</p>';

		echo '<table class="widefat striped"><thead><tr>'
			. '<th>Jail</th><th>Enabled</th><th>Monitor only</th><th>Threshold</th><th>Window (s)</th><th>Ban (s)</th><th>Maximum ban (s)</th><th>Escalation factor</th>'
			. '</tr></thead><tbody>';

		foreach ( TFWP_Jail_Manager::jails() as $name => $jail ) {
			$base = 'tfwp_jails[' . $name . ']';

			echo '<tr>';
			echo '<td><strong>' . esc_html( $jail->label() ) . '</strong><br /><code>' . esc_html( (string) $name ) . '</code>';
			if ( '' !== $jail->description() ) {
				echo '<br /><span class="description">' . esc_html( $jail->description() ) . '</span>';
			}
			echo '</td>';

			echo '<td>' . self::checkbox_input( $base . '[enabled]', $jail->is_enabled() ) . '</td>';
			echo '<td>' . self::checkbox_input( $base . '[monitor_only]', (bool) $jail->config( 'monitor_only', 0 ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[threshold]', $jail->threshold(), array( 'min' => '1' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[window]', $jail->window(), array( 'min' => '30' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[ban_ttl]', $jail->ban_ttl(), array( 'min' => '60' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[ban_ttl_max]', $jail->ban_ttl_max(), array( 'min' => '60' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[escalate]', (int) $jail->config( 'escalate', 4 ), array( 'min' => '1' ) ) . '</td>';
			echo '</tr>';
		}

		echo '</tbody></table>';
		echo '<p class="description">"Monitor only" pins one jail to recording while the rest of the site enforces, which is what you want for a detector that turns out to be noisy here. '
			. 'The escalation factor multiplies the ban each time an address is banned again, up to the maximum.</p>';
	}

	private static function settings_export() {
		$enabled = TFWP_Export::targets();

		echo '<h2>Edge export</h2>';
		echo '<p class="description">Optional, and off by default. Pushes the same blocklist out to nginx or Cloudflare, where dropping a request is free. '
			. 'Runs from cron and WP-CLI only, never on a visitor request.</p>';

		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">Targets</th><td>';
		foreach ( array(
			TFWP_Export::TARGET_NGINX      => 'nginx deny include',
			TFWP_Export::TARGET_CLOUDFLARE => 'Cloudflare IP list',
		) as $value => $label ) {
			printf(
				'<label><input type="checkbox" name="tfwp_export_targets[]" value="%s" %s /> %s</label><br />',
				esc_attr( $value ),
				checked( in_array( $value, $enabled, true ), true, false ),
				esc_html( $label )
			);
		}
		echo '</td></tr>';

		echo '<tr><th scope="row">nginx include path</th><td><code>' . esc_html( TFWP_Export::nginx_path() ) . '</code>';
		echo '<p class="description">';
		if ( defined( 'TFWP_EXPORT_NGINX_PATH' ) && TFWP_EXPORT_NGINX_PATH ) {
			echo 'Set by TFWP_EXPORT_NGINX_PATH in wp-config.php.';
		} else {
			echo 'This default is under uploads, which is web-served. To write the file somewhere else, define TFWP_EXPORT_NGINX_PATH in wp-config.php. The path is deliberately not editable here: where the plugin writes files is decided in wp-config.php, not in the database.';
		}
		echo '</p>';
		$ignored = TFWP_Export::ignored_nginx_path();
		if ( '' !== $ignored ) {
			echo '<div class="notice notice-warning inline"><p>An earlier version stored the path <code>' . esc_html( $ignored )
				. '</code> in the settings. It is no longer used. To keep exporting there, add this to wp-config.php: <code>'
				. esc_html( "define( 'TFWP_EXPORT_NGINX_PATH', '" . $ignored . "' );" ) . '</code></p></div>';
		}
		echo '</td></tr>';

		self::row_text( 'nginx entry cap', 'tfwp_export_nginx_cap', (string) TFWP_Export::cap( TFWP_Export::TARGET_NGINX ), 'Entries written before the rest are counted as skipped.', 'number', array( 'min' => '1' ) );
		self::row_text(
			'Cloudflare entry cap',
			'tfwp_export_cf_cap',
			(string) TFWP_Export::cap( TFWP_Export::TARGET_CLOUDFLARE ),
			'Cloudflare rejects a bulk replace that exceeds your plan limit outright rather than truncating it, so this cannot usefully be set above ' . number_format_i18n( TFWP_Export::CF_MAX_ITEMS ) . ' on a free plan.',
			'number',
			array(
				'min' => '1',
				'max' => (string) TFWP_Export::CF_MAX_ITEMS,
			)
		);
		self::row_text(
			'Shortest IPv4 prefix',
			'tfwp_export_min_prefix_v4',
			(string) TFWP_Settings::get( 'export_min_prefix_v4', TFWP_Export::DEFAULT_MIN_PREFIX_V4 ),
			'Blocks broader than this are never sent. A single bad feed row describing a huge range would otherwise become one enormous deny at the edge, with no application-level appeal.',
			'number',
			array(
				'min' => '1',
				'max' => '32',
			)
		);
		self::row_text(
			'Shortest IPv6 prefix',
			'tfwp_export_min_prefix_v6',
			(string) TFWP_Settings::get( 'export_min_prefix_v6', TFWP_Export::DEFAULT_MIN_PREFIX_V6 ),
			'As above, for IPv6.',
			'number',
			array(
				'min' => '1',
				'max' => '128',
			)
		);

		echo '</tbody></table>';
	}

	/* --------------------------------------------------------------- output */

	/**
	 * Show the outcome of the last button press, if there is one waiting.
	 */
	private static function render_result() {
		$result = self::take_result();
		if ( empty( $result ) ) {
			return;
		}

		foreach ( (array) ( isset( $result['notices'] ) ? $result['notices'] : array() ) as $notice ) {
			printf(
				'<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
				esc_attr( isset( $notice['type'] ) ? $notice['type'] : 'info' ),
				esc_html( isset( $notice['text'] ) ? $notice['text'] : '' )
			);
		}

		if ( ! empty( $result['rows'] ) && is_array( $result['rows'] ) ) {
			self::kv_table( $result['rows'] );
		}

		if ( ! empty( $result['lines'] ) && is_array( $result['lines'] ) ) {
			echo '<p class="description">First entries of the generated output:</p>';
			echo '<pre style="overflow:auto;max-height:20em;padding:1em;background:#fff;border:1px solid #ccd0d4">'
				. esc_html( implode( "\n", $result['lines'] ) )
				. '</pre>';
		}
	}

	/**
	 * @param array<string,string> $rows
	 */
	private static function kv_table( array $rows ) {
		echo '<table class="widefat striped" style="max-width:64em"><tbody>';
		foreach ( $rows as $label => $value ) {
			echo '<tr><th scope="row" style="width:16em">' . esc_html( (string) $label ) . '</th><td>' . esc_html( (string) $value ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private static function row_text( $label, $name, $value, $note = '', $type = 'text', array $attrs = array() ) {
		echo '<tr><th scope="row"><label for="' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label></th><td>';
		printf(
			'<input type="%s" id="%s" name="%s" value="%s" class="regular-text"%s />',
			esc_attr( $type ),
			esc_attr( $name ),
			esc_attr( $name ),
			esc_attr( $value ),
			self::attrs( $attrs )
		);
		if ( '' !== $note ) {
			echo '<p class="description">' . esc_html( $note ) . '</p>';
		}
		echo '</td></tr>';
	}

	private static function row_checkbox( $label, $name, $checked, $note = '' ) {
		echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>';
		echo '<label>' . self::checkbox_input( $name, (bool) $checked ) . ' Enabled</label>';
		if ( '' !== $note ) {
			echo '<p class="description">' . esc_html( $note ) . '</p>';
		}
		echo '</td></tr>';
	}

	/**
	 * @param array<string,string> $options value => label
	 */
	private static function row_select( $label, $name, array $options, $selected, $note = '' ) {
		echo '<tr><th scope="row"><label for="' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label></th><td>';
		echo '<select id="' . esc_attr( $name ) . '" name="' . esc_attr( $name ) . '">';
		foreach ( $options as $value => $text ) {
			printf(
				'<option value="%s" %s>%s</option>',
				esc_attr( $value ),
				selected( (string) $value === (string) $selected, true, false ),
				esc_html( $text )
			);
		}
		echo '</select>';
		if ( '' !== $note ) {
			echo '<p class="description">' . esc_html( $note ) . '</p>';
		}
		echo '</td></tr>';
	}

	private static function checkbox_input( $name, $checked ) {
		return sprintf(
			'<input type="checkbox" name="%s" value="1" %s />',
			esc_attr( $name ),
			checked( (bool) $checked, true, false )
		);
	}

	private static function number_input( $name, $value, array $attrs = array() ) {
		return sprintf(
			'<input type="number" name="%s" value="%s" style="width:8em"%s />',
			esc_attr( $name ),
			esc_attr( (string) $value ),
			self::attrs( $attrs )
		);
	}

	/**
	 * @param array<string,string> $attrs
	 * @return string Escaped attribute string, with a leading space.
	 */
	private static function attrs( array $attrs ) {
		$out = '';
		foreach ( $attrs as $key => $value ) {
			$out .= ' ' . esc_attr( $key ) . '="' . esc_attr( $value ) . '"';
		}
		return $out;
	}

	/* -------------------------------------------------------------- helpers */

	private static function page_url( $slug ) {
		return admin_url( 'admin.php?page=' . $slug );
	}

	private static function notice( $type, $text ) {
		return array(
			'type' => (string) $type,
			'text' => (string) $text,
		);
	}

	private static function result( $type, $text ) {
		return array( 'notices' => array( self::notice( $type, $text ) ) );
	}

	private static function store_result( array $result ) {
		if ( empty( $result ) ) {
			return;
		}
		set_transient( self::RESULT_PREFIX . get_current_user_id(), $result, 2 * MINUTE_IN_SECONDS );
	}

	private static function take_result() {
		$key    = self::RESULT_PREFIX . get_current_user_id();
		$result = get_transient( $key );
		delete_transient( $key );

		return is_array( $result ) ? $result : array();
	}

	/**
	 * One integer field, clamped, falling back to what is already stored.
	 *
	 * @param array      $input
	 * @param string     $key
	 * @param int        $default
	 * @param int        $min
	 * @param int        $max
	 * @return int
	 */
	private static function clamp( array $input, $key, $default, $min, $max ) {
		if ( ! isset( $input[ $key ] ) || '' === $input[ $key ] || ! is_scalar( $input[ $key ] ) ) {
			return (int) $default;
		}
		return max( (int) $min, min( (int) $max, (int) $input[ $key ] ) );
	}

	/**
	 * Split an allowlist textarea into entries, rejecting anything unparseable.
	 *
	 * Validated with the same function the firewall matches with, so an entry
	 * that saves is an entry that will match.
	 *
	 * @param mixed $raw
	 * @return array{list:string[],rejected:string[]}
	 */
	private static function parse_allowlist( $raw ) {
		$list     = array();
		$rejected = array();

		$lines = preg_split( '/[\r\n,]+/', is_scalar( $raw ) ? (string) $raw : '' );

		foreach ( (array) $lines as $line ) {
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}
			if ( false === TFWP_IP::bounds( $line ) ) {
				$rejected[] = substr( $line, 0, 60 );
				continue;
			}
			if ( ! in_array( $line, $list, true ) ) {
				$list[] = $line;
			}
		}

		return array(
			'list'     => $list,
			'rejected' => $rejected,
		);
	}

	/**
	 * Where flush digests go, or that they are off.
	 *
	 * @return string
	 */
	private static function report_alert_label() {
		$to = TFWP_Reporter::alert_recipients();
		if ( empty( $to ) ) {
			return 'off (define TFWP_REPORT_ALERT_TO in wp-config.php)';
		}

		return implode( ', ', $to );
	}

	/**
	 * A timestamp as a local date plus how long ago it was.
	 */
	private static function when( $timestamp ) {
		$timestamp = (int) $timestamp;
		if ( $timestamp <= 0 ) {
			return 'never';
		}

		return wp_date( 'Y-m-d H:i', $timestamp ) . ' (' . self::ago( $timestamp ) . ')';
	}

	private static function ago( $timestamp ) {
		$timestamp = (int) $timestamp;
		if ( $timestamp <= 0 ) {
			return 'never';
		}

		$now = time();

		return ( $timestamp > $now )
			? 'in ' . human_time_diff( $now, $timestamp )
			: human_time_diff( $timestamp, $now ) . ' ago';
	}

	/**
	 * Seconds as something readable, for windows and ban lengths.
	 */
	private static function duration( $seconds ) {
		$seconds = max( 0, (int) $seconds );

		if ( $seconds < 60 ) {
			return $seconds . 's';
		}
		if ( $seconds < HOUR_IN_SECONDS ) {
			return round( $seconds / 60 ) . 'm';
		}
		if ( $seconds < DAY_IN_SECONDS ) {
			return round( $seconds / HOUR_IN_SECONDS, 1 ) . 'h';
		}

		return round( $seconds / DAY_IN_SECONDS, 1 ) . 'd';
	}
}
