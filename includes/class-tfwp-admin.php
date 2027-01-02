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
 *   interpreted. A manual ban is the exception: it writes a row and 403s even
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

	/** How far back the activity tab reads. Filtering happens in PHP, so it is bounded. */
	const LOG_VIEW = 1000;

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
			self::menu_icon(),
			76
		);

		add_submenu_page( self::MENU_SLUG, __( 'Threatfeed overview', 'threatfeed-wp' ), __( 'Overview', 'threatfeed-wp' ), self::CAP, self::MENU_SLUG, array( __CLASS__, 'render_status' ) );
		add_submenu_page( self::MENU_SLUG, __( 'Threatfeed settings', 'threatfeed-wp' ), __( 'Settings', 'threatfeed-wp' ), self::CAP, self::SETTINGS_SLUG, array( __CLASS__, 'render_settings' ) );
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

			case 'apply_preset':
				$preset = isset( $_POST['tfwp_preset'] ) ? sanitize_key( wp_unslash( $_POST['tfwp_preset'] ) ) : '';
				if ( TFWP_Preset::apply( $preset ) ) {
					TFWP_Failsafe::audit( 'settings_changed', 'Applied the sharing preset ' . $preset );
					self::store_result( self::result( 'success', 'Preset applied.' ) );
				} else {
					self::store_result( self::result( 'error', 'Choose a preset first.' ) );
				}
				$screen = self::SETTINGS_SLUG;
				break;

			case 'save_connection':
				self::store_result( self::handle_save_connection() );
				$screen = self::SETTINGS_SLUG;
				break;

			case 'test_connection':
				self::store_result( self::test_connection() );
				$screen = self::SETTINGS_SLUG;
				break;

			case 'clear_connection':
				TFWP_Connection::clear();
				TFWP_Settings::flush();
				TFWP_Failsafe::audit( 'connection_removed', 'Removed the saved server address and API key' );
				self::store_result( self::result( 'success', 'The saved server address and API key have been removed from this site.' ) );
				$screen = self::SETTINGS_SLUG;
				break;

			case 'sync_now':
				self::store_result( self::handle_sync_now() );
				$screen = self::MENU_SLUG;
				break;

			case 'sync_accept_smaller':
				TFWP_Failsafe::audit( 'sync_accept_smaller', 'Asked for a much smaller blocklist to be accepted' );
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

			case 'share_enable':
			case 'share_disable':
			case 'share_manual':
			case 'share_approve':
			case 'share_clear':
				$status = TFWP_Sharing::run( substr( $action, 6 ) );
				$type   = in_array( $status, array( 'received', 'enabled', 'disabled', 'cleared' ), true ) ? 'success' : 'error';
				self::store_result( self::result( $type, 'Diagnostic sharing — ' . $status . '.' ) );
				wp_safe_redirect( self::tab_url( 'diagnostics' ) );
				exit;

			case 'download_diagnostics_named':
				TFWP_Diagnostics::download( wp_parse_url( home_url(), PHP_URL_HOST ) );
				return;

			case 'download_diagnostics':
				// Sends a text file and exits; nothing is stored or changed.
				TFWP_Diagnostics::download();
				return;

			case 'clear_log':
				TFWP_Failsafe::clear_log();
				// Written after clearing, so the one thing left says who emptied it.
				TFWP_Failsafe::audit( 'log_cleared', 'Cleared the activity log' );
				self::store_result( self::result( 'success', 'The activity log has been cleared.' ) );
				$screen = self::MENU_SLUG;
				break;

			case 'discard_sightings':
				$done = TFWP_Stats::forget_pending();
				TFWP_Failsafe::audit( 'sightings_discarded', 'Discarded the sightings not yet sent' );
				self::store_result( self::result( $done ? 'success' : 'error', $done ? 'The unsent sightings were discarded.' : 'The unsent sightings could not be discarded.' ) );
				$screen = self::MENU_SLUG;
				break;

			case 'report_retry_batch':
			case 'report_discard_batch':
				$done = TFWP_Reporter::resolve_held( 'report_discard_batch' === $action );
				self::store_result( self::result( $done['ok'] ? 'success' : 'error', $done['message'] ) );
				$screen = self::MENU_SLUG;
				break;

			default:
				return;
		}

		wp_safe_redirect( self::page_url( $screen ) );
		exit;
	}

	/**
	 * Save the server address and API key entered on the settings screen.
	 *
	 * A value defined in wp-config.php is never overwritten or shadowed: its
	 * field is ignored here. The key field is write-only, so an empty one means
	 * "keep the key already saved".
	 *
	 * @return array Result payload for the screen that follows.
	 */
	private static function handle_save_connection() {
		// Verified by check_admin_referer() in init().
		$post = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		$url_locked = 'wp-config' === TFWP_Settings::api_url_source();
		$key_locked = 'wp-config' === TFWP_Settings::api_key_source();
		if ( $url_locked && $key_locked ) {
			return self::result( 'info', 'The server address and API key are both set in wp-config.php, so there is nothing to save here.' );
		}
		if ( ! TFWP_Connection::available() ) {
			return self::result( 'error', 'This server\'s PHP cannot seal a saved key (OpenSSL with AES-256-GCM is missing). Define TFWP_API_URL and TFWP_API_KEY in wp-config.php instead.' );
		}

		$saved = TFWP_Connection::get();

		$url = '';
		if ( ! $url_locked ) {
			$url = isset( $post['tfwp_api_url'] ) && is_string( $post['tfwp_api_url'] ) ? rtrim( trim( sanitize_text_field( $post['tfwp_api_url'] ) ), '/' ) : '';
			if ( '' === $url ) {
				return self::result( 'error', 'Enter the server address, for example https://threatfeed.example.com.' );
			}
			$problem = TFWP_Settings::check_api_url( $url );
			if ( '' !== $problem ) {
				return self::result( 'error', $problem . ' Nothing was saved.' );
			}
		}

		$key = '';
		if ( ! $key_locked ) {
			$key = isset( $post['tfwp_api_key'] ) && is_string( $post['tfwp_api_key'] ) ? trim( $post['tfwp_api_key'] ) : '';
			if ( '' === $key ) {
				$key = (string) $saved['key'];
			}
			if ( '' === $key ) {
				return self::result( 'error', 'Enter the API key for this site. Nothing was saved.' );
			}
			if ( strlen( $key ) < 16 || strlen( $key ) > 512 || preg_match( '/[^\x21-\x7E]/', $key ) ) {
				return self::result( 'error', 'That does not look like an API key: it should be one unbroken run of letters, digits and symbols. Nothing was saved.' );
			}
		}

		if ( ! TFWP_Connection::save( $url, $key ) ) {
			return self::result( 'error', 'The server address and API key could not be saved. Define TFWP_API_URL and TFWP_API_KEY in wp-config.php instead.' );
		}
		TFWP_Settings::flush();
		TFWP_Failsafe::audit( 'connection_saved', 'Saved the server address and API key' );

		$tested  = self::test_connection();
		$notices = array( self::notice( 'success', 'The connection details were saved.' ) );
		foreach ( (array) ( isset( $tested['notices'] ) ? $tested['notices'] : array() ) as $notice ) {
			$notices[] = $notice;
		}

		return array( 'notices' => $notices );
	}

	/**
	 * Ask the server whether it accepts this site's address and key.
	 *
	 * Uses the check-in call: it is the lightest request that needs the key,
	 * it sits outside the circuit breaker, and a server that answers it has
	 * also just learned that this site exists.
	 *
	 * @return array Result payload.
	 */
	private static function test_connection() {
		if ( ! TFWP_Settings::configured() ) {
			return self::result( 'error', TFWP_Settings::configuration_problem() );
		}

		$payload  = TFWP_Heartbeat::payload();
		$attempt  = null;
		$response = TFWP_API::heartbeat( $payload, $attempt );
		// The same second try the scheduled check-in makes, for an IPv6-only route.
		if ( is_wp_error( $response ) && TFWP_Heartbeat::is_connection_failure( $response ) ) {
			$response = TFWP_API::heartbeat( $payload, $attempt, false );
		}
		if ( ! is_wp_error( $response ) ) {
			return self::result( 'success', 'Connected: the server accepted the API key. The blocklist arrives with the next scheduled sync, or use Sync now under Sync and reporting.' );
		}

		$data   = $response->get_error_data();
		$status = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : 0;

		if ( 401 === $status ) {
			return self::result( 'error', 'The server rejected the API key (HTTP 401). Check ' . TFWP_Settings::api_key_place() . '.' );
		}
		if ( 403 === $status ) {
			return self::result( 'error', 'The server did not accept this key (HTTP 403). It is mistyped, inactive, or belongs to a client that may not check in. Check ' . TFWP_Settings::api_key_place() . ', then the client in the Threatfeed admin portal.' );
		}
		if ( 404 === $status || 405 === $status ) {
			return self::result( 'warning', 'The server answered, but it has no check-in endpoint, so the key could not be confirmed this way. Use Sync now under Sync and reporting to confirm it.' );
		}
		if ( $status >= 300 && $status < 400 ) {
			return self::result( 'error', sprintf( 'The server answered with a redirect (HTTP %d), which is not followed because the request carries the API key. Set %s to the final address.', $status, TFWP_Settings::api_url_place() ) );
		}
		if ( $status > 0 ) {
			return self::result( 'error', sprintf( 'The server answered with HTTP %d. The address reaches something, but it did not accept the check-in.', $status ) );
		}

		return self::result( 'error', 'Could not reach the server. ' . TFWP_Heartbeat::failure_summary( $response ) );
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
		$before  = TFWP_Settings::all();

		$mode = ( isset( $post['tfwp_mode'] ) && 'enforce' === $post['tfwp_mode'] ) ? 'enforce' : 'monitor';
		TFWP_Settings::set( 'mode', $mode );
		if ( defined( 'TFWP_MODE' ) ) {
			$notices[] = self::notice( 'warning', 'TFWP_MODE is defined in wp-config.php and wins over this setting, so the stored value was saved but has no effect.' );
		}

		TFWP_Settings::set( 'min_confidence', self::clamp( $post, 'tfwp_min_confidence', TFWP_Settings::min_confidence(), 0, 100 ) );

		$can_set_channel = ! ( function_exists( 'is_multisite' ) && is_multisite() ) || current_user_can( 'manage_network' );
		if ( $can_set_channel ) {
			$channel          = ( isset( $post['tfwp_release_channel'] ) && 'prerelease' === $post['tfwp_release_channel'] ) ? 'prerelease' : 'full';
			$previous_saved   = TFWP_Settings::saved_release_channel();
			$previous_channel = TFWP_Settings::release_channel();
			TFWP_Settings::set_release_channel( $channel );
			if ( TFWP_Settings::release_channel() !== $previous_channel || TFWP_Settings::saved_release_channel() !== $previous_saved ) {
				TFWP_Updater::forget_cache();
				$notices[] = self::notice(
					'success',
					'prerelease' === TFWP_Settings::saved_release_channel()
						? 'The saved release channel is pre-release. Auto-updates are unchanged.'
						: 'The saved release channel is full release. Auto-updates are unchanged.'
				);
			}
		}
		if ( defined( 'TFWP_RELEASE_CHANNEL' ) && TFWP_RELEASE_CHANNEL ) {
			$notices[] = self::notice( 'warning', 'TFWP_RELEASE_CHANNEL is set in wp-config.php and wins over the saved channel. Removing the constant returns the site to the saved value.' );
		}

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
		TFWP_Settings::set( 'watch_enabled', empty( $post['tfwp_watch_enabled'] ) ? 0 : 1 );
		if ( empty( $post['tfwp_watch_enabled'] ) ) {
			TFWP_Watch::switch_off();
		}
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
		$excluded = TFWP_Vulnerabilities::clean_slugs( isset( $post['tfwp_vuln_exclude'] ) ? sanitize_textarea_field( (string) $post['tfwp_vuln_exclude'] ) : '' );
		if ( TFWP_Vulnerabilities::excluded() !== $excluded ) {
			TFWP_Settings::set( 'vuln_exclude', $excluded );
			// What was found for something now left out should not stay on screen.
			TFWP_Vulnerabilities::check_soon();
		}
		$approval = empty( $post['tfwp_vuln_approval'] ) ? 0 : 1;
		$approved = TFWP_Vulnerabilities::clean_slugs( isset( $post['tfwp_vuln_approved'] ) ? sanitize_textarea_field( (string) $post['tfwp_vuln_approved'] ) : '' );
		if ( (int) TFWP_Settings::get( 'vuln_approval', 0 ) !== $approval || TFWP_Vulnerabilities::approved() !== $approved ) {
			TFWP_Settings::set( 'vuln_approval', $approval );
			TFWP_Settings::set( 'vuln_approved', $approved );
			TFWP_Vulnerabilities::check_soon();
		}
		TFWP_Settings::set( 'login_plain_errors', empty( $post['tfwp_login_plain_errors'] ) ? 0 : 1 );
		TFWP_Settings::set( 'login_attempts_notice', empty( $post['tfwp_login_attempts_notice'] ) ? 0 : 1 );
		TFWP_Settings::set( 'login_challenge', empty( $post['tfwp_login_challenge'] ) ? 0 : 1 );
		TFWP_Settings::set( 'xmlrpc_off', empty( $post['tfwp_xmlrpc_off'] ) ? 0 : 1 );
		TFWP_Settings::set( 'close_user_enum', empty( $post['tfwp_close_user_enum'] ) ? 0 : 1 );
		if ( ! empty( $post['tfwp_login_challenge'] ) && ! TFWP_Login::challenge_configured() ) {
			$notices[] = self::notice( 'warning', 'The login challenge is ticked but does nothing yet: TFWP_TURNSTILE_SITE_KEY and TFWP_TURNSTILE_SECRET are not both set in wp-config.php.' );
		}

		$notices = array_merge( $notices, self::save_countries( $post ) );

		$crawlers = ( isset( $post['tfwp_crawler_groups'] ) && is_array( $post['tfwp_crawler_groups'] ) ) ? array_keys( array_filter( $post['tfwp_crawler_groups'] ) ) : array();
		TFWP_Settings::set( 'crawler_groups', TFWP_Crawlers::clean_groups( $crawlers ) );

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

		self::audit_settings( $before, TFWP_Settings::all() );

		$notices[] = self::notice( 'success', 'Settings saved.' );

		return array( 'notices' => $notices );
	}

	/**
	 * Record who changed which settings.
	 *
	 * Only the names of the settings are written, apart from a few switches
	 * whose values are worth seeing later. Allowlist entries are named one by
	 * one: each is an address that stops being blocked, or starts again.
	 *
	 * @param array $before
	 * @param array $after
	 */
	private static function audit_settings( array $before, array $after ) {
		$shown   = array( 'mode', 'min_confidence', 'report_enabled', 'lookup_enabled', 'country_mode', 'country_scope', 'country_source', 'vuln_check' );
		$changed = array();

		foreach ( $after as $key => $value ) {
			$old = array_key_exists( $key, $before ) ? $before[ $key ] : null;
			if ( 'allowlist' === $key || $old == $value ) { // phpcs:ignore Universal.Operators.StrictComparisons.LooseEqual -- a posted "7" and a stored 7 are the same setting.
				continue;
			}
			$changed[] = in_array( $key, $shown, true ) ? sprintf( '%s %s -> %s', $key, (string) $old, (string) $value ) : $key;
		}
		if ( ! empty( $changed ) ) {
			TFWP_Failsafe::audit( 'settings_changed', 'Changed ' . implode( ', ', $changed ) );
		}

		$old = isset( $before['allowlist'] ) ? (array) $before['allowlist'] : array();
		$new = isset( $after['allowlist'] ) ? (array) $after['allowlist'] : array();
		foreach ( array(
			'allowlist_added'   => array_diff( $new, $old ),
			'allowlist_removed' => array_diff( $old, $new ),
		) as $action => $entries ) {
			if ( ! empty( $entries ) ) {
				$more = count( $entries ) - 20;
				TFWP_Failsafe::audit( $action, implode( ', ', array_slice( $entries, 0, 20 ) ) . ( $more > 0 ? sprintf( ' and %d more', $more ) : '' ) );
			}
		}
	}

	/**
	 * Save the country rule, refusing to let an administrator block themselves.
	 *
	 * @param array $post
	 * @return array Notices.
	 */
	private static function save_countries( array $post ) {
		$notices = array();

		$block = self::read_countries( $post, 'tfwp_blocked_countries', $notices );
		$allow = self::read_countries( $post, 'tfwp_allowed_countries', $notices );
		$scope = ( isset( $post['tfwp_country_scope'] ) && TFWP_Country::SCOPE_SITE === $post['tfwp_country_scope'] ) ? TFWP_Country::SCOPE_SITE : TFWP_Country::SCOPE_LOGIN;

		// Which list is in use. Both are stored, so the one not in use is still
		// there when the administrator switches back.
		$allow_only = isset( $post['tfwp_country_mode'] ) && TFWP_Country::MODE_ALLOW === $post['tfwp_country_mode'];
		$codes      = $allow_only ? $allow : $block;
		$strict     = $allow_only && ! empty( $post['tfwp_country_unknown'] );

		// Where the country comes from. A constant in wp-config.php wins, and
		// then the choice on the screen is not stored at all.
		$before = TFWP_Country::source();
		if ( ! $before['locked'] ) {
			$kind = isset( $post['tfwp_country_source'] ) ? sanitize_key( (string) $post['tfwp_country_source'] ) : TFWP_Country::SOURCE_THREATFEED;
			if ( ! in_array( $kind, array( TFWP_Country::SOURCE_THREATFEED, TFWP_Country::SOURCE_CLOUDFLARE, TFWP_Country::SOURCE_SERVER ), true ) ) {
				$kind = TFWP_Country::SOURCE_THREATFEED;
			}

			$typed = isset( $post['tfwp_country_header'] ) ? trim( (string) $post['tfwp_country_header'] ) : '';
			$name  = TFWP_Country::clean_name( $typed );
			if ( TFWP_Country::SOURCE_SERVER === $kind && '' === $name ) {
				$name      = TFWP_Country::DEFAULT_VARIABLE;
				$notices[] = self::notice( 'warning', sprintf( 'That is not a usable header or variable name, so %s was kept. Use letters, digits, hyphens and underscores.', $name ) );
			}
			if ( '' !== $name ) {
				TFWP_Settings::set( 'country_header', $name );
			}
			TFWP_Settings::set( 'country_source', $kind );
		}

		$source = TFWP_Country::source();
		$covers = TFWP_Country::covers_every_request();
		if ( '' !== $source['name'] && '' === TFWP_Country::read( $source['name'] ) && ( ! empty( $codes ) || $source['kind'] !== $before['kind'] ) ) {
			if ( ! $covers || TFWP_Country::header_ignored() ) {
				$text = sprintf( 'The %s header on this request is not believed: a header is only read from a proxy listed in TFWP_TRUSTED_PROXIES in wp-config.php. Until your proxy is listed, the country rule cannot use it.', $source['name'] );
			} elseif ( TFWP_Country::SOURCE_CLOUDFLARE === $source['kind'] ) {
				$text = 'This request did not carry a country from Cloudflare (no CF-IPCountry header). Until it does, the country rule has nothing to go on. Check that the site is proxied through Cloudflare and that IP Geolocation is on there.';
			} else {
				$text = sprintf( 'This request did not carry a country in %s. Until the web server sets it, the country rule has nothing to go on.', $source['name'] );
			}
			$notices[] = self::notice( 'warning', $text );
		}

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

			if ( $allow_only ) {
				// The list is who gets in, so the danger is the other way round:
				// leaving your own country off it.
				if ( '' !== $mine && ! in_array( $mine, $codes, true ) ) {
					$codes[]   = $mine;
					$notices[] = self::notice( 'warning', sprintf( '%s was added to the allow list: it is the country you are connecting from, and without it the rule would have locked you out.', TFWP_Countries::label( $mine ) ) );
				} elseif ( '' === $mine ) {
					$notices[] = self::notice( 'warning', 'The country rule was saved, but the country of your own address could not be worked out, so it could not be checked that you are on the allowed list. Addresses on the allowlist and signed-in administrators are never blocked by it.' );
				}

				if ( $strict && ! $covers ) {
					$strict    = false;
					$notices[] = self::notice( 'error', 'Visitors whose country is not known are still let in: turning them away needs Cloudflare or your web server as the source, with a header only counting once your proxy is listed in TFWP_TRUSTED_PROXIES. Otherwise the country can be missing for everyone, and every login would be refused.' );
				} elseif ( $strict && '' === $mine ) {
					$strict    = false;
					$notices[] = self::notice( 'error', 'Visitors whose country is not known are still let in: your own request carried no country, so switching that on would have locked you out.' );
				}

				if ( TFWP_Country::SCOPE_SITE === $scope && $covers ) {
					$notices[] = self::notice( 'warning', 'Only the listed countries can now open any page of this site. Search engines, link previews and monitoring services connect from other countries, mostly the United States, and will be turned away unless those countries are on the list or their addresses are on the allowlist.' );
				}
			} elseif ( '' !== $mine && in_array( $mine, $codes, true ) ) {
				$codes     = array_values( array_diff( $codes, array( $mine ) ) );
				$notices[] = self::notice( 'error', sprintf( '%s was left out of the block list: it is the country you are connecting from, and the rule would have locked you out.', TFWP_Countries::label( $mine ) ) );
			} elseif ( '' === $mine ) {
				$notices[] = self::notice( 'warning', 'The country rule was saved, but the country of your own address could not be worked out, so it could not be checked against the rule. Addresses on the allowlist and signed-in administrators are never blocked by it.' );
			}

			if ( ! TFWP_Settings::get( 'lookup_enabled', 1 ) && '' === $source['name'] ) {
				$notices[] = self::notice( 'warning', 'The country rule has nothing to go on: live lookups are off and no CDN or web server source is chosen, so the plugin never learns a visitor\'s country.' );
			}

			if ( TFWP_Country::SCOPE_SITE === $scope && '' === $source['name'] ) {
				$notices[] = self::notice( 'warning', 'The rule is set to every request, but with Threatfeed as the source the country is only known for logins, XML-RPC and REST writes. Choose Cloudflare or your web server as the source to cover the whole site.' );
			}
		}

		if ( $allow_only ) {
			$allow = $codes;
		} else {
			$block = $codes;
		}

		if ( $allow_only && empty( $allow ) ) {
			$notices[] = self::notice( 'warning', 'The allow list is in use but empty, so the country rule is off. Nobody is turned away for their country until you add the countries to let in.' );
		}

		TFWP_Settings::set( 'blocked_countries', $block );
		TFWP_Settings::set( 'allowed_countries', $allow );
		TFWP_Settings::set( 'country_mode', $allow_only ? TFWP_Country::MODE_ALLOW : TFWP_Country::MODE_BLOCK );
		TFWP_Settings::set( 'country_unknown', ( $strict && ! empty( $codes ) ) ? 'block' : 'allow' );
		TFWP_Settings::set( 'country_scope', $scope );
		TFWP_Settings::set( 'country_forms', empty( $post['tfwp_country_forms'] ) ? 0 : 1 );

		return $notices;
	}

	/**
	 * One of the two country lists as it was posted, with anything that is not
	 * a country code left out and named in a notice.
	 *
	 * @param array  $post
	 * @param string $field   Field name.
	 * @param array  $notices Added to.
	 * @return string[]
	 */
	private static function read_countries( array $post, $field, array &$notices ) {
		$raw   = isset( $post[ $field ] ) ? (string) $post[ $field ] : '';
		$codes = TFWP_Country::clean_codes( (array) preg_split( '/[\s,;]+/', $raw ) );

		// Two letters that are not a country would sit in the list and never
		// match anything, which reads as "listed" and does nothing.
		$unknown = array();
		foreach ( $codes as $code ) {
			if ( ! TFWP_Countries::known( $code ) ) {
				$meant     = TFWP_Countries::suggestion( $code );
				$unknown[] = ( '' !== $meant ) ? sprintf( '%s (%s is %s)', $code, TFWP_Countries::name( $meant ), $meant ) : $code;
			}
		}
		if ( ! empty( $unknown ) ) {
			$codes     = array_values( array_filter( $codes, array( 'TFWP_Countries', 'known' ) ) );
			$notices[] = self::notice( 'error', sprintf( 1 === count( $unknown ) ? 'Left out of the country rule because it is not a country code: %s.' : 'Left out of the country rule because they are not country codes: %s.', implode( ', ', $unknown ) ) );
		}

		return $codes;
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
						'Sync started in the background. Reload this page in a minute or two: "Last result" and "Last import" under Sync and reporting show the result.'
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
			'notices' => array( self::notice( $type, sprintf( '%s: %s', self::sync_outcome( $run['status'] ), $run['message'] ) ) ),
			'rows'    => array(
				'Result' => self::sync_outcome( $run['status'] ),
				'Ranges' => number_format_i18n( (int) $run['rows'] ),
				'Took'   => self::took( $run['duration'] ),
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

		if ( '' !== $status['error'] ) {
			return array(
				'notices' => array(
					self::notice(
						'warning',
						sprintf(
							'GitHub could not be reached just now: %s The last release it reported was %s (installed %s).',
							$status['error'],
							$status['latest'],
							$status['installed']
						)
					),
				),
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
		$ip = isset( $_POST['tfwp_ip'] ) ? sanitize_text_field( wp_unslash( $_POST['tfwp_ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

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
		$ip     = isset( $_POST['tfwp_ip'] ) ? sanitize_text_field( wp_unslash( $_POST['tfwp_ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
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

		// An administrator ban is local policy. Only detector hits enter the observation queue.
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
		$ip = isset( $_POST['tfwp_ip'] ) ? sanitize_text_field( wp_unslash( $_POST['tfwp_ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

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
			return array( 'notices' => array( self::notice( 'success', 'Removed that report from this site. If it was already sent, Threatfeed still has the claim until you Reject it there.' ) ) );
		}

		return array( 'notices' => array( self::notice( 'warning', 'That report is no longer on this list.' ) ) );
	}

	/**
	 * @param array $result TFWP_Reporter::flush() payload.
	 * @param bool  $single True when one queue row was requested.
	 * @return array
	 */
	private static function flush_result_notices( array $result, $single ) {
		if ( '' !== (string) $result['error'] && 0 === (int) $result['sent'] && 0 === (int) $result['failed'] && 0 === (int) $result['skipped'] ) {
			return array( 'notices' => array( self::notice( 'error', (string) $result['error'] ) ) );
		}

		if ( $single && 0 === (int) $result['sent'] && 0 === (int) $result['skipped'] && 0 === (int) $result['failed'] ) {
			return array( 'notices' => array( self::notice( 'warning', 'No row was marked sent. Check the queue for a newer observation before retrying.' ) ) );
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
			$out['outcome'] = TFWP_Store::is_watched( $ip )
				? 'Allowed: on the watch list (an excluded country), so it is counted and not blocked for being listed.'
				: 'Allowed: nothing matched.';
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

		foreach ( self::problems() as $problem ) {
			self::print_notice( 'bad' === $problem['level'] ? 'error' : 'warning', $problem['text'] );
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
		if ( ! is_int( $queue ) ) {
			return 'The report queue could not be read. A count of zero would be wrong, and queued reports were not removed.';
		}
		if ( $queue > 0 ) {
			$age = TFWP_Reporter::oldest_pending_age();
			if ( null !== $age && $age >= HOUR_IN_SECONDS ) {
				$error = (string) TFWP_Reporter::state()['last_error'];
				return sprintf(
					'%1$d attacker report(s) have been waiting %2$s without reaching Threatfeed. %3$s',
					$queue,
					self::duration( $age ),
					'' !== $error
						? 'The last attempt said: ' . $error
						: 'No attempt has recorded an error, so WP-Cron may not be running: use Send queued now under Sync and reporting, or add a system cron entry for `wp tfwp report-flush`.'
				);
			}
		}

		$counts = TFWP_Jail_Manager::counts();
		$state  = TFWP_Reporter::state();
		$now    = time();

		// Only a ban is reported. Hits that stay under a jail's threshold send
		// nothing, so they are not a sign that reporting is stuck.
		if ( (int) $counts['bans_24h'] > 0 ) {
			$last_success = (int) $state['last_success'];
			if ( $last_success > 0 && ( $now - $last_success ) > ( 7 * DAY_IN_SECONDS ) ) {
				return 'Jails banned addresses in the last 24 hours, but nothing has been reported upstream successfully in over a week. Check Reporting attackers under Sync and reporting, the circuit breaker, and TFWP_TRUSTED_PROXIES.';
			}
			if ( 0 === $last_success && (int) $state['last_run'] > 0 && ( $now - (int) $state['last_run'] ) > DAY_IN_SECONDS ) {
				return 'Reporting flush attempts are running but none have succeeded yet. Read the last error under Sync and reporting.';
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
	 * Only the dashboard and the plugins list. The plugin's own screens show the
	 * same list in the page.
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

		return in_array( $id, array( 'dashboard', 'plugins' ), true );
	}

	private static function print_notice( $type, $text ) {
		printf(
			'<div class="notice notice-%s"><p><strong>Threatfeed:</strong> %s</p></div>',
			esc_attr( $type ),
			esc_html( $text )
		);
	}

	/* --------------------------------------------------------- status screen */

	/**
	 * The tabs of the status screen, in the order they are shown.
	 *
	 * @return array<string,string>
	 */
	/**
	 * Settings link beside Deactivate on the Plugins screen.
	 *
	 * @param string[] $links Existing action links.
	 * @return string[]
	 */
	public static function action_links( $links ) {
		if ( ! current_user_can( self::CAP ) ) {
			return $links;
		}
		$own = array(
			'settings' => '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_SLUG ) ) . '">Settings</a>',
		);
		return array_merge( $own, (array) $links );
	}

	/**
	 * Documentation link in the plugin's row on the Plugins screen.
	 *
	 * @param string[] $links Existing row links.
	 * @param string   $file  Plugin file the row belongs to.
	 * @return string[]
	 */
	public static function row_meta( $links, $file ) {
		if ( plugin_basename( TFWP_FILE ) !== $file || ! current_user_can( self::CAP ) ) {
			return $links;
		}
		$links   = (array) $links;
		$links[] = '<a href="' . esc_url( self::docs_url() ) . '">Documentation</a>';
		return $links;
	}

	private static function tabs() {
		return array(
			'overview'        => __( 'Overview', 'threatfeed-wp' ),
			'firewall'        => __( 'Firewall', 'threatfeed-wp' ),
			'login'           => __( 'Login security', 'threatfeed-wp' ),
			'vulnerabilities' => __( 'Vulnerabilities', 'threatfeed-wp' ),
			'activity'        => __( 'Activity', 'threatfeed-wp' ),
			'server'          => __( 'Sync and reporting', 'threatfeed-wp' ),
			'diagnostics'     => __( 'Diagnostics', 'threatfeed-wp' ),
			'docs'            => __( 'Documentation', 'threatfeed-wp' ),
		);
	}

	private static function current_tab() {
		// Read-only navigation; nothing is changed by which tab is shown.
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		// About is a page of the Documentation tab; old links to it still work.
		if ( 'about' === $tab ) {
			return 'docs';
		}
		return array_key_exists( $tab, self::tabs() ) ? $tab : 'overview';
	}

	private static function tab_url( $tab ) {
		$url = admin_url( 'admin.php?page=' . self::MENU_SLUG );
		return ( 'overview' === $tab ) ? $url : add_query_arg( 'tab', $tab, $url );
	}

	/**
	 * Stylesheet for the plugin's own screens only.
	 *
	 * @param string $hook
	 */
	public static function assets( $hook ) {
		if ( false === strpos( (string) $hook, self::MENU_SLUG ) ) {
			return;
		}
		wp_enqueue_style( 'tfwp-admin', plugins_url( 'assets/admin.css', TFWP_FILE ), array(), TFWP_VERSION );

		// The country picker and the "i" panels. The screens work without it.
		wp_enqueue_script( 'tfwp-admin', plugins_url( 'assets/admin.js', TFWP_FILE ), array(), TFWP_VERSION, true );
		wp_localize_script(
			'tfwp-admin',
			'tfwpAdmin',
			array(
				'countries' => TFWP_Countries::names(),
				'aliases'   => TFWP_Countries::aliases(),
			)
		);
	}

	/**
	 * The band across the top of both screens: what this is, whether it is
	 * blocking, and the tabs.
	 *
	 * @param string $current Tab key, or 'settings'.
	 */
	private static function header( $current ) {
		$reason = TFWP_Failsafe::disabled_reason();
		if ( '' !== $reason ) {
			$pill = self::pill( __( 'Switched off', 'threatfeed-wp' ), 'bad', true );
		} elseif ( TFWP_Settings::is_enforcing() ) {
			$pill = self::pill( __( 'Enforcing', 'threatfeed-wp' ), 'on', true );
		} else {
			$pill = self::pill( __( 'Monitor mode', 'threatfeed-wp' ), 'warn', true );
		}

		$findings = count( TFWP_Vulnerabilities::findings() );

		$guide = '';
		$about = TFWP_Docs::page_for_tab( $current );
		if ( '' !== $about ) {
			$pages = TFWP_Docs::pages();
			$guide = sprintf(
				'<a class="tfwp-guide" href="%s"><span class="dashicons dashicons-editor-help" aria-hidden="true"></span> %s</a>',
				esc_url( self::docs_url( $about ) ),
				esc_html( 'Guide: ' . $pages[ $about ]['title'] )
			);
		}

		echo '<div class="tfwp-header">';
		echo '<div class="tfwp-logo"><img src="' . esc_url( self::brand_url( 'mark.svg' ) ) . '" alt="" width="44" height="44" /></div>';
		// Each screen has its own heading for anyone who moves by headings.
		$names = self::tabs() + array( 'settings' => __( 'Settings', 'threatfeed-wp' ) );
		echo '<div class="tfwp-title"><h1><img class="tfwp-wordmark" src="' . esc_url( self::brand_url( 'wordmark.svg' ) ) . '" alt="Threatfeed" height="22" /><span class="screen-reader-text"> ' . esc_html( $names[ $current ] ?? '' ) . '</span></h1><p>' . esc_html( 'Firewall and attack sensor for ' . TFWP_API::source_host() ) . '</p></div>';
		echo '<div class="tfwp-header-side">' . $guide . '<span>' . esc_html( 'Version ' . TFWP_VERSION ) . '</span>' . $pill . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by pill().
		echo '</div>';

		echo '<nav class="tfwp-tabs" aria-label="Threatfeed sections">';
		foreach ( self::tabs() as $key => $label ) {
			printf(
				'<a href="%s" class="%s"%s>%s%s</a>',
				esc_url( self::tab_url( $key ) ),
				( $current === $key ) ? 'is-current' : '',
				( $current === $key ) ? ' aria-current="page"' : '',
				esc_html( $label ),
				( 'vulnerabilities' === $key && $findings > 0 ) ? ' <span class="tfwp-count">' . esc_html( (string) $findings ) . '</span>' : ''
			);
		}
		printf(
			'<a href="%s" class="tfwp-tab-end %s"%s><span class="dashicons dashicons-admin-generic" aria-hidden="true"></span> %s</a>',
			esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_SLUG ) ),
			( 'settings' === $current ) ? 'is-current' : '',
			( 'settings' === $current ) ? ' aria-current="page"' : '',
			esc_html__( 'Settings', 'threatfeed-wp' )
		);
		echo '</nav>';

		// WordPress moves its notices to just after this marker.
		echo '<hr class="wp-header-end" />';
	}

	/**
	 * @param string $text
	 * @param string $tone  good (checked and healthy), on (merely switched on),
	 *                      warn, bad or ''.
	 * @param bool   $large
	 * @return string Escaped markup.
	 */
	private static function pill( $text, $tone = '', $large = false ) {
		$class = 'tfwp-pill';
		if ( in_array( $tone, array( 'good', 'on', 'warn', 'bad' ), true ) ) {
			$class .= ' is-' . $tone;
		}
		if ( $large ) {
			$class .= ' is-large';
		}
		return '<span class="' . esc_attr( $class ) . '">' . esc_html( $text ) . '</span>';
	}

	/**
	 * @param string $title
	 * @param string $note  Plain text beside the title.
	 * @param bool   $flush
	 * @param string $id    Anchor, so the summary at the top of a tab can link here.
	 * @param string $pill  Markup from pill(), shown at the right of the header.
	 */
	private static function card_open( $title, $note = '', $flush = false, $id = '', $pill = '' ) {
		echo '<section class="tfwp-card' . ( $flush ? ' is-flush' : '' ) . '"' . ( '' !== $id ? ' id="' . esc_attr( $id ) . '"' : '' ) . '>';
		echo '<header><h2>' . esc_html( $title ) . '</h2>';
		if ( '' !== $note || '' !== $pill ) {
			echo '<span class="tfwp-card-side">';
			if ( '' !== $note ) {
				echo '<span class="tfwp-card-note">' . esc_html( $note ) . '</span>';
			}
			echo $pill; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by pill().
			echo '</span>';
		}
		echo '</header><div class="tfwp-card-body">';
	}

	/**
	 * Opens the card for one of the channels(), with its direction and state in
	 * the header so the card and the summary above it cannot disagree.
	 */
	private static function channel_card_open( $key, $flush = false ) {
		$channels = self::channels();
		$channel  = $channels[ $key ];
		self::card_open( $channel['title'], $channel['way'], $flush, 'tfwp-' . $key, $channel['pill'] );
	}

	/**
	 * A heading over a run of cards that belong together.
	 */
	private static function group_heading( $title, $text ) {
		echo '<div class="tfwp-group"><h2>' . esc_html( $title ) . '</h2><p>' . esc_html( $text ) . '</p></div>';
	}

	private static function card_close( $foot = '' ) {
		echo '</div>';
		if ( '' !== $foot ) {
			echo '<div class="tfwp-card-foot">' . esc_html( $foot ) . '</div>';
		}
		echo '</section>';
	}

	private static function empty_state( $icon, $text ) {
		echo '<div class="tfwp-empty"><span class="dashicons dashicons-' . esc_attr( $icon ) . '" aria-hidden="true"></span>' . esc_html( $text ) . '</div>';
	}

	/**
	 * A button that posts one action back to the tab it sits on.
	 *
	 * @param string $confirm Asked before the form is sent, naming what is lost.
	 */
	private static function action_button( $action, $label, $class = 'secondary', array $fields = array(), $confirm = '' ) {
		echo '<form method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '" class="tfwp-inline-form"' . ( '' !== $confirm ? ' data-tfwp-confirm="' . esc_attr( $confirm ) . '"' : '' ) . '>';
		wp_nonce_field( self::NONCE . '_' . $action );
		echo '<input type="hidden" name="tfwp_action" value="' . esc_attr( $action ) . '" />';
		foreach ( $fields as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '" />';
		}
		submit_button( $label, $class, 'submit', false );
		echo '</form>';
	}

	public static function render_status() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html( 'You do not have permission to view this page.' ), '', array( 'response' => 403 ) );
		}

		$tab = self::current_tab();

		echo '<div class="wrap tfwp">';
		self::header( $tab );
		self::render_result();

		if ( 'overview' !== $tab && 'docs' !== $tab ) {
			self::attention_line();
		}

		if ( 'login' === $tab || 'firewall' === $tab ) {
			self::xmlrpc_finding();
		}

		switch ( $tab ) {
			case 'firewall':
				self::tab_firewall();
				break;
			case 'login':
				self::tab_login();
				break;
			case 'vulnerabilities':
				self::section_vulnerabilities();
				break;
			case 'activity':
				self::section_log();
				break;
			case 'server':
				self::tab_server();
				break;
			case 'diagnostics':
				self::tab_diagnostics();
				break;
			case 'docs':
				self::tab_docs();
				break;
			default:
				self::tab_overview();
		}

		echo '</div>';
	}

	/**
	 * Everything that needs the owner's attention, worst first.
	 *
	 * The admin notices on the dashboard and the plugins list come from the same
	 * list, so the two cannot disagree.
	 *
	 * @return array<int,array{level:string,text:string,tab:string}>
	 */
	private static function problems() {
		$out = array();

		$reason = TFWP_Failsafe::disabled_reason();
		if ( 'constant' === $reason ) {
			$out[] = self::problem( 'bad', 'Threatfeed is switched off: TFWP_DISABLE is set in wp-config.php. Nothing is blocked, no hits are recorded and nothing is reported.' );
		} elseif ( 'file' === $reason ) {
			$out[] = self::problem( 'bad', sprintf( 'Threatfeed is switched off by the kill-switch file at %s. Delete it to resume. Nothing is blocked, recorded or reported while it exists.', TFWP_Failsafe::disable_file() ) );
		}

		if ( ! TFWP_Install::table_exists( 'blocklist' ) ) {
			$out[] = self::problem( 'bad', 'The plugin\'s tables do not exist. Deactivate and reactivate the plugin, or reload this page to let the upgrade routine create them.' );
		}

		if ( ! TFWP_Settings::configured() ) {
			$out[] = self::problem(
				'bad',
				'Threatfeed cannot reach its API: ' . TFWP_Settings::configuration_problem()
				. ' Until that is fixed the blocklist cannot sync, lookups are unavailable and nothing is reported upstream.'
			);
		} elseif ( TFWP_Sync::is_stale() ) {
			$sync  = TFWP_Sync::state();
			$out[] = self::problem(
				'bad',
				sprintf(
					'The Threatfeed blocklist has not synced for %1$s (%2$d failed attempts in a row). The site is still blocking what it knew then, and nothing newer.%3$s',
					self::duration( (int) TFWP_Sync::feed_age() ),
					(int) $sync['failures'],
					( '' !== (string) $sync['last_error'] ) ? ' Last error: ' . (string) $sync['last_error'] : ' Check that WP-Cron is running.'
				),
				'server'
			);
		}

		$private = self::proxy_symptom();
		if ( null !== $private ) {
			$out[] = self::problem(
				'bad',
				sprintf(
					'Threatfeed is resolving visitors to private addresses (most recently %s, %s). That means the trusted-proxy configuration is wrong, and while it is wrong every jail is silently useless: thresholds are reached but nothing can be banned, because the address being counted belongs to your proxy rather than to a visitor. Check TFWP_TRUSTED_PROXIES and TFWP_CLIENT_IP_HEADER against the address in REMOTE_ADDR.',
					isset( $private['ip'] ) ? $private['ip'] : 'unknown',
					self::ago( isset( $private['time'] ) ? (int) $private['time'] : 0 )
				),
				'activity'
			);
		}

		if ( TFWP_Settings::configured() && '' === $reason ) {
			$sync = TFWP_Sync::state();
			if ( TFWP_Store::count() < 1 ) {
				$out[] = self::problem(
					'warn',
					null === TFWP_Sync::feed_age()
						? 'The blocklist has never synced, so no listed address is being turned away. Use Sync now.'
						: 'The blocklist is empty, so no listed address is being turned away. Use Sync now, and check the minimum confidence under Settings.',
					'server'
				);
			} elseif ( ! (int) $sync['verified'] ) {
				$out[] = self::problem( 'warn', 'The stored blocklist has not been checked against the server\'s own entry count, so it may be incomplete. Use Sync now; if this stays, the server is too old to send a count.', 'server' );
			}
		}

		$held = count( TFWP_Reporter::held() );
		if ( $held > 0 ) {
			$out[] = self::problem( 'warn', sprintf( '%d batch%s of reports %s held and will not be sent until you decide what to do with them.', $held, 1 === $held ? '' : 'es', 1 === $held ? 'is' : 'are' ), 'server' );
		}

		$report_notice = self::report_health_notice();
		if ( null !== $report_notice ) {
			$out[] = self::problem( 'warn', $report_notice, 'server' );
		}

		if ( ! empty( TFWP_Country::active() ) && ( TFWP_Country::header_ignored() || ( '' !== TFWP_Country::source()['name'] && ! TFWP_Country::covers_every_request() ) ) ) {
			$out[] = self::problem( 'warn', sprintf( 'The country rule is set to read the %s header, but it is not believed because this request did not come from a proxy listed in TFWP_TRUSTED_PROXIES. List your proxy in wp-config.php, or the rule cannot use that header.', TFWP_Country::source()['name'] ), 'firewall' );
		}

		$visitor = TFWP_IP::client_ip();
		if ( empty( TFWP_Settings::trusted_proxies() ) && TFWP_Install::forwarded_headers_present() && TFWP_IP::in_ranges( $visitor, TFWP_Settings::allowlist() ) ) {
			$out[] = self::problem( 'warn', sprintf( 'Your address as this site sees it, %s, is on the allowlist, and the request came with a forwarded-address header while no trusted proxy is declared. If %1$s belongs to a proxy and not to you, every visitor is allowlisted: remove it under Settings and set TFWP_TRUSTED_PROXIES.', $visitor ), 'firewall' );
		}

		if ( get_option( TFWP_Install::UNSEEDED_OPTION ) && array() === (array) TFWP_Settings::get( 'allowlist', array() ) ) {
			$out[] = self::problem( 'info', 'Your address was not added to the allowlist at activation, because it may have been a proxy\'s. Check the address shown under Settings, Allowlist, and add it if it is yours.' );
		}

		return $out;
	}

	private static function problem( $level, $text, $tab = '' ) {
		return array(
			'level' => (string) $level,
			'text'  => (string) $text,
			'tab'   => (string) $tab,
		);
	}

	/**
	 * Problems plus the softer things worth knowing, for the overview.
	 *
	 * @return array<int,array{level:string,text:string,tab:string}>
	 */
	private static function attention() {
		$out = self::problems();

		$findings = count( TFWP_Vulnerabilities::findings() );
		if ( $findings > 0 ) {
			$out[] = self::problem( 'bad', sprintf( '%d installed item%s a known vulnerability.', $findings, 1 === $findings ? ' has' : 's have' ), 'vulnerabilities' );
		}

		$out = array_merge( $out, self::overdue_problems() );

		if ( TFWP_Cron::recently_rescued() ) {
			$out[] = self::problem( 'warn', 'The site\'s scheduler is not running the plugin\'s tasks, so the plugin has been running them itself when visitors arrive. Add a real cron entry.', 'diagnostics' );
		}

		$update = TFWP_Updater::status();
		if ( $update['newer'] ) {
			$out[] = self::problem( 'info', sprintf( 'Version %s of this plugin is available.', $update['latest'] ), 'diagnostics' );
		}

		if ( '' === TFWP_Failsafe::disabled_reason() && ! TFWP_Settings::is_enforcing() ) {
			$out[] = self::problem( 'info', 'Monitor mode: attacks are recognised and recorded, but nothing is turned away yet. Switch to Enforce in Settings once the activity log looks right.', 'activity' );
		}

		return $out;
	}

	/** One line for each scheduled task that is late. */
	private static function overdue_problems() {
		$names = array(
			'tfwp_sync'           => 'Blocklist download',
			'tfwp_report_flush'   => 'Report sending',
			'tfwp_heartbeat'      => 'Heartbeat',
			'tfwp_blocks_flush'   => 'Sighting sending',
			'tfwp_cleanup'        => 'Daily cleanup',
			'tfwp_export_cron'    => 'Edge export',
			'tfwp_vuln_check'     => 'Vulnerability check',
			'tfwp_weekly_summary' => 'Weekly summary',
		);
		$out   = array();
		foreach ( TFWP_Cron::overdue() as $hook => $late ) {
			$out[] = self::problem( 'warn', sprintf( '%s is overdue by %s.', $names[ $hook ] ?? $hook, self::duration( $late ) ), 'diagnostics' );
		}
		return $out;
	}

	/**
	 * On every tab but the overview: one line when something is wrong.
	 */
	private static function attention_line() {
		$problems = self::problems();
		if ( empty( $problems ) ) {
			return;
		}
		$count = count( $problems );
		printf(
			'<div class="notice notice-%s inline"><p><strong>%s</strong> <a href="%s">See the overview</a></p></div>',
			in_array( 'bad', wp_list_pluck( $problems, 'level' ), true ) ? 'error' : 'warning',
			esc_html( sprintf( '%d thing%s attention.', $count, 1 === $count ? ' needs' : 's need' ) ),
			esc_url( self::tab_url( 'overview' ) )
		);
	}

	/**
	 * A finding on the plugin's own screens: XML-RPC accepts logins.
	 */
	private static function xmlrpc_finding() {
		if ( ! TFWP_Login::xmlrpc_open() ) {
			return;
		}
		printf(
			'<div class="notice notice-info inline"><p><strong>XML-RPC is enabled.</strong> It is a second way to try passwords on this site. If Jetpack, the mobile apps and your publishing tools do not use it, <a href="%s">turn it off in Settings</a>.</p></div>',
			esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_SLUG ) )
		);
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
		echo '</ul><p><a href="' . esc_url( admin_url( 'update-core.php' ) ) . '">Go to Updates</a> &middot; <a href="' . esc_url( self::tab_url( 'vulnerabilities' ) ) . '">Details</a></p></div>';
	}

	/* --------------------------------------------------------------- overview */

	private static function tab_overview() {
		self::health_panel();
		TFWP_Dashboard::render_overview();
		self::glance();
	}

	private static function health_panel() {
		$items  = self::attention();
		$levels = wp_list_pluck( $items, 'level' );

		if ( in_array( 'bad', $levels, true ) ) {
			$tone  = 'bad';
			$icon  = 'warning';
			$title = __( 'This site needs attention', 'threatfeed-wp' );
		} elseif ( in_array( 'warn', $levels, true ) ) {
			$tone  = 'warn';
			$icon  = 'warning';
			$title = __( 'Working, with something to check', 'threatfeed-wp' );
		} elseif ( ! TFWP_Settings::is_enforcing() ) {
			$tone  = 'warn';
			$icon  = 'visibility';
			$title = __( 'Watching, not yet blocking', 'threatfeed-wp' );
		} elseif ( TFWP_Store::count() > 0 && null !== TFWP_Sync::feed_age() && ! TFWP_Sync::is_stale() && (int) TFWP_Sync::state()['verified'] ) {
			// Green is a claim: a list that is there, recent and checked.
			$tone  = 'good';
			$icon  = 'yes-alt';
			$title = __( 'This site is protected', 'threatfeed-wp' );
		} else {
			$tone  = 'warn';
			$icon  = 'warning';
			$title = __( 'Blocklist not confirmed yet', 'threatfeed-wp' );
		}

		$sync = TFWP_Sync::state();
		$last = max( (int) $sync['last_success'], (int) $sync['last_run'] );
		$line = sprintf(
			'%s addresses and ranges on the blocklist, last synced %s.',
			number_format_i18n( TFWP_Store::count() ),
			$last > 0 ? self::ago( $last ) : 'never'
		);

		echo '<div class="tfwp-health is-' . esc_attr( $tone ) . '">';
		echo '<span class="dashicons dashicons-' . esc_attr( $icon ) . ' tfwp-health-icon" aria-hidden="true"></span>';
		echo '<div style="flex:1 1 auto;min-width:0"><h2>' . esc_html( $title ) . '</h2><p>' . esc_html( $line ) . '</p>';

		if ( ! empty( $items ) ) {
			$labels = array(
				'bad'  => 'Fix',
				'warn' => 'Check',
				'info' => 'Note',
			);
			echo '<ul class="tfwp-issues">';
			foreach ( $items as $item ) {
				echo '<li>' . self::pill( $labels[ $item['level'] ], 'info' === $item['level'] ? '' : $item['level'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by pill().
				echo '<span style="flex:1 1 auto">' . esc_html( $item['text'] ) . '</span>';
				if ( '' !== $item['tab'] ) {
					echo '<a href="' . esc_url( self::tab_url( $item['tab'] ) ) . '">Open &rarr;</a>';
				}
				echo '</li>';
			}
			echo '</ul>';
		}

		echo '</div></div>';
	}

	/**
	 * The separate things the plugin does, each with its own switch, its own
	 * direction and its own state: what happens to a request on this site, the
	 * blocklist coming in, bans going out, the check-in, and the optional health
	 * report.
	 *
	 * They are easy to mistake for one another, so the overview and the
	 * Diagnostics tab both read their state from here.
	 *
	 * @return array<string,array{title:string,way:string,pill:string,value:string,note:string}>
	 */
	private static function channels() {
		static $out = null;
		if ( null !== $out ) {
			return $out;
		}
		$out = array();

		// Monitoring or enforcing.
		$reason = TFWP_Failsafe::disabled_reason();
		if ( '' !== $reason ) {
			$pill  = self::pill( 'Switched off', 'bad' );
			$value = 'Nothing is blocked or recorded';
			$note  = 'constant' === $reason ? 'TFWP_DISABLE is set in wp-config.php' : 'The kill-switch file exists';
		} elseif ( TFWP_Settings::is_enforcing() ) {
			$pill  = self::pill( 'Enforcing', 'on' );
			$value = 'Attacks are turned away';
			$note  = defined( 'TFWP_MODE' ) ? 'Fixed by TFWP_MODE in wp-config.php' : 'Chosen under Settings';
		} else {
			$pill  = self::pill( 'Monitor mode', 'warn' );
			$value = 'Attacks are recorded, not turned away';
			$note  = defined( 'TFWP_MODE' ) ? 'Fixed by TFWP_MODE in wp-config.php' : 'Chosen under Settings';
		}
		$out['mode'] = array(
			'title' => 'Protection mode',
			'way'   => 'On this site',
			'pill'  => $pill,
			'value' => $value,
			'note'  => $note,
		);

		// Blocklist sync.
		$sync  = TFWP_Sync::state();
		$last  = max( (int) $sync['last_success'], (int) $sync['last_run'] );
		$stale = TFWP_Settings::configured() && TFWP_Sync::is_stale();
		$count = TFWP_Store::count();
		if ( $last < 1 ) {
			$pill = self::pill( 'Not synced', 'warn' );
		} elseif ( $stale ) {
			$pill = self::pill( 'Out of date', 'bad' );
		} elseif ( $count < 1 ) {
			$pill = self::pill( 'Empty', 'warn' );
		} elseif ( ! (int) $sync['verified'] ) {
			$pill = self::pill( 'Not verified', 'warn' );
		} else {
			$pill = self::pill( 'Up to date', 'good' );
		}
		$out['sync'] = array(
			'title' => 'Blocklist sync',
			'way'   => 'Server to site',
			'tab'   => 'server',
			'pill'  => $pill,
			'value' => number_format_i18n( $count ) . ' ranges',
			'note'  => $last > 0 ? 'Synced ' . self::ago( $last ) : 'No sync has finished yet',
		);

		// Reporting.
		$queue = TFWP_Reporter::queue_size();
		if ( ! TFWP_Reporter::is_enabled() ) {
			$pill  = self::pill( 'Off' );
			$value = 'Not reporting';
			$note  = 'Attackers caught here are not shared';
		} elseif ( ! is_int( $queue ) ) {
			$pill  = self::pill( 'Unread', 'bad' );
			$value = 'Queue unavailable';
			$note  = 'The report queue could not be read. This is not an empty queue.';
		} else {
			$state  = TFWP_Reporter::state();
			$recent = (int) $state['last_success'] > time() - WEEK_IN_SECONDS && '' === (string) $state['last_error'];
			if ( count( TFWP_Reporter::held() ) > 0 ) {
				$pill = self::pill( 'Held', 'warn' );
			} elseif ( $queue > 0 ) {
				$pill = self::pill( 'Waiting', 'warn' );
			} else {
				$pill = $recent ? self::pill( 'Sending', 'good' ) : self::pill( 'On', 'on' );
			}
			$value = $queue > 0 ? number_format_i18n( $queue ) . ' waiting to send' : 'Nothing waiting';
			$note  = (int) $state['last_success'] > 0 ? 'Last report sent ' . self::ago( (int) $state['last_success'] ) : 'No attacker has been reported yet';
		}
		$out['reports'] = array(
			'title' => 'Reporting attackers',
			'way'   => 'Site to server, on a ban',
			'tab'   => 'server',
			'pill'  => $pill,
			'value' => $value,
			'note'  => $note,
		);

		// Check-in. The words and thresholds are the server's own: healthy up to
		// three missed intervals, late up to twelve, silent after that.
		if ( ! TFWP_Heartbeat::is_enabled() ) {
			$pill  = self::pill( 'Off' );
			$value = 'Check-ins are off';
			$note  = 'The server cannot tell whether this site is healthy';
		} else {
			$beat = TFWP_Heartbeat::state();
			$sent = (int) $beat['last_success'];
			$age  = time() - $sent;
			if ( $sent < 1 ) {
				$pill = self::pill( 'Not yet', 'warn' );
				$note = ( '' !== (string) $beat['last_message'] ) ? (string) $beat['last_message'] : 'The first check-in has not been sent yet';
			} elseif ( $age <= 3 * TFWP_Heartbeat::INTERVAL ) {
				$pill = self::pill( 'Healthy', 'good' );
				$note = 'The Threatfeed server hears from this site';
			} elseif ( $age <= 12 * TFWP_Heartbeat::INTERVAL ) {
				$pill = self::pill( 'Late', 'warn' );
				$note = 'Check-ins are being missed';
			} else {
				$pill = self::pill( 'Silent', 'bad' );
				$note = 'The server has not heard from this site for some time';
			}
			$value = $sent > 0 ? 'Checked in ' . self::ago( $sent ) : 'No check-in yet';
		}
		$out['heartbeat'] = array(
			'title' => 'Check-in',
			'way'   => sprintf( 'Site to server, every %d minutes', (int) round( TFWP_Heartbeat::INTERVAL / 60 ) ),
			'tab'   => 'server',
			'pill'  => $pill,
			'value' => $value,
			'note'  => $note,
		);

		$polling        = TFWP_Sharing::polling_status();
		$out['sharing'] = array(
			'title' => 'Share a health report',
			'way'   => 'Optional, on your approval',
			'tab'   => 'diagnostics',
			'pill'  => self::pill( 'Polling ' . $polling ),
			'value' => 'Request polling is ' . $polling,
			'note'  => 'Every report needs your approval first',
		);

		return $out;
	}

	/**
	 * Six small answers, each linking to the tab with the detail.
	 */
	private static function glance() {
		$items    = array();
		$channels = self::channels();

		// The names here are the ones the guides use; the state is the same one
		// the Diagnostics tab shows.
		$items[] = array_merge(
			$channels['sync'],
			array(
				'title' => 'Blocklist',
				'tab'   => 'firewall',
			)
		);
		$items[] = array_merge( $channels['reports'], array( 'anchor' => '#tfwp-reports' ) );
		$items[] = array_merge( $channels['heartbeat'], array( 'anchor' => '#tfwp-heartbeat' ) );

		// Vulnerabilities.
		if ( ! TFWP_Settings::get( 'vuln_check', 1 ) ) {
			$pill  = self::pill( 'Off' );
			$value = 'Check is switched off';
			$note  = 'Switch it on under Settings';
		} else {
			$vuln  = TFWP_Vulnerabilities::state();
			$found = count( TFWP_Vulnerabilities::findings() );
			if ( (int) $vuln['checked_at'] < 1 ) {
				$pill  = self::pill( 'Pending', 'warn' );
				$value = 'Not checked yet';
				$note  = 'The first check runs shortly after the plugin is installed or updated';
			} elseif ( $found > 0 ) {
				$pill  = self::pill( 'Found', 'bad' );
				$value = sprintf( '%d to fix', $found );
				$note  = 'Checked ' . self::ago( (int) $vuln['checked_at'] );
			} else {
				$old   = self::vuln_check_is_old( $vuln );
				$pill  = $old ? self::pill( 'Out of date', 'warn' ) : self::pill( 'Clear', 'good' );
				$value = $old ? 'None known at the last check' : 'None known';
				$note  = 'Checked ' . self::ago( (int) $vuln['checked_at'] );
			}
		}
		$items[] = array(
			'title' => 'Known vulnerabilities',
			'pill'  => $pill,
			'value' => $value,
			'note'  => $note,
			'tab'   => 'vulnerabilities',
		);

		// Login security.
		$enrolled = TFWP_Login::enrolled_count();
		$items[]  = array(
			'title' => 'Two-factor login',
			'pill'  => self::two_factor_pill(),
			'value' => sprintf( '%s user%s enrolled', number_format_i18n( $enrolled ), 1 === $enrolled ? '' : 's' ),
			'note'  => 'Each user switches it on in their own profile',
			'tab'   => 'login',
		);

		// Country rule.
		$blocked = TFWP_Country::active();
		$items[] = array(
			'title' => 'Country rule',
			'pill'  => empty( $blocked ) ? self::pill( 'Off' ) : self::pill( 'On', 'on' ),
			'value' => empty( $blocked ) ? 'No country is blocked' : ( TFWP_Country::MODE_ALLOW === TFWP_Country::mode() ? 'Only ' . self::country_list( $blocked ) : self::country_list( $blocked ) ),
			'note'  => empty( $blocked ) ? 'Set one up under Settings' : ( TFWP_Country::SCOPE_SITE === TFWP_Country::scope() ? 'Applies to the whole site' : 'Applies to the login paths' ),
			'tab'   => 'firewall',
		);

		echo '<section class="tfwp-card is-flush"><header><h2>' . esc_html__( 'At a glance', 'threatfeed-wp' ) . '</h2></header><div class="tfwp-card-body"><div class="tfwp-status">';
		foreach ( $items as $item ) {
			echo '<div class="tfwp-status-item">';
			echo '<h3><span>' . esc_html( $item['title'] ) . '</span>' . $item['pill'] . '</h3>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by pill().
			echo '<div class="tfwp-status-value">' . esc_html( $item['value'] ) . '</div>';
			echo '<div class="tfwp-status-note">' . esc_html( $item['note'] ) . '</div>';
			echo '<a href="' . esc_url( self::tab_url( $item['tab'] ) . ( isset( $item['anchor'] ) ? $item['anchor'] : '' ) ) . '">Details &rarr;</a>';
			echo '</div>';
		}
		echo '</div></div></section>';
	}

	/**
	 * "China, Russia, North Korea and 4 more".
	 *
	 * @param string[] $codes
	 */
	private static function country_list( array $codes ) {
		$shown = array_slice( $codes, 0, 6 );
		$text  = implode( ', ', array_map( array( 'TFWP_Countries', 'name' ), $shown ) );
		if ( count( $codes ) > count( $shown ) ) {
			$text .= sprintf( ' and %d more', count( $codes ) - count( $shown ) );
		}
		return $text;
	}

	/**
	 * Is "nothing known" from too long ago, or from before a failure, to lean on?
	 *
	 * @param array $state TFWP_Vulnerabilities::state().
	 */
	private static function vuln_check_is_old( array $state ) {
		return '' !== (string) $state['error'] || (int) $state['pending'] > 0 || time() - (int) $state['checked_at'] > 2 * DAY_IN_SECONDS;
	}

	/* --------------------------------------------------------------- firewall */

	private static function tab_firewall() {
		$settings_url = admin_url( 'admin.php?page=' . self::SETTINGS_SLUG );
		$sync         = TFWP_Sync::state();
		$last         = max( (int) $sync['last_success'], (int) $sync['last_run'] );
		$reason       = TFWP_Failsafe::disabled_reason();

		echo '<div class="tfwp-grid">';

		// What the firewall is doing.
		self::card_open( 'Protection' );
		echo '<ul class="tfwp-list">';
		self::list_row(
			'Mode',
			'' !== $reason ? self::pill( 'Switched off', 'bad' ) : ( TFWP_Settings::is_enforcing() ? self::pill( 'Enforcing', 'on' ) : self::pill( 'Monitor mode', 'warn' ) )
		);
		self::list_row( 'Blocklist', esc_html( number_format_i18n( TFWP_Store::count() ) . ' ranges' ) );
		self::list_row( 'Last synced', esc_html( $last > 0 ? self::ago( $last ) : 'never' ) );
		self::list_row( 'Next sync', esc_html( self::ago( (int) wp_next_scheduled( 'tfwp_sync' ) ) ) );
		self::list_row( 'Minimum confidence', esc_html( (string) TFWP_Settings::min_confidence() ) );
		self::list_row( 'Live lookups on logins', TFWP_Lookup::available() ? self::pill( 'On', 'on' ) : self::pill( 'Off' ) );
		echo '</ul>';
		if ( '' === $reason && ! TFWP_Settings::is_enforcing() ) {
			echo '<p class="description">In monitor mode every decision is reached and recorded, and nothing is turned away. A manual ban below still applies.</p>';
		}
		if ( TFWP_Lock::held( 'sync' ) ) {
			echo '<p class="description"><strong>A sync is running now.</strong> Reload to see the result.</p>';
		}
		echo '<div class="tfwp-actions" style="margin-top:14px">';
		self::action_button( 'sync_now', __( 'Sync now', 'threatfeed-wp' ), 'primary' );
		echo '<a class="button" href="' . esc_url( $settings_url ) . '">Change settings</a>';
		echo '</div>';
		self::card_close();

		// The rules an owner sets.
		$blocked = TFWP_Country::active();
		$jails   = TFWP_Jail_Manager::activity( DAY_IN_SECONDS );
		$rate    = isset( $jails['rate_limit'] ) ? $jails['rate_limit'] : null;
		$allow   = TFWP_Settings::allowlist();

		self::card_open( 'Rules' );
		echo '<ul class="tfwp-list">';
		self::list_row( 'Country rule', empty( $blocked ) ? self::pill( 'Off' ) : self::pill( 'On', 'on' ) );
		if ( ! empty( $blocked ) ) {
			if ( TFWP_Country::MODE_ALLOW === TFWP_Country::mode() ) {
				self::list_row( 'Allow list: the only countries let in', esc_html( self::country_list( $blocked ) ) );
				self::list_row( 'Country not known', esc_html( TFWP_Country::strict() ? 'Turned away' : 'Let in' ) );
			} else {
				self::list_row( 'Block list: countries turned away', esc_html( self::country_list( $blocked ) ) );
			}
			$login_paths = TFWP_Settings::get( 'country_forms', 0 ) ? 'The login paths, comments and contact forms' : 'The login paths';
			self::list_row( 'Applies to', esc_html( TFWP_Country::SCOPE_SITE === TFWP_Country::scope() ? 'The whole site' : $login_paths ) );
		}
		$country_source = TFWP_Country::source();
		$source_labels  = array(
			TFWP_Country::SOURCE_THREATFEED => 'Threatfeed server (login paths only)',
			TFWP_Country::SOURCE_CLOUDFLARE => 'Cloudflare',
			TFWP_Country::SOURCE_SERVER     => 'Web server (' . $country_source['name'] . ')',
		);
		self::list_row( 'Country comes from', esc_html( $source_labels[ $country_source['kind'] ] ) );
		if ( null !== $rate ) {
			if ( empty( $rate['enabled'] ) ) {
				$rate_pill = self::pill( 'Off' );
			} elseif ( empty( $rate['enforces'] ) ) {
				$rate_pill = self::pill( 'Monitoring', 'warn' );
			} else {
				$rate_pill = self::pill( 'On', 'on' );
			}
			self::list_row( 'Rate limit', $rate_pill );
			if ( ! empty( $rate['enabled'] ) ) {
				self::list_row(
					'Limit',
					esc_html( sprintf( '%s requests in %s, banned for %s', number_format_i18n( (int) $rate['threshold'] ), self::duration( (int) $rate['window'] ), self::duration( (int) $rate['ban_ttl'] ) ) )
				);
			}
		}
		self::list_row( 'Allowlist', esc_html( sprintf( '%s entr%s never blocked', number_format_i18n( count( $allow ) ), 1 === count( $allow ) ? 'y' : 'ies' ) ) );
		echo '</ul>';
		if ( ! empty( $allow ) ) {
			echo '<p class="description">';
			foreach ( array_slice( $allow, 0, 8 ) as $entry ) {
				echo '<code class="tfwp-code">' . esc_html( $entry ) . '</code> ';
			}
			if ( count( $allow ) > 8 ) {
				echo esc_html( sprintf( 'and %d more', count( $allow ) - 8 ) );
			}
			echo '</p>';
		}
		if ( ! empty( $blocked ) && TFWP_Country::SCOPE_SITE === TFWP_Country::scope() && ! TFWP_Country::covers_every_request() ) {
			echo '<p class="description">The country rule is set to the whole site, but nothing tells the plugin a visitor\'s country outside the login paths. Choose Cloudflare or your web server as the source under Settings, and list your proxy in TFWP_TRUSTED_PROXIES if the country arrives in a header.</p>';
		}
		if ( ! empty( $blocked ) && TFWP_Country::header_ignored() ) {
			echo '<p class="description"><strong>' . esc_html( sprintf( 'The %s header on this request was ignored: it did not come from a proxy listed in TFWP_TRUSTED_PROXIES.', $country_source['name'] ) ) . '</strong></p>';
		} elseif ( ! empty( $blocked ) && TFWP_Country::covers_every_request() && '' === TFWP_Country::from_server() ) {
			echo '<p class="description"><strong>' . esc_html( sprintf( 'This request carried no country in %s.', $country_source['name'] ) ) . '</strong> If that is true for visitors too, the rule is not blocking anyone.</p>';
		}
		echo '<div class="tfwp-actions" style="margin-top:14px"><a class="button" href="' . esc_url( $settings_url ) . '">Edit rules in Settings</a></div>';
		self::card_close();

		echo '</div>';

		// Tools.
		self::card_open( 'Tools' );
		echo '<div class="tfwp-tools">';

		echo '<form class="tfwp-tool" method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_test_ip' );
		echo '<input type="hidden" name="tfwp_action" value="test_ip" />';
		echo '<label for="tfwp_ip_test">Test an address</label>';
		echo '<div class="tfwp-row"><input type="text" id="tfwp_ip_test" name="tfwp_ip" value="" placeholder="203.0.113.10" />';
		submit_button( 'Check', 'secondary', 'submit', false );
		echo '</div><p class="description">Answers "would this visitor be blocked, and why" without changing anything. Signed-in administrators are never blocked.</p>';
		echo '</form>';

		echo '<form class="tfwp-tool" method="post" action="' . esc_url( self::page_url( self::MENU_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_ban' );
		echo '<input type="hidden" name="tfwp_action" value="ban" />';
		echo '<label for="tfwp_ip_ban">' . esc_html__( 'Ban an address', 'threatfeed-wp' ) . '</label>';
		echo '<div class="tfwp-row"><input type="text" id="tfwp_ip_ban" name="tfwp_ip" value="" placeholder="203.0.113.10" />';
		echo '<input type="number" name="tfwp_days" value="7" min="1" max="365" step="1" title="Days" aria-label="Days" /> <span>days</span>';
		echo '<input type="text" name="tfwp_reason" value="" placeholder="Reason (optional)" />';
		submit_button( __( 'Ban', 'threatfeed-wp' ), 'secondary', 'submit', false );
		echo '</div><p class="description">Turns that address away on this site, even in monitor mode. A manual ban stays on this site: nothing is reported to Threatfeed. Allowlisted and private addresses are refused.</p>';
		echo '</form>';

		echo '</div>';
		self::card_close();

		self::section_bans();
	}

	/**
	 * @param string $label
	 * @param string $value Already-escaped markup.
	 */
	private static function list_row( $label, $value ) {
		echo '<li><span class="tfwp-list-label">' . esc_html( $label ) . '</span><span class="tfwp-list-value">' . $value . '</span></li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- callers escape.
	}

	private static function section_bans() {
		$bans      = TFWP_Jail_Manager::recent_bans( 25 );
		$enforcing = TFWP_Settings::is_enforcing();
		$counts    = TFWP_Jail_Manager::counts();

		self::card_open( __( 'Banned addresses', 'threatfeed-wp' ), sprintf( '%s in force', number_format_i18n( (int) $counts['bans_active'] ) ), true );

		if ( empty( $bans ) ) {
			self::empty_state(
				'shield',
				$enforcing
					? 'Nothing has been banned yet.'
					: 'Empty, and that is usually correct: in monitor mode a jail does not ban. The activity log shows what would have been banned.'
			);
			self::card_close();
			return;
		}

		echo '<table class="tfwp-table"><thead>';
		self::head_row( array( __( 'Address', 'threatfeed-wp' ), __( 'Jail', 'threatfeed-wp' ), __( 'Reason', 'threatfeed-wp' ), __( 'Strikes', 'threatfeed-wp' ), __( 'Banned', 'threatfeed-wp' ), __( 'Expires', 'threatfeed-wp' ), '' ), array( 3 ) );
		echo '</thead><tbody>';

		foreach ( $bans as $ban ) {
			echo '<tr>';
			echo '<td><code>' . esc_html( TFWP_IP::label( (string) $ban['ip_text'] ) ) . '</code></td>';
			echo '<td>' . esc_html( self::jail_label( (string) $ban['jail'] ) ) . '</td>';
			echo '<td>' . esc_html( (string) $ban['reason'] ) . '</td>';
			echo '<td class="is-num">' . esc_html( number_format_i18n( (int) $ban['strikes'] ) ) . '</td>';
			echo '<td>' . esc_html( self::ago( (int) $ban['created_at'] ) ) . '</td>';
			echo '<td>' . ( empty( $ban['active'] ) ? self::pill( 'Lapsed' ) : esc_html( 'in ' . self::duration( (int) $ban['expires_in'] ) ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			echo '<td>';
			self::unban_button( (string) $ban['ip_text'] );
			echo '</td></tr>';
		}

		echo '</tbody></table>';
		self::card_close( 'Unbanning also clears the address\'s recorded hits and its strike count, so it does not walk straight back into the same threshold. A ban that has run out stays listed for seven days.' );
	}

	private static function unban_button( $ip ) {
		self::action_button(
			'unban',
			__( 'Unban', 'threatfeed-wp' ),
			'small',
			array( 'tfwp_ip' => $ip ),
			/* translators: %s: an IP address. */
			sprintf( __( 'Unban %s? Its recorded hits and strikes on this site are deleted too.', 'threatfeed-wp' ), $ip )
		);
	}

	/**
	 * A table's header row.
	 *
	 * @param string[] $labels  Column names; '' is the column of buttons.
	 * @param int[]    $numeric Positions of the columns of numbers.
	 */
	private static function head_row( array $labels, array $numeric = array() ) {
		echo '<tr>';
		foreach ( $labels as $i => $label ) {
			echo '<th scope="col"' . ( in_array( $i, $numeric, true ) ? ' class="is-num"' : '' ) . '>';
			echo '' === $label
				? '<span class="screen-reader-text">' . esc_html__( 'Actions', 'threatfeed-wp' ) . '</span>'
				: esc_html( $label );
			echo '</th>';
		}
		echo '</tr>';
	}

	/**
	 * The name a person knows a jail by.
	 */
	private static function jail_label( $name ) {
		$jails = TFWP_Jail_Manager::jails();
		if ( isset( $jails[ $name ] ) ) {
			return $jails[ $name ]->label();
		}
		return TFWP_Jail_Manager::MANUAL_JAIL === $name ? __( 'Added by hand', 'threatfeed-wp' ) : $name;
	}

	/* ----------------------------------------------------------------- login */

	/** Green only when every administrator is enrolled and codes are asked for. */
	private static function two_factor_pill() {
		if ( ! TFWP_Login::two_factor_active() ) {
			return self::pill( 'Switched off', 'bad' );
		}
		$admins = TFWP_Login::admin_coverage();
		if ( $admins['total'] > 0 && $admins['enrolled'] >= $admins['total'] ) {
			return self::pill( 'All administrators', 'on' );
		}
		return self::pill( sprintf( '%d of %d administrators', $admins['enrolled'], $admins['total'] ), 'warn' );
	}

	private static function tab_login() {
		$settings_url = admin_url( 'admin.php?page=' . self::SETTINGS_SLUG );
		$enrolled     = TFWP_Login::enrolled_count();
		// count_users() walks every role and is slow on a large site.
		if ( function_exists( 'get_user_count' ) ) {
			$total = (int) get_user_count();
		} else {
			$users = count_users();
			$total = isset( $users['total_users'] ) ? (int) $users['total_users'] : 0;
		}

		echo '<div class="tfwp-grid">';

		self::card_open( 'Two-factor login codes' );
		echo '<ul class="tfwp-list">';
		self::list_row( 'Administrators', self::two_factor_pill() );
		self::list_row( 'Users enrolled', esc_html( sprintf( '%s of %s', number_format_i18n( $enrolled ), number_format_i18n( $total ) ) ) );
		if ( defined( 'TFWP_DISABLE_2FA' ) && TFWP_DISABLE_2FA ) {
			self::list_row( 'Override', self::pill( 'TFWP_DISABLE_2FA is set', 'bad' ) );
		}
		echo '</ul>';
		echo '<p class="description">Each user switches it on for their own account under Users &rarr; Profile, with any authenticator app. The Users list has a column showing who has.</p>';
		echo '<div class="tfwp-actions" style="margin-top:14px">';
		echo '<a class="button" href="' . esc_url( admin_url( 'profile.php#tfwp-2fa' ) ) . '">Set up my own</a>';
		echo '<a class="button" href="' . esc_url( admin_url( 'users.php' ) ) . '">See who has it</a>';
		echo '</div>';
		self::card_close();

		self::card_open( 'Login form' );
		echo '<ul class="tfwp-list">';
		if ( TFWP_Login::challenge_enabled() ) {
			$challenge = self::pill( 'On', 'on' );
		} elseif ( TFWP_Settings::get( 'login_challenge', 0 ) ) {
			$challenge = self::pill( 'Ticked, keys missing', 'warn' );
		} else {
			$challenge = self::pill( 'Off' );
		}
		self::list_row( 'Login challenge (Turnstile)', $challenge );
		self::list_row( 'Same message for any failed login', TFWP_Settings::get( 'login_plain_errors', 1 ) ? self::pill( 'On', 'on' ) : self::pill( 'Off' ) );
		self::list_row( 'Show attempts left', TFWP_Settings::get( 'login_attempts_notice', 1 ) ? self::pill( 'On', 'on' ) : self::pill( 'Off' ) );
		echo '</ul>';
		echo '<p class="description">The challenge needs TFWP_TURNSTILE_SITE_KEY and TFWP_TURNSTILE_SECRET in wp-config.php. If Cloudflare cannot be reached, logins are allowed.</p>';
		echo '<div class="tfwp-actions" style="margin-top:14px"><a class="button" href="' . esc_url( $settings_url ) . '">Change in Settings</a></div>';
		self::card_close();

		echo '</div>';

		self::section_jails();
	}

	private static function section_jails() {
		$activity = TFWP_Jail_Manager::activity( DAY_IN_SECONDS );
		$counts   = TFWP_Jail_Manager::counts();
		$jails    = TFWP_Jail_Manager::jails();

		self::card_open(
			'Jails',
			sprintf(
				'Last 24 hours: %s hits, %s bans',
				number_format_i18n( (int) $counts['events_24h'] ),
				number_format_i18n( (int) $counts['bans_24h'] )
			),
			true
		);

		echo '<table class="tfwp-table"><thead>';
		self::head_row( array( __( 'Jail', 'threatfeed-wp' ), __( 'State', 'threatfeed-wp' ), __( 'Bans after', 'threatfeed-wp' ), __( 'Ban lasts', 'threatfeed-wp' ), __( 'Hits', 'threatfeed-wp' ), __( 'Addresses', 'threatfeed-wp' ), __( 'Bans', 'threatfeed-wp' ), __( 'Last seen', 'threatfeed-wp' ) ), array( 4, 5, 6 ) );
		echo '</thead><tbody>';

		foreach ( $activity as $name => $row ) {
			if ( empty( $row['enabled'] ) ) {
				$state = self::pill( 'Off' );
			} elseif ( empty( $row['enforces'] ) ) {
				$state = self::pill( 'Monitoring', 'warn' );
			} else {
				$state = self::pill( 'Enforcing', 'on' );
			}

			echo '<tr>';
			echo '<td><div class="tfwp-jail-name">' . esc_html( (string) $row['label'] ) . '</div>';
			if ( isset( $jails[ $name ] ) && '' !== $jails[ $name ]->description() ) {
				echo '<div class="tfwp-jail-desc">' . esc_html( $jails[ $name ]->description() ) . '</div>';
			}
			echo '</td>';
			echo '<td>' . $state . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			echo '<td>' . esc_html( sprintf( '%s in %s', number_format_i18n( (int) $row['threshold'] ), self::duration( (int) $row['window'] ) ) ) . '</td>';
			echo '<td>' . esc_html( self::duration( (int) $row['ban_ttl'] ) ) . '</td>';
			echo '<td class="is-num">' . esc_html( number_format_i18n( (int) $row['hits'] ) ) . '</td>';
			echo '<td class="is-num">' . esc_html( number_format_i18n( (int) $row['addresses'] ) ) . '</td>';
			echo '<td class="is-num">' . esc_html( number_format_i18n( (int) $row['bans'] ) ) . '</td>';
			echo '<td>' . esc_html( (int) $row['last_seen'] > 0 ? self::ago( (int) $row['last_seen'] ) : 'never' ) . '</td>';
			echo '</tr>';
		}

		echo '</tbody></table>';
		self::card_close( 'A jail counts one kind of attack per address and bans the address when the count passes its threshold. Thresholds and ban lengths are under Settings.' );
	}

	/* -------------------------------------------------------- vulnerabilities */

	private static function section_vulnerabilities() {
		if ( ! TFWP_Settings::get( 'vuln_check', 1 ) ) {
			self::card_open( 'Known vulnerabilities' );
			self::empty_state( 'hidden', 'The daily check is switched off under Settings.' );
			self::card_close();
			return;
		}

		$state    = TFWP_Vulnerabilities::state();
		$findings = TFWP_Vulnerabilities::findings();
		$checked  = (int) $state['checked_at'];

		self::card_open( 'Known vulnerabilities', $checked > 0 ? 'Checked ' . self::ago( $checked ) : 'Not checked yet', true );

		if ( $checked < 1 ) {
			self::empty_state( 'clock', '' !== (string) $state['error'] ? 'Not checked yet. Last attempt: ' . $state['error'] : 'Not checked yet. The first check runs shortly after the plugin is installed or updated.' );
		} elseif ( empty( $findings ) ) {
			if ( self::vuln_check_is_old( $state ) ) {
				self::empty_state( 'clock', 'None known at the last check, but that answer is out of date or incomplete.' . ( '' !== (string) $state['error'] ? ' Last attempt: ' . $state['error'] : ' Use Check now.' ) );
			} else {
				self::empty_state( 'yes-alt', sprintf( 'None known. WordPress and %d plugins and themes were checked.', max( 0, (int) $state['checked'] - 1 ) ) );
			}
		} else {
			$tones = array(
				'critical' => 'bad',
				'high'     => 'bad',
				'medium'   => 'warn',
			);
			echo '<table class="tfwp-table"><thead>';
			self::head_row( array( __( 'Installed', 'threatfeed-wp' ), __( 'Version', 'threatfeed-wp' ), __( 'Severity', 'threatfeed-wp' ), __( 'What', 'threatfeed-wp' ), __( 'Do this', 'threatfeed-wp' ) ) );
			echo '</thead><tbody>';
			foreach ( $findings as $row ) {
				$what = '' !== $row['title'] ? $row['title'] : 'Known vulnerability';
				if ( $row['count'] > 1 ) {
					$what .= sprintf( ' (and %d more)', $row['count'] - 1 );
				}
				$fix      = $row['unfixed'] ? 'No fix published. Consider removing it.' : ( '' !== $row['fixed_in'] ? 'Update to ' . $row['fixed_in'] . ' or later.' : 'Update to the latest version.' );
				$severity = strtolower( (string) $row['severity'] );
				printf(
					'<tr><td><strong>%s</strong></td><td>%s</td><td>%s</td><td>%s%s</td><td>%s</td></tr>',
					esc_html( 'core' === $row['kind'] ? 'WordPress' : ucfirst( $row['kind'] ) . ': ' . $row['slug'] ),
					esc_html( $row['version'] ),
					self::pill( ucfirst( (string) $row['severity'] ), isset( $tones[ $severity ] ) ? $tones[ $severity ] : '' ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
					esc_html( $what ),
					'' !== $row['link'] ? ' <a href="' . esc_url( $row['link'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( '' !== $row['id'] ? $row['id'] : 'details' ) . '</a>' : '',
					esc_html( $fix )
				);
			}
			echo '</tbody></table>';
		}

		$dropped = array_filter( TFWP_Vulnerabilities::dropped() );
		if ( ! empty( $dropped ) ) {
			$why = array(
				'over_limit' => '%d over the limit of 300 plugins and 100 themes',
				'bad_name'   => '%d with a folder name the check cannot use',
				'no_version' => '%d with no version number',
			);
			foreach ( $dropped as $reason => $count ) {
				$why[ $reason ] = sprintf( $why[ $reason ], $count );
			}
			$total = array_sum( $dropped );
			echo '<div class="tfwp-pages"><span class="description">' . esc_html( sprintf( '%d item%s not checked: %s.', $total, 1 === $total ? ' was' : 's were', implode( ', ', array_intersect_key( $why, $dropped ) ) ) ) . '</span></div>';
		}

		$unapproved = TFWP_Vulnerabilities::unapproved();
		if ( ! empty( $unapproved ) ) {
			echo '<div class="tfwp-pages"><span class="description">' . esc_html( sprintf( '%d not sent and not checked because they are not on wordpress.org or approved: %s. Approve them under Settings to check them.', count( $unapproved ), implode( ', ', $unapproved ) ) ) . '</span></div>';
		}

		echo '<div class="tfwp-pages"><div class="tfwp-actions">';
		self::action_button( 'vuln_check', 'Check now' );
		if ( ! empty( $findings ) ) {
			echo '<a class="button button-primary" href="' . esc_url( admin_url( 'update-core.php' ) ) . '">Go to Updates</a>';
		}
		echo '</div>';
		if ( (int) $state['pending'] > 0 ) {
			echo '<span class="description">' . esc_html( sprintf( '%d items have not been answered yet and will be asked about again shortly.', (int) $state['pending'] ) ) . '</span>';
		}
		echo '</div>';

		self::card_close( 'Advisories come from the WPVulnerability database, by way of your Threatfeed server. The WordPress version, this site\'s hostname and the name and version of every installed plugin and theme are sent, commercial and private ones included, apart from those that update from somewhere other than wordpress.org and those excluded under Settings. With Only send approved software on, only wordpress.org and approved ones are sent. Where one of these, or WordPress itself, has an update waiting, its display name and the new version are sent too. A finding disappears as soon as the installed version changes.' );
	}

	/* --------------------------------------------------------------- activity */

	/**
	 * How a decision-log action is shown: a tone and the group it filters under.
	 *
	 * @return array{0:string,1:string}
	 */
	private static function action_kind( $action ) {
		$action = (string) $action;
		if ( false !== strpos( $action, 'would' ) ) {
			return array( 'warn', 'would' );
		}
		if ( 'block' === $action || ( false !== strpos( $action, 'ban' ) && false === strpos( $action, 'unban' ) && false === strpos( $action, 'refused' ) ) ) {
			return array( 'bad', 'blocked' );
		}
		if ( false !== strpos( $action, 'skipped' ) || false !== strpos( $action, 'refused' ) || false !== strpos( $action, 'rejected' ) || false !== strpos( $action, 'error' ) || false !== strpos( $action, 'fail' ) ) {
			return array( 'warn', 'other' );
		}
		return array( '', 'other' );
	}

	private static function action_label( $action ) {
		$labels = array(
			'2fa_disabled'                 => 'Two-factor switched off',
			'2fa_enabled'                  => 'Two-factor switched on',
			'2fa_backup_codes_regenerated' => 'New backup codes made',
			'allowlist_added'              => 'Added to the allowlist',
			'allowlist_removed'            => 'Removed from the allowlist',
			'ban_refused_private'          => 'Ban refused: private address',
			'block'                        => 'Blocked',
			'connection_removed'           => 'Server connection removed',
			'connection_saved'             => 'Server connection saved',
			'jail_skipped_private'         => 'Not banned: private address',
			'kill_switch_off'              => 'Kill switch off',
			'kill_switch_on'               => 'Kill switch on',
			'log_cleared'                  => 'Log cleared',
			'report_batch_discarded'       => 'Held reports discarded',
			'report_batch_held'            => 'Reports held',
			'report_batch_requeued'        => 'Held reports queued again',
			'report_rejected'              => 'Report refused by the server',
			'rescue_error'                 => 'Scheduled task failed',
			'settings_changed'             => 'Settings changed',
			'sightings_discarded'          => 'Unsent sightings discarded',
			'sync_accept_smaller'          => 'Smaller blocklist accepted',
			'unban'                        => 'Unbanned',
			'would-block'                  => 'Would have blocked',
		);

		// Anything newer than this list still reads as words.
		return $labels[ $action ] ?? ucfirst( str_replace( array( '_', '-' ), ' ', (string) $action ) );
	}

	private static function section_log() {
		$all = TFWP_Failsafe::recent( self::LOG_VIEW );

		// Read-only filters on a screen that already requires manage_options.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$show  = isset( $_GET['show'] ) ? sanitize_key( wp_unslash( $_GET['show'] ) ) : '';
		$query = isset( $_GET['q'] ) ? trim( sanitize_text_field( wp_unslash( $_GET['q'] ) ) ) : '';
		$page  = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$groups = array(
			''        => 'Everything',
			'blocked' => 'Blocked and banned',
			'would'   => 'Would have blocked',
			'other'   => 'Everything else',
		);
		if ( ! array_key_exists( $show, $groups ) ) {
			$show = '';
		}

		$entries = array();
		foreach ( $all as $entry ) {
			$action = isset( $entry['action'] ) ? (string) $entry['action'] : '';
			$kind   = self::action_kind( $action );
			if ( '' !== $show && $kind[1] !== $show ) {
				continue;
			}
			if ( '' !== $query ) {
				$haystack = self::action_label( $action ) . ' ' . $action . ' ' . ( isset( $entry['ip'] ) ? (string) $entry['ip'] : '' ) . ' ' . ( isset( $entry['uri'] ) ? (string) $entry['uri'] : '' ) . ' ' . ( isset( $entry['reason'] ) ? (string) $entry['reason'] : '' ) . ' ' . ( isset( $entry['jail'] ) ? (string) $entry['jail'] : '' );
				if ( false === stripos( $haystack, $query ) ) {
					continue;
				}
			}
			$entries[] = $entry;
		}

		$per_page = 50;
		$total    = count( $entries );
		$pages    = max( 1, (int) ceil( $total / $per_page ) );
		$page     = min( $page, $pages );
		$slice    = array_slice( $entries, ( $page - 1 ) * $per_page, $per_page );

		echo '<section class="tfwp-card is-flush"><header><h2>' . esc_html__( 'Activity log', 'threatfeed-wp' ) . '</h2><span class="tfwp-card-note">Newest first</span></header>';

		echo '<form class="tfwp-filter" method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '">';
		echo '<input type="hidden" name="page" value="' . esc_attr( self::MENU_SLUG ) . '" /><input type="hidden" name="tab" value="activity" />';
		echo '<label class="screen-reader-text" for="tfwp_log_show">Show</label><select id="tfwp_log_show" name="show">';
		foreach ( $groups as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '"' . selected( $show, $key, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select>';
		echo '<label class="screen-reader-text" for="tfwp_log_q">Search</label><input type="search" id="tfwp_log_q" name="q" value="' . esc_attr( $query ) . '" placeholder="Address, request or reason" />';
		submit_button( 'Filter', 'secondary', '', false );
		if ( '' !== $show || '' !== $query ) {
			echo '<a href="' . esc_url( self::tab_url( 'activity' ) ) . '">Clear</a>';
		}
		echo '<span class="tfwp-filter-count">' . esc_html( sprintf( '%s of %s entries', number_format_i18n( $total ), number_format_i18n( count( $all ) ) ) ) . '</span>';
		echo '</form>';

		echo '<div class="tfwp-card-body">';

		if ( empty( $slice ) ) {
			self::empty_state( 'list-view', empty( $all ) ? 'Nothing recorded yet.' : 'Nothing matches that filter.' );
		} else {
			echo '<table class="tfwp-table"><thead>';
			self::head_row( array( __( 'When', 'threatfeed-wp' ), __( 'Action', 'threatfeed-wp' ), __( 'Address', 'threatfeed-wp' ), __( 'Why', 'threatfeed-wp' ), __( 'Request', 'threatfeed-wp' ) ) );
			echo '</thead><tbody>';

			foreach ( $slice as $entry ) {
				$detail = array();
				foreach ( array( 'reason', 'note', 'jail', 'strikes', 'ttl' ) as $key ) {
					if ( ! isset( $entry[ $key ] ) || '' === (string) $entry[ $key ] ) {
						continue;
					}
					$value = (string) $entry[ $key ];
					if ( 'jail' === $key ) {
						$detail[] = 'Jail: ' . self::jail_label( $value ) . '.';
					} elseif ( 'strikes' === $key ) {
						$detail[] = 'Strikes: ' . $value . '.';
					} elseif ( 'ttl' === $key ) {
						$detail[] = 'For ' . self::duration( (int) $value ) . '.';
					} else {
						$detail[] = $value;
					}
				}

				$action = isset( $entry['action'] ) ? (string) $entry['action'] : '';
				$kind   = self::action_kind( $action );
				$time   = isset( $entry['time'] ) ? (int) $entry['time'] : 0;
				$uri    = isset( $entry['uri'] ) ? (string) $entry['uri'] : '';
				$mode   = isset( $entry['mode'] ) ? (string) $entry['mode'] : '';

				echo '<tr>';
				echo '<td><span title="' . esc_attr( $time > 0 ? wp_date( 'Y-m-d H:i:s', $time ) : '' ) . '">' . esc_html( self::ago( $time ) ) . '</span></td>';
				echo '<td><span class="tfwp-tag' . ( '' !== $kind[0] ? ' is-' . esc_attr( $kind[0] ) : '' ) . '">' . esc_html( self::action_label( $action ) ) . '</span>';
				if ( 'monitor' === $mode ) {
					echo ' <span class="tfwp-status-note">monitor</span>';
				}
				echo '</td>';
				echo '<td><code>' . esc_html( isset( $entry['ip'] ) ? (string) $entry['ip'] : '' ) . '</code></td>';
				echo '<td>' . esc_html( implode( ' ', $detail ) ) . '</td>';
				echo '<td><span class="tfwp-path" title="' . esc_attr( $uri ) . '">' . esc_html( $uri ) . '</span></td>';
				echo '</tr>';
			}

			echo '</tbody></table>';
		}

		echo '</div>';

		echo '<div class="tfwp-pages">';
		self::action_button( 'clear_log', __( 'Clear log', 'threatfeed-wp' ), 'secondary', array(), __( 'Delete every entry in this site\'s activity log? This cannot be undone. A note of who cleared it is kept.', 'threatfeed-wp' ) );
		if ( $pages > 1 ) {
			$base = add_query_arg(
				array_filter(
					array(
						'show' => $show,
						'q'    => $query,
					),
					'strlen'
				),
				self::tab_url( 'activity' )
			);
			echo '<div class="tfwp-actions"><span class="description">' . esc_html( sprintf( 'Page %d of %d', $page, $pages ) ) . '</span> ';
			if ( $page > 1 ) {
				echo '<a class="button" href="' . esc_url( add_query_arg( 'paged', $page - 1, $base ) ) . '">&lsaquo; Newer</a>';
			}
			if ( $page < $pages ) {
				echo '<a class="button" href="' . esc_url( add_query_arg( 'paged', $page + 1, $base ) ) . '">Older &rsaquo;</a>';
			}
			echo '</div>';
		}
		echo '</div>';

		echo '<div class="tfwp-card-foot">' . esc_html( sprintf( 'Shows up to the most recent %s decisions. How many are kept is set under Settings. Hover a time for the exact moment.', number_format_i18n( self::LOG_VIEW ) ) ) . '</div>';
		echo '</section>';
	}

	/* ---------------------------------------------------------- documentation */

	/**
	 * Address of one guide on the Documentation tab.
	 *
	 * @param string $page Page key from TFWP_Docs::pages().
	 * @return string
	 */
	public static function docs_url( $page = '' ) {
		$url = add_query_arg( 'tab', 'docs', admin_url( 'admin.php?page=' . self::MENU_SLUG ) );
		return ( '' === $page || TFWP_Docs::INDEX === $page ) ? $url : add_query_arg( 'doc', $page, $url );
	}

	/**
	 * The guides that ship with the plugin, so they match the version running
	 * and can be read on a site with no outbound access.
	 */
	private static function tab_docs() {
		// Read-only navigation; nothing is changed by which guide is shown.
		$asked = isset( $_GET['doc'] ) ? sanitize_key( wp_unslash( $_GET['doc'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$about = 'about' === $asked || ( isset( $_GET['tab'] ) && 'about' === $_GET['tab'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page  = $about ? '' : TFWP_Docs::clean_page( $asked );
		$pages = TFWP_Docs::pages();
		$html  = $about ? '' : TFWP_Docs::html( $page, self::docs_url() );

		echo '<div class="tfwp-docs">';

		echo '<nav class="tfwp-docs-nav" aria-label="Guides">';
		$group = '';
		foreach ( $pages as $key => $info ) {
			if ( $info['group'] !== $group ) {
				if ( '' !== $group ) {
					echo '</ul>';
				}
				$group = $info['group'];
				echo '<h2>' . esc_html( $group ) . '</h2><ul>';
			}
			printf(
				'<li><a href="%s"%s>%s</a></li>',
				esc_url( self::docs_url( $key ) ),
				( $key === $page ) ? ' class="is-current" aria-current="page"' : '',
				esc_html( $info['title'] )
			);
		}
		echo '</ul><h2>' . esc_html__( 'This plugin', 'threatfeed-wp' ) . '</h2><ul>';
		printf(
			'<li><a href="%s"%s>%s</a></li>',
			esc_url( add_query_arg( 'doc', 'about', self::docs_url() ) ),
			$about ? ' class="is-current" aria-current="page"' : '',
			esc_html__( 'About', 'threatfeed-wp' )
		);
		echo '</ul></nav>';

		if ( $about ) {
			echo '<div>';
			self::tab_about();
			echo '</div></div>';
			return;
		}

		echo '<article class="tfwp-card tfwp-doc"><div class="tfwp-card-body">';
		if ( '' === $html ) {
			self::empty_state( 'This guide is missing from the plugin folder. Reinstalling the plugin restores it.' );
		} else {
			// Built by TFWP_Docs from files that ship with the plugin; every piece of text is escaped there.
			echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		}
		echo '</div>';
		echo '<div class="tfwp-card-foot">' . esc_html( sprintf( 'These guides ship with the plugin and describe version %s.', TFWP_VERSION ) ) . '</div>';
		echo '</article>';

		echo '</div>';
	}

	/* ------------------------------------------------------------------ about */

	/**
	 * Address of a file in assets/brand.
	 *
	 * @param string $file File name.
	 * @return string
	 */
	private static function brand_url( $file ) {
		return plugins_url( 'assets/brand/' . $file, TFWP_FILE );
	}

	/**
	 * The admin menu icon: the outline of the mark, as WordPress wants it, so
	 * it takes the colours of whichever admin colour scheme is in use.
	 *
	 * @return string
	 */
	private static function menu_icon() {
		$file = TFWP_DIR . 'assets/brand/menu-icon.svg';
		$svg  = is_readable( $file ) ? file_get_contents( $file ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file that ships with the plugin.
		if ( false === $svg || '' === $svg ) {
			return 'dashicons-shield';
		}
		return 'data:image/svg+xml;base64,' . base64_encode( $svg ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- the form add_menu_page() takes an icon in.
	}

	/**
	 * A link that leaves the site.
	 *
	 * @param string $url  Address.
	 * @param string $text Link text.
	 * @return string Escaped HTML.
	 */
	private static function outside_link( $url, $text ) {
		return '<a href="' . esc_url( $url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $text ) . '</a>';
	}

	/**
	 * What this plugin is, who makes it and where to go next.
	 */
	private static function tab_about() {
		$repo = 'https://github.com/' . TFWP_Updater::REPO;

		echo '<section class="tfwp-card tfwp-about-hero"><div class="tfwp-card-body">';
		echo '<img class="tfwp-about-mark" src="' . esc_url( self::brand_url( 'mark.svg' ) ) . '" alt="" width="72" height="72" />';
		echo '<div>';
		echo '<img class="tfwp-about-wordmark" src="' . esc_url( self::brand_url( 'wordmark.svg' ) ) . '" alt="Threatfeed" height="30" />';
		echo '<p class="tfwp-about-lead">A firewall and attack sensor for WordPress. It turns away addresses on your Threatfeed blocklist and reports the attackers it catches, so a detection on one site protects the rest.</p>';
		echo '<p class="tfwp-about-by">' . esc_html( 'Version ' . TFWP_VERSION ) . ' &middot; by ' . self::outside_link( 'https://securitytools.co.za', 'Security Tools' ) . ', a ' . self::outside_link( 'https://syneater.com', 'Syn Eater Consulting' ) . ' product</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- outside_link() escapes.
		echo '</div></div></section>';

		echo '<div class="tfwp-grid">';

		self::card_open( 'What it does' );
		echo '<ul class="tfwp-about-list">';
		$parts = array(
			'Firewall'             => 'Checks every request against your synced blocklist, with a live lookup for logins, XML-RPC calls and REST writes.',
			'Jails'                => 'Six detectors watch for failed logins, XML-RPC abuse, probe scanning, username enumeration, REST authentication abuse and request floods, ban the address here and report it to your Threatfeed server.',
			'Login security'       => 'Two-factor codes, an optional login challenge, and login messages that do not confirm which usernames exist.',
			'Country rule'         => 'Turns chosen countries away, or lets only chosen countries in, on the login paths or the whole site.',
			'Vulnerability checks' => 'A daily check of the installed WordPress, plugin and theme versions against published vulnerabilities.',
			'Edge export'          => 'Optionally writes the blocklist out for nginx or Cloudflare, so addresses are refused before they reach WordPress.',
		);
		foreach ( $parts as $name => $text ) {
			echo '<li><strong>' . esc_html( $name ) . '.</strong> ' . esc_html( $text ) . '</li>';
		}
		echo '</ul>';
		self::card_close();

		echo '<div>';

		self::card_open( 'This installation' );
		echo '<ul class="tfwp-list">';
		self::list_row( 'Plugin version', esc_html( TFWP_VERSION ) );
		self::list_row( 'WordPress', esc_html( get_bloginfo( 'version' ) ) );
		self::list_row( 'PHP', esc_html( PHP_VERSION ) );
		self::list_row( 'Mode', esc_html( TFWP_Settings::is_enforcing() ? 'Enforcing' : 'Monitor mode' ) );
		self::list_row( 'Updates', '<a href="' . esc_url( self::tab_url( 'diagnostics' ) ) . '">Check for an update</a>' );
		echo '</ul>';
		self::card_close();

		self::card_open( 'Help and links' );
		echo '<ul class="tfwp-list">';
		self::list_row( 'Guides', '<a href="' . esc_url( self::docs_url() ) . '">Documentation</a>' );
		self::list_row( 'Your data', '<a href="' . esc_url( self::docs_url( 'data-and-privacy' ) ) . '">Data and privacy</a>' );
		self::list_row( 'What changed', self::outside_link( $repo . '/releases', 'Release notes' ) );
		self::list_row( 'Report a problem', self::outside_link( $repo . '/issues', 'Issues on GitHub' ) );
		self::list_row( 'Source code', self::outside_link( $repo, 'GitHub' ) );
		echo '</ul>';
		self::card_close();

		echo '</div>';
		echo '</div>';

		self::card_open( 'Licence and credits' );
		echo '<p>Threatfeed WP is free software, released under the ' . self::outside_link( 'https://www.gnu.org/licenses/gpl-2.0.html', 'GNU General Public License, version 2 or later' ) . '. It comes with no warranty.</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- outside_link() escapes.
		echo '<p>It includes the QR Code Generator for JavaScript by Kazuhiko Arase (MIT licence), used to show the two-factor setup code. The name is set in Montserrat (SIL Open Font License).</p>';
		echo '<p>The Threatfeed name, the Threatfeed shield and the Syn Eater name belong to Syn Eater Consulting and are not covered by the licence above.</p>';
		self::card_close( sprintf( "\xC2\xA9 %s Security Tools \xC2\xB7 securitytools.co.za", gmdate( 'Y' ) ) );
	}

	/* ------------------------------------------------------------ diagnostics */

	/**
	 * What passes between this site and the Threatfeed server.
	 */
	private static function tab_server() {
		self::section_channels();

		self::group_heading( 'Protection and the Threatfeed server', 'Four separate things. Each has its own switch, and one failing or being off does not stop the others.' );
		self::section_mode();
		self::section_sync();
		self::section_reports();
		self::section_heartbeat();
	}

	private static function tab_diagnostics() {
		self::group_heading( 'Optional diagnostics', 'For support. Nothing in this group is sent or saved unless you start it here.' );
		self::channel_card_open( 'sharing' );
		TFWP_Sharing::render(
			static function ( $action, $label, $fields = array() ) {
				self::action_button( 'share_' . $action, $label, 'secondary', $fields );
			}
		);
		self::card_close( 'Only the last 20 activity entries are kept on this site. The downloadable file below stays separate.' );
		self::section_download();

		self::group_heading( 'Maintenance', 'The site\'s scheduler, live lookups, plugin updates and edge export.' );
		self::section_background();
		self::section_updates();
		self::section_export();
	}

	/**
	 * One row that tells the five channels apart, each linking to its card.
	 */
	private static function section_channels() {
		echo '<section class="tfwp-card is-flush"><header><h2>' . esc_html__( 'What this site is doing', 'threatfeed-wp' ) . '</h2><span class="tfwp-card-note">Five separate things, each with its own state</span></header>';
		echo '<div class="tfwp-card-body"><div class="tfwp-channels">';
		foreach ( self::channels() as $key => $channel ) {
			echo '<div class="tfwp-status-item">';
			echo '<div class="tfwp-way">' . esc_html( $channel['way'] ) . '</div>';
			echo '<h3><span>' . esc_html( $channel['title'] ) . '</span>' . $channel['pill'] . '</h3>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by pill().
			echo '<div class="tfwp-status-value">' . esc_html( $channel['value'] ) . '</div>';
			echo '<div class="tfwp-status-note">' . esc_html( $channel['note'] ) . '</div>';
			echo '<a href="' . esc_url( self::tab_url( $channel['tab'] ?? 'server' ) . '#tfwp-' . $key ) . '">Details &darr;</a>';
			echo '</div>';
		}
		echo '</div></div></section>';
	}

	/**
	 * Monitoring or enforcing: what happens to a request on this site, and
	 * nothing else.
	 */
	private static function section_mode() {
		$reason = TFWP_Failsafe::disabled_reason();

		self::channel_card_open( 'mode' );

		if ( 'constant' === $reason ) {
			echo '<p><strong>Switched off.</strong> TFWP_DISABLE is set in wp-config.php. Nothing is blocked, no hits are recorded, and the plugin does not sync, report or send a heartbeat.</p>';
		} elseif ( 'file' === $reason ) {
			echo '<p><strong>Switched off.</strong> ' . esc_html( sprintf( 'The kill-switch file exists at %s. Nothing is blocked, no hits are recorded, and the plugin does not sync, report or send a heartbeat until it is deleted.', TFWP_Failsafe::disable_file() ) ) . '</p>';
		} elseif ( TFWP_Settings::is_enforcing() ) {
			echo '<p><strong>Enforcing.</strong> Attacks are recognised, recorded and turned away.</p>';
		} else {
			echo '<p><strong>Monitor mode.</strong> Attacks are recognised and recorded, but nothing is turned away yet. Switch to Enforce once the activity log looks right.</p>';
		}

		echo '<p class="description">The mode only decides what happens to a request on this site. The blocklist sync, reporting and the heartbeat below run the same way in either mode.</p>';

		echo '<div class="tfwp-actions" style="margin-top:10px">';
		if ( defined( 'TFWP_MODE' ) ) {
			echo '<span class="description">The mode is fixed by TFWP_MODE in wp-config.php, so the Settings screen cannot change it.</span>';
		} else {
			echo '<a class="button" href="' . esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_SLUG ) ) . '">Change in Settings</a>';
		}
		echo '<a class="button" href="' . esc_url( self::tab_url( 'activity' ) ) . '">Open the activity log</a>';
		echo '</div>';

		self::card_close();
	}

	/**
	 * The check-in, kept apart from reporting: it carries no attacker.
	 */
	private static function section_heartbeat() {
		$state   = TFWP_Heartbeat::state();
		$enabled = TFWP_Heartbeat::is_enabled();
		$history = ( isset( $state['history'] ) && is_array( $state['history'] ) ) ? $state['history'] : array();

		$sent = 0;
		foreach ( $history as $entry ) {
			if ( is_array( $entry ) && isset( $entry['outcome'] ) && 'sent' === $entry['outcome'] ) {
				++$sent;
			}
		}

		self::channel_card_open( 'heartbeat', true );

		self::kv_table(
			array(
				'Switched on'     => $enabled ? 'yes' : 'no',
				'Interval'        => sprintf( 'every %d minutes', (int) round( TFWP_Heartbeat::INTERVAL / 60 ) ),
				'Last attempt'    => self::when( (int) $state['last_attempt'] ),
				'Last successful' => self::when( (int) $state['last_success'] ),
				'Last result'     => ( '' === (string) $state['last_message'] ) ? '-' : (string) $state['last_message'],
				'Recent attempts' => empty( $history ) ? '-' : sprintf( '%1$d of the last %2$d reached the server', $sent, count( $history ) ),
				'Next scheduled'  => $enabled ? self::when( (int) wp_next_scheduled( TFWP_Heartbeat::HOOK ) ) : '-',
			)
		);

		echo '</div><div class="tfwp-card-body is-divided">';

		if ( ! $enabled ) {
			echo '<p><strong>Check-ins are off.</strong> They need a working connection to the Threatfeed server, and stop while the kill switch is on.</p>';
		}

		echo '<p class="description">A check-in tells the Threatfeed server this site is alive and how it is doing: the plugin version, the mode, and counts such as the size of the blocklist and the report queue. So that the server can tell which site this is and not block it, it also says the site\'s hostname, the server\'s own address and the proxy setup. It also says how protection is set: the country rule (off, block or allow, where it applies and the country codes), the crawler groups turned away, the request-rate limit, whether the login challenge is on, the release channel and whether this plugin auto-updates. On a Linux host whose uptime can be read, it sends how many whole seconds that machine has been up. Nothing about visitors, users or content is in it. It is not a report: no attacker address travels in a check-in, and blocking, syncing and reporting do not wait for it. A failed check-in is tried once more.</p>';

		self::card_close();
	}

	/**
	 * What drives the timed work, and the lookups made while a request waits.
	 */
	private static function section_background() {
		self::card_open( 'Scheduler and live lookups', '', true );

		self::kv_table(
			array(
				'Background tasks' => TFWP_Cron::summary(),
				'Live lookups'     => TFWP_Lookup::available() ? 'available' : 'unavailable',
			)
		);

		$notes = '';
		if ( TFWP_API::breaker_open( 'lookup' ) ) {
			$notes .= self::breaker_note( 'lookup' );
		}
		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			$notes .= '<p class="description">WP-Cron is disabled in wp-config.php. A real cron entry should drive the plugin\'s tasks; if none does, the plugin runs them itself when a visit arrives and they are more than 20 minutes late. See the README.</p>';
		}
		if ( '' !== $notes ) {
			echo '</div><div class="tfwp-card-body is-divided">' . $notes; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
		}

		self::card_close();
	}

	/**
	 * @param string $bucket feed, lookup or report.
	 * @return string Escaped markup.
	 */
	private static function breaker_note( $bucket ) {
		$breaker = TFWP_API::breaker_state( $bucket );
		return sprintf(
			'<p><strong>%1$s requests are paused</strong> for another %2$s.%3$s</p>',
			esc_html( ucfirst( $bucket ) ),
			esc_html( self::duration( max( 1, (int) $breaker['open_until'] - time() ) ) ),
			( '' !== (string) $breaker['last_error'] ) ? ' ' . esc_html( 'Cause: ' . (string) $breaker['last_error'] ) : ''
		);
	}

	private static function section_download() {
		self::card_open( 'Diagnostics file' );
		echo '<p>One text file with what this page shows and more: versions, sync and report state, jail strikes and bans per day, blocks per day, scheduled tasks and table sizes. The optional named download includes the site domain in the filename and a local support ID in the report. Use the standard download to omit both.</p>';
		echo '<p>It holds counts, settings and timings, and the site\'s hostname, server address and proxy setup so the site can be recognised. There is no API key, username, request path or visitor address in it, and attacker addresses are cut down to their network.</p>';
		echo '<div class="tfwp-actions" style="margin-top:14px">';
		self::action_button( 'download_diagnostics', 'Download diagnostics' );
		self::action_button( 'download_diagnostics_named', 'Download with site domain in filename' );
		echo '</div>';
		self::card_close( 'Nothing is sent anywhere. The file goes to your browser.' );
	}

	private static function section_updates() {
		$status = TFWP_Updater::status();

		if ( $status['disabled'] ) {
			$state = self::pill( 'Disabled by TFWP_DISABLE_UPDATES', 'warn' );
		} elseif ( $status['newer'] ) {
			$state = self::pill( 'Update available', 'warn' );
		} elseif ( '' !== $status['latest'] ) {
			$state = ( '' === $status['error'] ) ? self::pill( 'Up to date', 'good' ) : self::pill( 'Last check failed', 'warn' );
		} else {
			$state = self::pill( 'Not checked yet' );
		}

		self::card_open( 'Plugin updates' );
		echo '<ul class="tfwp-list">';
		self::list_row( 'State', $state );
		self::list_row( 'Installed', esc_html( $status['installed'] ) );
		self::list_row( 'Latest release', esc_html( ( '' === $status['latest'] ) ? 'unknown' : $status['latest'] ) );
		self::list_row(
			'Release channel',
			esc_html( ( isset( $status['channel'] ) && 'prerelease' === $status['channel'] ) ? 'Pre-release' : 'Full release' )
			. ' · <a href="https://github.com/Marzlio/threatfeed-for-wp/releases" target="_blank" rel="noopener noreferrer">GitHub releases</a>'
		);
		echo '</ul>';

		if ( '' !== $status['error'] ) {
			echo '<p><strong>Last GitHub error:</strong> ' . esc_html( $status['error'] ) . '</p>';
		}

		echo '<div class="tfwp-actions" style="margin-top:14px">';
		self::action_button( 'check_update', 'Check for an update' );
		if ( $status['newer'] ) {
			echo '<a class="button button-primary" href="' . esc_url( admin_url( 'plugins.php' ) ) . '">Go to Plugins</a>';
		}
		echo '</div>';
		self::card_close( 'Updates come from the public GitHub release, not wordpress.org. Checking does not install anything.' );
	}

	private static function section_sync() {
		$state = TFWP_Sync::state();

		$rows = array(
			'Blocklist ranges'              => number_format_i18n( TFWP_Store::count() ),
			'Last import'                   => self::when( (int) $state['last_run'] ),
			'Last checked'                  => self::when( (int) $state['last_checked'] ),
			'Last successful'               => self::when( max( (int) $state['last_success'], (int) $state['last_run'] ) ),
			'Failed in a row'               => number_format_i18n( (int) $state['failures'] ),
			'Download verified'             => ( (int) $state['last_run'] > 0 )
				? ( (int) $state['verified'] ? 'yes, against the server\'s entry count' : 'no, this server sends no entry count' )
				: '-',
			'Last result'                   => self::sync_outcome( (string) $state['last_status'] ),
			'Ranges imported'               => number_format_i18n( (int) $state['rows'] ),
			'Took'                          => self::took( $state['duration'] ),
			'Lines that could not be read'  => number_format_i18n( (int) $state['last_skipped'] ),
			'Unchanged list is not fetched' => ( '' === (string) $state['etag'] ) ? 'not yet' : 'yes',
			'Next scheduled'                => self::when( (int) wp_next_scheduled( 'tfwp_sync' ) ),
			'Minimum confidence'            => (string) TFWP_Settings::min_confidence(),
		) + self::watch_rows();

		self::channel_card_open( 'sync', true );
		self::kv_table( $rows );
		echo '</div><div class="tfwp-card-body is-divided">';

		if ( TFWP_Lock::held( 'sync' ) ) {
			echo '<p><strong>A sync is running now.</strong> Reload to see the result.</p>';
		}

		if ( '' !== (string) $state['last_error'] ) {
			echo '<p><strong>Last error:</strong> ' . esc_html( (string) $state['last_error'] ) . '</p>';
		}

		if ( TFWP_API::breaker_open( 'feed' ) ) {
			echo self::breaker_note( 'feed' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by breaker_note().
			echo '<p class="description">Sync now tries straight away regardless.</p>';
		}

		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			echo '<p class="description">WP-Cron is disabled in wp-config.php: see Scheduler and live lookups under Maintenance.</p>';
		} elseif ( 0 === (int) wp_next_scheduled( 'tfwp_sync' ) ) {
			echo '<p><strong>No sync is scheduled.</strong> Reactivate the plugin, or drive <code>wp tfwp sync</code> from a real cron entry.</p>';
		}

		echo '<div class="tfwp-actions" style="margin-top:10px">';
		self::action_button( 'sync_now', __( 'Sync now', 'threatfeed-wp' ), 'primary' );
		if ( false !== strpos( (string) $state['last_error'], 'Refused to swap in' ) ) {
			self::action_button(
				'sync_accept_smaller',
				__( 'Accept smaller feed', 'threatfeed-wp' ),
				'secondary',
				array(),
				__( 'Replace the stored blocklist with one less than half its size? Addresses that are only in the stored list will stop being blocked.', 'threatfeed-wp' )
			);
		}
		echo '</div>';
		echo '<p class="description">Sync now downloads the whole list again and rebuilds it, even if the server says nothing has changed.';
		if ( false !== strpos( (string) $state['last_error'], 'Refused to swap in' ) ) {
			echo ' Accept smaller feed uses a download that is less than half the size of the stored list; only do this if you expect the list to have shrunk.';
		}
		echo '</p>';

		self::card_close();
	}

	/** What the sync screen says about the watch list. */
	private static function watch_rows() {
		if ( ! TFWP_Watch::enabled() ) {
			return array( 'Watch list' => 'switched off under Settings' );
		}
		$state = TFWP_Watch::state();
		if ( 'unsupported' === $state['last_status'] ) {
			return array( 'Watch list' => 'not offered by this server; asked again daily' );
		}
		$rows = array(
			'Watch list (not blocked)' => number_format_i18n( TFWP_Watch::entries() ),
			'Watch list confirmed'     => self::when( (int) $state['synced_at'] ),
		);
		if ( '' !== (string) $state['last_error'] ) {
			$rows['Watch list error'] = (string) $state['last_error'];
		}
		return $rows;
	}

	private static function section_reports() {
		$state      = TFWP_Reporter::state();
		$pending    = TFWP_Reporter::pending( 10 );
		$queue_size = TFWP_Reporter::queue_size();

		self::channel_card_open( 'reports', true );

		self::kv_table(
			array(
				'Switched on'     => TFWP_Reporter::is_enabled() ? 'yes' : 'no',
				'Queued'          => is_int( $queue_size ) ? number_format_i18n( $queue_size ) : 'unavailable',
				'Last flush'      => self::when( (int) $state['last_run'] ),
				'Last successful' => self::when( (int) $state['last_success'] ),
				'Last sent'       => number_format_i18n( (int) $state['last_sent'] ),
				'Last accepted'   => number_format_i18n( (int) $state['last_accepted'] ),
				'Last rejected'   => number_format_i18n( (int) $state['last_rejected'] ),
				'Next scheduled'  => self::when( (int) wp_next_scheduled( TFWP_Reporter::FLUSH_HOOK ) ),
				'Flush emails'    => self::report_alert_label(),
			)
		);

		echo '</div><div class="tfwp-card-body is-divided">';

		$sightings = TFWP_Stats::pending_hits();
		if ( $sightings > 0 ) {
			echo '<p>' . esc_html( sprintf( 'Blocked-request sightings not yet sent: %s.', number_format_i18n( $sightings ) ) ) . '</p><div class="tfwp-actions">';
			self::action_button( 'discard_sightings', __( 'Discard unsent sightings', 'threatfeed-wp' ), 'small', array(), __( 'Discard the sightings not yet sent? Totals on this site are kept.', 'threatfeed-wp' ) );
			echo '</div>';
		}

		if ( '' !== (string) $state['last_error'] ) {
			echo '<p><strong>Last error:</strong> ' . esc_html( (string) $state['last_error'] ) . '</p>';
		}

		$held = TFWP_Reporter::held();
		if ( ! empty( $held ) ) {
			echo '<p><strong>Held reports.</strong> These will not be sent until you decide. Newer reports carry on as usual.</p><ul>';
			foreach ( $held as $batch ) {
				echo '<li>' . esc_html( sprintf( '%d report(s), held since %s: %s', $batch['count'], self::when( $batch['since'] ), $batch['reason'] ) ) . '</li>';
			}
			echo '</ul><div class="tfwp-actions">';
			// Reports collected for another connection can only be discarded.
			if ( count( array_column( $held, 'foreign' ) ) < count( $held ) ) {
				self::action_button(
					'report_retry_batch',
					__( 'Send again as new', 'threatfeed-wp' ),
					'secondary',
					array(),
					__( 'Send the held reports again under a new batch ID? If the server already counted them, they will be counted twice.', 'threatfeed-wp' )
				);
			}
			self::action_button(
				'report_discard_batch',
				__( 'Discard', 'threatfeed-wp' ),
				'secondary',
				array(),
				__( 'Delete the held reports? They will never reach Threatfeed.', 'threatfeed-wp' )
			);
			echo '</div>';
		}

		if ( TFWP_API::breaker_open( 'report' ) ) {
			echo self::breaker_note( 'report' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built by breaker_note().
		}

		if ( is_int( $queue_size ) && $queue_size > 0 ) {
			$age = TFWP_Reporter::oldest_pending_age();
			echo '<p><strong>'
				. esc_html(
					sprintf(
						'%d address(es) waiting to be reported%s.',
						$queue_size,
						null === $age ? '' : ' (oldest ' . self::duration( $age ) . ')'
					)
				)
				. '</strong> Use Send queued now if the scheduler is slow.</p>';
		}

		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			echo '<p class="description">WP-Cron is disabled: schedule <code>wp tfwp report-flush</code> from system cron, or rely on the shutdown flush when traffic hits the site.</p>';
		}

		// A flush that sent rows the API then threw away looks like success
		// everywhere else, and the queue rows are already gone.
		if ( (int) $state['last_rejected'] > 0 ) {
			echo '<p>'
				. esc_html(
					sprintf(
						'The last flush had %d address(es) rejected upstream. The API refuses private, reserved and protected addresses, so this usually means visitors are resolving to a proxy address rather than their own: check TFWP_TRUSTED_PROXIES. Look for report_rejected in the activity log for the exact reason.',
						(int) $state['last_rejected']
					)
				)
				. '</p>';
		}

		echo '<p class="description">Only a ban is reported; hits that stay under a jail\'s threshold send nothing. Reporting is independent of enforcement: a site in monitor mode is still a useful sensor, and it takes two sites agreeing for an address to reach the shared feed.</p>';

		if ( empty( $pending ) ) {
			self::card_close();
			return;
		}

		echo '<div class="tfwp-actions" style="margin-top:10px">';
		self::action_button( 'report_flush', 'Send queued now' );
		echo '<span class="description">Does not wait for the scheduler.</span></div>';
		echo '</div><div class="tfwp-card-body is-divided is-table">';

		echo '<table class="tfwp-table"><thead>';
		self::head_row( array( __( 'Address', 'threatfeed-wp' ), __( 'Category', 'threatfeed-wp' ), __( 'Reason', 'threatfeed-wp' ), __( 'Queued', 'threatfeed-wp' ), __( 'State', 'threatfeed-wp' ), '' ) );
		echo '</thead><tbody>';
		foreach ( $pending as $row ) {
			$ip     = (string) $row['ip_text'];
			$banned = (bool) TFWP_Store::local_ban( $ip );
			$sent   = ! empty( $row['sent_at'] );

			echo '<tr>';
			echo '<td><code>' . esc_html( $ip ) . '</code></td>';
			echo '<td>' . esc_html( (string) $row['category'] ) . '</td>';
			echo '<td>' . esc_html( (string) $row['reason'] ) . '</td>';
			echo '<td>' . esc_html( self::ago( (int) $row['created_at'] ) ) . '</td>';
			echo '<td>' . ( $sent ? self::pill( 'Sent ' . self::ago( (int) $row['sent_at'] ), 'good' ) : self::pill( 'Queued', 'warn' ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			echo '<td style="white-space:nowrap">';

			if ( ! $sent ) {
				self::action_button( 'report_now', __( 'Send', 'threatfeed-wp' ), 'small', array( 'tfwp_id' => (int) $row['id'] ) );
				echo ' ';
			}

			self::action_button(
				'clear_report',
				__( 'Remove', 'threatfeed-wp' ),
				'small',
				array( 'tfwp_id' => (int) $row['id'] ),
				__( 'Remove this report from this site? If it has not been sent, Threatfeed never hears of it.', 'threatfeed-wp' )
			);
			echo ' ';

			if ( $banned ) {
				self::unban_button( $ip );
			} else {
				self::action_button(
					'ban',
					__( 'Ban', 'threatfeed-wp' ),
					'small',
					array(
						'tfwp_ip'     => $ip,
						'tfwp_days'   => 7,
						'tfwp_queued' => 1,
						'tfwp_reason' => (string) $row['reason'],
					)
				);
			}

			echo '</td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		self::card_close( 'Send delivers that row now and keeps it marked Sent, so you can still ban or unban the address. The scheduler sends queued rows and then removes them. Remove drops the row on this site; if it was already sent, reject it on Threatfeed to delete the claim.' );
	}

	private static function section_export() {
		$enabled = TFWP_Export::targets();

		echo '<details class="tfwp-card tfwp-details"' . ( empty( $enabled ) ? '' : ' open' ) . '>';
		echo '<summary>Edge export <span class="tfwp-card-note">' . esc_html( empty( $enabled ) ? 'Not in use' : 'In use: ' . implode( ', ', $enabled ) ) . '</span></summary>';
		echo '<div class="tfwp-card-body">';

		if ( empty( $enabled ) ) {
			echo '<p>No target is enabled, which is the default: the plugin blocks in PHP and nothing is pushed to the edge. '
				. 'Turn a target on under Settings if you want nginx or Cloudflare to drop this traffic before it reaches WordPress.</p>';
		} else {
			echo '<p>Scheduled export: ' . esc_html( self::when( (int) wp_next_scheduled( TFWP_Export::CRON_HOOK ) ) ) . '</p>';
		}

		echo '<div class="tfwp-actions">';
		self::action_button( 'export_dry', 'Export (dry run)' );
		echo '<span class="description">Counts what each enabled target would receive and previews the first entries. Writes nothing and calls nothing.</span></div>';

		foreach ( array( TFWP_Export::TARGET_NGINX, TFWP_Export::TARGET_CLOUDFLARE ) as $target ) {
			if ( ! in_array( $target, $enabled, true ) ) {
				continue;
			}

			$status = TFWP_Export::status( $target );

			echo '<h3>' . esc_html( $target ) . '</h3>';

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
					echo '<p><strong>Not configured:</strong> define '
						. esc_html( implode( ', ', $missing ) ) . ' in wp-config.php. The list and the rule that uses it must already exist in Cloudflare; this only replaces items.</p>';
				} else {
					echo '<p class="description">Cloudflare applies bulk list replacements asynchronously, so a successful run means "accepted", not "live". '
						. 'Use <code>wp tfwp export-status --target=cloudflare</code> to ask what became of the operation above.</p>';
				}
			}
		}

		echo '</div></details>';
	}

	/* ------------------------------------------------------- settings screen */

	public static function render_settings() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html( 'You do not have permission to view this page.' ), '', array( 'response' => 403 ) );
		}

		$settings = TFWP_Settings::all();

		echo '<div class="wrap tfwp tfwp-settings">';
		self::header( 'settings' );

		self::render_result();
		self::attention_line();

		self::section_connection();

		TFWP_Preset::render( self::page_url( self::SETTINGS_SLUG ), self::NONCE . '_apply_preset' );

		echo '<section class="tfwp-card"><div class="tfwp-card-body">';
		echo '<p class="description">The trusted-proxy list and the kill switch live in <code>wp-config.php</code> rather than here, '
			. 'so a database compromise cannot turn enforcement on or change whose address a visitor is taken to have. The server address and API key can be set above or in <code>wp-config.php</code>, and <code>wp-config.php</code> wins. See the <a href="' . esc_url( self::docs_url( 'configuration' ) ) . '">configuration reference</a> for the full list. '
			. 'The <span class="tfwp-help-sample" aria-hidden="true">i</span> beside each setting says what it does, the value we recommend and the value it starts with.</p>';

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

		$channel_note = 'Leave this on Full release unless this site is meant to try a candidate. Auto-updates stay a separate switch on the Plugins screen.';
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			$channel_note = 'This is one network-wide channel. Only a network administrator can change it. Auto-updates stay a separate switch on the Plugins screen.';
		}
		if ( defined( 'TFWP_RELEASE_CHANNEL' ) && TFWP_RELEASE_CHANNEL ) {
			$channel_note = 'TFWP_RELEASE_CHANNEL is set in wp-config.php and currently wins. The saved channel below is kept separately, so removing the constant does not leave the site opted in. Effective channel: ' . TFWP_Settings::release_channel() . '.';
		}
		if ( function_exists( 'is_multisite' ) && is_multisite() && ! current_user_can( 'manage_network' ) ) {
			echo '<tr><th scope="row">Release channel' . TFWP_Help::button( 'tfwp_release_channel' ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
			echo esc_html( 'prerelease' === TFWP_Settings::saved_release_channel() ? 'Pre-release' : 'Full release' );
			echo '<p class="description">' . esc_html( $channel_note ) . '</p></td></tr>';
		} else {
			self::row_select(
				'Release channel',
				'tfwp_release_channel',
				array(
					'full'       => 'Full release: the latest stable GitHub release',
					'prerelease' => 'Pre-release: the newest GitHub release, including candidates',
				),
				TFWP_Settings::saved_release_channel(),
				$channel_note
			);
		}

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
		self::row_checkbox( 'Report attackers upstream', 'tfwp_report_enabled', ! empty( $settings['report_enabled'] ), 'Send detector observations for review, including in monitor mode. A report does not guarantee a shared block. Manual bans stay local.' );
		self::row_checkbox( 'Report blocked requests', 'tfwp_report_blocks', ! empty( $settings['report_blocks'] ), 'Send counts of listed address matches, including requests allowed in monitor mode. Counts do not establish that a request was blocked. Requires attacker reporting.' );
		self::row_checkbox( 'Watch excluded countries', 'tfwp_watch_enabled', ! empty( $settings['watch_enabled'] ), 'Count visits from listed addresses in the countries your Threatfeed server excludes from blocking. They are never blocked for being listed. The counts are sent when blocked requests are reported.' );

		echo '</tbody></table>';

		echo '<h2>Summary email and history</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';
		self::row_checkbox( 'Weekly summary email', 'tfwp_summary_email', ! empty( $settings['summary_email'] ), 'Once a week: how many requests were blocked, from how many addresses, and anything that needs attention.' );
		self::row_checkbox( 'Check for known vulnerabilities', 'tfwp_vuln_check', ! empty( $settings['vuln_check'] ), 'Once a day, ask Threatfeed whether the installed WordPress version, plugins or themes have a published vulnerability. Sends this site\'s hostname and the name and version of every installed plugin and theme, commercial and private ones included, apart from those that update from somewhere other than wordpress.org and those listed below. Where one of them has an update waiting, its display name and the new version go too.' );
		echo '<tr><th scope="row"><label for="tfwp_vuln_exclude">Leave out of the check</label>' . TFWP_Help::button( 'tfwp_vuln_exclude' ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		printf(
			'<textarea id="tfwp_vuln_exclude" name="tfwp_vuln_exclude" rows="3" class="large-text code">%s</textarea>',
			esc_textarea( implode( "\n", TFWP_Vulnerabilities::excluded() ) )
		);
		echo '<p class="description">Folder names of plugins and themes whose names should not leave this site, one per line. Nothing is checked for them.</p></td></tr>';
		self::row_checkbox( 'Only send approved software', 'tfwp_vuln_approval', ! empty( $settings['vuln_approval'] ), 'Send only WordPress, plugins and themes hosted on wordpress.org, and those approved below. Private and commercial ones stay on this site until approved.' );
		echo '<tr><th scope="row"><label for="tfwp_vuln_approved">Approved for the check</label></th><td>';
		printf(
			'<textarea id="tfwp_vuln_approved" name="tfwp_vuln_approved" rows="3" class="large-text code">%s</textarea>',
			esc_textarea( implode( "\n", TFWP_Vulnerabilities::approved() ) )
		);
		echo '<p class="description">Folder names, one per line. Only used with the box above ticked.</p></td></tr>';
		self::row_checkbox( 'Email me about new vulnerabilities', 'tfwp_vuln_email', ! empty( $settings['vuln_email'] ), 'One email when something installed is found to have a known vulnerability. Sent to the addresses below.' );
		self::row_text( 'Send emails to', 'tfwp_summary_recipients', (string) $settings['summary_recipients'], 'Addresses separated by commas. Empty means the site administrator address, ' . (string) get_option( 'admin_email', '' ) . '.' );
		self::row_text(
			'Activity log size',
			'tfwp_log_max_rows',
			(string) TFWP_Settings::log_max_rows(),
			'Rows kept in the activity log. Daily totals are kept for over a year whatever this is set to.',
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
			'Days. Only affects what the admin screens can show; the jails look at the last few minutes.',
			'number',
			array(
				'min' => '1',
				'max' => '90',
			)
		);
		echo '</tbody></table>';

		echo '<h2>Allowlist</h2>';
		echo '<table class="form-table" role="presentation"><tbody><tr><th scope="row"><label for="tfwp_allowlist">Never blocked</label>' . TFWP_Help::button( 'tfwp_allowlist' ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		printf(
			'<textarea id="tfwp_allowlist" name="tfwp_allowlist" rows="6" class="large-text code">%s</textarea>',
			esc_textarea( implode( "\n", (array) $settings['allowlist'] ) )
		);
		echo '<p class="description">One address or CIDR per line. Checked before everything else, including on wp-login.php. '
			. 'Logged-in administrators are never blocked or jailed regardless of this list.</p>';
		echo '<p class="description">' . esc_html( sprintf( 'This request reaches the site from %s. Only add it if that is your own address and not a proxy\'s or load balancer\'s: a proxy on this list lets every visitor through.', TFWP_IP::client_ip() ) ) . '</p>';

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
		self::settings_crawlers();
		self::settings_jails();
		self::settings_export();

		echo '<div class="tfwp-savebar">';
		submit_button( __( 'Save settings', 'threatfeed-wp' ), 'primary', 'submit', false );
		echo '<span class="description">Saves everything below the Connection card. The server address and key have their own button, above.</span></div>';
		echo '</form>';
		echo '</div></section>';

		self::card_open( 'Summary email' );
		echo '<form method="post" action="' . esc_url( self::page_url( self::SETTINGS_SLUG ) ) . '">';
		wp_nonce_field( self::NONCE . '_send_summary' );
		echo '<input type="hidden" name="tfwp_action" value="send_summary" />';
		submit_button( 'Send me the summary email now', 'secondary', 'submit', false );
		echo '<p class="description">Sends this week\'s summary once, whether or not the weekly email is switched on.</p>';
		echo '</form>';
		self::card_close();

		echo '</div>';
	}

	private static function settings_login() {
		$settings = TFWP_Settings::all();

		echo '<h2>Login protection</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';

		$enrolled = TFWP_Login::enrolled_count();
		echo '<tr><th scope="row">Two-factor authentication' . TFWP_Help::button( 'tfwp_two_factor' ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		echo esc_html( sprintf( '%d user%s switched it on.', $enrolled, 1 === $enrolled ? ' has' : 's have' ) );
		echo ' Each user sets it up for their own account under <a href="' . esc_url( admin_url( 'profile.php#tfwp-2fa' ) ) . '">Users &gt; Profile</a>, with any authenticator app. The Users list shows who has.';
		if ( ! TFWP_Login::two_factor_active() ) {
			echo '<br /><strong>Codes are not being asked for at the moment:</strong> TFWP_DISABLE_2FA is set in wp-config.php.';
		} else {
			echo ' The firewall kill switch does not switch codes off.';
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
		self::row_checkbox( 'Turn off XML-RPC', 'tfwp_xmlrpc_off', ! empty( $settings['xmlrpc_off'] ), 'Refuse every XML-RPC method that needs a login. Jetpack, the WordPress mobile apps and some publishing tools connect this way and stop working. Pingbacks are still answered.' );
		self::row_checkbox( 'Close username listings', 'tfwp_close_user_enum', ! empty( $settings['close_user_enum'] ), 'Answer signed-out visitors with "not found" for ?author=N and refuse them the REST users listing. A theme or block that lists authors that way stops showing them.' );

		echo '</tbody></table>';
	}

	private static function settings_countries() {
		$blocked = TFWP_Country::blocked();
		$source  = TFWP_Country::source();
		$custom  = TFWP_Country::clean_name( (string) TFWP_Settings::get( 'country_header', TFWP_Country::DEFAULT_VARIABLE ) );
		if ( '' === $custom ) {
			$custom = TFWP_Country::DEFAULT_VARIABLE;
		}
		if ( $source['locked'] && TFWP_Country::SOURCE_SERVER === $source['kind'] ) {
			$custom = $source['name'];
		}

		// What this very request carries, so the choice can be made on evidence.
		$seen_cf     = TFWP_Country::read( TFWP_Country::CLOUDFLARE_HEADER );
		$seen_custom = TFWP_Country::read( $custom );
		$disabled    = $source['locked'] ? ' disabled="disabled"' : '';

		$allow_only = TFWP_Country::MODE_ALLOW === TFWP_Country::mode();
		$lists      = array(
			TFWP_Country::MODE_BLOCK => array(
				'field' => 'tfwp_blocked_countries',
				'title' => 'Block list',
				'label' => 'Turn away the countries on the block list',
				'note'  => 'Everyone else is let in. Use this to shut out a few countries that attack the site.',
				'hint'  => 'Countries that are turned away. Your own country is refused from this list.',
				'codes' => $blocked,
			),
			TFWP_Country::MODE_ALLOW => array(
				'field' => 'tfwp_allowed_countries',
				'title' => 'Allow list',
				'label' => 'Let in only the countries on the allow list',
				'note'  => 'Every other country is turned away. Use this when all of your users are in a few known countries.',
				'hint'  => 'The only countries that are let in. Your own country is added to this list when you save.',
				'codes' => TFWP_Country::allowed(),
			),
		);
		$in_use     = $allow_only ? TFWP_Country::MODE_ALLOW : TFWP_Country::MODE_BLOCK;

		echo '<h2>Country rule</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">List in use' . TFWP_Help::button( 'tfwp_country_mode' ) . '</th><td><fieldset><legend class="screen-reader-text">List in use</legend>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		foreach ( $lists as $mode => $list ) {
			echo '<p style="margin:0 0 10px"><label><input type="radio" name="tfwp_country_mode" value="' . esc_attr( $mode ) . '"' . checked( $in_use, $mode, false ) . ' /> <strong>' . esc_html( $list['label'] ) . '</strong></label>';
			echo '<br /><span class="description">' . esc_html( $list['note'] ) . '</span></p>';
		}
		echo '<p class="description">The two lists are kept separately. Switching here changes which one is used and leaves both as they are. An empty list in use means the rule is off.</p>';
		echo '</fieldset></td></tr>';

		// Each list is a plain box of codes that assets/admin.js turns into a
		// picker: type a name or a code, choose from the list. Without the
		// script it stays a box of codes, and either way the codes are checked
		// when saved.
		foreach ( $lists as $mode => $list ) {
			echo '<tr class="tfwp-country-list' . ( $mode === $in_use ? ' is-in-use' : '' ) . '" data-tfwp-country-list="' . esc_attr( $mode ) . '">';
			echo '<th scope="row"><label for="' . esc_attr( $list['field'] ) . '">' . esc_html( $list['title'] ) . '</label>' . TFWP_Help::button( $list['field'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
			echo '<br /><span class="tfwp-list-state tfwp-list-on">' . self::pill( 'In use', 'good' ) . '</span><span class="tfwp-list-state tfwp-list-off">' . self::pill( 'Not in use' ) . '</span></th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			echo '<div class="tfwp-countries" data-tfwp-countries>';
			echo '<input type="text" id="' . esc_attr( $list['field'] ) . '" name="' . esc_attr( $list['field'] ) . '" value="' . esc_attr( implode( ', ', $list['codes'] ) ) . '" class="regular-text" autocomplete="off" />';
			echo '</div>';
			echo '<p class="description">' . esc_html( $list['hint'] ) . ' Start typing a country name or its two-letter code, for example R for Romania, Russia and Rwanda, then choose from the list. <a href="' . esc_url( self::docs_url( 'country-codes' ) ) . '">All country codes</a></p>';
			echo '</td></tr>';
		}

		self::row_checkbox( 'Country not known', 'tfwp_country_unknown', TFWP_Country::strict(), 'Turn the visitor away when their country is not known. Only applies when the allow list is in use, and only with Cloudflare or your web server as the source. Left off, a visitor whose country is not known is let in.' );

		echo '<tr><th scope="row">Where the country comes from' . TFWP_Help::button( 'tfwp_country_source' ) . '</th><td><fieldset><legend class="screen-reader-text">Where the country comes from</legend>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.

		$options = array(
			TFWP_Country::SOURCE_THREATFEED => array(
				'Threatfeed server',
				'Works on any site with nothing to set up. The country is only known for logins, XML-RPC and REST writes, so the rule cannot cover ordinary page views.',
				'',
			),
			TFWP_Country::SOURCE_CLOUDFLARE => array(
				'Cloudflare',
				'For a site proxied through Cloudflare, which states the country on every request in the CF-IPCountry header. Covers every request. Cloudflare\'s ranges have to be listed in TFWP_TRUSTED_PROXIES, or the header is ignored.',
				'' !== $seen_cf ? 'Seen on this request: ' . $seen_cf : ( isset( $_SERVER['HTTP_CF_IPCOUNTRY'] ) && ! TFWP_Country::headers_trusted() ? 'Sent, but not from a listed proxy' : 'Not seen on this request' ),
			),
			TFWP_Country::SOURCE_SERVER     => array(
				'My web server',
				'For nginx or Apache with a GeoIP module that sets a server variable or a header. Covers every request. A header is only read from a proxy listed in TFWP_TRUSTED_PROXIES.',
				'' !== $seen_custom ? 'Seen on this request: ' . $seen_custom : 'Not seen on this request',
			),
		);

		foreach ( $options as $kind => $option ) {
			echo '<p style="margin:0 0 10px"><label><input type="radio" name="tfwp_country_source" value="' . esc_attr( $kind ) . '"' . checked( $source['kind'], $kind, false ) . $disabled . ' /> <strong>' . esc_html( $option[0] ) . '</strong></label>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $disabled is a fixed string.
			if ( '' !== $option[2] ) {
				echo ' ' . self::pill( $option[2], ( 0 === strpos( $option[2], 'Seen' ) ) ? 'good' : '' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pill() escapes.
			}
			echo '<br /><span class="description">' . esc_html( $option[1] ) . '</span>';
			if ( TFWP_Country::SOURCE_SERVER === $kind ) {
				echo '<br /><label for="tfwp_country_header" class="description">Variable or header name</label> <input type="text" id="tfwp_country_header" name="tfwp_country_header" value="' . esc_attr( $custom ) . '" class="regular-text code" style="max-width:16em"' . $disabled . ' />'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $disabled is a fixed string.
			}
			echo '</p>';
		}

		if ( $source['locked'] ) {
			echo '<p class="description"><strong>' . esc_html( sprintf( 'TFWP_COUNTRY_HEADER is set to %s in wp-config.php and decides this. Remove it to choose here.', $source['name'] ) ) . '</strong></p>';
		} else {
			echo '<p class="description">Only choose Cloudflare or your web server if visitors cannot reach the site any other way: the country is believed as stated, so a visitor who reaches the server directly could send a false one and step round the rule. They cannot use it to get anyone else blocked. The documentation has the setup for each.</p>';
		}
		echo '</fieldset></td></tr>';

		self::row_select(
			'Applies to',
			'tfwp_country_scope',
			array(
				TFWP_Country::SCOPE_LOGIN => 'Logins, XML-RPC and REST writes only',
				TFWP_Country::SCOPE_SITE  => 'Every request',
			),
			TFWP_Country::scope(),
			TFWP_Country::covers_every_request()
				? 'The country is stated on every request, so the rule can cover the whole site.'
				: 'Without a country on every request, "Every request" still only acts on logins, XML-RPC and REST writes.'
		);
		self::row_checkbox( 'Comments and contact forms', 'tfwp_country_forms', TFWP_Settings::get( 'country_forms', 0 ), 'Also apply the rule to comment, trackback and contact-form posts while "Applies to" is the login paths. With the Threatfeed server as the source this asks it about the address posting.' );

		echo '</tbody></table>';
	}

	private static function settings_crawlers() {
		$enabled = TFWP_Crawlers::enabled();

		echo '<h2>Crawler rule</h2>';
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row">Turn away' . TFWP_Help::button( 'tfwp_crawler_groups' ) . '</th><td><fieldset><legend class="screen-reader-text">Crawlers to turn away</legend>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.

		foreach ( TFWP_Crawlers::groups() as $key => $group ) {
			echo '<p style="margin:0 0 10px"><label>' . self::checkbox_input( 'tfwp_crawler_groups[' . $key . ']', in_array( $key, $enabled, true ) ) . ' <strong>' . esc_html( $group['label'] ) . '</strong></label>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- checkbox_input() escapes.
			echo '<br /><span class="description">' . esc_html( $group['note'] ) . '</span></p>';
		}

		echo '<p class="description">A crawler is recognised by the name it gives, so one that pretends to be a browser is not caught by this rule. '
			. 'While the site enforces, robots.txt also asks these crawlers to stay away. In monitor mode nothing is turned away and the activity log shows what would have been. '
			. 'A page cache or CDN that answers before WordPress does is not covered.</p>';
		echo '</fieldset></td></tr>';
		echo '</tbody></table>';
	}

	private static function settings_jails() {
		echo '<h2>Jails</h2>';
		echo '<p class="description">A jail counts weighted hits per address and acts when the total passes the threshold inside the window. '
			. 'Weight matters: one XML-RPC multicall can carry hundreds of login attempts, so it is not worth the same as one ordinary call.</p>';

		echo '<table class="widefat striped tfwp-jail-settings"><thead><tr><th>Jail</th>';
		foreach ( array( 'enabled', 'monitor_only', 'threshold', 'window', 'ban_ttl', 'ban_ttl_max', 'escalate' ) as $column ) {
			$help = TFWP_Help::item( 'tfwp_jail_' . $column );
			echo '<th>' . esc_html( $help['title'] ) . TFWP_Help::button( 'tfwp_jail_' . $column ) . '</th>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		}
		echo '</tr></thead><tbody>';

		foreach ( TFWP_Jail_Manager::jails() as $name => $jail ) {
			$base = 'tfwp_jails[' . $name . ']';

			echo '<tr>';
			echo '<td><strong>' . esc_html( $jail->label() ) . '</strong><br /><code>' . esc_html( (string) $name ) . '</code>';
			if ( '' !== $jail->description() ) {
				echo '<br /><span class="description">' . esc_html( $jail->description() ) . '</span>';
			}
			echo '</td>';

			// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- checkbox_input() and number_input() escape every value they print.
			echo '<td>' . self::checkbox_input( $base . '[enabled]', $jail->is_enabled() ) . '</td>';
			echo '<td>' . self::checkbox_input( $base . '[monitor_only]', (bool) $jail->config( 'monitor_only', 0 ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[threshold]', $jail->threshold(), array( 'min' => '1' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[window]', $jail->window(), array( 'min' => '30' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[ban_ttl]', $jail->ban_ttl(), array( 'min' => '60' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[ban_ttl_max]', $jail->ban_ttl_max(), array( 'min' => '60' ) ) . '</td>';
			echo '<td>' . self::number_input( $base . '[escalate]', (int) $jail->config( 'escalate', 4 ), array( 'min' => '1' ) ) . '</td>';
			// phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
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

		echo '<tr><th scope="row">Targets' . TFWP_Help::button( 'tfwp_export_targets' ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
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

		echo '<tr><th scope="row">nginx include path' . TFWP_Help::button( 'tfwp_export_nginx_path' ) . '</th><td><code>' . esc_html( TFWP_Export::nginx_path() ) . '</code>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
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
			self::card_open( 'Result', '', true );
			self::kv_table( $result['rows'] );
			self::card_close();
		}

		if ( ! empty( $result['lines'] ) && is_array( $result['lines'] ) ) {
			echo '<p class="description">First entries of the generated output:</p>';
			echo '<pre class="tfwp-output">'
				. esc_html( implode( "\n", $result['lines'] ) )
				. '</pre>';
		}
	}

	/**
	 * The server address and API key: where each comes from, and a form for
	 * the ones not fixed in wp-config.php.
	 *
	 * The key is never sent back to the browser. A saved one is shown as its
	 * last four characters.
	 */
	private static function section_connection() {
		$url_source = TFWP_Settings::api_url_source();
		$key_source = TFWP_Settings::api_key_source();
		$url_locked = 'wp-config' === $url_source;
		$key_locked = 'wp-config' === $key_source;
		$saved      = TFWP_Connection::get();
		$configured = TFWP_Settings::configured();

		self::card_open( 'Connection', $configured ? 'Server address and API key are set' : 'Not connected yet' );

		if ( 'unreadable' === $saved['state'] && ! ( $url_locked && $key_locked ) ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html( 'The server address and API key saved here can no longer be read, most likely because the secret keys in wp-config.php were changed. Enter them again.' ) . '</p></div>';
		}

		if ( $url_locked && $key_locked ) {
			echo '<p>' . esc_html( 'The server address and API key are both set in wp-config.php. That is the recommended place, and there is nothing to enter here.' ) . '</p>';
			self::action_button( 'test_connection', 'Test connection' );
			self::card_close();
			return;
		}

		if ( ! TFWP_Connection::available() ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html( 'This server\'s PHP cannot seal a saved key (OpenSSL with AES-256-GCM is missing), so the connection cannot be entered here. Define TFWP_API_URL and TFWP_API_KEY in wp-config.php instead.' ) . '</p></div>';
			self::card_close();
			return;
		}

		echo '<p class="description">' . esc_html( 'Enter the address of your Threatfeed server and the API key issued for this site. Use a separate key for each site, so one can be withdrawn without touching the others.' ) . '</p>';

		echo '<form method="post" action="' . esc_url( self::page_url( self::SETTINGS_SLUG ) ) . '" autocomplete="off">';
		wp_nonce_field( self::NONCE . '_save_connection' );
		echo '<input type="hidden" name="tfwp_action" value="save_connection" />';
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row"><label for="tfwp_api_url">' . esc_html( 'Server address' ) . '</label></th><td>';
		if ( $url_locked ) {
			echo '<input type="text" id="tfwp_api_url" class="regular-text" value="' . esc_attr( 'Set in wp-config.php' ) . '" disabled />';
			echo '<p class="description">' . esc_html( 'TFWP_API_URL is defined in wp-config.php and overrides anything entered here.' ) . '</p>';
		} else {
			echo '<input type="url" id="tfwp_api_url" name="tfwp_api_url" class="regular-text code" value="' . esc_attr( (string) $saved['url'] ) . '" placeholder="https://threatfeed.example.com" required />';
			echo '<p class="description">' . esc_html( 'The base address only, starting with https://, with nothing after the host name.' ) . '</p>';
		}
		echo '</td></tr>';

		echo '<tr><th scope="row"><label for="tfwp_api_key">' . esc_html( 'API key' ) . '</label></th><td>';
		if ( $key_locked ) {
			echo '<input type="text" id="tfwp_api_key" class="regular-text" value="' . esc_attr( 'Set in wp-config.php' ) . '" disabled />';
			echo '<p class="description">' . esc_html( 'TFWP_API_KEY is defined in wp-config.php and overrides anything entered here.' ) . '</p>';
		} else {
			$hint  = TFWP_Connection::hint( $saved['key'] );
			$holds = '' !== (string) $saved['key'];
			echo '<input type="password" id="tfwp_api_key" name="tfwp_api_key" class="regular-text code" value="" autocomplete="new-password" spellcheck="false"'
				. ' placeholder="' . esc_attr( $holds ? 'Saved. Leave empty to keep it.' : 'Paste the key for this site' ) . '"' . ( $holds ? '' : ' required' ) . ' />';
			if ( $holds ) {
				echo '<p class="description">' . esc_html( '' !== $hint ? 'A key ending in ' . $hint . ' is saved. It is never shown again; paste a new one to replace it.' : 'A key is saved. It is never shown again; paste a new one to replace it.' ) . '</p>';
			} else {
				echo '<p class="description">' . esc_html( 'The client key from the Threatfeed admin portal, never a staff token. It is stored sealed and is not shown again after saving.' ) . '</p>';
			}
		}
		echo '</td></tr>';

		echo '</tbody></table>';
		submit_button( 'Save and test', 'primary', 'submit', false );
		echo '</form>';

		echo '<div class="tfwp-connection-actions">';
		if ( $configured ) {
			self::action_button( 'test_connection', 'Test connection' );
		}
		if ( 'none' !== $saved['state'] ) {
			echo ' ';
			self::action_button( 'clear_connection', 'Remove saved connection' );
		}
		echo '</div>';

		if ( 'database' === TFWP_Connection::protected_by() ) {
			echo '<p class="description">' . esc_html( 'This site\'s wp-config.php defines no secret keys, so the saved key is only hidden from a casual read of the database, not protected against someone who can write to it. Defining the WordPress secret keys, or TFWP_API_URL and TFWP_API_KEY, in wp-config.php closes that.' ) . '</p>';
		} else {
			echo '<p class="description">' . esc_html( 'What is saved here is sealed with the secret keys in wp-config.php, so it cannot be read from, or replaced through, the database alone. If those keys are ever changed, enter the address and key again. Defining TFWP_API_URL and TFWP_API_KEY in wp-config.php remains the stronger choice where you can edit that file.' ) . '</p>';
		}

		self::card_close();
	}

	/**
	 * @param array<string,string> $rows
	 */
	private static function kv_table( array $rows ) {
		echo '<table class="tfwp-table tfwp-kv"><tbody>';
		foreach ( $rows as $label => $value ) {
			echo '<tr><th scope="row">' . esc_html( (string) $label ) . '</th><td>' . esc_html( (string) $value ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private static function row_text( $label, $name, $value, $note = '', $type = 'text', array $attrs = array() ) {
		echo '<tr><th scope="row"><label for="' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label>' . TFWP_Help::button( $name ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		printf(
			'<input type="%s" id="%s" name="%s" value="%s" class="regular-text"%s />',
			esc_attr( $type ),
			esc_attr( $name ),
			esc_attr( $name ),
			esc_attr( $value ),
			self::attrs( $attrs ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- attrs() escapes names and values.
		);
		if ( '' !== $note ) {
			echo '<p class="description">' . esc_html( $note ) . '</p>';
		}
		echo '</td></tr>';
	}

	private static function row_checkbox( $label, $name, $checked, $note = '' ) {
		echo '<tr><th scope="row">' . esc_html( $label ) . TFWP_Help::button( $name ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
		echo '<label>' . self::checkbox_input( $name, (bool) $checked ) . ' Enabled</label>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- checkbox_input() escapes.
		if ( '' !== $note ) {
			echo '<p class="description">' . esc_html( $note ) . '</p>';
		}
		echo '</td></tr>';
	}

	/**
	 * @param array<string,string> $options value => label
	 */
	private static function row_select( $label, $name, array $options, $selected, $note = '' ) {
		echo '<tr><th scope="row"><label for="' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label>' . TFWP_Help::button( $name ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- button() escapes.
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

	/**
	 * A screen's address. For the status screen it keeps the tab being viewed,
	 * so a button press lands back where it was pressed.
	 */
	private static function page_url( $slug ) {
		$url = admin_url( 'admin.php?page=' . $slug );
		if ( self::MENU_SLUG === $slug && 'overview' !== self::current_tab() ) {
			$url = add_query_arg( 'tab', self::current_tab(), $url );
		}
		return $url;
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
	 * A sync outcome in words.
	 */
	private static function sync_outcome( $status ) {
		$words = array(
			''          => 'Never run',
			'ok'        => 'List updated',
			'unchanged' => 'Already up to date',
			'skipped'   => 'Skipped',
			'busy'      => 'Another sync is running',
			'error'     => 'Failed',
		);
		return $words[ (string) $status ] ?? (string) $status;
	}

	/**
	 * How long something took, for a person.
	 */
	private static function took( $seconds ) {
		$seconds = (float) $seconds;
		if ( $seconds < 1 ) {
			return 'under a second';
		}
		return $seconds < 90 ? sprintf( '%d seconds', (int) round( $seconds ) ) : sprintf( '%d minutes', (int) round( $seconds / 60 ) );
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
