<?php
/**
 * WP-CLI commands.
 *
 * These are the operational interface rather than a convenience. WP-Cron only
 * runs when somebody visits the site, so on a quiet site the hourly sync can be
 * a day late and the report flush may never happen at all: the supported
 * arrangement is a real cron entry driving `wp tfwp sync` and `wp cron event run
 * --due-now`, which is what the README documents.
 *
 * Every command that changes something says what it changed, and every failure
 * exits non-zero so cron mails it to somebody.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
	return;
}

/**
 * Manage the Threatfeed firewall: sync the blocklist, inspect state, test
 * addresses, and ban or lift bans.
 */
class TFWP_CLI {

	/**
	 * Downloads the blocklist feed and rebuilds the local table.
	 *
	 * Without --force the stored ETag is sent, so an unchanged feed costs a 304
	 * and nothing else. When the server offers a cursor and this site still holds
	 * a verified private feed copy, the next poll asks for a delta. An older
	 * server still returns the full feed. That is what a cron entry wants. With --force
	 * the feed is downloaded and reimported whatever the ETag says, which is how
	 * you rebuild a table that was truncated or dropped underneath the plugin.
	 *
	 * Either way a sync that is already running is left alone and this exits with
	 * a "busy" warning: a second concurrent import would fight the first over the
	 * staging table and could swap in a partial blocklist.
	 *
	 * ## OPTIONS
	 *
	 * [--force]
	 * : Ignore the stored ETag.
	 *
	 * [--accept-smaller]
	 * : Use the feed even if it is less than half the size of the stored list.
	 * The sync normally refuses that, because a cut-off download looks the same.
	 * Implies --force.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp sync
	 *     wp tfwp sync --force
	 *     wp tfwp sync --accept-smaller
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function sync( $args, $assoc_args ) {
		$accept = (bool) \WP_CLI\Utils\get_flag_value( $assoc_args, 'accept-smaller', false );
		$force  = $accept || (bool) \WP_CLI\Utils\get_flag_value( $assoc_args, 'force', false );
		$result = TFWP_Sync::run_manual( $force, $accept );

		$summary = sprintf(
			'%s: %s (%s ranges, %.2fs)',
			$result['status'],
			$result['message'],
			number_format_i18n( (int) $result['rows'] ),
			(float) $result['duration']
		);

		if ( 'error' === $result['status'] ) {
			WP_CLI::error( $summary );
		}

		if ( in_array( $result['status'], array( 'busy', 'skipped' ), true ) ) {
			WP_CLI::warning( $summary );
			return;
		}

		WP_CLI::success( $summary );
	}

	/**
	 * Sends a heartbeat to the Threatfeed server now.
	 *
	 * The plugin does this by itself every fifteen minutes. Use this to check
	 * that the server can hear the site, or from a real cron entry where
	 * WP-Cron is switched off.
	 *
	 * ## OPTIONS
	 *
	 * [--show]
	 * : Print what would be sent, without sending it.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp heartbeat
	 *     wp tfwp heartbeat --show
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function heartbeat( $args, $assoc_args ) {
		unset( $args );

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'show', false ) ) {
			WP_CLI::line( (string) wp_json_encode( TFWP_Heartbeat::payload(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
			return;
		}

		delete_transient( TFWP_Heartbeat::UNSUPPORTED_KEY );
		$result = TFWP_Heartbeat::send();
		if ( $result['sent'] ) {
			WP_CLI::success( $result['message'] );
			return;
		}
		WP_CLI::warning( $result['message'] );
	}

	/**
	 * Prints the diagnostics file: counts, settings and timings, nothing private.
	 *
	 * The same text as Threatfeed → Status → Diagnostics → Download diagnostics.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp diagnostics > threatfeed-diagnostics.txt
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function diagnostics( $args, $assoc_args ) {
		unset( $args, $assoc_args );
		WP_CLI::line( rtrim( TFWP_Diagnostics::render( TFWP_Diagnostics::collect() ) ) );
	}

	/**
	 * Shows what the firewall has turned away, and sends the counts upstream.
	 *
	 * ## OPTIONS
	 *
	 * [--flush]
	 * : Send the counts Threatfeed has not been told about yet. The plugin does
	 * this by itself every fifteen minutes.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp blocks
	 *     wp tfwp blocks --flush
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function blocks( $args, $assoc_args ) {
		unset( $args );

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'flush', false ) ) {
			delete_transient( TFWP_Stats::UNSUPPORTED_KEY );
			$result = TFWP_Stats::flush();
			if ( '' !== $result['error'] ) {
				WP_CLI::warning( $result['error'] );
				return;
			}
			WP_CLI::success( sprintf( 'Sent %d addresses, %d requests.', $result['sent'], $result['hits'] ) );
			return;
		}

		$today = TFWP_Stats::totals( 1 );
		$week  = TFWP_Stats::totals( 7 );
		$month = TFWP_Stats::totals( 30 );
		$state = TFWP_Stats::state();

		$rows = array(
			$this->row( 'blocked_today', (string) $today['blocked'] ),
			$this->row( 'would_block_today', (string) $today['would_block'] ),
			$this->row( 'blocked_7d', (string) $week['blocked'] ),
			$this->row( 'would_block_7d', (string) $week['would_block'] ),
			$this->row( 'blocked_30d', (string) $month['blocked'] ),
			$this->row( 'would_block_30d', (string) $month['would_block'] ),
			$this->row( 'addresses_7d', (string) TFWP_Stats::address_count( time() - 7 * DAY_IN_SECONDS ) ),
			$this->row( 'reporting', TFWP_Stats::reporting_enabled() ? 'on' : 'off' ),
			$this->row( 'requests_not_yet_sent', (string) TFWP_Stats::pending_hits() ),
			$this->row( 'last_sent', $this->when( (int) $state['last_success'] ) ),
			$this->row( 'last_error', (string) $state['last_error'] ),
		);
		foreach ( $month['by_source'] as $source => $hits ) {
			$rows[] = $this->row( '30d_' . $source, (string) $hits );
		}
		// Seen from excluded countries and let through; in none of the figures above.
		foreach ( array(
			'watched_today' => 1,
			'watched_7d'    => 7,
			'watched_30d'   => 30,
		) as $name => $days ) {
			$rows[] = $this->row( $name, (string) TFWP_Stats::watch_totals( $days )['hits'] );
		}

		\WP_CLI\Utils\format_items( $this->format( $assoc_args ), $rows, array( 'item', 'value' ) );
	}

	/**
	 * Shows who has two-factor authentication on, or switches it off for a user.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : status or disable.
	 *
	 * [<user>]
	 * : For disable: a user id, login or email.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp twofactor status
	 *     wp tfwp twofactor disable jane
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function twofactor( $args, $assoc_args ) {
		unset( $assoc_args );

		$action = isset( $args[0] ) ? (string) $args[0] : 'status';

		if ( 'disable' === $action ) {
			$who  = isset( $args[1] ) ? (string) $args[1] : '';
			$user = ctype_digit( $who ) ? get_user_by( 'id', (int) $who ) : get_user_by( 'login', $who );
			if ( ! $user && false !== strpos( $who, '@' ) ) {
				$user = get_user_by( 'email', $who );
			}
			if ( ! $user ) {
				WP_CLI::error( 'No such user.' );
			}
			if ( ! TFWP_Login::is_enrolled( $user->ID ) ) {
				WP_CLI::warning( 'Two-factor authentication is not on for ' . $user->user_login . '.' );
				return;
			}
			TFWP_Login::disable_for( $user->ID );
			TFWP_Failsafe::audit( '2fa_disabled', sprintf( 'Two-factor switched off for user %d', $user->ID ) );
			WP_CLI::success( 'Two-factor authentication switched off for ' . $user->user_login . '. Their password alone now signs them in.' );
			return;
		}

		$rows = array();
		foreach ( get_users( array( 'fields' => array( 'ID', 'user_login' ) ) ) as $user ) {
			$rows[] = array(
				'user'       => (string) $user->user_login,
				'two_factor' => TFWP_Login::is_enrolled( $user->ID ) ? 'on' : 'off',
			);
		}
		WP_CLI::line( 'Asked for at login: ' . ( TFWP_Login::two_factor_active() ? 'yes' : 'no (TFWP_DISABLE_2FA)' ) );
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'user', 'two_factor' ) );
	}

	/**
	 * Shows installed software with a known vulnerability.
	 *
	 * ## OPTIONS
	 *
	 * [--check]
	 * : Ask Threatfeed now instead of showing the last answer.
	 *
	 * [--show]
	 * : Print what would be sent, without sending it.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp vulnerabilities
	 *     wp tfwp vulnerabilities --check
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function vulnerabilities( $args, $assoc_args ) {
		unset( $args );

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'show', false ) ) {
			WP_CLI::line( (string) wp_json_encode( TFWP_Vulnerabilities::inventory(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
			return;
		}

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'check', false ) ) {
			delete_transient( TFWP_Vulnerabilities::UNSUPPORTED_KEY );
			$result = TFWP_Vulnerabilities::check();
			if ( ! $result['ok'] ) {
				WP_CLI::warning( $result['message'] );
				return;
			}
			WP_CLI::success( $result['message'] );
		}

		$findings = TFWP_Vulnerabilities::findings();
		if ( empty( $findings ) ) {
			$state = TFWP_Vulnerabilities::state();
			WP_CLI::line( (int) $state['checked_at'] > 0 ? 'No known vulnerabilities. Last checked ' . $this->when( (int) $state['checked_at'] ) . '.' : 'Not checked yet.' );
			return;
		}
		foreach ( $findings as $row ) {
			WP_CLI::line( TFWP_Vulnerabilities::describe( $row ) );
		}
	}

	/**
	 * Prints the weekly summary email, or sends it.
	 *
	 * ## OPTIONS
	 *
	 * [--send]
	 * : Send it now to the configured recipients, whether or not the weekly
	 * email is switched on.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp summary
	 *     wp tfwp summary --send
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function summary( $args, $assoc_args ) {
		unset( $args );

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'send', false ) ) {
			if ( TFWP_Dashboard::send_summary( true ) ) {
				WP_CLI::success( 'Sent to ' . implode( ', ', TFWP_Dashboard::summary_recipients() ) . '.' );
				return;
			}
			WP_CLI::error( 'WordPress could not send the email.' );
		}

		$mail = TFWP_Dashboard::compose_summary();
		WP_CLI::line( 'Subject: ' . $mail['subject'] );
		WP_CLI::line( '' );
		WP_CLI::line( $mail['body'] );
	}

	/**
	 * Shows what the plugin is doing and whether anything is stopping it.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp status
	 *     wp tfwp status --format=json
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function status( $args, $assoc_args ) {
		$sync      = TFWP_Sync::state();
		$counts    = TFWP_Jail_Manager::counts();
		$report    = TFWP_Reporter::state();
		$kill      = TFWP_Failsafe::disabled_reason();
		$heartbeat = TFWP_Heartbeat::state();

		$queue = TFWP_Reporter::queue_size();
		$rows  = array(
			$this->row( 'mode', TFWP_Settings::mode() ),
			$this->row( 'kill_switch', ( '' === $kill ) ? 'not active' : $kill . ' (' . TFWP_Failsafe::disable_file() . ')' ),
			$this->row( 'api_configured', TFWP_Settings::configured() ? 'yes' : 'no: ' . TFWP_Settings::configuration_problem() ),
			$this->row( 'lookups', TFWP_Lookup::available() ? 'available' : 'unavailable' ),
			$this->row( 'blocklist_rows', number_format_i18n( TFWP_Store::count( true ) ) ),
			$this->row( 'sync_last_status', ( '' === $sync['last_status'] ) ? 'never run' : $sync['last_status'] ),
			$this->row( 'sync_last_run', $this->when( (int) $sync['last_run'] ) ),
			$this->row( 'sync_last_checked', $this->when( (int) $sync['last_checked'] ) ),
			$this->row( 'sync_last_success', $this->when( max( (int) $sync['last_success'], (int) $sync['last_run'] ) ) ),
			$this->row( 'sync_failures_in_a_row', (string) (int) $sync['failures'] ),
			$this->row( 'sync_stale', TFWP_Sync::is_stale() ? 'yes' : 'no' ),
			$this->row( 'sync_download_verified', (int) $sync['verified'] ? 'yes' : 'no' ),
			$this->row( 'sync_last_error', ( '' === $sync['last_error'] ) ? '-' : $sync['last_error'] ),
			$this->row( 'sync_next_scheduled', $this->when( (int) wp_next_scheduled( 'tfwp_sync' ) ) ),
			$this->row( 'bans_active', number_format_i18n( (int) $counts['bans_active'] ) ),
			$this->row( 'bans_24h', number_format_i18n( (int) $counts['bans_24h'] ) ),
			$this->row( 'bans_stored', number_format_i18n( (int) $counts['bans_stored'] ) ),
			$this->row( 'jail_hits_24h', number_format_i18n( (int) $counts['events_24h'] ) ),
			$this->row( 'report_enabled', TFWP_Reporter::is_enabled() ? 'yes' : 'no' ),
			$this->row( 'report_queue', is_int( $queue ) ? number_format_i18n( $queue ) : 'unavailable' ),
			$this->row( 'heartbeat_last_sent', $this->when( (int) $heartbeat['last_success'] ) ),
			$this->row( 'heartbeat_last_message', ( '' === $heartbeat['last_message'] ) ? '-' : $heartbeat['last_message'] ),
			$this->row( 'report_last_run', $this->when( (int) $report['last_run'] ) ),
			$this->row( 'report_last_error', ( '' === $report['last_error'] ) ? '-' : $report['last_error'] ),
			$this->row( 'report_batches_held', (string) count( TFWP_Reporter::held() ) ),
		);

		foreach ( TFWP_Jail_Manager::activity( DAY_IN_SECONDS ) as $name => $jail ) {
			if ( empty( $jail['enabled'] ) ) {
				$state = 'off';
			} elseif ( empty( $jail['enforces'] ) ) {
				$state = 'monitoring';
			} else {
				$state = 'enforcing';
			}

			$rows[] = $this->row(
				'jail_' . $name,
				sprintf(
					'%s, %d hits / %d weight / %d addresses / %d bans in 24h (threshold %d per %ds)',
					$state,
					(int) $jail['hits'],
					(int) $jail['weight'],
					(int) $jail['addresses'],
					(int) $jail['bans'],
					(int) $jail['threshold'],
					(int) $jail['window']
				)
			);
		}

		$targets = TFWP_Export::targets();
		$rows[]  = $this->row( 'export_targets', empty( $targets ) ? 'none enabled' : implode( ', ', $targets ) );
		$rows[]  = $this->row( 'export_next_scheduled', $this->when( (int) wp_next_scheduled( TFWP_Export::CRON_HOOK ) ) );

		foreach ( array( TFWP_Export::TARGET_NGINX, TFWP_Export::TARGET_CLOUDFLARE ) as $target ) {
			$status = TFWP_Export::status( $target );
			$rows[] = $this->row(
				'export_' . $target,
				sprintf(
					'last run %s, %d exported, %d skipped%s',
					$this->when( (int) $status['last_run'] ),
					(int) $status['exported'],
					(int) $status['skipped'],
					( '' === (string) $status['error'] ) ? '' : ', error: ' . $status['error']
				)
			);
		}

		\WP_CLI\Utils\format_items(
			$this->format( $assoc_args ),
			$rows,
			array( 'item', 'value' )
		);

		// Said after the table rather than in it, because these are the two states
		// where every number above is misleading.
		if ( '' !== $kill ) {
			WP_CLI::warning( 'The kill switch is active: nothing is blocked, no jail records a hit and nothing is reported.' );
		} elseif ( ! TFWP_Settings::is_enforcing() ) {
			WP_CLI::log( 'Monitor mode: jail trips do not write ban rows. A manual ban (wp tfwp ban) still 403s that address.' );
		}
	}

	/**
	 * Asks the Threatfeed API whether an address is listed.
	 *
	 * Reports whether the answer came from the local cache or from the API. A
	 * cached answer costs nothing; an uncached one is a network call, and is only
	 * possible when lookups are enabled, the credentials are set and the circuit
	 * breaker is closed.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : Address to look up.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp lookup 203.0.113.10
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function lookup( $args, $assoc_args ) {
		$ip = $this->ip_argument( $args );

		// Asked before check(), which caches its own answer and would make every
		// lookup look like a cache hit afterwards.
		$before     = TFWP_Lookup::cached_details( $ip );
		$from_cache = ( null !== $before );

		$verdict = TFWP_Lookup::check( $ip );
		$details = TFWP_Lookup::cached_details( $ip );

		if ( null === $verdict ) {
			$answer = 'unknown';
		} else {
			$answer = $verdict ? 'listed' : 'clean';
		}

		$rows = array(
			$this->row( 'address', $ip ),
			$this->row( 'verdict', $answer ),
			$this->row( 'source', $from_cache ? 'cache' : ( ( null === $verdict ) ? 'no answer' : 'api' ) ),
			$this->row( 'checked_at', isset( $details['checked_at'] ) ? $this->when( (int) $details['checked_at'] ) : 'never' ),
			$this->row( 'feed', isset( $details['feed'] ) ? (string) $details['feed'] : '-' ),
			$this->row( 'confidence', isset( $details['confidence'] ) ? (string) (int) $details['confidence'] : '-' ),
			$this->row( 'country', isset( $details['country'] ) ? (string) $details['country'] : '-' ),
		);

		\WP_CLI\Utils\format_items( $this->format( $assoc_args ), $rows, array( 'item', 'value' ) );

		if ( null === $verdict ) {
			// Deliberately not an error: "we do not know" is a normal answer, and
			// every caller in the plugin treats it as permission to continue.
			WP_CLI::warning( 'No verdict. Lookups are disabled, unconfigured, paused by the circuit breaker, or the address is not public.' );
		}
	}

	/**
	 * Answers whether a visitor from this address would be blocked, and why.
	 *
	 * Side-effect free: it reads the ban table, the synced blocklist and the
	 * lookup cache, and never makes a network call or writes anything. This is the
	 * command to run before switching a site from monitor to enforce.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : Address to test.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp check 203.0.113.10
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function check( $args, $assoc_args ) {
		$ip = $this->ip_argument( $args );

		$verdict = TFWP_Admin::verdict( $ip );

		$rows = array(
			$this->row( 'address', $verdict['ip'] ),
			$this->row( 'outcome', $verdict['outcome'] ),
			$this->row( 'blocked', $verdict['block'] ? 'yes' : 'no' ),
			$this->row( 'mode', $verdict['mode'] ),
			$this->row( 'kill_switch', ( '' === $verdict['disabled'] ) ? 'not active' : $verdict['disabled'] ),
			$this->row( 'allowlisted', $verdict['allowlisted'] ? 'yes' : 'no' ),
			$this->row( 'matched', ( '' === $verdict['source'] ) ? 'nothing' : $verdict['source'] ),
			$this->row( 'reason', ( '' === $verdict['reason'] ) ? '-' : $verdict['reason'] ),
			$this->row( 'retry_after', (string) (int) $verdict['retry_after'] ),
		);

		\WP_CLI\Utils\format_items( $this->format( $assoc_args ), $rows, array( 'item', 'value' ) );

		// Not part of the address-based verdict above, and the difference has
		// surprised people: an authenticated administrator is exempt whoever they
		// are connecting from.
		WP_CLI::log( 'Logged-in administrators are never blocked or jailed, independently of the allowlist.' );
	}

	/**
	 * Lists recent bans, newest first, including ones that have lapsed.
	 *
	 * An empty list on a site in monitor mode is usually correct rather than a
	 * fault: jail trips never write a ban row until the site enforces. Monitor
	 * trips are in the decision log as jail_would_ban. Manual bans still appear.
	 *
	 * ## OPTIONS
	 *
	 * [--limit=<number>]
	 * : How many rows to show.
	 * ---
	 * default: 25
	 * ---
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp bans
	 *     wp tfwp bans --limit=100 --format=csv
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function bans( $args, $assoc_args ) {
		$limit = (int) \WP_CLI\Utils\get_flag_value( $assoc_args, 'limit', 25 );
		$bans  = TFWP_Jail_Manager::recent_bans( $limit );

		if ( empty( $bans ) ) {
			WP_CLI::log(
				TFWP_Settings::is_enforcing()
				? 'No bans recorded.'
				: 'No bans recorded. In monitor mode jail trips never write a row; a manual ban still would.'
			);
			return;
		}

		$rows = array();
		foreach ( $bans as $ban ) {
			$rows[] = array(
				'id'      => (int) $ban['id'],
				'ip'      => TFWP_IP::label( (string) $ban['ip_text'] ),
				'jail'    => (string) $ban['jail'],
				'strikes' => (int) $ban['strikes'],
				'active'  => empty( $ban['active'] ) ? 'no' : 'yes',
				'banned'  => $this->when( (int) $ban['created_at'] ),
				'expires' => empty( $ban['active'] ) ? 'lapsed' : ( (int) $ban['expires_in'] ) . 's',
				'reason'  => (string) $ban['reason'],
			);
		}

		\WP_CLI\Utils\format_items(
			$this->format( $assoc_args ),
			$rows,
			array( 'id', 'ip', 'jail', 'strikes', 'active', 'banned', 'expires', 'reason' )
		);
	}

	/**
	 * Bans an address immediately.
	 *
	 * Writes a local ban row with jail "manual" and queues an upstream report as
	 * category other. Unlike jail trips, a manual ban 403s even while the site is
	 * in monitor mode. Allowlisted and private addresses are refused.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : Address to ban.
	 *
	 * [--days=<days>]
	 * : How long the ban lasts.
	 * ---
	 * default: 7
	 * ---
	 *
	 * [--reason=<reason>]
	 * : Stored on the ban row and sent with the report.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp ban 203.0.113.10
	 *     wp tfwp ban 203.0.113.10 --days=1 --reason="phone test"
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function ban( $args, $assoc_args ) {
		$ip     = $this->ip_argument( $args );
		$days   = max( 1, min( 365, (int) \WP_CLI\Utils\get_flag_value( $assoc_args, 'days', 7 ) ) );
		$reason = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'reason', 'Manual ban' );
		if ( '' === trim( $reason ) ) {
			$reason = 'Manual ban';
		}

		if ( TFWP_Failsafe::is_disabled() ) {
			WP_CLI::error( 'The kill switch is on, so nothing can be banned.' );
		}

		if ( TFWP_IP::in_ranges( $ip, TFWP_Settings::allowlist() ) ) {
			WP_CLI::error( sprintf( '%s is on the allowlist and cannot be banned. Remove it first.', $ip ) );
		}

		if ( ! TFWP_IP::is_public( $ip ) ) {
			WP_CLI::error( sprintf( '%s is private or reserved and cannot be banned.', $ip ) );
		}

		$row = TFWP_Jail_Manager::ban( $ip, TFWP_Jail_Manager::MANUAL_JAIL, $reason, $days * DAY_IN_SECONDS );
		if ( ! $row ) {
			WP_CLI::error( sprintf( 'Could not ban %s.', $ip ) );
		}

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

		WP_CLI::success( sprintf( 'Banned %s for %d day(s). This address is 403d even in monitor mode.', $ip, $days ) );
	}

	/**
	 * Lifts a ban.
	 *
	 * Also clears the address's recorded hits and its remembered strike count,
	 * because otherwise its next request walks straight back into the same
	 * threshold and it comes back with a longer ban.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : Address to unban.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp unban 203.0.113.10
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function unban( $args, $assoc_args ) {
		unset( $assoc_args );

		$ip = $this->ip_argument( $args );

		if ( TFWP_Jail_Manager::unban( $ip ) ) {
			WP_CLI::success( sprintf( 'Unbanned %s and cleared its hits and strikes.', $ip ) );
			return;
		}

		WP_CLI::warning( sprintf( 'No ban row existed for %s. Its recorded hits and strikes were cleared anyway.', $ip ) );
	}

	/**
	 * Reads or edits the list of addresses that are never blocked.
	 *
	 * The allowlist is checked before the ban table, the blocklist and the lookup
	 * cache, and it applies on wp-login.php too, so it is the way back in if
	 * enforcement turns out to be blocking the wrong people.
	 *
	 * ## OPTIONS
	 *
	 * <operation>
	 * : What to do.
	 * ---
	 * options:
	 *   - list
	 *   - add
	 *   - remove
	 * ---
	 *
	 * [<ip>]
	 * : Address or CIDR, for add and remove.
	 *
	 * [--format=<format>]
	 * : Output format for list.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp allowlist list
	 *     wp tfwp allowlist add 203.0.113.0/24
	 *     wp tfwp allowlist remove 203.0.113.10
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function allowlist( $args, $assoc_args ) {
		$operation = isset( $args[0] ) ? strtolower( (string) $args[0] ) : '';
		$value     = isset( $args[1] ) ? trim( (string) $args[1] ) : '';

		$stored = TFWP_Settings::get( 'allowlist', array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}

		if ( 'list' === $operation ) {
			$effective = TFWP_Settings::allowlist();
			if ( empty( $effective ) ) {
				WP_CLI::log( 'The allowlist is empty.' );
				return;
			}

			$rows = array();
			foreach ( $effective as $entry ) {
				$rows[] = array(
					'entry'  => (string) $entry,
					// A constant-sourced entry cannot be removed from here, and saying
					// so saves an operator wondering why the removal did nothing.
					'source' => in_array( $entry, $stored, true ) ? 'settings' : 'TFWP_ALLOWLIST',
				);
			}

			\WP_CLI\Utils\format_items( $this->format( $assoc_args ), $rows, array( 'entry', 'source' ) );
			return;
		}

		if ( '' === $value ) {
			WP_CLI::error( sprintf( 'An address or CIDR is required: wp tfwp allowlist %s <ip>', $operation ) );
		}

		// Validated with the function the firewall matches with, so anything that
		// saves here is something that will match.
		if ( false === TFWP_IP::bounds( $value ) ) {
			WP_CLI::error( sprintf( '"%s" is not an address or a CIDR.', $value ) );
		}

		if ( 'add' === $operation ) {
			if ( in_array( $value, $stored, true ) ) {
				WP_CLI::warning( sprintf( '%s is already on the allowlist.', $value ) );
				return;
			}

			$stored[] = $value;
			TFWP_Settings::set( 'allowlist', array_values( $stored ) );
			TFWP_Failsafe::audit( 'allowlist_added', $value );
			WP_CLI::success( sprintf( 'Added %s to the allowlist.', $value ) );
			return;
		}

		if ( 'remove' === $operation ) {
			if ( ! in_array( $value, $stored, true ) ) {
				if ( in_array( $value, TFWP_Settings::allowlist(), true ) ) {
					WP_CLI::error( sprintf( '%s comes from TFWP_ALLOWLIST in wp-config.php; remove it there.', $value ) );
				}
				WP_CLI::warning( sprintf( '%s is not on the allowlist.', $value ) );
				return;
			}

			$stored = array_values( array_diff( $stored, array( $value ) ) );
			TFWP_Settings::set( 'allowlist', $stored );
			TFWP_Failsafe::audit( 'allowlist_removed', $value );
			WP_CLI::success( sprintf( 'Removed %s from the allowlist.', $value ) );
			return;
		}

		WP_CLI::error( 'Unknown operation. Use list, add or remove.' );
	}

	/**
	 * Sends the queued attacker reports upstream now.
	 *
	 * The queue is deduplicated per address and category, so a sustained attack
	 * costs one report rather than one per hit. Reporting is independent of
	 * enforcement: a site in monitor mode is still a useful sensor.
	 *
	 * ## OPTIONS
	 *
	 * [--limit=<number>]
	 * : Values in this batch. The API rejects more than 500.
	 * ---
	 * default: 500
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp report-flush
	 *
	 * @subcommand report-flush
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function report_flush( $args, $assoc_args ) {
		unset( $args );

		$limit  = (int) \WP_CLI\Utils\get_flag_value( $assoc_args, 'limit', TFWP_Reporter::MAX_BATCH );
		$result = TFWP_Reporter::flush( $limit );

		$remaining = TFWP_Reporter::queue_size();
		$summary   = sprintf(
			'%d sent, %d rejected upstream, %d skipped, %d failed, %d dropped. %s still queued.',
			(int) $result['sent'],
			(int) $result['rejected'],
			(int) $result['skipped'],
			(int) $result['failed'],
			(int) $result['dropped'],
			is_int( $remaining ) ? (string) $remaining : 'unavailable'
		);

		if ( (int) $result['failed'] > 0 ) {
			WP_CLI::error( $summary . ' Error: ' . $result['error'] );
		}

		if ( '' !== (string) $result['error'] ) {
			// Reporting being switched off or paused by the breaker is a state, not
			// a failure, so this does not exit non-zero.
			WP_CLI::warning( $result['error'] );
			return;
		}

		// Not an error: the send worked. But a batch the API threw away is worth
		// saying out loud, because the rows are already gone.
		if ( (int) $result['rejected'] > 0 ) {
			WP_CLI::warning( 'The API rejected some addresses; see report_rejected in the decision log for why.' );
		}

		WP_CLI::success( $summary );
	}

	/**
	 * Queues a held report batch to be sent again under a new batch ID.
	 *
	 * The server may already have counted these reports under the old ID, so
	 * they can be counted twice.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp report-retry-batch
	 *
	 * @subcommand report-retry-batch
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function report_retry_batch( $args, $assoc_args ) {
		unset( $args, $assoc_args );
		$this->resolve_held( false );
	}

	/**
	 * Deletes the reports in every held batch without sending them.
	 *
	 * ## OPTIONS
	 *
	 * [--yes]
	 * : Do not ask first.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp report-discard-batch
	 *
	 * @subcommand report-discard-batch
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function report_discard_batch( $args, $assoc_args ) {
		unset( $args );
		WP_CLI::confirm( 'Delete the held reports? They will not reach Threatfeed.', $assoc_args );
		$this->resolve_held( true );
	}

	private function resolve_held( $discard ) {
		foreach ( TFWP_Reporter::held() as $batch ) {
			WP_CLI::log( sprintf( '%d report(s) held since %s: %s', $batch['count'], $this->when( $batch['since'] ), $batch['reason'] ) );
		}
		$done = TFWP_Reporter::resolve_held( $discard );
		if ( ! $done['ok'] ) {
			WP_CLI::warning( $done['message'] );
			return;
		}
		WP_CLI::success( $done['message'] );
	}

	/**
	 * Pushes the blocklist out to the configured edge targets.
	 *
	 * A dry run produces the same output and counts without writing the nginx
	 * include or calling Cloudflare, which is the safe way to find out how much
	 * of the blocklist actually fits.
	 *
	 * Naming a target runs it whether or not it is enabled in settings, because
	 * asking for it by name is explicit intent; the default respects the settings.
	 *
	 * ## OPTIONS
	 *
	 * [--target=<target>]
	 * : Which target to export.
	 * ---
	 * default: all
	 * options:
	 *   - all
	 *   - nginx
	 *   - cloudflare
	 * ---
	 *
	 * [--dry-run]
	 * : Produce the output without writing or calling out.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp export --dry-run
	 *     wp tfwp export --target=nginx
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function export( $args, $assoc_args ) {
		unset( $args );

		$target  = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'target', 'all' );
		$dry_run = (bool) \WP_CLI\Utils\get_flag_value( $assoc_args, 'dry-run', false );

		$results = TFWP_Export::run( $target, $dry_run );
		$errors  = array();

		foreach ( $results as $name => $report ) {
			if ( 'none' === $name ) {
				WP_CLI::warning( (string) $report['error'] );
				return;
			}

			WP_CLI::log( WP_CLI::colorize( '%B' . $name . '%n' ) );

			$rows = array(
				$this->row( 'dry_run', empty( $report['dry_run'] ) ? 'no' : 'yes' ),
				$this->row( 'blocklist_rows', number_format_i18n( (int) $report['rows'] ) ),
				$this->row( 'exported', number_format_i18n( (int) $report['exported'] ) ),
				$this->row( 'skipped', number_format_i18n( (int) $report['skipped'] ) ),
				$this->row( 'duration', sprintf( '%.3fs', (float) $report['duration'] ) ),
			);

			if ( '' !== (string) $report['path'] ) {
				$rows[] = $this->row( 'path', (string) $report['path'] );
			}
			if ( (int) $report['bytes'] > 0 ) {
				$rows[] = $this->row( 'bytes', number_format_i18n( (int) $report['bytes'] ) );
			}
			if ( '' !== (string) $report['operation_id'] ) {
				$rows[] = $this->row( 'operation_id', (string) $report['operation_id'] );
			}

			\WP_CLI\Utils\format_items( 'table', $rows, array( 'item', 'value' ) );

			if ( ! empty( $report['preview'] ) ) {
				WP_CLI::log( 'Preview:' );
				foreach ( (array) $report['preview'] as $line ) {
					WP_CLI::log( '  ' . $line );
				}
			}

			if ( '' !== (string) $report['note'] ) {
				WP_CLI::log( $report['note'] );
			}

			if ( '' !== (string) $report['error'] ) {
				$errors[] = $name . ': ' . $report['error'];
			}
		}

		if ( ! empty( $errors ) ) {
			WP_CLI::error( implode( ' / ', $errors ) );
		}

		WP_CLI::success( $dry_run ? 'Dry run complete; nothing was written.' : 'Export complete.' );
	}

	/**
	 * Shows the outcome of the last export run.
	 *
	 * For Cloudflare it also asks what became of the last bulk replace, because a
	 * successful export only means the replacement was accepted: Cloudflare
	 * applies it in the background.
	 *
	 * ## OPTIONS
	 *
	 * [--target=<target>]
	 * : Which target to report on.
	 * ---
	 * default: all
	 * options:
	 *   - all
	 *   - nginx
	 *   - cloudflare
	 * ---
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp export-status
	 *     wp tfwp export-status --target=cloudflare
	 *
	 * @subcommand export-status
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function export_status( $args, $assoc_args ) {
		unset( $args );

		$requested = strtolower( (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'target', 'all' ) );
		$targets   = ( 'all' === $requested || '' === $requested )
			? array( TFWP_Export::TARGET_NGINX, TFWP_Export::TARGET_CLOUDFLARE )
			: array( $requested );

		$enabled = TFWP_Export::targets();
		$rows    = array();

		foreach ( $targets as $target ) {
			$status = TFWP_Export::status( $target );

			$rows[] = array(
				'target'   => $target,
				'enabled'  => in_array( $target, $enabled, true ) ? 'yes' : 'no',
				'last_run' => $this->when( (int) $status['last_run'] ),
				'exported' => (int) $status['exported'],
				'skipped'  => (int) $status['skipped'],
				'rows'     => (int) $status['rows'],
				'detail'   => $this->export_detail( $target, $status ),
				'error'    => ( '' === (string) $status['error'] ) ? '-' : (string) $status['error'],
			);
		}

		\WP_CLI\Utils\format_items(
			$this->format( $assoc_args ),
			$rows,
			array( 'target', 'enabled', 'last_run', 'exported', 'skipped', 'rows', 'detail', 'error' )
		);

		if ( in_array( TFWP_Export::TARGET_NGINX, $targets, true ) ) {
			WP_CLI::log( 'nginx re-reads its configuration only on reload, so a rewritten include changes nothing until "nginx -t && systemctl reload nginx" runs.' );
		}
	}

	/**
	 * What is worth saying about one target beyond the counts.
	 *
	 * @param string $target
	 * @param array  $status
	 * @return string
	 */
	private function export_detail( $target, array $status ) {
		if ( TFWP_Export::TARGET_NGINX === $target ) {
			return 'path ' . TFWP_Export::nginx_path();
		}

		$missing = TFWP_Export::cloudflare_missing();
		if ( ! empty( $missing ) ) {
			return 'not configured: ' . implode( ', ', $missing );
		}

		$operation = (string) $status['operation_id'];
		if ( '' === $operation ) {
			return 'no bulk operation on record';
		}

		$live = TFWP_Export::cloudflare_operation_status( $operation );
		if ( is_wp_error( $live ) ) {
			return sprintf( 'operation %s, status unavailable: %s', $operation, $live->get_error_message() );
		}

		return sprintf(
			'operation %s, status %s%s',
			$operation,
			$live['status'],
			( '' === $live['error'] ) ? '' : ' (' . $live['error'] . ')'
		);
	}

	/**
	 * Switches the plugin off without touching the database.
	 *
	 * Creates the kill-switch file. Nothing is blocked, no jail records a hit and
	 * nothing is reported or synced while it exists, and it can be removed over
	 * FTP alone if the admin screens are unreachable.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp disable
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function disable( $args, $assoc_args ) {
		unset( $args, $assoc_args );

		$file = TFWP_Failsafe::disable_file();

		if ( file_exists( $file ) ) {
			WP_CLI::warning( sprintf( 'Already disabled: %s exists.', $file ) );
			return;
		}

		$body = "Threatfeed WP is disabled while this file exists.\n"
			. 'Created ' . gmdate( 'Y-m-d H:i:s' ) . " UTC by wp tfwp disable.\n"
			. "Delete it, or run wp tfwp enable, to resume enforcement.\n";

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		if ( false === file_put_contents( $file, $body ) ) {
			WP_CLI::error( sprintf( 'Could not write %s. Check the permissions on the wp-content directory.', $file ) );
		}

		TFWP_Failsafe::reset();
		TFWP_Failsafe::audit( 'kill_switch_on', 'Disabled with wp tfwp disable' );

		WP_CLI::success( sprintf( 'Disabled. Created %s.', $file ) );
	}

	/**
	 * Switches the plugin back on by removing the kill-switch file.
	 *
	 * ## EXAMPLES
	 *
	 *     wp tfwp enable
	 *
	 * @param array $args
	 * @param array $assoc_args
	 */
	public function enable( $args, $assoc_args ) {
		unset( $args, $assoc_args );

		$file = TFWP_Failsafe::disable_file();

		if ( ! file_exists( $file ) ) {
			WP_CLI::warning( sprintf( 'Nothing to do: %s does not exist.', $file ) );
		} elseif ( ! unlink( $file ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
			WP_CLI::error( sprintf( 'Could not remove %s.', $file ) );
		} else {
			TFWP_Failsafe::reset();
			TFWP_Failsafe::audit( 'kill_switch_off', 'Enabled with wp tfwp enable' );
			WP_CLI::success( sprintf( 'Removed %s.', $file ) );
		}

		// The constant is the other, independent switch, and removing the file does
		// nothing while it is set.
		if ( defined( 'TFWP_DISABLE' ) && TFWP_DISABLE ) {
			WP_CLI::warning( 'TFWP_DISABLE is still set in wp-config.php, so the plugin remains switched off.' );
			return;
		}

		WP_CLI::log( sprintf( 'Mode is %s.', TFWP_Settings::mode() ) );
	}

	/* -------------------------------------------------------------- helpers */

	/**
	 * @param string $item
	 * @param string $value
	 * @return array
	 */
	private function row( $item, $value ) {
		return array(
			'item'  => (string) $item,
			'value' => (string) $value,
		);
	}

	private function format( array $assoc_args ) {
		$format = (string) \WP_CLI\Utils\get_flag_value( $assoc_args, 'format', 'table' );

		return in_array( $format, array( 'table', 'json', 'csv', 'yaml' ), true ) ? $format : 'table';
	}

	/**
	 * First positional argument, as a validated address.
	 *
	 * @param array $args
	 * @return string
	 */
	private function ip_argument( array $args ) {
		$ip = isset( $args[0] ) ? trim( (string) $args[0] ) : '';

		if ( ! TFWP_IP::is_valid( $ip ) ) {
			WP_CLI::error( sprintf( '"%s" is not a valid IP address.', $ip ) );
		}

		return $ip;
	}

	private function when( $timestamp ) {
		$timestamp = (int) $timestamp;
		if ( $timestamp <= 0 ) {
			return 'never';
		}

		return gmdate( 'Y-m-d H:i:s', $timestamp ) . ' UTC';
	}
}

WP_CLI::add_command( 'tfwp', 'TFWP_CLI' );
