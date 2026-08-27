<?php
/**
 * Batched upstream reporting.
 *
 * A jail trip writes one row to the queue table and returns; nothing is sent
 * during the request that saw the attack. Posting inline would put a network
 * round trip in front of a visitor whose request has already been judged
 * abusive, and an attacker could then use the reporting itself as a way to slow
 * the site down.
 *
 * The queue's UNIQUE KEY on (ip_text, category) is what deduplicates: an address
 * that trips the same jail repeatedly before the next flush updates one row
 * rather than adding hundreds, so a sustained attack costs one report.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Reporter {

	const FLUSH_HOOK   = 'tfwp_report_flush';
	const CLEANUP_HOOK = 'tfwp_cleanup';

	/**
	 * Five minutes, so a corroborating report from another site arrives while the
	 * attack is still running. Hourly would usually mean the addresses reach the
	 * shared feed after the run against every site is already over.
	 *
	 * The interval itself is registered by TFWP_Install, which owns every schedule
	 * this plugin adds.
	 */
	const SCHEDULE = 'tfwp_5min';

	/** The report endpoint rejects anything larger with a 413. */
	const MAX_BATCH = 500;

	/**
	 * Failed sends before a row is dropped.
	 *
	 * Without a cap, a permanent error -- a revoked API key, a URL that no longer
	 * resolves -- would leave every report in the table forever and the queue
	 * would grow for as long as the site is attacked.
	 */
	const MAX_ATTEMPTS = 5;

	/** A report nobody has managed to send in a week is no longer news. */
	const MAX_AGE = 604800;

	/** Do not run a shutdown flush more often than this (seconds). */
	const SHUTDOWN_FLUSH_INTERVAL = 300;

	/** Cap shutdown flushes so a busy site does not POST on every page view. */
	const SHUTDOWN_BATCH = 50;

	const SHUTDOWN_FLUSH_LOCK = 'tfwp_report_shutdown_flush';

	const STATE_OPTION = 'tfwp_report_state';

	/** The categories the report API validates against. */
	const CATEGORIES = array( 'login_fail', 'xmlrpc_abuse', 'path_scan', 'user_enum', 'rest_abuse', 'other' );

	/** @var bool */
	private static $booted = false;

	public static function boot() {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		add_action( self::FLUSH_HOOK, array( __CLASS__, 'flush' ) );
		add_action( self::CLEANUP_HOOK, array( __CLASS__, 'prune' ) );
		add_action( 'shutdown', array( __CLASS__, 'maybe_flush_on_shutdown' ), 999 );

		self::ensure_scheduled();
	}

	/**
	 * Reporting is on, configured and not currently halted.
	 */
	public static function is_enabled() {
		if ( ! TFWP_Settings::get( 'report_enabled' ) ) {
			return false;
		}
		if ( ! TFWP_Settings::configured() ) {
			return false;
		}
		// The kill switch is meant to stop the plugin doing anything at all, and
		// that includes talking to the API.
		return ! TFWP_Failsafe::is_disabled();
	}

	/* ----------------------------------------------------------------- queue */

	/**
	 * Add an observation to the send queue.
	 *
	 * @param string $ip
	 * @param string $category One of self::CATEGORIES.
	 * @param string $reason
	 * @param array  $evidence Small structured detail; sent as a JSON object.
	 *
	 * @return bool
	 */
	public static function queue( $ip, $category, $reason = '', array $evidence = array() ) {
		global $wpdb;

		if ( ! self::is_enabled() ) {
			return false;
		}

		// Nominating a private or reserved address is either a proxy
		// misconfiguration or an attempt to have infrastructure blocked, and the
		// API rejects both. Better to never queue it.
		if ( ! TFWP_IP::is_valid( $ip ) || ! TFWP_IP::is_public( $ip ) ) {
			return false;
		}

		$table    = TFWP_Install::table( 'report_queue' );
		$category = self::normalise_category( $category );
		$json     = wp_json_encode( $evidence );
		if ( ! is_string( $json ) || strlen( $json ) > 4000 ) {
			$json = '';
		}

		// attempts is deliberately left alone on a duplicate: a row that has
		// already failed its way to the cap should die rather than be revived by
		// the next hit from the same address.
		$sql = $wpdb->prepare(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
			"INSERT INTO {$table} (ip_text, category, reason, evidence, created_at, attempts)
			 VALUES (%s, %s, %s, %s, %d, 0)
			 ON DUPLICATE KEY UPDATE
			   reason = VALUES(reason),
			   evidence = VALUES(evidence),
			   created_at = VALUES(created_at),
			   sent_at = 0",
			substr( (string) $ip, 0, 45 ),
			$category,
			substr( (string) $reason, 0, 255 ),
			$json,
			time()
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		if ( false === $wpdb->query( $sql ) ) {
			return false;
		}

		self::schedule_soon();

		return true;
	}

	public static function queue_size() {
		global $wpdb;

		$table = TFWP_Install::table( 'report_queue' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE sent_at = 0" );
	}

	/**
	 * Queued rows, oldest first, for the status screen.
	 *
	 * @return array[]
	 */
	public static function pending( $limit = 25 ) {
		global $wpdb;

		$table = TFWP_Install::table( 'report_queue' );
		$limit = max( 1, min( 500, (int) $limit ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"SELECT id, ip_text, category, reason, created_at, attempts, sent_at
				 FROM {$table} ORDER BY (sent_at = 0) DESC, created_at ASC, id ASC LIMIT %d",
				$limit
			),
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Oldest unsent queue row age in seconds, or null when the queue is empty.
	 *
	 * @return int|null
	 */
	public static function oldest_pending_age() {
		global $wpdb;

		$table = TFWP_Install::table( 'report_queue' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$created = $wpdb->get_var( "SELECT MIN(created_at) FROM {$table} WHERE sent_at = 0" );
		if ( null === $created || '' === $created ) {
			return null;
		}

		return max( 0, time() - (int) $created );
	}

	/* ----------------------------------------------------------------- flush */

	/**
	 * Send one batch. Runs on the tfwp_report_flush cron hook.
	 *
	 * @param int   $limit Values in this batch, capped at MAX_BATCH.
	 * @param int[] $ids   Optional queue row ids. When set, only those rows are
	 *                     sent (still capped at MAX_BATCH). Used by the status
	 *                     screen Report button so an admin can flush one address
	 *                     without waiting for cron.
	 * @param bool  $keep  When true, mark rows sent instead of deleting them
	 *                     (manual Report). Cron still deletes.
	 *
	 * @return array {sent, rejected, skipped, failed, dropped, error}
	 */
	public static function flush( $limit = self::MAX_BATCH, array $ids = array(), $keep = false ) {
		global $wpdb;

		$result = array(
			'sent'     => 0,
			'rejected' => 0,
			'skipped'  => 0,
			'failed'   => 0,
			'dropped'  => 0,
			'error'    => '',
		);

		if ( ! self::is_enabled() ) {
			$result['error'] = 'Reporting is disabled.';
			return $result;
		}

		// Checked before the query rather than relying on the API client to refuse:
		// while the breaker is open there is no point reading the queue at all.
		if ( TFWP_API::breaker_open( 'report' ) ) {
			$result['error'] = 'Reporting is paused by the circuit breaker.';
			return $result;
		}

		$table = TFWP_Install::table( 'report_queue' );
		$limit = max( 1, min( self::MAX_BATCH, (int) $limit ) );
		$ids   = array_values( array_unique( array_filter( array_map( 'absint', $ids ) ) ) );

		if ( ! empty( $ids ) ) {
			$ids          = array_slice( $ids, 0, $limit );
			$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- placeholders are generated, values are prepared.
					"SELECT id, ip_text, category, reason, evidence, attempts, sent_at
					 FROM {$table} WHERE id IN ({$placeholders}) AND sent_at = 0 ORDER BY created_at ASC, id ASC",
					$ids
				),
				ARRAY_A
			);
		} else {
			// Oldest first, so a busy site cannot starve the reports it queued first.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
					"SELECT id, ip_text, category, reason, evidence, attempts, sent_at
					 FROM {$table} WHERE sent_at = 0 ORDER BY created_at ASC, id ASC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
		}

		if ( empty( $rows ) ) {
			return $result;
		}

		$items      = array();
		$ids        = array();
		$unsendable = array();

		foreach ( $rows as $row ) {
			$ip = (string) $row['ip_text'];

			// The allowlist can have changed since the row was queued, and an
			// address the owner has since vouched for must not be nominated.
			// IP ranges only: is_allowlisted() is also true for any manage_options
			// caller, which would make every Report click from the admin screen
			// drop the row without sending it.
			if ( ! TFWP_IP::is_public( $ip ) || TFWP_IP::in_ranges( $ip, TFWP_Settings::allowlist() ) ) {
				$unsendable[] = (int) $row['id'];
				continue;
			}

			$evidence = json_decode( (string) $row['evidence'], true );
			if ( ! is_array( $evidence ) || empty( $evidence ) ) {
				// The API types evidence as an object, and an empty PHP array encodes
				// as [], so it always carries at least this much.
				$evidence = array( 'jail' => (string) $row['category'] );
			}
			$evidence['source_host'] = TFWP_API::source_host();

			$ids[]   = (int) $row['id'];
			$items[] = array(
				'value'      => $ip,
				'value_type' => 'ip',
				'category'   => self::normalise_category( $row['category'] ),
				'reason'     => (string) $row['reason'],
				'evidence'   => $evidence,
			);
		}

		if ( ! empty( $unsendable ) ) {
			$result['skipped'] = self::delete( $unsendable );
		}

		if ( empty( $items ) ) {
			return $result;
		}

		$response = TFWP_API::report( $items );

		if ( is_wp_error( $response ) ) {
			$result['failed']  = count( $ids );
			$result['error']   = $response->get_error_message();
			$result['dropped'] = self::penalise( $ids );

			self::save_state(
				array(
					'last_run'   => time(),
					'last_error' => substr( $response->get_error_message(), 0, 255 ),
				)
			);

			self::notify_flush( $result, $items, $response );
			return $result;
		}

		// Rows are only removed (or marked sent) once the API has taken
		// responsibility for them, so a timeout costs a duplicate report rather
		// than a lost one.
		$result['sent']     = $keep ? self::mark_sent( $ids ) : self::delete( $ids );
		$result['rejected'] = isset( $response['rejected'] ) ? (int) $response['rejected'] : 0;

		self::save_state(
			array(
				'last_run'      => time(),
				'last_success'  => time(),
				'last_sent'     => $result['sent'],
				'last_accepted' => isset( $response['accepted'] ) ? (int) $response['accepted'] : 0,
				'last_rejected' => $result['rejected'],
				'last_error'    => '',
			)
		);

		// A 200 that accepted nothing is the failure this plugin is least likely to
		// notice: the rows are gone, the flush "succeeded", and every address the
		// site nominates is being discarded upstream. Usually it means the resolved
		// address is the proxy's rather than the visitor's, and the API refuses
		// private and reserved addresses.
		if ( $result['rejected'] > 0 ) {
			$details = array();
			if ( isset( $response['rejected_details'] ) && is_array( $response['rejected_details'] ) ) {
				foreach ( array_slice( $response['rejected_details'], 0, 3 ) as $row ) {
					if ( is_array( $row ) && isset( $row['value'] ) ) {
						$details[] = (string) $row['value'] . ': ' . ( isset( $row['reason'] ) ? (string) $row['reason'] : 'no reason given' );
					}
				}
			}

			TFWP_Failsafe::log(
				'report_rejected',
				array(
					'reason' => sprintf(
						'%d of %d reported addresses were rejected upstream%s',
						$result['rejected'],
						count( $items ),
						empty( $details ) ? '' : ' (' . implode( '; ', $details ) . ')'
					),
				)
			);
		}

		self::notify_flush( $result, $items, $response );
		return $result;
	}

	/**
	 * Addresses that receive a flush digest, or an empty list when alerts are off.
	 *
	 * @return string[]
	 */
	public static function alert_recipients() {
		$raw = '';
		if ( defined( 'TFWP_REPORT_ALERT_TO' ) && TFWP_REPORT_ALERT_TO ) {
			$raw = (string) TFWP_REPORT_ALERT_TO;
		}

		$raw   = (string) apply_filters( 'tfwp_report_alert_to', $raw );
		$found = array();
		foreach ( preg_split( '/[\s,;]+/', $raw ) as $candidate ) {
			$candidate = trim( $candidate );
			if ( '' !== $candidate && is_email( $candidate ) ) {
				$found[] = $candidate;
			}
		}

		return array_values( array_unique( $found ) );
	}

	/**
	 * Subject and body for a flush that actually talked to the API.
	 *
	 * @param string     $host
	 * @param string     $version
	 * @param array      $result   flush() counters
	 * @param array      $items    payload that was posted
	 * @param array|null $response decoded API body, or null on transport failure
	 * @return array{subject:string,body:string}|null
	 */
	public static function compose_flush_alert( $host, $version, array $result, array $items, $response ) {
		$host    = (string) $host;
		$version = (string) $version;
		$failed  = (int) ( $result['failed'] ?? 0 );
		$error   = (string) ( $result['error'] ?? '' );
		$accepted = is_array( $response ) && isset( $response['accepted'] ) ? (int) $response['accepted'] : 0;
		$rejected = is_array( $response ) && isset( $response['rejected'] ) ? (int) $response['rejected'] : (int) ( $result['rejected'] ?? 0 );

		if ( $failed > 0 || '' !== $error ) {
			$kind = 'flush failed';
		} elseif ( $accepted < 1 && $rejected > 0 ) {
			$kind = 'flush rejected';
		} elseif ( $accepted > 0 ) {
			$kind = 'submitted';
		} else {
			return null;
		}

		$lines   = array();
		$lines[] = sprintf( 'Site: %s', $host );
		$lines[] = sprintf( 'Plugin: threatfeed-wp/%s', $version );
		$lines[] = sprintf( 'Outcome: %s', $kind );
		$lines[] = sprintf(
			'Accepted: %d  Rejected: %d  Failed: %d',
			$accepted,
			$rejected,
			$failed
		);
		if ( '' !== $error ) {
			$lines[] = 'Error: ' . $error;
		}

		$lines[] = '';
		$lines[] = 'Addresses in this flush:';
		foreach ( array_slice( $items, 0, 50 ) as $item ) {
			if ( ! is_array( $item ) ) {
				continue;
			}
			$lines[] = sprintf(
				'- %s  %s  %s',
				isset( $item['value'] ) ? (string) $item['value'] : 'unknown',
				isset( $item['category'] ) ? (string) $item['category'] : 'other',
				isset( $item['reason'] ) ? (string) $item['reason'] : ''
			);
		}

		if ( is_array( $response ) && ! empty( $response['rejected_details'] ) && is_array( $response['rejected_details'] ) ) {
			$lines[] = '';
			$lines[] = 'Rejected by Threatfeed:';
			foreach ( array_slice( $response['rejected_details'], 0, 20 ) as $row ) {
				if ( ! is_array( $row ) ) {
					continue;
				}
				$lines[] = sprintf(
					'- %s: %s',
					isset( $row['value'] ) ? (string) $row['value'] : 'unknown',
					isset( $row['reason'] ) ? (string) $row['reason'] : 'no reason given'
				);
			}
		}

		$lines[] = '';
		$lines[] = 'A jail trip queues an address; this mail is sent only after the plugin POSTs /api/client/report.';

		$count = $accepted > 0 ? $accepted : ( $rejected > 0 ? $rejected : $failed );
		if ( 'submitted' === $kind ) {
			$subject = sprintf( '[Threatfeed] %s submitted %d IP(s)', $host, $count );
		} elseif ( 'flush rejected' === $kind ) {
			$subject = sprintf( '[Threatfeed] %s flush rejected %d IP(s)', $host, $count );
		} else {
			$subject = sprintf( '[Threatfeed] %s flush failed', $host );
		}

		return array(
			'subject' => $subject,
			'body'    => implode( "\n", $lines ),
		);
	}

	/**
	 * Mail a digest after a flush that reached the API. Off unless TFWP_REPORT_ALERT_TO is set.
	 *
	 * @param array            $result
	 * @param array            $items
	 * @param array|\WP_Error  $response
	 */
	private static function notify_flush( array $result, array $items, $response ) {
		$to = self::alert_recipients();
		if ( empty( $to ) ) {
			return;
		}

		$decoded = is_wp_error( $response ) ? null : $response;
		$mail    = self::compose_flush_alert(
			TFWP_API::source_host(),
			defined( 'TFWP_VERSION' ) ? TFWP_VERSION : '0',
			$result,
			$items,
			$decoded
		);
		if ( null === $mail ) {
			return;
		}

		wp_mail( $to, $mail['subject'], $mail['body'] );
	}

	/**
	 * Nudge reporting on low-traffic sites where WP-Cron may never run.
	 *
	 * Skipped during cron (the scheduled flush owns that path) and throttled so
	 * a queue backlog cannot turn every page view into an API round trip.
	 */
	public static function maybe_flush_on_shutdown() {
		if ( ( defined( 'DOING_CRON' ) && DOING_CRON ) || wp_installing() ) {
			return;
		}
		if ( ! apply_filters( 'tfwp_report_shutdown_flush', true ) ) {
			return;
		}
		if ( ! self::is_enabled() || TFWP_API::breaker_open( 'report' ) ) {
			return;
		}
		if ( self::queue_size() < 1 ) {
			return;
		}

		$last_flush = (int) get_transient( self::SHUTDOWN_FLUSH_LOCK );
		if ( $last_flush > 0 && ( time() - $last_flush ) < self::SHUTDOWN_FLUSH_INTERVAL ) {
			return;
		}

		$batch = (int) apply_filters( 'tfwp_report_shutdown_batch', self::SHUTDOWN_BATCH );
		$batch = max( 1, min( self::MAX_BATCH, $batch ) );

		set_transient( self::SHUTDOWN_FLUSH_LOCK, time(), self::SHUTDOWN_FLUSH_INTERVAL );
		self::flush( $batch );
	}

	/**
	 * Drop rows nobody can send: too many failures, or too old to matter.
	 *
	 * Runs on tfwp_cleanup as a backstop for the per-batch cap, which only ever
	 * looks at the rows it just tried.
	 *
	 * @return int
	 */
	public static function prune() {
		global $wpdb;

		$table   = TFWP_Install::table( 'report_queue' );
		$cutoff  = time() - (int) apply_filters( 'tfwp_report_max_age', self::MAX_AGE );
		$removed = 0;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$removed += (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"DELETE FROM {$table} WHERE attempts >= %d",
				self::MAX_ATTEMPTS
			)
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$removed += (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"DELETE FROM {$table} WHERE created_at < %d",
				$cutoff
			)
		);

		return $removed;
	}

	/**
	 * Last flush outcome, for the status screen.
	 *
	 * @return array
	 */
	public static function state() {
		$state = get_option( self::STATE_OPTION, array() );
		if ( ! is_array( $state ) ) {
			$state = array();
		}
		return array_merge(
			array(
				'last_run'      => 0,
				'last_success'  => 0,
				'last_sent'     => 0,
				'last_accepted' => 0,
				'last_rejected' => 0,
				'last_error'    => '',
			),
			$state
		);
	}

	/* ------------------------------------------------------------- internals */

	/**
	 * @param int[] $ids
	 * @return int
	 */
	private static function delete( array $ids ) {
		global $wpdb;

		$ids = array_values( array_filter( array_map( 'absint', $ids ) ) );
		if ( empty( $ids ) ) {
			return 0;
		}

		$table        = TFWP_Install::table( 'report_queue' );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		return (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- placeholders are generated, values are prepared.
				"DELETE FROM {$table} WHERE id IN ({$placeholders})",
				$ids
			)
		);
	}

	/**
	 * Keep a successfully sent row on the status screen.
	 *
	 * @param int[] $ids
	 * @return int
	 */
	private static function mark_sent( array $ids ) {
		global $wpdb;

		$ids = array_values( array_filter( array_map( 'absint', $ids ) ) );
		if ( empty( $ids ) ) {
			return 0;
		}

		$table        = TFWP_Install::table( 'report_queue' );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		return (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- placeholders are generated, values are prepared.
				"UPDATE {$table} SET sent_at = %d WHERE id IN ({$placeholders}) AND sent_at = 0",
				array_merge( array( time() ), $ids )
			)
		);
	}

	/**
	 * Drop a queue row without sending it.
	 *
	 * @param int $id
	 * @return bool
	 */
	public static function drop( $id ) {
		return self::delete( array( (int) $id ) ) > 0;
	}

	/**
	 * Count a failed send against a batch, then remove whatever has run out of
	 * attempts.
	 *
	 * @param int[] $ids
	 * @return int Rows dropped.
	 */
	private static function penalise( array $ids ) {
		global $wpdb;

		$ids = array_values( array_filter( array_map( 'absint', $ids ) ) );
		if ( empty( $ids ) ) {
			return 0;
		}

		$table        = TFWP_Install::table( 'report_queue' );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- placeholders are generated, values are prepared.
				"UPDATE {$table} SET attempts = attempts + 1 WHERE id IN ({$placeholders})",
				$ids
			)
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		return (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
				"DELETE FROM {$table} WHERE attempts >= %d",
				self::MAX_ATTEMPTS
			)
		);
	}

	private static function normalise_category( $category ) {
		$category = strtolower( trim( (string) $category ) );
		return in_array( $category, self::CATEGORIES, true ) ? $category : 'other';
	}

	private static function save_state( array $state ) {
		update_option( self::STATE_OPTION, array_merge( self::state(), $state ), false );
	}

	/**
	 * Keep the recurring flush on the schedule.
	 *
	 * Idempotent, so it does not matter whether activation or a page load gets
	 * there first, and cheap: the cron array is already in memory.
	 */
	private static function ensure_scheduled() {
		if ( ! self::is_enabled() || wp_installing() ) {
			return;
		}
		if ( wp_next_scheduled( self::FLUSH_HOOK ) ) {
			return;
		}
		// Activation schedules this; the fallback covers a site restored from a
		// database backup taken before the plugin existed, where the tables and
		// options are present but the cron entry is not.
		wp_schedule_event( time() + 300, self::SCHEDULE, self::FLUSH_HOOK );
	}

	/**
	 * Bring the next flush forward after a fresh ban.
	 *
	 * Corroboration is the whole point of reporting, and it is worth much more
	 * while the same run is still hitting the other sites.
	 */
	private static function schedule_soon() {
		if ( ! self::is_enabled() ) {
			return;
		}
		// The argument is what makes this event distinct from the recurring one:
		// WordPress refuses to schedule a single event within ten minutes of an
		// identical hook and argument list, so without it the recurring flush would
		// suppress this every time. With it, the priority flushes dedupe against
		// each other instead, which is exactly the throttle wanted here.
		wp_schedule_single_event( time() + 60, self::FLUSH_HOOK, array( self::MAX_BATCH ) );

		// Low-traffic sites may not get another HTTP request for hours; nudge
		// WP-Cron when it is enabled so the priority flush actually runs.
		if ( ! ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) && function_exists( 'spawn_cron' ) ) {
			spawn_cron( time() );
		}
	}
}
