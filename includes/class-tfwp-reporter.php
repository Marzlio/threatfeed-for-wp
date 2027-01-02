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
 *
 * A flush that was sent and not acknowledged is retried with the same batch id
 * and the same payload. The queue row may have been rewritten in the meantime;
 * that rewrite is a new observation and stays queued. The retry posts the
 * payload that was actually sent, because the server may already have stored it.
 *
 * Enforcement is local policy. The site's mode, a ban length and a manual ban
 * are not observations another site can corroborate, so they are not submitted
 * as evidence.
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

	/** The outstanding request, including a confirmed receipt until local retirement completes. */
	const PENDING_BATCH_OPTION = 'tfwp_report_pending_batch';

	/** Local only. The atomic evidence comparison includes this per-write ID. */
	private const GENERATION_KEY = '_tfwp_generation';

	/** Local only. Which server and key a queued row was collected for. */
	private const DESTINATION_KEY = '_tfwp_destination';

	/** The connection that rows queued before they were stamped belong to. */
	const LEGACY_OPTION = 'tfwp_report_destination';

	/** Batches set aside so the reports behind them can go. */
	const HELD_OPTION = 'tfwp_report_held_batch';
	const MAX_HELD    = 3;

	/** Reports queued and accepted per day, for the last week. */
	const DAYS_OPTION = 'tfwp_report_days';

	/** A flush is one HTTP call with a ten second timeout; this is generous. */
	const FLUSH_LOCK_TTL = 120;

	/** The categories the report API validates against. */
	const CATEGORIES = array( 'login_fail', 'xmlrpc_abuse', 'path_scan', 'user_enum', 'rest_abuse', 'other' );

	/** What each category means, for the alert mail. */
	const ALERT_EVENTS = array(
		'login_fail'   => 'repeated failed logins',
		'xmlrpc_abuse' => 'XML-RPC abuse',
		'path_scan'    => 'probing for files',
		'user_enum'    => 'looking for usernames',
		'rest_abuse'   => 'repeated refused REST requests',
	);

	/**
	 * Evidence keys that describe what this site decided to do, not what it saw.
	 * A manual ban carries no observation beside these.
	 */
	const ENFORCEMENT_EVIDENCE = array( 'mode', 'days', 'enforced', 'ban', 'ttl' );

	/** @var bool */
	private static $booted = false;

	/** Per-flush only. Nested callbacks must never replace another worker's token. */
	private $token;
	private $binding;
	private $options;
	private $request = false; // Unknown until the durable read, then null (absent) or its digest.
	private $breaker;
	private $asked = array( self::MAX_BATCH, array(), false );

	public static function boot() {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		add_action( self::FLUSH_HOOK, array( __CLASS__, 'flush' ) );
		add_action( self::CLEANUP_HOOK, array( __CLASS__, 'prune' ) );
		add_action( 'shutdown', array( __CLASS__, 'maybe_flush_on_shutdown' ), 999 );

		self::remember_destination();
		self::ensure_scheduled();
	}

	/**
	 * Record, once, the connection this site had when rows started to be
	 * stamped. Never updated: rows without a stamp stay with that connection.
	 */
	public static function remember_destination() {
		if ( false === get_option( self::LEGACY_OPTION, false ) && TFWP_Settings::configured() && ! wp_installing() ) {
			add_option( self::LEGACY_OPTION, self::row_destination() );
		}
	}

	private static function row_destination() {
		return hash_hmac( 'sha256', wp_json_encode( array( TFWP_Settings::api_url(), TFWP_Settings::api_key() ) ), wp_salt() );
	}

	/**
	 * SQL condition for queue rows that may go to the current server.
	 *
	 * @param array $args Receives the values for its placeholders.
	 * @return string
	 */
	private static function sendable_sql( array &$args ) {
		global $wpdb;

		$current = self::row_destination();
		$legacy  = get_option( self::LEGACY_OPTION, false );
		$stamp   = '"' . self::DESTINATION_KEY . '":';
		$args[]  = '%' . $wpdb->esc_like( $stamp . '"' . $current . '"' ) . '%';
		$args[]  = ( false === $legacy || $legacy === $current ) ? 1 : 0;
		$args[]  = '%' . $wpdb->esc_like( $stamp ) . '%';

		return '( evidence LIKE %s OR ( %d = 1 AND ( evidence IS NULL OR evidence NOT LIKE %s ) ) )';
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

		// Drop the enforcement decision before anything is stored. A later flush
		// then cannot turn "this site banned it" into a second, independent claim.
		unset( $evidence[ self::GENERATION_KEY ], $evidence[ self::DESTINATION_KEY ] );
		$evidence = self::evidence_for_report( $evidence );
		if ( null === $evidence ) {
			return false;
		}

		$table    = TFWP_Install::table( 'report_queue' );
		$category = self::normalise_category( $category );
		$json     = wp_json_encode( $evidence );
		if ( ! is_string( $json ) || strlen( $json ) > 4000 ) {
			$evidence = array();
		}

		// A manual report can reopen with identical values in the same second.
		// Store the ID in the existing JSON, including for empty/oversized detail,
		// so every upsert changes the snapshot without a table migration.
		$evidence[ self::GENERATION_KEY ]  = wp_generate_uuid4();
		$evidence[ self::DESTINATION_KEY ] = self::row_destination();
		$json                              = wp_json_encode( $evidence );
		if ( ! is_string( $json ) ) {
			return false;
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

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- custom table; the statement was prepared above.
		$written = $wpdb->query( $sql );
		if ( false === $written ) {
			return false;
		}
		// One affected row is a new entry; an update of one already waiting is two.
		if ( 1 === $written ) {
			self::count_today( 'queued', 1 );
		}

		self::schedule_soon();

		return true;
	}

	/**
	 * Unsent queue rows.
	 *
	 * Null means the queue table is missing or the count could not be read.
	 * That is not an empty queue. Callers must not publish it as zero.
	 *
	 * @return int|null
	 */
	public static function queue_size() {
		global $wpdb;

		if ( ! TFWP_Install::table_exists( 'report_queue' ) ) {
			return null;
		}

		$table    = TFWP_Install::table( 'report_queue' );
		$args     = array();
		$sendable = self::sendable_sql( $args );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$count = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE sent_at = 0 AND {$sendable}", $args ) );
		$wpdb->suppress_errors( $suppress );

		if ( null === $count || ! is_numeric( $count ) ) {
			return null;
		}

		return (int) $count;
	}

	/**
	 * Queued rows, oldest first, for the status screen.
	 *
	 * @return array[]
	 */
	public static function pending( $limit = 25 ) {
		global $wpdb;

		if ( ! TFWP_Install::table_exists( 'report_queue' ) ) {
			return array();
		}

		$table    = TFWP_Install::table( 'report_queue' );
		$limit    = max( 1, min( 500, (int) $limit ) );
		$args     = array();
		$sendable = self::sendable_sql( $args );
		$args[]   = $limit;

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name and placeholders.
				"SELECT id, ip_text, category, reason, created_at, attempts, sent_at
				 FROM {$table} WHERE sent_at > 0 OR {$sendable} ORDER BY (sent_at = 0) DESC, created_at ASC, id ASC LIMIT %d",
				$args
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->suppress_errors( $suppress );

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Oldest unsent queue row age in seconds, or null when the queue is empty or cannot be read.
	 *
	 * @return int|null
	 */
	public static function oldest_pending_age() {
		global $wpdb;

		if ( ! TFWP_Install::table_exists( 'report_queue' ) ) {
			return null;
		}

		$table    = TFWP_Install::table( 'report_queue' );
		$args     = array();
		$sendable = self::sendable_sql( $args );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$created = $wpdb->get_var( $wpdb->prepare( "SELECT MIN(created_at) FROM {$table} WHERE sent_at = 0 AND {$sendable}", $args ) );
		$wpdb->suppress_errors( $suppress );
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
		// One flush at a time. The cron flush, the one-minute priority flush, the
		// shutdown flush and an admin pressing "Flush now" can all land together,
		// and each would read the same unsent rows and post them: the same
		// addresses reported several times over, inflating the counts staff
		// review. The lock is short because a flush is one HTTP call.
		$lock = TFWP_Lock::acquire( 'report', self::FLUSH_LOCK_TTL );
		if ( false === $lock ) {
			return array(
				'sent'     => 0,
				'rejected' => 0,
				'skipped'  => 0,
				'failed'   => 0,
				'dropped'  => 0,
				'error'    => 'Another report flush is already running.',
			);
		}

		try {
			$worker = new self();
			return $worker->flush_locked( $limit, $ids, $keep, $lock );
		} finally {
			TFWP_Lock::release( 'report', $lock );
		}
	}

	/**
	 * get_results() can return an empty array and no last_error when a
	 * reconnect fails. Only a successful SELECT can prove a queue is empty.
	 *
	 * @param string $sql Prepared queue or pending option SELECT.
	 * @return array|null Null means the read did not complete.
	 */
	private static function read_rows( $sql ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- all callers pass a prepared SELECT and need the actual query status.
		$count = $wpdb->query( $sql );
		if ( ! is_int( $count ) || ! empty( $wpdb->last_error ) || ! is_array( $wpdb->last_result ) || count( $wpdb->last_result ) !== $count ) {
			return null;
		}

		return array_map( 'get_object_vars', $wpdb->last_result );
	}

	/**
	 * The body of a flush. The caller holds the report lock.
	 *
	 * @return array
	 */
	private function flush_locked( $limit, array $ids, $keep, $lock ) {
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

		$this->token   = $lock;
		$this->binding = self::destination_binding();
		$this->options = TFWP_Settings::report_option_hashes();
		if ( ! $this->current() ) {
			$result['error'] = 'Report ownership or settings could not be verified. Retry from a fresh request.';
			return $result;
		}

		// Shutdown may already have cached an earlier status. Take one durable
		// snapshot under the lease for dispatch and failure accounting.
		$report_state = self::durable_state();
		if ( false === $report_state ) {
			$result['error'] = 'Unable to read report status. No request was sent.';
			return $result;
		}
		$report_state = $report_state ?? array();
		if ( TFWP_API::breaker_open( 'report', $report_state ) ) {
			$result['error'] = TFWP_API::breaker_error( 'report', 'Reporting is paused', $report_state )->get_error_message();
			return $result;
		}

		$table = TFWP_Install::table( 'report_queue' );
		$limit = max( 1, min( self::MAX_BATCH, (int) $limit ) );
		$ids   = array_values( array_unique( array_filter( array_map( 'absint', $ids ) ) ) );

		$selected = ! empty( $ids );

		// What the caller asked for, in case a held batch is set aside and this
		// flush starts again without it.
		$this->asked = array( $limit, $ids, $keep );

		// A batch that was sent but never acknowledged goes again first, with the
		// same rows and the same id, so the server can recognise it and answer
		// from memory instead of recording every address a second time.
		$batch_id = '';
		$resuming = false;
		$pending  = self::pending_batch();
		if ( false === $pending ) {
			return $this->pending_error( $result, 'Unable to read the pending report batch. No request was sent.' );
		}
		$this->request = null === $pending ? null : hash( 'sha256', maybe_serialize( $pending ) );
		if ( null !== $pending ) {
			if ( ! empty( $ids ) && $ids !== $pending['ids'] ) {
				$result['error'] = 'Resolve the pending report batch before sending a different selection.';
				return $result;
			}
			$ids      = $pending['ids'];
			$batch_id = $pending['id'];
			$limit    = self::MAX_BATCH;
			$resuming = true;
			$keep     = $pending['keep'] ?? $keep;

			if ( array_key_exists( 'refusal', $pending ) ) {
				return $this->finish_refused( $pending, $result );
			}

			// A matching receipt ends the network phase. Some rows may already
			// have retired before a failed write or verification read.
			if ( array_key_exists( 'receipt', $pending ) ) {
				$saved = self::saved_submission( $pending );
				if ( ! $saved || array_column( $saved['locks'], 'id' ) !== $ids
					|| ! self::matches_batch( $pending['receipt'], $batch_id, count( $ids ) )
					|| empty( $pending['binding'] ) || ! is_string( $pending['binding'] ) ) {
					return $this->pending_error( $result, 'Unable to verify the saved receipt. Reconcile the pending batch before retrying.', count( $ids ) );
				}
				return $this->finish_acknowledged( $pending, $pending['receipt'], $keep, $result );
			}
		}

		// Rows of a batch that was set aside are not picked up again until
		// someone decides what to do with it.
		$held = array();
		if ( ! $resuming ) {
			$held = $this->live_held();
			if ( false === $held ) {
				return $this->pending_error( $result, 'Unable to read the held report batches. No request was sent.' );
			}
		}
		$set_aside = self::locks_by_id( $held );
		$bound     = array();
		$sendable  = $resuming ? '1 = 1' : self::sendable_sql( $bound );

		if ( ! empty( $ids ) ) {
			$ids          = array_slice( $ids, 0, $limit );
			$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name from $wpdb->prefix and a generated list of %d placeholders; every value is prepared.
			$rows = self::read_rows(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- placeholders are generated, values are prepared.
					"SELECT id, ip_text, category, reason, evidence, attempts, sent_at
					 FROM {$table} WHERE id IN ({$placeholders}) AND sent_at = 0 AND {$sendable} ORDER BY created_at ASC, id ASC",
					array_merge( $ids, $bound )
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		} else {
			// Oldest first, so a busy site cannot starve the reports it queued first.
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; identifiers cannot be placeholders before WordPress 6.2.
			$rows = self::read_rows(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name.
					"SELECT id, ip_text, category, reason, evidence, attempts, sent_at
					 FROM {$table} WHERE sent_at = 0 AND {$sendable} ORDER BY created_at ASC, id ASC LIMIT %d",
					array_merge( $bound, array( $limit + count( $set_aside ) ) )
				)
			);
			// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}

		if ( null === $rows ) {
			return $this->pending_error( $result, 'Unable to read the queue. Pending reports were retained.', count( $ids ) );
		}
		if ( $set_aside ) {
			$found = count( $rows );
			$rows  = array_slice( self::uncovered( $rows, $set_aside ), 0, $limit );
			if ( $selected && $found && ! $rows ) {
				$result['error'] = 'That report is in a held batch. Send the batch again as new, or discard it, first.';
				return $result;
			}
		}
		if ( ! TFWP_Lock::extend( 'report', $lock, self::FLUSH_LOCK_TTL ) ) {
			$result['error'] = 'Report lock lost. Check the latest queue status.';
			return $result;
		}
		if ( empty( $rows ) ) {
			if ( $resuming ) {
				// The rows of the unacknowledged batch are gone (pruned or dropped
				// by hand), so there is nothing left to resend.
				if ( ! $this->change_pending( $pending, null ) ) {
					return $this->pending_error( $result, 'Unable to confirm removal of the pending report batch.', count( $ids ) );
				}
			}
			// A missing manual selection says nothing about scheduled recovery.
			if ( ( $resuming || empty( $ids ) ) && ! $this->clear_pending_error() ) {
				$result['error'] = 'Unable to verify the report recovery status.';
			}
			return $result;
		}

		// A lost reply may already have committed. Never mint a new ID for it.
		if ( $resuming && ( $pending['created'] > time() || time() - $pending['created'] >= 2 * DAY_IN_SECONDS ) ) {
			return $this->hold( $result, 'The receipt window expired. Reconcile the pending reports before retrying.', $pending, count( $ids ) );
		}

		$items      = array();
		$locks      = array();
		$unsendable = array();
		$submission = $resuming ? self::saved_submission( $pending ) : null;
		if ( $resuming && ( null === $submission || array_column( $submission['locks'], 'id' ) !== $ids ) ) {
			return $this->hold( $result, 'The pending report has no saved payload. Reconcile before retrying.', $pending, count( $ids ) );
		}

		if ( null !== $submission ) {
			// Hold the whole batch if a row was withdrawn or the recipient changed.
			$hold = self::destination_binding() !== ( $pending['binding'] ?? '' ) || count( $rows ) !== count( $ids );
			foreach ( $submission['items'] as $snapshot ) {
				if ( TFWP_IP::in_ranges( $snapshot['value'], TFWP_Settings::allowlist() ) ) {
					$hold = true;
				}
			}
			if ( $hold ) {
				return $this->hold( $result, 'The destination, selection or allowlist changed. Reconcile the pending batch before retrying.', $pending, count( $ids ) );
			}
			// The queue row is not the payload. A duplicate hit rewrites reason
			// and evidence under the same id; posting that rewrite with the
			// original batch id is a different request, and the server answers
			// 409. Resend the body that was saved before the first attempt.
			$items = $submission['items'];
			$locks = $submission['locks'];
		} else {
			$ids = array();
			foreach ( $rows as $row ) {
				$built = self::item_from_row( $row );
				if ( null === $built ) {
					$unsendable[] = self::row_lock( $row );
					continue;
				}
				$ids[]   = (int) $row['id'];
				$locks[] = self::row_lock( $row );
				$items[] = $built;
			}
		}

		if ( ! empty( $unsendable ) ) {
			$skipped = $this->retire_locked( $unsendable, false );
			if ( false === $skipped || ! $this->current() ) {
				return $this->pending_error( $result, 'Unable to remove ineligible reports. Check the report queue.' );
			}
			$result['skipped'] = $skipped;
		}

		if ( empty( $items ) ) {
			if ( ! $selected && ! $this->clear_pending_error() ) {
				$result['error'] = 'Unable to verify the report recovery status.';
			}
			return $result;
		}

		if ( ! $resuming ) {
			$batch_id = self::new_batch_id();
			$pending  = array(
				'binding'          => $this->binding,
				'keep'             => (bool) $keep,
				'id'               => $batch_id,
				'ids'              => $ids,
				'created'          => time(),
				'items'            => $items,
				'locks'            => $locks,
				'snapshot_version' => 2,
			);
			if ( ! $this->change_pending( null, $pending ) ) {
				if ( ! TFWP_Lock::owned( 'report', $lock ) ) {
					$result['error'] = 'Report lock lost. Check the latest queue status.';
					return $result;
				}
				return $this->pending_error( $result, 'Unable to save the report batch. No request was sent.', count( $ids ) );
			}
		}
		// Verify the durable request before sending. Never rewrite a retry's
		// original timestamp, destination, payload or snapshot version.
		$saved = self::pending_batch();
		if ( $saved !== $pending || $this->binding !== $saved['binding'] || ! $this->current() ) {
			return $this->pending_error( $result, 'Unable to verify the report batch. No request was sent.', count( $ids ) );
		}

		$response = TFWP_API::report(
			$items,
			$batch_id,
			function () {
				return $this->current();
			},
			function ( $breaker ) {
				// Publish the breaker together with the guarded outcome.
				$this->breaker = $breaker;
			},
			$report_state
		);
		// Another worker may already have resolved this request. Leave its
		// durable outcome and operator status alone, including on HTTP errors.
		if ( ! TFWP_Lock::extend( 'report', $lock, self::FLUSH_LOCK_TTL ) || ! $this->current() ) {
			$result['error'] = 'Report ownership or settings changed. Check the latest queue status.';
			return $result;
		}

		// A 2xx is not an acknowledgement on its own. A proxy error page, a
		// captive portal or a changed API can all answer 200 with JSON, and
		// deleting the rows on that would lose every report in the batch. Only the
		// exact shape the report endpoint returns counts.
		if ( ! is_wp_error( $response ) && ! self::matches_batch( $response, $batch_id, count( $items ) ) ) {
			$response = new WP_Error(
				'tfwp_report_unacknowledged',
				'Threatfeed answered, but not with a report acknowledgement, so the reports were kept and will be sent again.'
			);
		}

		if ( is_wp_error( $response ) ) {
			// Only a refusal of the payload itself counts against the rows. An
			// outage, a throttle, a rejected key or a paused breaker is not the
			// rows' fault, and counting those used to delete every queued report
			// after five failed flushes -- that is, after any outage longer than
			// about twenty-five minutes.
			if ( TFWP_API::is_payload_error( $response ) ) {
				$saved['refusal'] = $response->get_error_code();
				if ( ! $this->change_pending( $pending, $saved ) || self::pending_batch() !== $saved ) {
					return $this->pending_error( $result, 'Unable to save the refusal. Pending reports were retained.', count( $ids ) );
				}
				return $this->finish_refused( $saved, $result, $response );
			}

			return $this->report_failure( $result, $items, $response );
		}

		// Persist only the fields needed to validate a receipt, never server
		// messages or rejected details. Do this before the first row changes.
		$saved['receipt'] = array_intersect_key(
			$response,
			array_flip( array( 'batch_id', 'status', 'accepted', 'rejected', 'receipt_version', 'duplicates' ) )
		);
		if ( ! $this->change_pending( $pending, $saved ) || self::pending_batch() !== $saved ) {
			return $this->pending_error( $result, 'Unable to save the receipt. Pending reports were retained.', count( $ids ) );
		}

		return $this->finish_acknowledged( $saved, $response, $keep, $result );
	}

	/**
	 * Finish a validated receipt without submitting the batch again.
	 *
	 * @param array $pending  Verified request and original queue snapshots.
	 * @param array $response Validated receipt.
	 * @param bool  $keep     Mark manual reports sent instead of deleting them.
	 * @param array $result   Flush counters.
	 */
	private function finish_acknowledged( array $pending, array $response, $keep, array $result ) {
		$locks = $pending['locks'];
		$items = $pending['items'];

		// Pre-generation snapshots cannot distinguish an identical reopen.
		// After a credential change also allow verification only. In both
		// cases a healthy read can still prove all old rows have retired.
		$bound      = $this->binding === $pending['binding'];
		$can_retire = $bound && 2 === ( $pending['snapshot_version'] ?? null );
		$retired    = $can_retire ? $this->retire_locked( $locks, $keep ) : 0;
		$remaining  = false === $retired ? null : self::unchanged_locks_remaining( $locks );
		if ( true === $remaining && ! $can_retire ) {
			return $this->hold( $result, 'The destination changed or the saved snapshot predates observation IDs. Reconcile the pending batch before retrying.', $pending, count( $locks ) );
		}
		if ( false !== $remaining ) {
			return $this->pending_error( $result, 'The server acknowledged this batch but the queue update was incomplete. The next flush will retry the local update.', count( $locks ) );
		}
		if ( ! $this->change_pending( $pending, null ) ) {
			return $this->pending_error( $result, 'Unable to confirm removal of the acknowledged report batch. Check the database before retrying.', count( $locks ) );
		}
		if ( ! $bound ) {
			return $this->resolved_elsewhere( $result );
		}
		if ( ! self::save_state(
			array(
				'last_run'      => time(),
				'last_success'  => time(),
				'batch_size'    => count( $items ),
				'last_sent'     => $retired,
				'last_accepted' => isset( $response['accepted'] ) ? (int) $response['accepted'] : 0,
				'last_rejected' => (int) $response['rejected'],
				'last_error'    => '',
			),
			$this
		) ) {
			$result['error'] = 'Unable to confirm the current report status. Check the queue before retrying.';
			return $result;
		}

		$result['sent']     = $retired;
		$result['rejected'] = (int) $response['rejected'];
		self::count_today( 'accepted', isset( $response['accepted'] ) ? (int) $response['accepted'] : 0 );

		// A 200 that accepted nothing is the failure this plugin is least likely to
		// notice: the rows are gone, the flush "succeeded", and every address the
		// site nominates is being discarded upstream. Usually it means the resolved
		// address is the proxy's rather than the visitor's, and the API refuses
		// private and reserved addresses.
		if ( $result['rejected'] > 0 && $this->current() ) {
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

		$this->notify_flush( $result, $items, $response );
		return $result;
	}

	/**
	 * Evidence safe to store and send.
	 *
	 * Returns null when the only content is an enforcement decision (the site's
	 * mode, a ban length, or a manual ban). Those are not observations, and a
	 * single site's decision must not count as independent evidence. An empty
	 * array means the caller supplied no detail.
	 *
	 * @param array $evidence
	 * @return array|null
	 */
	public static function evidence_for_report( array $evidence ) {
		// Check provenance before stripping fields for the wire format.
		foreach ( array( 'source', 'matched', 'origin', 'kind', 'role', 'evidence_class', 'record_type' ) as $field ) {
			$label = $evidence[ $field ] ?? '';
			if ( ! is_string( $label ) || in_array( strtolower( trim( $label ) ), array( 'feed', 'lookup', 'blocklist', 'enforcement', 'enforcement_only', 'sighting', 'health', 'diagnostic', 'diagnostics', 'heartbeat' ), true ) ) {
				return null;
			}
		}
		if ( false === ( $evidence['independent'] ?? true ) || isset( $evidence['diagnostics'] ) || isset( $evidence['hits'], $evidence['enforcing'] ) ) {
			return null;
		}
		$original = $evidence;
		foreach ( self::ENFORCEMENT_EVIDENCE as $key ) {
			unset( $evidence[ $key ] );
		}

		$jail = isset( $evidence['jail'] ) ? strtolower( trim( (string) $evidence['jail'] ) ) : '';
		if ( 'manual' === $jail ) {
			return null;
		}
		if ( array() !== $original && array() === $evidence ) {
			return null;
		}

		return $evidence;
	}

	/**
	 * One reportable item, or null when the row must not be sent.
	 *
	 * @param array $row Queue row.
	 * @return array|null
	 */
	private static function item_from_row( array $row ) {
		$ip = (string) $row['ip_text'];

		// The allowlist can have changed since the row was queued, and an
		// address the owner has since vouched for must not be nominated.
		// IP ranges only: is_allowlisted() is also true for any manage_options
		// caller, which would make every Report click from the admin screen
		// drop the row without sending it.
		if ( ! TFWP_IP::is_public( $ip ) || TFWP_IP::in_ranges( $ip, TFWP_Settings::allowlist() ) ) {
			return null;
		}

		$prefix_len = self::report_prefix( $ip );
		if ( false === $prefix_len ) {
			return null;
		}

		$decoded = json_decode( (string) $row['evidence'], true );
		if ( is_array( $decoded ) ) {
			unset( $decoded[ self::GENERATION_KEY ], $decoded[ self::DESTINATION_KEY ] );
		}
		$evidence = self::evidence_for_report( is_array( $decoded ) ? $decoded : array() );
		if ( null === $evidence ) {
			return null;
		}
		if ( empty( $evidence ) ) {
			// The API types evidence as an object, and an empty PHP array encodes
			// as [], so it always carries at least this much.
			$evidence = array( 'jail' => (string) $row['category'] );
		}
		$evidence['source_host'] = TFWP_API::source_host();

		$item = array(
			'value'      => $ip,
			'value_type' => 'ip',
			'category'   => self::normalise_category( $row['category'] ),
			'reason'     => (string) $row['reason'],
			'evidence'   => $evidence,
		);

		// IPv6 is reported as the /64 it was counted and banned as. The
		// prefix travels beside the address rather than inside it, so a
		// server that predates it still accepts the report.
		if ( null !== $prefix_len ) {
			$item['prefix_len'] = $prefix_len;
		}

		return $item;
	}

	/**
	 * Column values that have to still match before a row is retired.
	 *
	 * @param array $row
	 * @return array
	 */
	private static function row_lock( array $row ) {
		return array(
			'id'       => (int) $row['id'],
			'attempts' => (int) $row['attempts'],
			'ip_text'  => (string) $row['ip_text'],
			'category' => (string) $row['category'],
			'reason'   => array_key_exists( 'reason', $row ) ? $row['reason'] : null,
			'evidence' => array_key_exists( 'evidence', $row ) ? $row['evidence'] : null,
		);
	}

	private static function destination_binding() {
		return hash_hmac( 'sha256', wp_json_encode( array( TFWP_Settings::api_url(), TFWP_API::source_host(), TFWP_Settings::api_key() ) ), wp_salt() );
	}

	/**
	 * The payload saved with a pending batch, when it is complete enough to resend.
	 *
	 * @param array $pending
	 * @return array|null {items:array, locks:array}
	 */
	private static function saved_submission( array $pending ) {
		if ( empty( $pending['items'] ) || ! is_array( $pending['items'] ) || empty( $pending['locks'] ) || ! is_array( $pending['locks'] ) ) {
			return null;
		}

		$items = array();
		foreach ( $pending['items'] as $item ) {
			if ( ! is_array( $item ) || ! isset( $item['value'], $item['category'] ) ) {
				return null;
			}
			$items[] = $item;
		}

		$locks = array();
		foreach ( $pending['locks'] as $lock ) {
			if ( ! is_array( $lock ) || ! isset( $lock['id'], $lock['ip_text'], $lock['category'] ) ) {
				return null;
			}
			$locks[] = $lock;
		}

		if ( array() === $items || count( $items ) !== count( $locks ) ) {
			return null;
		}

		return array(
			'items' => $items,
			'locks' => $locks,
		);
	}

	/**
	 * Is this the report endpoint's own "recorded" answer?
	 *
	 * @param mixed $response Decoded JSON body.
	 * @return bool
	 */
	public static function is_acknowledged( $response ) {
		return is_array( $response )
			&& isset( $response['status'], $response['accepted'], $response['rejected'] )
			&& 'recorded' === $response['status']
			&& is_int( $response['accepted'] )
			&& is_int( $response['rejected'] )
			&& $response['accepted'] >= 0
			&& $response['rejected'] >= 0;
	}

	/** Legacy receipts can prove completeness only when every row is counted. */
	public static function matches_batch( $response, $batch_id, $count ) {
		if ( ! self::is_acknowledged( $response ) || '' === $batch_id || ( $response['batch_id'] ?? null ) !== $batch_id ) {
			return false;
		}
		$duplicates = 0;
		if ( array_key_exists( 'receipt_version', $response ) || array_key_exists( 'duplicates', $response ) ) {
			if ( 2 !== ( $response['receipt_version'] ?? null ) || ! is_int( $response['duplicates'] ?? null ) || $response['duplicates'] < 0 ) {
				return false;
			}
			$duplicates = $response['duplicates'];
		}
		return $response['accepted'] + $response['rejected'] + $duplicates === $count;
	}

	/* ---------------------------------------------------------- pending batch */

	/**
	 * Read the durable record under the report lock. get_option() can cache
	 * absence after a failed SELECT, so it cannot authorise a new submission.
	 *
	 * @return array|null|false Null only on proven absence, false on failure.
	 */
	private static function pending_batch() {
		global $wpdb;

		$rows = self::read_rows(
			$wpdb->prepare(
				"SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1",
				self::PENDING_BATCH_OPTION
			)
		);
		if ( array() === $rows ) {
			return null;
		}
		if ( ! isset( $rows[0]['option_value'] ) ) {
			return false;
		}

		$pending = maybe_unserialize( $rows[0]['option_value'] );
		if ( ! is_array( $pending ) || empty( $pending['id'] ) || ! is_string( $pending['id'] )
			|| empty( $pending['ids'] ) || ! is_array( $pending['ids'] ) || count( $pending['ids'] ) > self::MAX_BATCH
			|| ! is_int( $pending['created'] ?? null ) ) {
			return false;
		}

		$ids = array_values( array_unique( array_filter( array_map( 'absint', $pending['ids'] ) ) ) );
		return $ids === $pending['ids'] ? $pending : false;
	}

	/**
	 * Join the actual option rows in every write. A separate SELECT, even
	 * immediately before the write, leaves a takeover window. All names come
	 * from fixed plugin constants. The query contains only fingerprints of
	 * settings, sealed connection material and any expected pending batch.
	 *
	 * @param array $args    Values for placeholders before the predicates.
	 * @param bool  $request Also require this pending batch (or its absence).
	 * @return string[] Joined tables and predicates.
	 */
	private function fence( array &$args, $request = true ) {
		global $wpdb;

		$tables = "{$wpdb->options} AS lease";
		$where  = "lease.option_name = %s AND BINARY lease.option_value LIKE %s
			AND CAST(SUBSTRING_INDEX(lease.option_value, ':', 1) AS UNSIGNED) > UNIX_TIMESTAMP()";
		$args[] = TFWP_Lock::PREFIX . 'report';
		$args[] = '%:' . $wpdb->esc_like( $this->token );

		$expected = $this->options;
		if ( $request && false !== $this->request ) {
			$expected[ self::PENDING_BATCH_OPTION ] = $this->request;
		}
		$i = 0;
		foreach ( $expected as $name => $hash ) {
			$alias   = 'guard' . ( ++$i );
			$tables .= " LEFT JOIN {$wpdb->options} AS {$alias} ON {$alias}.option_name = '{$name}'";
			if ( null === $hash ) {
				$where .= " AND {$alias}.option_id IS NULL";
				continue;
			}
			$value  = 'home' === $name ? "TRIM(TRAILING '/' FROM {$alias}.option_value)" : "{$alias}.option_value";
			$where .= " AND SHA2(CAST(CONVERT({$value} USING utf8mb4) AS BINARY), 256) = %s";
			$args[] = $hash;
		}
		return array( $tables, $where );
	}

	/** Last check immediately before handing off to HTTP or mail. */
	private function current() {
		global $wpdb;

		if ( null === $this->options || self::destination_binding() !== $this->binding || ! self::is_enabled() ) {
			return false;
		}
		$args = array();

		list( $tables, $where ) = $this->fence( $args );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- fixed joins and prepared values from fence().
		$rows = self::read_rows( $wpdb->prepare( "SELECT lease.option_id FROM {$tables} WHERE {$where}", $args ) );
		return ! empty( $rows );
	}

	/**
	 * Atomic option mutation. The lock and settings must still match at
	 * execution. A stale worker cannot publish even after a successful read.
	 * The UPDATE and DELETE also compare the exact previous option value.
	 */
	private function write_option( $name, $before, $after ) {
		global $wpdb;

		$check_request = self::PENDING_BATCH_OPTION !== $name;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery -- guarded joins; option values are prepared, caches invalidated below.
		if ( null === $before ) {
			$args = array( $name, maybe_serialize( $after ) );

			list( $tables, $where ) = $this->fence( $args, $check_request );

			$sql    = "INSERT INTO {$wpdb->options} (option_name, option_value, autoload)
				SELECT %s, %s, 'no' FROM {$tables}
				WHERE {$where} FOR UPDATE
				ON DUPLICATE KEY UPDATE option_name = %s";
			$args[] = $name;
		} else {
			$args = array();
			if ( null !== $after ) {
				$args[] = maybe_serialize( $after );
			}
			$args[] = $name;
			$args[] = maybe_serialize( $before );

			list( $tables, $where ) = $this->fence( $args, $check_request );

			$action = null === $after ? 'DELETE target FROM' : 'UPDATE';
			$set    = null === $after ? '' : 'SET target.option_value = %s';
			$sql    = "{$action} {$wpdb->options} AS target CROSS JOIN {$tables} {$set}
				WHERE target.option_name = %s
				AND CAST(CONVERT(target.option_value USING utf8mb4) AS BINARY) = CAST(CONVERT(%s USING utf8mb4) AS BINARY)
				AND {$where}";
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- SQL assembled above using only fixed joins and placeholders.
		$changed = $wpdb->query( $wpdb->prepare( $sql, $args ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery
		if ( 1 !== $changed ) {
			return false;
		}
		wp_cache_delete( $name, 'options' );
		if ( null === $before ) {
			wp_cache_delete( 'notoptions', 'options' );
		}
		return true;
	}

	private function change_pending( $before, $after ) {
		if ( ! $this->write_option( self::PENDING_BATCH_OPTION, $before, $after ) ) {
			return false;
		}
		$this->request = null === $after ? null : hash( 'sha256', maybe_serialize( $after ) );
		return null !== $after || null === self::pending_batch();
	}

	/** Read state directly, including absence. Never merge a warm cache into a new outcome. */
	private static function durable_state() {
		global $wpdb;

		$rows = self::read_rows(
			$wpdb->prepare(
				"SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1",
				self::STATE_OPTION
			)
		);
		if ( array() === $rows ) {
			return null;
		}
		$state = isset( $rows[0]['option_value'] ) ? maybe_unserialize( $rows[0]['option_value'] ) : false;
		return is_array( $state ) ? $state : false;
	}

	private function clear_pending_error() {
		$before = self::durable_state();
		if ( false === $before || ! $this->current() ) {
			return false;
		}
		if ( empty( $before['pending_error'] ) ) {
			return true;
		}
		$state = $before;
		unset( $state['pending_error'] );
		$state['last_error'] = '';
		return $this->write_option( self::STATE_OPTION, $before, $state );
	}

	private function resolved_elsewhere( array $result ) {
		// No outstanding work for the old destination remains. Clear the
		// local hold without reporting success or mailing old observations.
		if ( ! $this->clear_pending_error() ) {
			$result['error'] = 'Unable to verify the report recovery status.';
		}
		return $result;
	}

	/**
	 * Surface local failures without recording success or mailing the batch.
	 *
	 * @param array  $result Flush counters.
	 * @param string $error  Safe status message.
	 * @param int    $failed Known batch size, if available.
	 */
	private function pending_error( array $result, $error, $failed = 0 ) {
		$result['error']  = $error;
		$result['failed'] = $failed;
		if ( ! self::save_state(
			array(
				'last_run'      => time(),
				'last_error'    => $error,
				'pending_error' => true,
			),
			$this
		) ) {
			$result['error'] = 'Unable to confirm the current report status. Check the queue before retrying.';
			return $result;
		}
		return $result;
	}

	private static function new_batch_id() {
		try {
			$random = bin2hex( random_bytes( 12 ) );
		} catch ( Exception $e ) {
			$random = md5( uniqid( (string) mt_rand(), true ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand -- last-resort fallback; wp_rand() is not loaded yet when the must-use loader runs.
		}
		return 'wp-' . $random;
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
		$host     = (string) $host;
		$version  = (string) $version;
		$failed   = (int) ( $result['failed'] ?? 0 );
		$error    = (string) ( $result['error'] ?? '' );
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
			// What happened, from the category. The stored reason is not quoted.
			$category = isset( $item['category'] ) ? (string) $item['category'] : 'other';
			$lines[]  = sprintf(
				'- %s  %s  %s',
				isset( $item['value'] ) ? (string) $item['value'] : 'unknown',
				$category,
				self::ALERT_EVENTS[ $category ] ?? 'detected by this site'
			);
		}

		if ( is_array( $response ) && ! empty( $response['rejected_details'] ) && is_array( $response['rejected_details'] ) ) {
			$lines[] = '';
			$lines[] = 'Rejected by Threatfeed:';
			foreach ( array_slice( $response['rejected_details'], 0, 20 ) as $row ) {
				if ( ! is_array( $row ) ) {
					continue;
				}
				$lines[] = '- ' . ( isset( $row['value'] ) ? (string) $row['value'] : 'unknown' );
			}
			$lines[] = 'The reason for each is in the activity log on the site.';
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
	private function notify_flush( array $result, array $items, $response ) {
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

		// Recipient and host filters can run arbitrary callbacks.
		if ( $this->current() ) {
			wp_mail( $to, $mail['subject'], $mail['body'] );
		}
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
		$queued = self::queue_size();
		if ( ! is_int( $queued ) || $queued < 1 ) {
			return;
		}

		$last_flush = (int) get_transient( self::SHUTDOWN_FLUSH_LOCK );
		if ( $last_flush > 0 && ( time() - $last_flush ) < self::SHUTDOWN_FLUSH_INTERVAL ) {
			return;
		}

		$batch = (int) apply_filters( 'tfwp_report_shutdown_batch', self::SHUTDOWN_BATCH );
		$batch = max( 1, min( self::MAX_BATCH, $batch ) );

		set_transient( self::SHUTDOWN_FLUSH_LOCK, time(), self::SHUTDOWN_FLUSH_INTERVAL );

		// Let the visitor go first. Without this the page that happened to trigger
		// the flush stays open for the length of the API call. PHP-FPM can hand
		// the response over and carry on; elsewhere the visitor has to wait, so
		// the wait is capped at three seconds instead of ten. A flush that times
		// out is resent later under the same batch id, so nothing is lost or
		// counted twice.
		$short_timeout = null;
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		} else {
			$short_timeout = static function ( $seconds ) {
				return min( 3, (int) $seconds );
			};
			add_filter( 'tfwp_report_timeout', $short_timeout, 999 );
		}

		self::flush( $batch );

		if ( null !== $short_timeout ) {
			remove_filter( 'tfwp_report_timeout', $short_timeout, 999 );
		}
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

		// phpcs:disable WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name from $wpdb->prefix and a generated list of %d placeholders; every value is prepared.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		return (int) $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- placeholders are generated, values are prepared.
				"DELETE FROM {$table} WHERE id IN ({$placeholders})",
				$ids
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
	}

	/**
	 * Remove or mark rows that still hold the values sent in this batch.
	 *
	 * A rewritten row does not match and is left queued. False means the
	 * database rejected the statement.
	 *
	 * @param array $locks row_lock() values.
	 * @param bool  $keep  Mark sent instead of deleting.
	 * @return int|false
	 */
	private function retire_locked( array $locks, $keep ) {
		$retired = 0;
		foreach ( $locks as $lock ) {
			if ( ! is_array( $lock ) || ! isset( $lock['id'], $lock['ip_text'], $lock['category'] ) ) {
				return false;
			}
			$updated = $this->retire_one( $lock, $keep );
			if ( false === $updated ) {
				return false;
			}
			$retired += (int) $updated;
		}
		return $retired;
	}

	/**
	 * @param array $lock
	 * @param bool  $keep
	 * @param bool  $refused Apply a refusal against the saved attempt count.
	 * @return int|false
	 */
	private function retire_one( array $lock, $keep, $refused = false ) {
		global $wpdb;

		$table = TFWP_Install::table( 'report_queue' );
		$where = 'id = %d AND ip_text = %s AND category = %s AND sent_at = 0';
		$args  = array( (int) $lock['id'], (string) $lock['ip_text'], (string) $lock['category'] );
		foreach ( array( 'reason', 'evidence' ) as $column ) {
			if ( ! array_key_exists( $column, $lock ) || null === $lock[ $column ] ) {
				$where .= " AND {$column} IS NULL";
			} else {
				// The column and the connection can use different encodings.
				// Compare exact bytes only after converting both to UTF-8.
				$where .= " AND CAST(CONVERT({$column} USING utf8mb4) AS BINARY) = CAST(CONVERT(%s USING utf8mb4) AS BINARY)";
				$args[] = (string) $lock[ $column ];
			}
		}

		$action = 'DELETE queued FROM';
		$set    = '';
		if ( $refused ) {
			$where .= ' AND attempts = %d';
			$args[] = (int) $lock['attempts'];
			// At the cap delete in the same statement under the same predicate.
			if ( $lock['attempts'] + 1 < self::MAX_ATTEMPTS ) {
				$action = 'UPDATE';
				$set    = 'SET attempts = attempts + 1';
			}
		} elseif ( $keep ) {
			$action = 'UPDATE';
			$set    = 'SET sent_at = %d';
			array_unshift( $args, time() );
		}

		list( $tables, $owned ) = $this->fence( $args );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- fixed action, column names and joins, prepared values.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom queue.
		return $wpdb->query(
			$wpdb->prepare(
				"{$action} {$table} AS queued CROSS JOIN {$tables} {$set} WHERE {$where} AND {$owned}",
				$args
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
	}

	/**
	 * True when a row we tried to retire is still unsent with the same values.
	 *
	 * That is a failed queue update. A row that was rewritten no longer matches,
	 * so it does not hold the acknowledged batch open.
	 *
	 * @param array $locks
	 * @return bool|null Null means verification failed.
	 */
	private static function unchanged_locks_remaining( array $locks, $check_attempts = false ) {
		global $wpdb;

		$ids = array();
		$by  = array();
		foreach ( $locks as $lock ) {
			if ( ! is_array( $lock ) || ! isset( $lock['id'] ) ) {
				return true;
			}
			$id        = (int) $lock['id'];
			$ids[]     = $id;
			$by[ $id ] = $lock;
		}
		if ( empty( $ids ) ) {
			return false;
		}

		$table        = TFWP_Install::table( 'report_queue' );
		$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name from $wpdb->prefix and a generated list of %d placeholders; every value is prepared.
		$rows = self::read_rows(
			$wpdb->prepare(
				"SELECT id, ip_text, category, reason, evidence, attempts, sent_at FROM {$table} WHERE id IN ({$placeholders})",
				$ids
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare

		// An unsuccessful verification cannot close the acknowledged batch.
		if ( null === $rows ) {
			return null;
		}

		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || ! isset( $by[ (int) $row['id'] ] ) ) {
				continue;
			}
			$lock = $by[ (int) $row['id'] ];
			if ( $check_attempts && isset( $lock['attempts'] ) && (int) $row['attempts'] !== $lock['attempts'] ) {
				continue;
			}
			if ( self::same_lock( $lock, $row ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * @param array $lock
	 * @param array $row
	 * @return bool
	 */
	private static function same_lock( array $lock, array $row ) {
		if ( (int) ( $row['sent_at'] ?? 0 ) !== 0 ) {
			return false;
		}
		if ( (string) ( $row['ip_text'] ?? '' ) !== (string) $lock['ip_text'] || (string) ( $row['category'] ?? '' ) !== (string) $lock['category'] ) {
			return false;
		}
		return self::same_column( $lock['reason'] ?? null, $row['reason'] ?? null )
			&& self::same_column( $lock['evidence'] ?? null, $row['evidence'] ?? null );
	}

	/**
	 * @param mixed $left
	 * @param mixed $right
	 * @return bool
	 */
	private static function same_column( $left, $right ) {
		if ( null === $left || null === $right ) {
			return null === $left && null === $right;
		}
		return (string) $left === (string) $right;
	}

	/* ----------------------------------------------------------- daily counts */

	/**
	 * Keep the last seven days of queued and accepted reports. Sent rows are
	 * deleted, so counting the queue table says almost nothing about a week.
	 * The figures are for staff, not accounting: two requests at once can lose
	 * one count.
	 */
	private static function count_today( $what, $n ) {
		if ( $n < 1 ) {
			return;
		}
		$today = (int) floor( time() / DAY_IN_SECONDS );
		$days  = self::recent_days( $today );

		$days[ $today ][ $what ] = (int) ( $days[ $today ][ $what ] ?? 0 ) + (int) $n;
		update_option( self::DAYS_OPTION, $days, false );
	}

	/** @return array<int,array> Counts for the seven days ending today. */
	private static function recent_days( $today ) {
		$days = get_option( self::DAYS_OPTION, array() );
		$out  = array();
		foreach ( is_array( $days ) ? $days : array() as $day => $counts ) {
			if ( (int) $day > $today - 7 && (int) $day <= $today && is_array( $counts ) ) {
				$out[ (int) $day ] = $counts;
			}
		}
		return $out;
	}

	/** @return array{queued:int,accepted:int} */
	public static function week_counts() {
		$out = array(
			'queued'   => 0,
			'accepted' => 0,
		);
		foreach ( self::recent_days( (int) floor( time() / DAY_IN_SECONDS ) ) as $counts ) {
			$out['queued']   += (int) ( $counts['queued'] ?? 0 );
			$out['accepted'] += (int) ( $counts['accepted'] ?? 0 );
		}
		return $out;
	}

	/* ----------------------------------------------------------- held batches */

	/**
	 * A batch that can never be resent as it stands. Setting it aside lets the
	 * reports queued behind it go. With nothing behind it, or too many already
	 * set aside, it stays where it is.
	 */
	private function hold( array $result, $error, array $pending, $count ) {
		list( $limit, $ids, $keep ) = $this->asked;
		if ( empty( $ids ) && $this->park( $pending, $error ) ) {
			return $this->flush_locked( $limit, array(), $keep, $this->token );
		}
		return $this->pending_error( $result, $error, $count );
	}

	/**
	 * Move the pending batch onto the held list, with the rows as they were so
	 * that they are not resent under another ID on their own.
	 *
	 * @return bool True when the pending slot is now free.
	 */
	private function park( array $pending, $reason ) {
		$before = self::durable_held();
		if ( false === $before ) {
			return false;
		}
		$held = array();
		foreach ( (array) $before as $batch ) {
			if ( ( $batch['id'] ?? '' ) !== $pending['id'] ) {
				$held[] = $batch;
			}
		}
		if ( count( $held ) >= self::MAX_HELD ) {
			return false;
		}

		$saved = self::saved_submission( $pending );
		if ( $saved ) {
			$locks = $saved['locks'];
		} else {
			// An older batch kept no copy of its rows, so hold them as they stand.
			$rows = self::rows_by_id( $pending['ids'] );
			if ( null === $rows ) {
				return false;
			}
			$locks = array();
			foreach ( $rows as $row ) {
				if ( 0 === (int) $row['sent_at'] ) {
					$locks[] = self::row_lock( $row );
				}
			}
		}

		if ( $locks ) {
			$held[] = array(
				'id'      => $pending['id'],
				'locks'   => $locks,
				'held_at' => time(),
				'reason'  => $reason,
			);
		}

		// Only worth doing when something else is waiting.
		$set_aside = self::locks_by_id( $held );
		$rows      = self::waiting_rows( count( $set_aside ) + 1 );
		if ( null === $rows || ! self::uncovered( $rows, $set_aside ) ) {
			return false;
		}

		$after = $held ? $held : null;
		if ( $before !== $after && ! $this->write_option( self::HELD_OPTION, $before, $after ) ) {
			return false;
		}
		return $this->change_pending( $pending, null );
	}

	/**
	 * Held batches that still have rows waiting. A batch whose rows have all
	 * been removed or rewritten since is forgotten.
	 *
	 * @return array|false False when the list could not be read.
	 */
	private function live_held() {
		$before = self::durable_held();
		if ( false === $before ) {
			return false;
		}
		$live = array();
		foreach ( (array) $before as $batch ) {
			if ( false !== self::unchanged_locks_remaining( $batch['locks'] ) ) {
				$live[] = $batch;
			}
		}
		if ( null !== $before && count( $live ) !== count( $before ) ) {
			$this->write_option( self::HELD_OPTION, $before, $live ? $live : null );
		}
		return $live;
	}

	/** @return array|null|false Null only on proven absence, false on failure. */
	private static function durable_held() {
		global $wpdb;

		$rows = self::read_rows(
			$wpdb->prepare(
				"SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1",
				self::HELD_OPTION
			)
		);
		if ( array() === $rows ) {
			return null;
		}
		$held = isset( $rows[0]['option_value'] ) ? maybe_unserialize( $rows[0]['option_value'] ) : false;
		if ( ! is_array( $held ) ) {
			return false;
		}
		foreach ( $held as $batch ) {
			if ( ! is_array( $batch ) || empty( $batch['id'] ) || empty( $batch['locks'] ) || ! is_array( $batch['locks'] ) ) {
				return false;
			}
		}
		return $held;
	}

	/** @return array<int,array> Row locks of the given batches, by queue row id. */
	private static function locks_by_id( array $batches ) {
		$out = array();
		foreach ( $batches as $batch ) {
			foreach ( (array) ( $batch['locks'] ?? array() ) as $lock ) {
				if ( isset( $lock['id'], $lock['ip_text'], $lock['category'] ) ) {
					$out[ (int) $lock['id'] ] = $lock;
				}
			}
		}
		return $out;
	}

	/** Rows that no held batch covers. */
	private static function uncovered( array $rows, array $set_aside ) {
		$out = array();
		foreach ( $rows as $row ) {
			$id = (int) $row['id'];
			if ( ! isset( $set_aside[ $id ] ) || ! self::same_lock( $set_aside[ $id ], $row ) ) {
				$out[] = $row;
			}
		}
		return $out;
	}

	/** @return array|null Unsent rows, oldest first. */
	private static function waiting_rows( $limit ) {
		global $wpdb;

		$table    = TFWP_Install::table( 'report_queue' );
		$args     = array();
		$sendable = self::sendable_sql( $args );
		$args[]   = $limit;
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name and placeholders.
		return self::read_rows( $wpdb->prepare( "SELECT id, ip_text, category, reason, evidence, attempts, sent_at FROM {$table} WHERE sent_at = 0 AND {$sendable} ORDER BY created_at ASC, id ASC LIMIT %d", $args ) );
	}

	/** @return array|null */
	private static function rows_by_id( array $ids ) {
		global $wpdb;

		$ids = array_values( array_filter( array_map( 'absint', $ids ) ) );
		if ( ! $ids ) {
			return array();
		}
		$table = TFWP_Install::table( 'report_queue' );
		$marks = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name and generated placeholders.
		return self::read_rows( $wpdb->prepare( "SELECT id, ip_text, category, reason, evidence, attempts, sent_at FROM {$table} WHERE id IN ({$marks})", $ids ) );
	}

	/**
	 * Batches waiting for a person: those set aside, and the pending one when it
	 * is blocked on an error.
	 *
	 * Rows collected for another connection are listed last, marked foreign.
	 *
	 * @return array<int,array{id:string,count:int,since:int,reason:string,foreign?:bool}>
	 */
	public static function held() {
		$out  = array();
		$held = get_option( self::HELD_OPTION, array() );
		foreach ( is_array( $held ) ? $held : array() as $batch ) {
			$out[] = array(
				'id'     => (string) ( $batch['id'] ?? '' ),
				'count'  => count( (array) ( $batch['locks'] ?? array() ) ),
				'since'  => (int) ( $batch['held_at'] ?? 0 ),
				'reason' => (string) ( $batch['reason'] ?? '' ),
			);
		}

		$state   = self::state();
		$pending = get_option( self::PENDING_BATCH_OPTION, null );
		if ( ! empty( $state['pending_error'] ) && null !== $pending ) {
			$out[] = array(
				'id'     => is_array( $pending ) ? (string) ( $pending['id'] ?? '' ) : '',
				'count'  => is_array( $pending ) && is_array( $pending['ids'] ?? null ) ? count( $pending['ids'] ) : 0,
				'since'  => is_array( $pending ) ? (int) ( $pending['created'] ?? 0 ) : 0,
				'reason' => (string) $state['last_error'],
			);
		}

		$foreign = self::foreign_rows();
		if ( $foreign ) {
			$out[] = array(
				'id'      => '',
				'count'   => count( $foreign ),
				'since'   => (int) min( array_column( $foreign, 'created_at' ) ),
				'reason'  => 'Collected for a different server or API key, so they will not be sent to this one. Restore that connection to send them.',
				'foreign' => true,
			);
		}
		return $out;
	}

	/**
	 * Unsent rows collected for another connection, leaving out those that a
	 * held or pending batch already lists.
	 *
	 * @return array[]
	 */
	private static function foreign_rows() {
		global $wpdb;

		if ( ! TFWP_Install::table_exists( 'report_queue' ) ) {
			return array();
		}

		$table    = TFWP_Install::table( 'report_queue' );
		$args     = array();
		$sendable = self::sendable_sql( $args );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table name and placeholders.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- custom table.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, created_at FROM {$table} WHERE sent_at = 0 AND NOT ( {$sendable} )", $args ), ARRAY_A );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$wpdb->suppress_errors( $suppress );
		if ( ! is_array( $rows ) || ! $rows ) {
			return array();
		}

		$held    = get_option( self::HELD_OPTION, array() );
		$listed  = self::locks_by_id( is_array( $held ) ? $held : array() );
		$pending = get_option( self::PENDING_BATCH_OPTION, null );
		foreach ( is_array( $pending ) ? (array) ( $pending['ids'] ?? array() ) : array() as $id ) {
			$listed[ (int) $id ] = true;
		}

		return array_values(
			array_filter(
				$rows,
				static function ( $row ) use ( $listed ) {
					return ! isset( $listed[ (int) $row['id'] ] );
				}
			)
		);
	}

	/**
	 * Settle every held batch, on a person's say-so.
	 *
	 * Sending again leaves the rows queued for a new batch ID. The server may
	 * already have counted them under the old one. Discarding deletes the rows
	 * that have not changed since the batch was made.
	 *
	 * @param bool $discard Delete the reports instead of sending them again.
	 * @return array{ok:bool,message:string}
	 */
	public static function resolve_held( $discard ) {
		$lock = TFWP_Lock::acquire( 'report', self::FLUSH_LOCK_TTL );
		if ( false === $lock ) {
			return array(
				'ok'      => false,
				'message' => 'A report flush is running. Try again in a minute.',
			);
		}

		try {
			$batches = self::held();
			if ( ! $batches ) {
				return array(
					'ok'      => false,
					'message' => 'No report batch is held.',
				);
			}

			$count = array_sum( array_column( $batches, 'count' ) );
			$state = self::state();

			if ( ! $discard && ! array_filter(
				$batches,
				static function ( $batch ) {
					return empty( $batch['foreign'] );
				}
			) ) {
				return array(
					'ok'      => false,
					'message' => 'These reports were collected for a different server or API key and cannot be sent to this one. Discard them, or restore that connection.',
				);
			}

			if ( $discard ) {
				$all = get_option( self::HELD_OPTION, array() );
				$all = is_array( $all ) ? $all : array();
				if ( ! empty( $state['pending_error'] ) ) {
					$pending = get_option( self::PENDING_BATCH_OPTION, null );
					if ( is_array( $pending ) ) {
						$all[] = $pending;
					}
				}
				$count = 0;
				foreach ( $all as $batch ) {
					$locks = self::locks_by_id( array( $batch ) );
					$rows  = self::rows_by_id( $locks ? array_keys( $locks ) : (array) ( $batch['ids'] ?? array() ) );
					if ( null === $rows ) {
						return array(
							'ok'      => false,
							'message' => 'The report queue could not be read. Nothing was discarded.',
						);
					}
					$ids = array();
					foreach ( $rows as $row ) {
						$id = (int) $row['id'];
						if ( 0 === (int) $row['sent_at'] && ( ! isset( $locks[ $id ] ) || self::same_lock( $locks[ $id ], $row ) ) ) {
							$ids[] = $id;
						}
					}
					$count += self::delete( $ids );
				}
			}

			delete_option( self::HELD_OPTION );
			if ( ! empty( $state['pending_error'] ) ) {
				delete_option( self::PENDING_BATCH_OPTION );
				unset( $state['pending_error'] );
				$state['last_error'] = '';
				update_option( self::STATE_OPTION, $state, false );
			}

			// With the batches gone, every row for another connection shows here.
			$foreign = self::foreign_rows();
			if ( $discard ) {
				$count += self::delete( array_column( $foreign, 'id' ) );
			} else {
				$count -= count( $foreign );
			}

			TFWP_Failsafe::log(
				$discard ? 'report_batch_discarded' : 'report_batch_requeued',
				array( 'reason' => sprintf( '%d report(s)', $count ) )
			);

			return array(
				'ok'      => true,
				'message' => $discard
					? sprintf( 'Discarded %d held report(s).', $count )
					: sprintf( '%d held report(s) are back in the queue and will go under a new batch ID.', $count )
						. ( $foreign ? sprintf( ' %d collected for a different connection stay held.', count( $foreign ) ) : '' ),
			);
		} finally {
			TFWP_Lock::release( 'report', $lock );
		}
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
	 * Apply a saved refusal locally. A retry after a partial update checks
	 * the original attempts counter as well as the observation generation.
	 */
	private function finish_refused( array $pending, array $result, $response = null ) {
		$count = count( $pending['ids'] );
		$saved = self::saved_submission( $pending );
		if ( ! $saved || array_column( $saved['locks'], 'id' ) !== $pending['ids']
			|| array_key_exists( 'receipt', $pending ) || ! is_string( $pending['refusal'] ) ) {
			return $this->pending_error( $result, 'Unable to verify the saved refusal. Reconcile before retrying.', $count );
		}
		if ( null === $response ) {
			$response = new WP_Error( $pending['refusal'], 'Threatfeed refused this report batch.' );
		}
		if ( ! TFWP_API::is_payload_error( $response ) ) {
			return $this->pending_error( $result, 'Invalid refusal code. Reconcile before retrying.', $count );
		}
		if ( ( $pending['binding'] ?? '' ) !== $this->binding ) {
			$remaining = self::unchanged_locks_remaining( $saved['locks'], true );
			if ( true === $remaining ) {
				return $this->hold( $result, 'The destination changed. Reconcile the refused batch before retrying.', $pending, $count );
			}
			if ( null === $remaining ) {
				return $this->pending_error( $result, 'The destination changed. Reconcile the refused batch before retrying.', $count );
			}
			if ( ! $this->change_pending( $pending, null ) ) {
				return $this->pending_error( $result, 'Unable to confirm removal of the refused report batch.', $count );
			}
			return $this->resolved_elsewhere( $result );
		}

		foreach ( $saved['locks'] as $lock ) {
			// Older snapshots have no counter. Never guess a penalty.
			if ( ! isset( $lock['attempts'] ) || 2 !== ( $pending['snapshot_version'] ?? null ) ) {
				continue;
			}
			$changed = $this->retire_one( $lock, false, true );
			if ( false === $changed ) {
				return $this->pending_error( $result, 'Unable to apply the saved refusal. The next flush will retry locally.', $count );
			}
			if ( $lock['attempts'] + 1 >= self::MAX_ATTEMPTS ) {
				$result['dropped'] += (int) $changed;
			}
		}
		if ( 2 === ( $pending['snapshot_version'] ?? null ) && false !== self::unchanged_locks_remaining( $saved['locks'], true ) ) {
			return $this->pending_error( $result, 'Unable to verify the saved refusal. The next flush will retry locally.', $count );
		}
		if ( ! $this->change_pending( $pending, null ) ) {
			return $this->pending_error( $result, 'Unable to confirm removal of the refused report batch.', $count );
		}
		return $this->report_failure( $result, $saved['items'], $response );
	}

	private function report_failure( array $result, array $items, $response ) {
		$result['failed'] = count( $items );
		$result['error']  = $response->get_error_message();
		if ( ! self::save_state(
			array(
				'last_run'     => time(),
				'batch_size'   => count( $items ),
				'failure_code' => $response->get_error_code(),
				'last_dropped' => (int) $result['dropped'],
				'last_error'   => substr( $result['error'], 0, 255 ),
			),
			$this
		) ) {
			$result['error'] = 'Unable to confirm the current report status. Check the queue before retrying.';
			return $result;
		}
		$this->notify_flush( $result, $items, $response );
		return $result;
	}

	/**
	 * What to tell the server about an address's prefix.
	 *
	 * The server records IPv6 as /64 networks and accepts a prefix_len of 64 or
	 * 128 only. With the tfwp_ipv6_prefix filter set to anything else, the
	 * configured length was sent as it stood and every IPv6 report was refused.
	 *
	 * @param string $ip The address or network start a report row holds.
	 * @return int|null|false 64 to send as prefix_len, null to send no prefix
	 *                        (the server takes the /64 itself), false when the row
	 *                        cannot be reported: a network wider than /64 does not
	 *                        say which /64 the offender was in.
	 */
	public static function report_prefix( $ip ) {
		if ( ! TFWP_IP::is_native_v6( $ip ) ) {
			return null;
		}
		$prefix = TFWP_IP::v6_prefix();
		if ( 64 === $prefix ) {
			return TFWP_IP::actor( $ip ) === $ip ? 64 : null;
		}
		return $prefix < 64 ? false : null;
	}

	private static function normalise_category( $category ) {
		$category = strtolower( trim( (string) $category ) );
		return in_array( $category, self::CATEGORIES, true ) ? $category : 'other';
	}

	/** Flushes supply their worker so history, status and breaker share one conditional write. */
	private static function save_state( array $state, ?self $worker = null ) {
		$before = $worker ? self::durable_state() : self::state();
		if ( false === $before ) {
			return false;
		}
		$previous = $before ?? array();
		unset( $previous['pending_error'] );
		$history = isset( $previous['flush_history'] ) && is_array( $previous['flush_history'] ) ? $previous['flush_history'] : array();
		$failure = $state['failure_code'] ?? '';
		$outcome = isset( $state['last_success'] ) ? 'response' : 'error';
		if ( preg_match( '/^tfwp_http_([45][0-9]{2})$/D', $failure, $matches ) ) {
			$outcome = 'HTTP ' . $matches[1];
		} elseif ( in_array( $failure, array( 'tfwp_report_unacknowledged', 'tfwp_breaker_open', 'tfwp_bad_json' ), true ) ) {
			$outcome = substr( $failure, 5 );
		}
		unset( $state['failure_code'] );
		if ( isset( $state['last_error'] ) ) {
			// A fault with no server error behind it arose on this site.
			$state['last_error_code'] = '' !== $failure ? $failure : 'local';
		}
		$history[] = array(
			'utc'       => gmdate( 'Y-m-d H:i:s', $state['last_run'] ),
			'outcome'   => $outcome,
			'accepted'  => $state['last_accepted'] ?? '-',
			'rejected'  => $state['last_rejected'] ?? '-',
			'dropped'   => $state['last_dropped'] ?? 0,
			'submitted' => $state['batch_size'] ?? '-',
		);
		unset( $state['last_dropped'], $state['batch_size'] );
		foreach ( $history as &$row ) {
			$row['submitted'] = $row['submitted'] ?? '-';
		}
		unset( $row );
		$state['flush_history'] = array_slice( $history, -32 );
		$next                   = array_merge( $previous, $state );
		if ( ! $worker ) {
			return update_option( self::STATE_OPTION, $next, false );
		}
		if ( null !== $worker->breaker ) {
			// The status already carries the current safe error message.
			$next['report_breaker'] = array_intersect_key( $worker->breaker, array_flip( array( 'failures', 'last_fail', 'open_until' ) ) );
		}
		if ( $before === $next ) {
			return $worker->current();
		}
		return $worker->write_option( self::STATE_OPTION, $before, $next );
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
