<?php
/**
 * Background work that does not depend on WP-Cron being healthy.
 *
 * Everything the plugin does off the request path -- the list sync, the report
 * flush, the heartbeat, the cleanup -- is a WP-Cron event, and WP-Cron fails
 * quietly in several common ways: a host that sets DISABLE_WP_CRON and never
 * adds the system cron entry it promised, a loopback request the firewall in
 * front of the site refuses, a caching layer that answers every page view
 * without running PHP. The plugin then enforces a list that gets older by the
 * day and nobody is told.
 *
 * This watches the plugin's own events. One that is long overdue means the
 * scheduler is not running, and the work is then done here: after the response
 * has been sent where PHP can do that, otherwise in a request the site makes to
 * itself. A site with a working cron never reaches any of it.
 *
 * It needs a request to reach the plugin. One the must-use loader refuses
 * never does, and neither does one a page cache answers. A site nobody visits
 * at all still needs a real cron entry, and the server's view of the heartbeat
 * is what shows that.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Cron {

	/** The plugin's own events. Nothing else on the site is touched. */
	const HOOKS = array( 'tfwp_sync', 'tfwp_report_flush', 'tfwp_heartbeat', 'tfwp_blocks_flush', 'tfwp_cleanup', 'tfwp_export_cron', 'tfwp_vuln_check', 'tfwp_weekly_summary' );

	/** An event this many seconds past due means nothing is running the schedule. */
	const OVERDUE = 1200;

	/** Seconds between attempts, so a failing rescue is not retried on every request. */
	const THROTTLE = 300;

	const THROTTLE_KEY = 'tfwp_rescue_throttle';
	const STATE_OPTION = 'tfwp_rescue_state';
	const AJAX_ACTION  = 'tfwp_rescue';
	const LOCK_TTL     = 900;

	/** @var bool */
	private static $booted = false;

	public static function boot() {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		add_action( 'shutdown', array( __CLASS__, 'maybe_rescue' ), 1000 );
		add_action( 'wp_ajax_nopriv_' . self::AJAX_ACTION, array( __CLASS__, 'handle_loopback' ) );
		add_action( 'wp_ajax_' . self::AJAX_ACTION, array( __CLASS__, 'handle_loopback' ) );
	}

	/**
	 * The plugin's events that are due, oldest first.
	 *
	 * @param int $grace Seconds past due before an event counts.
	 * @return array[] Each {timestamp, hook, args, schedule}.
	 */
	public static function due( $grace = 0 ) {
		$crons = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		if ( ! is_array( $crons ) ) {
			return array();
		}

		$cutoff = time() - max( 0, (int) $grace );
		$due    = array();
		foreach ( $crons as $timestamp => $hooks ) {
			if ( (int) $timestamp > $cutoff || ! is_array( $hooks ) ) {
				continue;
			}
			foreach ( $hooks as $hook => $events ) {
				if ( ! in_array( $hook, self::HOOKS, true ) || ! is_array( $events ) ) {
					continue;
				}
				foreach ( $events as $event ) {
					$due[] = array(
						'timestamp' => (int) $timestamp,
						'hook'      => (string) $hook,
						'args'      => isset( $event['args'] ) && is_array( $event['args'] ) ? $event['args'] : array(),
						'schedule'  => isset( $event['schedule'] ) ? $event['schedule'] : false,
					);
				}
			}
		}

		return $due;
	}

	/**
	 * The plugin's tasks that are late enough to mean nothing ran them.
	 *
	 * @return array<string,int> Hook => seconds past due, the oldest event each.
	 */
	public static function overdue() {
		$late = array();
		foreach ( self::due( self::OVERDUE ) as $event ) {
			$hook          = $event['hook'];
			$late[ $hook ] = max( $late[ $hook ] ?? 0, time() - $event['timestamp'] );
		}
		return $late;
	}

	/**
	 * At the end of a request: is the scheduler dead, and should this request
	 * do something about it?
	 */
	public static function maybe_rescue() {
		if ( ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_installing() ) {
			return;
		}
		if ( defined( 'DOING_AJAX' ) && DOING_AJAX && isset( $_REQUEST['action'] ) && self::AJAX_ACTION === $_REQUEST['action'] ) { // phpcs:ignore WordPress.Security.NonceVerification
			return;
		}
		if ( ! apply_filters( 'tfwp_cron_rescue', true ) ) {
			return;
		}

		// Read from the cron array WordPress has already loaded: on a healthy
		// site this is the whole cost, a loop over a few entries in memory.
		if ( empty( self::due( self::OVERDUE ) ) ) {
			return;
		}

		if ( get_transient( self::THROTTLE_KEY ) ) {
			return;
		}
		set_transient( self::THROTTLE_KEY, time(), self::THROTTLE );

		if ( function_exists( 'fastcgi_finish_request' ) ) {
			// The visitor has their page; the rest of this process is ours.
			fastcgi_finish_request();
			self::run( 'after the response' );
			return;
		}

		// Elsewhere the visitor would wait for a feed download. Ask the site to
		// do it in a request of its own, and do not wait for the answer.
		wp_remote_post(
			admin_url( 'admin-ajax.php' ),
			array(
				'timeout'   => 0.01,
				'blocking'  => false,
				'sslverify' => (bool) apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- a WordPress core filter, applied the way core's own cron spawn does.
				'body'      => array(
					'action' => self::AJAX_ACTION,
					'token'  => self::token(),
				),
			)
		);
	}

	/**
	 * The request the site made to itself.
	 */
	public static function handle_loopback() {
		$token = isset( $_POST['token'] ) ? (string) wp_unslash( $_POST['token'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput

		// The token only says "this came from the site itself, recently". Even
		// with one, all a caller can do is make overdue work run once: the lock
		// and the due check below are what bound it.
		if ( '' === $token || ( ! hash_equals( self::token(), $token ) && ! hash_equals( self::token( -1 ), $token ) ) ) {
			status_header( 403 );
			exit;
		}

		self::run( 'in a request to itself' );
		exit;
	}

	/**
	 * Changes every five minutes, and cannot be derived without wp-config's salts.
	 *
	 * @param int $offset Windows before now.
	 */
	private static function token( $offset = 0 ) {
		return hash_hmac( 'sha256', 'tfwp-rescue|' . ( (int) floor( time() / 300 ) + (int) $offset ), wp_salt( 'nonce' ) );
	}

	/**
	 * Run what is due, the way wp-cron.php would have.
	 *
	 * @param string $how For the status screen.
	 * @return int Events run.
	 */
	public static function run( $how = '' ) {
		if ( ! class_exists( 'TFWP_Lock' ) ) {
			return 0;
		}

		$lock = TFWP_Lock::acquire( 'rescue', self::LOCK_TTL );
		if ( false === $lock ) {
			return 0;
		}

		if ( function_exists( 'ignore_user_abort' ) ) {
			ignore_user_abort( true );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 600 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}

		$ran = array();
		try {
			// Everything of ours that is due, not only what was overdue enough
			// to prove the scheduler dead: once it is known to be dead there is
			// no reason to leave the rest waiting.
			foreach ( self::due( 0 ) as $event ) {
				if ( false !== $event['schedule'] ) {
					wp_reschedule_event( $event['timestamp'], $event['schedule'], $event['hook'], $event['args'] );
				}
				wp_unschedule_event( $event['timestamp'], $event['hook'], $event['args'] );

				try {
					do_action_ref_array( $event['hook'], $event['args'] ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- runs this plugin's own scheduled hooks, taken from the cron array.
				} catch ( Throwable $e ) {
					// One task failing must not stop the others, or strand the lock.
					TFWP_Failsafe::log( 'rescue_error', array( 'reason' => TFWP_Failsafe::attributed( $event['hook'] . ': ' . substr( $e->getMessage(), 0, 200 ), 'system' ) ) );
				}
				$ran[] = $event['hook'];
			}
		} finally {
			TFWP_Lock::release( 'rescue', $lock );
		}

		if ( ! empty( $ran ) ) {
			$state = self::state();
			update_option(
				self::STATE_OPTION,
				array(
					'last_run' => time(),
					'runs'     => (int) $state['runs'] + 1,
					'hooks'    => array_values( array_unique( $ran ) ),
					'how'      => substr( (string) $how, 0, 40 ),
				),
				false
			);
		}

		return count( $ran );
	}

	/**
	 * @return array {last_run, runs, hooks[], how}
	 */
	public static function state() {
		$state = get_option( self::STATE_OPTION, array() );
		return array_merge(
			array(
				'last_run' => 0,
				'runs'     => 0,
				'hooks'    => array(),
				'how'      => '',
			),
			is_array( $state ) ? $state : array()
		);
	}

	/**
	 * Has the plugin had to do the scheduler's job in the last day?
	 */
	public static function recently_rescued() {
		$state = self::state();
		return (int) $state['last_run'] > time() - DAY_IN_SECONDS;
	}

	/**
	 * One line for the status screen.
	 */
	public static function summary() {
		$state = self::state();
		if ( (int) $state['last_run'] < 1 ) {
			return 'run by the site\'s scheduler; the plugin has never had to step in';
		}
		if ( ! self::recently_rescued() ) {
			return 'run by the site\'s scheduler';
		}
		return sprintf(
			'the site\'s scheduler is not running them, so the plugin is doing it on visits (%d times so far, last %s). A real cron entry is more dependable; see the README.',
			(int) $state['runs'],
			function_exists( 'wp_date' ) ? (string) wp_date( 'j M H:i', (int) $state['last_run'] ) : gmdate( 'j M H:i', (int) $state['last_run'] )
		);
	}
}
