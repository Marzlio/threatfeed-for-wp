<?php
/**
 * Shared jail behaviour: counting, thresholds, bans and escalation.
 *
 * A subclass supplies two things and nothing else: the WordPress hooks it
 * listens on, and the weight it gives to what it saw. How many hits are too
 * many, over what period, and how long the address is banned for all live here,
 * so the five jails behave identically and can be tuned from one screen.
 *
 * Hits carry a weight rather than being counted one apiece because the requests
 * differ wildly in intent. A single XML-RPC system.multicall can carry hundreds
 * of credential attempts, so it must not count the same as one wp.getPost, and
 * a login attempt against a username that does not exist says more than one
 * against a username that does.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

abstract class TFWP_Jail {

	/** @var array Defaults with any stored per-jail overrides applied. */
	protected $config;

	public function __construct() {
		$this->config = TFWP_Settings::jail( $this->name(), $this->defaults() );
	}

	/**
	 * Machine name. Doubles as the category reported upstream, so it has to stay
	 * one of the values the report API knows about.
	 *
	 * @return string
	 */
	abstract public function name();

	/**
	 * Human label for the admin screens.
	 *
	 * @return string
	 */
	abstract public function label();

	/**
	 * Attach the WordPress hooks this jail detects on.
	 */
	abstract public function register();

	/**
	 * One line on what trips this jail, for the settings screen.
	 *
	 * @return string
	 */
	public function description() {
		return '';
	}

	/**
	 * Tunables. Subclasses merge their own values over these.
	 *
	 * @return array
	 */
	public function defaults() {
		return array(
			'enabled'      => 1,
			'threshold'    => 10,
			'window'       => 300,    // 5 minutes
			'ban_ttl'      => 3600,   // 1 hour
			'ban_ttl_max'  => 604800, // 7 days
			'escalate'     => 4,
			'monitor_only' => 0,
		);
	}

	/**
	 * Category sent upstream. Anything the API does not know is normalised to
	 * "other" rather than rejected, which matters for jails added by a filter.
	 *
	 * @return string
	 */
	public function category() {
		$name = $this->name();
		return in_array( $name, TFWP_Reporter::CATEGORIES, true ) ? $name : 'other';
	}

	/**
	 * Is a trip of this jail worth telling the Threatfeed server about?
	 *
	 * True for a jail that recognises an attack. A jail that only recognises a
	 * nuisance to this one site says no.
	 *
	 * @return bool
	 */
	protected function reports_upstream() {
		return true;
	}

	/**
	 * Effective configuration, for the admin screens.
	 *
	 * @return array
	 */
	public function config_all() {
		return $this->config;
	}

	public function config( $key, $default = null ) {
		return array_key_exists( $key, $this->config ) ? $this->config[ $key ] : $default;
	}

	public function is_enabled() {
		return ! empty( $this->config['enabled'] );
	}

	public function threshold() {
		return max( 1, (int) $this->config( 'threshold', 10 ) );
	}

	/**
	 * Seconds of history the threshold is measured over.
	 *
	 * Floored at 30 seconds: a shorter window makes the jail depend on how fast
	 * the attacker's connection is rather than on what they are doing.
	 */
	public function window() {
		return max( 30, (int) $this->config( 'window', 300 ) );
	}

	public function ban_ttl() {
		return max( 60, (int) $this->config( 'ban_ttl', 3600 ) );
	}

	public function ban_ttl_max() {
		return max( $this->ban_ttl(), (int) $this->config( 'ban_ttl_max', 604800 ) );
	}

	/**
	 * Would a trip actually block traffic, or only be recorded?
	 *
	 * Kept as its own question rather than checked inline, because "observed and
	 * reported" and "banned" are genuinely different outcomes and monitor mode
	 * has to produce the first without the second. A jail can also be pinned to
	 * monitor on its own, which is useful for a noisy detector on a site that is
	 * otherwise enforcing.
	 */
	public function enforces() {
		if ( ! empty( $this->config['monitor_only'] ) ) {
			return false;
		}
		if ( TFWP_Failsafe::is_disabled() ) {
			return false;
		}
		return TFWP_Settings::is_enforcing();
	}

	/**
	 * Record one observation against an address.
	 *
	 * @param string $ip      Address, or '' for the current client.
	 * @param int    $weight  How much this observation counts for.
	 * @param string $context Coarse description for the audit trail: a kind of
	 *                        probe or request. Never a path, route, name or ID.
	 *
	 * @return bool True when this hit took the address over the threshold.
	 */
	protected function record_hit( $ip = '', $weight = 1, $context = '' ) {
		if ( ! $this->is_enabled() || TFWP_Failsafe::is_disabled() ) {
			return false;
		}

		$ip = ( is_string( $ip ) && '' !== $ip ) ? $ip : TFWP_IP::client_ip();
		if ( ! TFWP_IP::is_valid( $ip ) ) {
			return false;
		}

		// An allowlisted address leaves no trace at all. Recording hits for it
		// would fill the table with the office and the uptime monitor, and the
		// admin screens would show attacks that were never going to be acted on.
		if ( TFWP_Failsafe::is_allowlisted( $ip ) ) {
			return false;
		}

		if ( $this->is_exempt_user() ) {
			return false;
		}

		// From here on the unit is the actor: the address for IPv4, the /64 for
		// IPv6. The allowlist check above used the real address on purpose.
		$ip = TFWP_IP::actor( $ip );

		// Cap the weight so a bad filter or a hostile plugin cannot make one
		// observation trip every jail on the site.
		$weight = max( 1, min( 1000, (int) $weight ) );

		if ( ! TFWP_Jail_Manager::record_event( $ip, $this->name(), $weight, $context ) ) {
			return false;
		}

		$total = TFWP_Jail_Manager::weight_since( $ip, $this->name(), time() - $this->window() );
		if ( $total < $this->threshold() ) {
			return false;
		}

		return $this->trip( $ip, $total, $context );
	}

	/**
	 * The threshold has been passed: ban, or record what would have happened.
	 *
	 * @return bool
	 */
	protected function trip( $ip, $total, $context = '' ) {
		// A reverse proxy the plugin has not been told about makes every visitor
		// look like the load balancer. Refusing to act on a non-public address is
		// what stops that misconfiguration from taking the site offline.
		if ( ! TFWP_IP::is_public( $ip ) ) {
			$this->log_throttled(
				'jail_skipped_private',
				array(
					'ip'   => $ip,
					'jail' => $this->name(),
					'note' => 'Threshold reached by a non-public address; check TFWP_TRUSTED_PROXIES and TFWP_CLIENT_IP_HEADER.',
					'uri'  => '',
				)
			);
			return false;
		}

		// One trip per ban. Without this every further hit from an address that is
		// already jailed would bump its strike count and re-report it, which in
		// monitor mode (where nothing is blocked) means every single request.
		if ( $this->already_tripped( $ip ) ) {
			return false;
		}

		$prior   = TFWP_Jail_Manager::strikes( $ip );
		$ttl     = $this->ban_ttl_for( $prior );
		$reason  = $this->reason( $total, $context );
		$enforce = $this->enforces();

		$evidence = array(
			'jail'      => $this->name(),
			'weight'    => (int) $total,
			'threshold' => $this->threshold(),
			'window'    => $this->window(),
			'strikes'   => $prior + 1,
			'mode'      => $enforce ? 'enforce' : 'monitor',
		);
		if ( '' !== (string) $context ) {
			$evidence['context'] = substr( (string) $context, 0, 255 );
		}

		$this->mark_tripped( $ip, $ttl );

		$banned = false;
		if ( $enforce ) {
			$banned = null !== TFWP_Jail_Manager::ban( $ip, $this->name(), $reason, $ttl );
		} else {
			// Nothing is blocked, so the ban table stays empty: the firewall reads
			// it directly and a row there would mean a block. The audit log is
			// where monitor-mode trips are visible.
			TFWP_Failsafe::log(
				'jail_would_ban',
				array(
					'ip'      => $ip,
					'jail'    => $this->name(),
					'reason'  => $reason,
					'ttl'     => $ttl,
					'strikes' => $prior + 1,
					// The log would otherwise add the path that was requested.
					'uri'     => '',
				)
			);
		}

		TFWP_WP_Day::trip( $evidence['jail'] );

		// Reporting is deliberately independent of enforcement. A site in monitor
		// mode is still a useful sensor, and corroboration from several sites is
		// what promotes an address to the shared feed.
		if ( $this->reports_upstream() ) {
			TFWP_Reporter::queue( $ip, $this->category(), $reason, $evidence );
		}

		// Start the next window from zero. Otherwise the hits that caused this ban
		// would still be inside the window when it expires and the address would
		// be re-banned by its first request back.
		TFWP_Jail_Manager::clear_events( $ip, $this->name() );

		/**
		 * Fires when a jail passes its threshold, in either mode.
		 *
		 * @param string    $ip
		 * @param TFWP_Jail $jail
		 * @param array     $evidence
		 */
		do_action( 'tfwp_jail_tripped', $ip, $this, $evidence );

		// Last, because refusing ends the request.
		if ( $banned ) {
			TFWP_Firewall::refuse_tripped( $ip );
		}

		return true;
	}

	/**
	 * Ban length for an address that has been banned $prior times before.
	 *
	 * Repeat offenders get geometrically longer bans: someone who comes straight
	 * back after an hour is not going to be discouraged by another hour.
	 */
	public function ban_ttl_for( $prior ) {
		$ttl    = $this->ban_ttl();
		$max    = $this->ban_ttl_max();
		$factor = max( 1, (int) $this->config( 'escalate', 4 ) );
		$prior  = max( 0, (int) $prior );

		// Bounded loop rather than pow(): eight doublings is far past the cap
		// already, and an integer overflow here would produce a ban that expires
		// in the past.
		$rounds = min( $prior, 8 );
		for ( $i = 0; $i < $rounds; $i++ ) {
			$ttl *= $factor;
			if ( $ttl >= $max ) {
				break;
			}
		}

		return (int) min( $ttl, $max );
	}

	protected function reason( $total, $context = '' ) {
		$reason = sprintf(
			'%s: weight %d over %ds (threshold %d)',
			$this->name(),
			(int) $total,
			$this->window(),
			$this->threshold()
		);
		if ( '' !== (string) $context ) {
			$reason .= ' [' . $context . ']';
		}
		return substr( $reason, 0, 255 );
	}

	/* ------------------------------------------------------------- internals */

	/**
	 * Administrators are never jailed.
	 *
	 * The worst outcome for this plugin is locking the owner out of their own
	 * site, and an administrator poking at /.env or failing a login is not the
	 * threat model. Anyone who has already reached administrator has no need to
	 * brute-force anything.
	 */
	protected function is_exempt_user() {
		if ( ! function_exists( 'is_user_logged_in' ) || ! is_user_logged_in() ) {
			return false;
		}
		return current_user_can( 'manage_options' );
	}

	private function trip_key( $ip ) {
		return 'tfwp_trip_' . md5( $this->name() . '|' . $ip );
	}

	private function already_tripped( $ip ) {
		if ( false !== get_transient( $this->trip_key( $ip ) ) ) {
			return true;
		}
		$ban = TFWP_Jail_Manager::active_ban( $ip );
		return null !== $ban;
	}

	private function mark_tripped( $ip, $ttl ) {
		// Capped at a day so the guard cannot outlive its usefulness on a site
		// with very long bans, where the ban row is the authority anyway.
		set_transient( $this->trip_key( $ip ), time(), (int) min( max( 60, $ttl ), 86400 ) );
	}

	/**
	 * Log at most once an hour per address and action, so a flood of hits from a
	 * misconfigured proxy cannot itself become the problem.
	 */
	protected function log_throttled( $action, array $data ) {
		$ip  = isset( $data['ip'] ) ? (string) $data['ip'] : '';
		$key = 'tfwp_jlog_' . md5( $action . '|' . $this->name() . '|' . $ip );
		if ( false !== get_transient( $key ) ) {
			return;
		}
		set_transient( $key, 1, 3600 );
		TFWP_Failsafe::log( $action, $data );
	}

	/**
	 * Request path, lowercased, without the query string.
	 */
	protected function request_path() {
		if ( empty( $_SERVER['REQUEST_URI'] ) ) {
			return '';
		}
		$uri = (string) wp_unslash( $_SERVER['REQUEST_URI'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput

		// The query and fragment are cut by hand rather than with wp_parse_url(),
		// because a URI that starts with two slashes parses as a host: that would
		// turn //wp-content/uploads/shell.php into /uploads/shell.php and lose the
		// segment the probe list matches on.
		$path = substr( $uri, 0, strcspn( $uri, '?#' ) );

		// Some proxies forward the absolute form of the request line.
		if ( preg_match( '#^[a-z][a-z0-9+.\-]*://[^/]*(/.*)?$#i', $path, $matches ) ) {
			$path = isset( $matches[1] ) ? $matches[1] : '/';
		}

		// Undo the %2e/%2f encoding used to slip a probe past a plain string
		// match, then collapse repeated slashes.
		$path = rawurldecode( $path );
		$path = preg_replace( '#/+#', '/', $path );
		if ( '' === $path || '/' !== $path[0] ) {
			$path = '/' . $path;
		}

		return strtolower( substr( $path, 0, 512 ) );
	}

	protected function request_method() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		return preg_match( '/^[A-Z]{3,10}$/', $method ) ? $method : '';
	}
}
