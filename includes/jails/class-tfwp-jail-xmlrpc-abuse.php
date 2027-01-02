<?php
/**
 * XML-RPC abuse.
 *
 * Credential failures over XML-RPC are already counted by the login_fail jail,
 * because wp_authenticate() fires wp_login_failed wherever it is called from.
 * What that jail cannot see is the amplification: system.multicall lets one HTTP
 * request carry hundreds of method calls, which is how XML-RPC brute forcing
 * stays under every per-request rate limit. This jail exists to price that in.
 *
 * WordPress fires xmlrpc_call from inside each method it implements, and
 * system.multicall is inherited from IXR_Server, so the outer call usually does
 * not fire the action at all -- the inner ones do. Counting how many calls one
 * request makes therefore detects the batch whether or not the outer name is
 * ever seen, and the weight map handles the case where it is.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_XMLRPC_Abuse extends TFWP_Jail {

	/** Methods worth naming in the trail, by what they are for. */
	const KINDS = array(
		'system.multicall'                 => 'batch',
		'pingback.ping'                    => 'pingback',
		'pingback.extensions.getPingbacks' => 'pingback',
		'wp.getUsersBlogs'                 => 'sign-in',
		'blogger.getUsersBlogs'            => 'sign-in',
		'metaWeblog.getUsersBlogs'         => 'sign-in',
	);

	/** @var int Calls seen in this request. */
	private $calls = 0;

	/** @var int Weight accumulated but not yet written. */
	private $pending = 0;

	/** @var string Coarse kind of the calls seen, for the audit trail. */
	private $kind = 'other';

	/** @var bool */
	private $flush_hooked = false;

	/** @var int|null Weight already counted in the window before this request. */
	private $prior = null;

	/** @var bool Whether this request has been counted early to refuse it. */
	private $flushed_early = false;

	public function name() {
		return 'xmlrpc_abuse';
	}

	public function label() {
		return 'XML-RPC abuse';
	}

	public function description() {
		return 'Counts XML-RPC calls, weighting system.multicall batches and pingbacks far above ordinary calls.';
	}

	public function defaults() {
		return array_merge(
			parent::defaults(),
			array(
				// Thirty weighted points in five minutes. An ordinary call is worth
				// one, so a legitimate client (Jetpack, the mobile app) has plenty of
				// room, while two multicall batches or a pingback flood trip it.
				'threshold'    => 30,
				'window'       => 300,
				'ban_ttl'      => 3600,   // 1 hour
				'ban_ttl_max'  => 604800, // 7 days
				'weights'      => array(
					'system.multicall'                 => 15,
					'pingback.ping'                    => 5,
					'pingback.extensions.getPingbacks' => 5,
					'wp.getUsersBlogs'                 => 3,
					'blogger.getUsersBlogs'            => 3,
					'metaWeblog.getUsersBlogs'         => 3,
				),
				// Calls in a single request before it is treated as a batch. Real
				// clients do make small multicalls, so this is not set at two.
				'batch_calls'  => 4,
				'batch_weight' => 15,
			)
		);
	}

	public function register() {
		// One accepted argument, not three: the $args and $server parameters were
		// only added in WordPress 5.7 and asking for them on 5.8's predecessors
		// would warn on every call.
		add_action( 'xmlrpc_call', array( $this, 'on_call' ), 10, 1 );
	}

	/**
	 * @param string $method Method name, e.g. wp.getUsersBlogs.
	 */
	public function on_call( $method ) {
		$method = is_string( $method ) ? substr( $method, 0, 60 ) : '';

		++$this->calls;
		if ( isset( self::KINDS[ $method ] ) ) {
			$this->kind = self::KINDS[ $method ];
		}
		$this->pending += $this->weight_for( $method );

		$trigger = max( 2, (int) $this->config( 'batch_calls', 4 ) );
		if ( $this->calls === $trigger ) {
			// The request has stopped looking like a client doing one thing and
			// started looking like a batch, which is the whole point of multicall
			// for an attacker.
			$this->pending += max( 1, (int) $this->config( 'batch_weight', 15 ) );
		}

		// Writing one row per inner call would mean five hundred inserts for one
		// multicall, so the weight is accumulated and written once. It is flushed
		// early if it could already trip the jail, so that an amplified request is
		// acted on even if the process dies before shutdown.
		if ( $this->pending >= $this->threshold() ) {
			$this->flush();
			return;
		}

		// Calls spread over several requests reach the threshold too. Waiting for
		// shutdown would serve the request that did it, so an enforcing jail
		// counts that one now. Once: an address that cannot be banned must not
		// cost a row for every call in a batch.
		if ( ! $this->flushed_early && $this->enforces() && $this->prior_weight() + $this->pending >= $this->threshold() ) {
			$this->flushed_early = true;
			$this->flush();
			return;
		}

		if ( ! $this->flush_hooked ) {
			$this->flush_hooked = true;
			add_action( 'shutdown', array( $this, 'flush' ), 1 );
		}
	}

	/**
	 * Write the accumulated weight for this request.
	 */
	public function flush() {
		if ( $this->pending < 1 ) {
			return;
		}

		$weight        = $this->pending;
		$this->pending = 0;

		$this->record_hit( '', $weight, sprintf( 'calls=%d kind=%s', $this->calls, $this->kind ) );
	}

	private function prior_weight() {
		if ( null === $this->prior ) {
			$this->prior = (int) TFWP_Jail_Manager::weight_since( TFWP_IP::client_ip(), $this->name(), time() - $this->window() );
		}
		return $this->prior;
	}

	private function weight_for( $method ) {
		$weights = $this->config( 'weights', array() );
		if ( is_array( $weights ) && isset( $weights[ $method ] ) ) {
			return max( 1, (int) $weights[ $method ] );
		}
		return 1;
	}
}
