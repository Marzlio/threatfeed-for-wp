<?php
/**
 * Failed logins.
 *
 * wp_login_failed is the one hook every authentication path ends up at: the
 * login form, XML-RPC's wp.getUsersBlogs, application passwords and anything
 * else calling wp_authenticate(). Hooking there instead of the login form means
 * a password spray over XML-RPC is counted by this jail as well.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_Login_Fail extends TFWP_Jail {

	public function name() {
		return 'login_fail';
	}

	public function label() {
		return 'Failed logins';
	}

	public function description() {
		return 'Counts failed authentication attempts from the login form, XML-RPC and application passwords.';
	}

	public function defaults() {
		return array_merge(
			parent::defaults(),
			array(
				// Five attempts in five minutes: enough for someone who has genuinely
				// forgotten which of their passwords it was, well under what any
				// credential-stuffing run needs.
				'threshold'           => 5,
				'window'              => 300,
				'ban_ttl'             => 3600,   // 1 hour
				'ban_ttl_max'         => 604800, // 7 days
				// A username that does not exist on this site cannot be a customer
				// mistyping their password; it came off a list.
				'unknown_user_weight' => 2,
			)
		);
	}

	public function register() {
		// The $error argument only exists from WordPress 5.4, hence the default.
		add_action( 'wp_login_failed', array( $this, 'on_login_failed' ), 10, 2 );
	}

	/**
	 * @param string        $username Login or email that was tried.
	 * @param WP_Error|null $error    Why it failed.
	 */
	public function on_login_failed( $username, $error = null ) {
		unset( $error );

		$username = is_string( $username ) ? $username : '';
		$context  = 'user=' . $this->safe_username( $username );

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			$context .= ' via=xmlrpc';
		} elseif ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			$context .= ' via=rest';
		}

		$this->record_hit( '', $this->weight_for( $username ), $context );
	}

	/**
	 * Two queries at most, and only on a request that has already failed to
	 * authenticate, so the extra lookup costs nothing on a healthy site.
	 */
	private function weight_for( $username ) {
		$heavy = max( 1, (int) $this->config( 'unknown_user_weight', 2 ) );

		if ( '' === $username ) {
			return $heavy;
		}
		if ( get_user_by( 'login', $username ) ) {
			return 1;
		}
		if ( false !== strpos( $username, '@' ) && get_user_by( 'email', $username ) ) {
			return 1;
		}

		return $heavy;
	}

	/**
	 * The username ends up in the audit log and the admin screens, and it is
	 * attacker-controlled, so keep it short and printable.
	 */
	private function safe_username( $username ) {
		$username = preg_replace( '/[^\x20-\x7E]/', '', $username );
		$username = str_replace( array( '[', ']' ), '', (string) $username );
		return substr( $username, 0, 60 );
	}
}
