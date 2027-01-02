<?php
/**
 * REST API abuse.
 *
 * Keyed on authentication failures, not on 4xx generally. The REST API answers
 * 400 all day long for legitimate reasons -- a search form posting a bad
 * parameter, a block asking for a post that has been deleted -- and counting
 * those would eventually ban a real visitor. What matters here is an anonymous
 * caller being turned away from an endpoint that requires a login, repeatedly:
 * that is someone walking the route list looking for one that is misconfigured,
 * or trying credentials against an application-password endpoint.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_REST_Abuse extends TFWP_Jail {

	public function name() {
		return 'rest_abuse';
	}

	public function label() {
		return 'REST API abuse';
	}

	public function description() {
		return 'Counts anonymous requests rejected by endpoints that require authentication, weighting writes above reads.';
	}

	public function defaults() {
		return array_merge(
			parent::defaults(),
			array(
				// Ten in five minutes. A misbehaving front-end script can produce a
				// handful of these, so the threshold sits above that; a route scan
				// produces hundreds.
				'threshold'    => 10,
				'window'       => 300,
				'ban_ttl'      => 3600,   // 1 hour
				'ban_ttl_max'  => 604800, // 7 days
				// An anonymous write that gets refused is an exploit attempt, not a
				// misconfigured widget.
				'write_weight' => 3,
			)
		);
	}

	public function register() {
		// After dispatch, because the status and error code are what distinguish an
		// authentication refusal from an ordinary bad request.
		add_filter( 'rest_post_dispatch', array( $this, 'on_dispatch' ), 10, 3 );
	}

	/**
	 * @param WP_HTTP_Response $response
	 * @param WP_REST_Server   $server
	 * @param WP_REST_Request  $request
	 *
	 * @return WP_HTTP_Response Untouched.
	 */
	public function on_dispatch( $response, $server = null, $request = null ) {
		unset( $server );

		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
			return $response;
		}
		if ( ! $response instanceof WP_HTTP_Response || ! $request instanceof WP_REST_Request ) {
			return $response;
		}

		// A logged-in user hitting a wall is a capability problem for the site
		// owner to look at, not an attack to ban an address for.
		if ( is_user_logged_in() ) {
			return $response;
		}

		$status = (int) $response->get_status();
		if ( 401 !== $status && 403 !== $status ) {
			return $response;
		}

		$code = '';
		$data = $response->get_data();
		if ( is_array( $data ) && isset( $data['code'] ) && is_string( $data['code'] ) ) {
			$code = strtolower( $data['code'] );
		}

		if ( ! $this->is_auth_failure( $code ) ) {
			return $response;
		}

		$method = $this->request_method();
		$weight = 1;
		if ( in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true ) ) {
			$weight = max( 1, (int) $this->config( 'write_weight', 3 ) );
		}

		// Read or write is all the trail needs: not the route, method or code.
		$writes = in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true );
		$this->record_hit( '', $weight, $writes ? 'refused=write' : 'refused=read' );

		return $response;
	}

	/**
	 * Does this error code mean "you are not allowed in", as opposed to "your
	 * request was malformed"?
	 */
	private function is_auth_failure( $code ) {
		if ( '' === $code ) {
			// A 401 with no code at all is still an authentication challenge; a bare
			// 403 could be anything, so it is left alone.
			return false;
		}

		$needles = array(
			'rest_forbidden',
			'rest_not_logged_in',
			'rest_cannot_',
			'rest_user_cannot_',
			'rest_unauthorized',
			'rest_login_required',
			'_cannot_',
			'invalid_username',
			'incorrect_password',
			'invalid_application_password',
			'application_passwords_disabled',
		);

		/**
		 * Error code fragments that mark a REST response as an authentication refusal.
		 *
		 * @param string[] $needles
		 * @param string   $code
		 */
		$needles = (array) apply_filters( 'tfwp_rest_auth_error_codes', $needles, $code );

		foreach ( $needles as $needle ) {
			if ( false !== strpos( $code, (string) $needle ) ) {
				return true;
			}
		}

		return false;
	}
}
