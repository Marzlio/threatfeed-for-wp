<?php
/**
 * Username enumeration.
 *
 * Two probes, both of which turn a numeric user ID into a login name, which is
 * half of a credential pair:
 *
 *   /?author=1        WordPress answers with a canonical redirect to
 *                     /author/<login>/, so the response header leaks the name.
 *   /wp-json/wp/v2/users  returns every author of a published post, with slugs.
 *
 * Neither is a vulnerability on its own, and neither is worth blocking a single
 * request for -- but walking the IDs is the reconnaissance step before a login
 * spray, and it is the cheapest thing on the site to spot.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_User_Enum extends TFWP_Jail {

	public function name() {
		return 'user_enum';
	}

	public function label() {
		return 'Username enumeration';
	}

	public function description() {
		return 'Fires on ?author=N redirect probes and anonymous requests to the REST users endpoint.';
	}

	public function defaults() {
		return array_merge(
			parent::defaults(),
			array(
				// Five in ten minutes. Some themes and blocks do read the users
				// endpoint anonymously, so this is set above the one or two calls a
				// page render might make and well below walking the ID space.
				'threshold'   => 5,
				'window'      => 600,
				'ban_ttl'     => 21600,  // 6 hours
				'ban_ttl_max' => 604800, // 7 days
			)
		);
	}

	public function register() {
		// Ahead of redirect_canonical (priority 10), which is what performs the
		// redirect that leaks the login name.
		add_action( 'template_redirect', array( $this, 'on_author_probe' ), 1 );
		add_filter( 'rest_pre_dispatch', array( $this, 'on_rest_request' ), 10, 3 );
	}

	public function on_author_probe() {
		if ( ! isset( $_GET['author'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return;
		}

		$author = wp_unslash( $_GET['author'] ); // phpcs:ignore WordPress.Security
		if ( ! is_scalar( $author ) || ! preg_match( '/^\d{1,10}$/', (string) $author ) ) {
			return;
		}

		// With plain permalinks ?author=N is a URL the site generates itself, so it
		// says nothing. It is only a probe when the site has pretty permalinks and
		// would never have produced that link.
		if ( '' === (string) get_option( 'permalink_structure' ) ) {
			return;
		}

		$this->record_hit( '', 1, 'author=' . (int) $author );
	}

	/**
	 * @param mixed           $result  Response to replace the request with, if any.
	 * @param WP_REST_Server  $server
	 * @param WP_REST_Request $request
	 *
	 * @return mixed Untouched.
	 */
	public function on_rest_request( $result, $server = null, $request = null ) {
		unset( $server );

		// Only real HTTP requests. rest_do_request() is used internally by the
		// block editor and by plugins, and those calls are not visitor traffic.
		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
			return $result;
		}
		if ( ! $request instanceof WP_REST_Request ) {
			return $result;
		}

		// An editor listing users is doing its job; only anonymous reads count.
		if ( is_user_logged_in() ) {
			return $result;
		}

		$route = (string) $request->get_route();
		if ( ! preg_match( '#^/wp/v2/users(/|$|\?)#', $route ) ) {
			return $result;
		}

		$this->record_hit( '', 1, 'rest=' . substr( $route, 0, 100 ) );

		return $result;
	}
}
