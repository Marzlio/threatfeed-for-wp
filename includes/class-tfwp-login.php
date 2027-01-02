<?php
/**
 * Login hardening.
 *
 * The jails stop an address that guesses too often. This is for the guess that
 * is right: a password reused from a breached site works on the first attempt
 * and trips nothing. Three things, each switched on by itself:
 *
 *   Two-factor codes   A user adds the site to an authenticator app. A password
 *                      alone then no longer signs them in.
 *   A challenge        Cloudflare Turnstile on the login, registration and
 *                      lost-password forms, for sites being worked over by a
 *                      botnet with more addresses than any ban list.
 *   Plain messages     "The username or password is incorrect" instead of
 *                      saying which, how many attempts are left, and how long a
 *                      lockout lasts.
 *
 * The kill switch turns off the challenge and the messages with the rest of the
 * plugin, but not two-factor: it is pulled when the firewall is turning the
 * wrong people away, and that must not leave accounts open to a password
 * alone. TFWP_DISABLE_2FA switches two-factor off, so a lost phone still needs
 * no database access to recover from.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Login {

	const META_SECRET  = 'tfwp_2fa_secret';
	const META_PENDING = 'tfwp_2fa_pending';
	const META_ENABLED = 'tfwp_2fa_enabled';
	const META_BACKUP  = 'tfwp_2fa_backup';
	const META_STEP    = 'tfwp_2fa_last_step';

	/** Site-wide flag: does anyone have two-factor on? Decides whether the login form shows the field. */
	const IN_USE_OPTION = 'tfwp_2fa_in_use';

	const CODE_FIELD = 'tfwp_2fa_code';

	const STEP         = 30;
	const DIGITS       = 6;
	const BACKUP_CODES = 8;

	/** Wrong codes allowed per account before it is refused for a while. */
	const CODE_ATTEMPTS = 10;
	const CODE_LOCKOUT  = 900;

	const TURNSTILE_FIELD  = 'cf-turnstile-response';
	const TURNSTILE_VERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
	const TURNSTILE_SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js';

	/** @var bool Set when this request authenticated with an application password. */
	private static $app_password = false;

	/** @var bool */
	private static $booted = false;

	public static function boot() {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		// Profile screens stay available with the kill switch on, so a user can
		// still see and change their own setup.
		add_action( 'show_user_profile', array( __CLASS__, 'render_profile' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'render_profile' ) );
		add_action( 'user_profile_update_errors', array( __CLASS__, 'save_profile' ), 10, 3 );
		add_action( 'admin_notices', array( __CLASS__, 'backup_codes_notice' ) );
		add_filter( 'manage_users_columns', array( __CLASS__, 'users_column' ) );
		add_filter( 'manage_users_custom_column', array( __CLASS__, 'users_column_value' ), 10, 3 );

		// Two-factor, before the kill switch is looked at: 40 is after the
		// password check, so a code is only asked of someone who already knows
		// the password.
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'note_app_password' ) );
		add_filter( 'authenticate', array( __CLASS__, 'check_second_factor' ), 40, 3 );
		add_action( 'login_form', array( __CLASS__, 'login_fields' ) );

		if ( TFWP_Failsafe::is_disabled() ) {
			return;
		}

		// 15: before the password is checked, so a bot that fails the challenge
		// never gets to test a credential. 100: last, to reword.
		add_filter( 'authenticate', array( __CLASS__, 'check_challenge' ), 15, 3 );
		add_filter( 'authenticate', array( __CLASS__, 'plain_errors' ), 100, 3 );

		add_action( 'lostpassword_form', array( __CLASS__, 'challenge_field' ) );
		add_action( 'register_form', array( __CLASS__, 'challenge_field' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'login_scripts' ) );
		add_action( 'lostpassword_post', array( __CLASS__, 'check_lostpassword' ) );
		add_filter( 'registration_errors', array( __CLASS__, 'check_registration' ) );
		add_filter( 'login_errors', array( __CLASS__, 'attempts_left' ) );

		if ( TFWP_Settings::get( 'xmlrpc_off', 0 ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false', 100 );
		}

		// After the user_enum jail on both hooks, so it still counts the attempt,
		// and before redirect_canonical, which puts the login name in a URL.
		if ( TFWP_Settings::get( 'close_user_enum', 0 ) ) {
			add_action( 'template_redirect', array( __CLASS__, 'close_author_probe' ), 2 );
			add_filter( 'rest_pre_dispatch', array( __CLASS__, 'close_user_list' ), 11, 3 );
		}
	}

	/* ================================================ username listings */

	/**
	 * Answer "not found" to a signed-out request for an author by number.
	 *
	 * Any value with a digit in it, because WordPress strips the other
	 * characters and reads what is left; and POST as well as GET, which it also
	 * reads. No theme template runs, so nothing about the author is printed.
	 */
	public static function close_author_probe() {
		// phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only tested for a digit.
		$author = isset( $_GET['author'] ) ? $_GET['author'] : ( isset( $_POST['author'] ) ? $_POST['author'] : null );

		if ( null === $author || is_user_logged_in() ) {
			return;
		}
		if ( ! is_array( $author ) && ! preg_match( '/\d/', (string) $author ) ) {
			return;
		}

		nocache_headers();
		wp_die( 'Page not found.', 'Page not found', array( 'response' => 404 ) );
	}

	/**
	 * Refuse the REST users listing, and single users, to signed-out visitors.
	 *
	 * The error code is the plugin's own so that the REST API abuse jail does
	 * not count these as well.
	 *
	 * @param mixed           $result
	 * @param WP_REST_Server  $server
	 * @param WP_REST_Request $request
	 * @return mixed
	 */
	public static function close_user_list( $result, $server = null, $request = null ) {
		unset( $server );

		// Real HTTP requests only: WordPress and plugins read users internally.
		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST || ! $request instanceof WP_REST_Request ) {
			return $result;
		}
		if ( is_user_logged_in() || ! in_array( $request->get_method(), array( 'GET', 'HEAD' ), true ) ) {
			return $result;
		}
		// Case-insensitive, as WordPress matches its routes.
		if ( ! preg_match( '#^/wp/v2/users(/\d+)?/?$#i', (string) $request->get_route() ) ) {
			return $result;
		}

		return new WP_Error( 'tfwp_user_list_closed', 'Signed-out visitors cannot list users on this site.', array( 'status' => 401 ) );
	}

	/**
	 * Is there an XML-RPC endpoint on this site that still accepts logins?
	 *
	 * @return bool
	 */
	public static function xmlrpc_open() {
		return ( ! TFWP_Settings::get( 'xmlrpc_off', 0 ) || TFWP_Failsafe::is_disabled() )
			&& (bool) apply_filters( 'xmlrpc_enabled', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's filter, read the way core does.
	}

	public static function note_app_password() {
		self::$app_password = true;
	}

	/* ============================================================== TOTP */

	/**
	 * A new shared secret: 20 random bytes, as the base32 an authenticator app takes.
	 *
	 * @return string
	 */
	public static function new_secret() {
		try {
			$bytes = random_bytes( 20 );
		} catch ( Exception $e ) {
			$bytes = '';
			for ( $i = 0; $i < 20; $i++ ) {
				$bytes .= chr( wp_rand( 0, 255 ) );
			}
		}
		return self::base32_encode( $bytes );
	}

	public static function base32_encode( $bytes ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits     = '';
		$length   = strlen( $bytes );
		for ( $i = 0; $i < $length; $i++ ) {
			$bits .= str_pad( decbin( ord( $bytes[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= $alphabet[ bindec( str_pad( $chunk, 5, '0', STR_PAD_RIGHT ) ) ];
		}
		return $out;
	}

	public static function base32_decode( $text ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$text     = strtoupper( preg_replace( '/[^A-Za-z2-7]/', '', (string) $text ) );
		$bits     = '';
		$length   = strlen( $text );
		for ( $i = 0; $i < $length; $i++ ) {
			$bits .= str_pad( decbin( strpos( $alphabet, $text[ $i ] ) ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $chunk ) {
			if ( 8 === strlen( $chunk ) ) {
				$out .= chr( bindec( $chunk ) );
			}
		}
		return $out;
	}

	/**
	 * The code for one time step (RFC 6238, SHA-1, six digits: what every
	 * authenticator app implements).
	 *
	 * @param string $secret Base32.
	 * @param int    $step   Unix time divided by thirty.
	 * @return string
	 */
	public static function code_at( $secret, $step ) {
		$key = self::base32_decode( $secret );
		if ( '' === $key ) {
			return '';
		}

		$counter = pack( 'N2', 0, (int) $step );
		$hash    = hash_hmac( 'sha1', $counter, $key, true );
		$offset  = ord( $hash[19] ) & 0x0f;
		$value   = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ord( $hash[ $offset + 1 ] ) << 16 )
			| ( ord( $hash[ $offset + 2 ] ) << 8 )
			| ord( $hash[ $offset + 3 ] );

		return str_pad( (string) ( $value % ( 10 ** self::DIGITS ) ), self::DIGITS, '0', STR_PAD_LEFT );
	}

	/**
	 * Which time step a code belongs to, allowing a clock half a minute out
	 * either way.
	 *
	 * @param string $secret
	 * @param string $code
	 * @param int    $now    Unix time; 0 for the present.
	 * @return int The matching step, or 0 for no match.
	 */
	public static function matching_step( $secret, $code, $now = 0 ) {
		$code = preg_replace( '/\D/', '', (string) $code );
		if ( self::DIGITS !== strlen( $code ) ) {
			return 0;
		}

		$current = (int) floor( ( $now > 0 ? $now : time() ) / self::STEP );
		foreach ( array( 0, -1, 1 ) as $drift ) {
			$expected = self::code_at( $secret, $current + $drift );
			if ( '' !== $expected && hash_equals( $expected, $code ) ) {
				return $current + $drift;
			}
		}

		return 0;
	}

	/* ------------------------------------------------------ secret storage */

	/**
	 * The key secrets are encrypted under.
	 *
	 * From wp-config, not the database, so a copy of the database alone does
	 * not hand over every user's second factor.
	 */
	private static function storage_key() {
		$material = ( defined( 'TFWP_2FA_KEY' ) && TFWP_2FA_KEY ) ? (string) TFWP_2FA_KEY : wp_salt( 'secure_auth' );
		return hash( 'sha256', 'tfwp-2fa|' . $material, true );
	}

	public static function seal( $secret ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return 'plain:' . $secret;
		}
		try {
			$iv = random_bytes( 12 );
		} catch ( Exception $e ) {
			return 'plain:' . $secret;
		}
		$tag    = '';
		$cipher = openssl_encrypt( $secret, 'aes-256-gcm', self::storage_key(), OPENSSL_RAW_DATA, $iv, $tag );
		if ( false === $cipher ) {
			return 'plain:' . $secret;
		}
		return 'gcm:' . base64_encode( $iv . $tag . $cipher ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions
	}

	/**
	 * @param string $stored
	 * @return string The secret, or '' when it cannot be read.
	 */
	public static function unseal( $stored ) {
		$stored = (string) $stored;
		if ( 0 === strpos( $stored, 'plain:' ) ) {
			return substr( $stored, 6 );
		}
		if ( 0 !== strpos( $stored, 'gcm:' ) || ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}
		$raw = base64_decode( substr( $stored, 4 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions
		if ( false === $raw || strlen( $raw ) < 29 ) {
			return '';
		}
		$secret = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', self::storage_key(), OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ) );
		return false === $secret ? '' : $secret;
	}

	/* --------------------------------------------------------- user state */

	/**
	 * Is two-factor enforced at all on this site right now?
	 */
	public static function two_factor_active() {
		return ! ( defined( 'TFWP_DISABLE_2FA' ) && TFWP_DISABLE_2FA );
	}

	/**
	 * A current code from this user, for a change that weakens their sign-in.
	 * Shares the wrong-code allowance with the login form.
	 *
	 * @param int    $user_id Whose code is wanted.
	 * @param string $code    What was typed.
	 * @return string Empty when accepted, otherwise why not.
	 */
	public static function confirm_code( $user_id, $code ) {
		$fail_key = 'tfwp_2fa_fail_' . (int) $user_id;
		$failures = (int) get_transient( $fail_key );
		if ( $failures >= self::CODE_ATTEMPTS ) {
			return 'too many wrong codes. Wait fifteen minutes and try again.';
		}
		if ( '' === $code ) {
			return 'enter a current code from your authenticator app, or a backup code.';
		}
		if ( self::verify( $user_id, $code ) ) {
			delete_transient( $fail_key );
			return '';
		}
		set_transient( $fail_key, $failures + 1, self::CODE_LOCKOUT );
		return 'that code is not right. Each code works once, so wait for the next one if you have just used it.';
	}

	public static function is_enrolled( $user_id ) {
		return (bool) get_user_meta( (int) $user_id, self::META_ENABLED, true );
	}

	/**
	 * Switch two-factor off for a user and forget everything about it.
	 *
	 * @param int $user_id
	 */
	public static function disable_for( $user_id ) {
		$user_id = (int) $user_id;
		foreach ( array( self::META_SECRET, self::META_PENDING, self::META_ENABLED, self::META_BACKUP, self::META_STEP ) as $key ) {
			delete_user_meta( $user_id, $key );
		}
		delete_transient( 'tfwp_2fa_fail_' . $user_id );
		self::refresh_in_use();
	}

	/**
	 * How many users have two-factor on.
	 *
	 * @return int
	 */
	public static function enrolled_count() {
		$query = new WP_User_Query(
			array(
				'meta_key'    => self::META_ENABLED, // phpcs:ignore WordPress.DB.SlowDBQuery
				'meta_value'  => '1', // phpcs:ignore WordPress.DB.SlowDBQuery
				'fields'      => 'ID',
				'number'      => 1,
				'count_total' => true,
			)
		);
		return (int) $query->get_total();
	}

	/**
	 * How many of the accounts that can manage this site have two-factor on:
	 * roles with manage_options, and super admins on a network.
	 *
	 * @return array{total:int,enrolled:int}
	 */
	public static function admin_coverage() {
		$roles = array( 'administrator' );
		foreach ( wp_roles()->roles as $name => $role ) {
			if ( ! empty( $role['capabilities']['manage_options'] ) ) {
				$roles[] = (string) $name;
			}
		}
		$ids = (array) get_users(
			array(
				'role__in' => array_values( array_unique( $roles ) ),
				'fields'   => 'ID',
			)
		);
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			foreach ( (array) get_super_admins() as $login ) {
				$user = get_user_by( 'login', $login );
				if ( $user ) {
					$ids[] = $user->ID;
				}
			}
		}
		$ids = array_unique( array_map( 'intval', $ids ) );

		return array(
			'total'    => count( $ids ),
			'enrolled' => count( array_filter( $ids, array( __CLASS__, 'is_enrolled' ) ) ),
		);
	}

	private static function refresh_in_use() {
		$value = self::enrolled_count() > 0 ? 1 : 0;
		update_option( self::IN_USE_OPTION, $value, true );

		// Accounts belong to the whole network, so someone who enrolled on one
		// site must be offered the code field on every other.
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			update_site_option( self::IN_USE_OPTION, $value );
		}
	}

	private static function in_use() {
		if ( get_option( self::IN_USE_OPTION ) ) {
			return true;
		}
		return function_exists( 'is_multisite' ) && is_multisite() && (bool) get_site_option( self::IN_USE_OPTION );
	}

	/**
	 * New one-time backup codes. Returns them in clear once; only hashes are kept.
	 *
	 * @param int $user_id
	 * @return string[]
	 */
	public static function new_backup_codes( $user_id ) {
		$codes  = array();
		$hashes = array();
		for ( $i = 0; $i < self::BACKUP_CODES; $i++ ) {
			$raw      = strtolower( substr( self::new_secret(), 0, 10 ) );
			$code     = substr( $raw, 0, 5 ) . '-' . substr( $raw, 5 );
			$codes[]  = $code;
			$hashes[] = self::backup_hash( $code );
		}
		update_user_meta( (int) $user_id, self::META_BACKUP, $hashes );
		return $codes;
	}

	private static function backup_hash( $code ) {
		$code = strtolower( preg_replace( '/[^A-Za-z0-9]/', '', (string) $code ) );
		return hash_hmac( 'sha256', $code, wp_salt( 'auth' ) );
	}

	/**
	 * Use a backup code, if that is what was typed. Each works once.
	 *
	 * @return bool
	 */
	private static function use_backup_code( $user_id, $code ) {
		$clean = preg_replace( '/[^A-Za-z0-9]/', '', (string) $code );
		if ( 10 !== strlen( $clean ) ) {
			return false;
		}

		$stored = get_user_meta( (int) $user_id, self::META_BACKUP, true );
		if ( ! is_array( $stored ) || empty( $stored ) ) {
			return false;
		}

		$hash = self::backup_hash( $clean );
		foreach ( $stored as $index => $candidate ) {
			if ( is_string( $candidate ) && hash_equals( $candidate, $hash ) ) {
				unset( $stored[ $index ] );
				update_user_meta( (int) $user_id, self::META_BACKUP, array_values( $stored ) );
				return true;
			}
		}

		return false;
	}

	/**
	 * Check what a user typed against their authenticator or backup codes.
	 *
	 * @param int    $user_id
	 * @param string $code
	 * @return bool
	 */
	public static function verify( $user_id, $code ) {
		$user_id = (int) $user_id;
		$secret  = self::unseal( get_user_meta( $user_id, self::META_SECRET, true ) );

		if ( '' !== $secret ) {
			$step = self::matching_step( $secret, $code );
			// A code is good once. Without this, someone who watched it being
			// typed has the rest of its minute to use it again.
			if ( $step > 0 && $step > (int) get_user_meta( $user_id, self::META_STEP, true ) ) {
				update_user_meta( $user_id, self::META_STEP, $step );
				return true;
			}
		}

		return self::use_backup_code( $user_id, $code );
	}

	/* ------------------------------------------------------ authenticate */

	/**
	 * Is this the interactive login form, rather than XML-RPC, REST or a
	 * plugin signing someone in from code?
	 */
	private static function is_form_login() {
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return false;
		}
		return isset( $_POST['log'] ) || isset( $_POST['pwd'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
	}

	/**
	 * Ask for the second factor once the password has been accepted.
	 *
	 * @param WP_User|WP_Error|null $user
	 * @param string                $username
	 * @param string                $password
	 * @return WP_User|WP_Error|null
	 */
	public static function check_second_factor( $user, $username = '', $password = '' ) {
		unset( $username, $password );

		if ( ! ( $user instanceof WP_User ) || ! self::two_factor_active() || ! self::is_enrolled( $user->ID ) ) {
			return $user;
		}

		// An application password is a credential made for software, which has
		// no phone. It is how XML-RPC and REST clients keep working for a user
		// with two-factor on.
		if ( self::$app_password ) {
			return $user;
		}

		if ( ! self::is_form_login() && ! isset( $_POST[ self::CODE_FIELD ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
			return new WP_Error(
				'tfwp_2fa_unavailable',
				'This account has two-factor authentication switched on, so its password cannot be used here. Create an application password under Users > Profile and use that instead.'
			);
		}

		$fail_key = 'tfwp_2fa_fail_' . (int) $user->ID;
		$failures = (int) get_transient( $fail_key );
		if ( $failures >= self::CODE_ATTEMPTS ) {
			return new WP_Error( 'tfwp_2fa_locked', 'Too many wrong codes for this account. Wait fifteen minutes and try again.' );
		}

		$code = isset( $_POST[ self::CODE_FIELD ] ) ? trim( (string) wp_unslash( $_POST[ self::CODE_FIELD ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput
		if ( '' === $code ) {
			return new WP_Error( 'tfwp_2fa_required', 'Enter the six-digit code from your authenticator app as well.' );
		}

		if ( '' === self::unseal( get_user_meta( $user->ID, self::META_SECRET, true ) ) ) {
			$stored = get_user_meta( $user->ID, self::META_BACKUP, true );
			if ( ! is_array( $stored ) || empty( $stored ) ) {
				return new WP_Error( 'tfwp_2fa_broken', 'Two-factor authentication for this account can no longer be read and has to be reset by an administrator.' );
			}
		}

		if ( self::verify( $user->ID, $code ) ) {
			delete_transient( $fail_key );
			return $user;
		}

		set_transient( $fail_key, $failures + 1, self::CODE_LOCKOUT );

		return new WP_Error( 'tfwp_2fa_invalid', 'That code is not right. Codes change every thirty seconds; check the time on your phone is set automatically.' );
	}

	/**
	 * One message for a wrong username and a wrong password.
	 *
	 * WordPress says which of the two was wrong, which tells anyone working
	 * through a list which usernames are real.
	 *
	 * @param WP_User|WP_Error|null $user
	 * @return WP_User|WP_Error|null
	 */
	public static function plain_errors( $user, $username = '', $password = '' ) {
		unset( $username, $password );

		if ( ! is_wp_error( $user ) || ! TFWP_Settings::get( 'login_plain_errors', 1 ) ) {
			return $user;
		}

		$code = $user->get_error_code();
		if ( ! in_array( $code, array( 'invalid_username', 'invalid_email', 'incorrect_password', 'invalidcombo' ), true ) ) {
			return $user;
		}

		$message = '<strong>Error:</strong> The username or password is incorrect.';
		if ( function_exists( 'wp_lostpassword_url' ) ) {
			$message .= ' <a href="' . esc_url( wp_lostpassword_url() ) . '">Lost your password?</a>';
		}

		return new WP_Error( $code, $message );
	}

	/**
	 * Say how many attempts are left before the address is locked out.
	 *
	 * @param string $errors HTML.
	 * @return string
	 */
	public static function attempts_left( $errors ) {
		if ( ! TFWP_Settings::get( 'login_attempts_notice', 1 ) || ! class_exists( 'TFWP_Jail_Manager' ) ) {
			return $errors;
		}

		$jail = TFWP_Jail_Manager::jail( 'login_fail' );
		if ( null === $jail || ! $jail->is_enabled() || ! $jail->enforces() ) {
			return $errors;
		}

		$ip = TFWP_IP::client_ip();
		if ( ! TFWP_IP::is_valid( $ip ) || TFWP_Failsafe::is_allowlisted( $ip ) ) {
			return $errors;
		}

		$used = TFWP_Jail_Manager::weight_since( $ip, 'login_fail', time() - $jail->window() );
		if ( $used < 1 ) {
			return $errors;
		}

		$left = $jail->threshold() - $used;
		if ( $left < 1 ) {
			return $errors;
		}

		$minutes = max( 1, (int) round( $jail->ban_ttl() / 60 ) );

		return $errors . '<br />' . esc_html(
			sprintf(
				'%d more failed attempt%s and this address will be locked out for %d minute%s.',
				$left,
				1 === $left ? '' : 's',
				$minutes,
				1 === $minutes ? '' : 's'
			)
		);
	}

	/* ------------------------------------------------------- login form */

	public static function login_fields() {
		if ( self::two_factor_active() && self::in_use() ) {
			echo '<p><label for="' . esc_attr( self::CODE_FIELD ) . '">Authentication code <span style="font-weight:400">(only if you use two-factor)</span></label>';
			echo '<input type="text" name="' . esc_attr( self::CODE_FIELD ) . '" id="' . esc_attr( self::CODE_FIELD ) . '" class="input" value="" size="20" inputmode="numeric" autocomplete="one-time-code" /></p>';
		}
		self::challenge_field();
	}

	/* ========================================================= Turnstile */

	public static function turnstile_site_key() {
		return ( defined( 'TFWP_TURNSTILE_SITE_KEY' ) && TFWP_TURNSTILE_SITE_KEY ) ? (string) TFWP_TURNSTILE_SITE_KEY : '';
	}

	private static function turnstile_secret() {
		return ( defined( 'TFWP_TURNSTILE_SECRET' ) && TFWP_TURNSTILE_SECRET ) ? (string) TFWP_TURNSTILE_SECRET : '';
	}

	/**
	 * Are the keys present, whether or not the challenge is switched on?
	 */
	public static function challenge_configured() {
		return '' !== self::turnstile_site_key() && '' !== self::turnstile_secret();
	}

	public static function challenge_enabled() {
		return (bool) TFWP_Settings::get( 'login_challenge', 0 ) && self::challenge_configured() && ! TFWP_Failsafe::is_disabled();
	}

	public static function login_scripts() {
		if ( self::challenge_enabled() ) {
			wp_enqueue_script( 'tfwp-turnstile', self::TURNSTILE_SCRIPT, array(), null, true ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters
		}
	}

	public static function challenge_field() {
		if ( ! self::challenge_enabled() ) {
			return;
		}
		echo '<div class="cf-turnstile" data-sitekey="' . esc_attr( self::turnstile_site_key() ) . '" data-size="flexible" style="margin-bottom:16px"></div>';
	}

	/**
	 * Did the visitor pass the challenge?
	 *
	 * @return bool|null True passed, false failed, null could not be checked.
	 */
	public static function challenge_passed() {
		$token = isset( $_POST[ self::TURNSTILE_FIELD ] ) ? trim( (string) wp_unslash( $_POST[ self::TURNSTILE_FIELD ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput
		if ( '' === $token || strlen( $token ) > 4096 ) {
			return false;
		}

		$response = wp_remote_post(
			(string) apply_filters( 'tfwp_turnstile_verify_url', self::TURNSTILE_VERIFY ),
			array(
				'timeout' => 5,
				'body'    => array(
					'secret'   => self::turnstile_secret(),
					'response' => $token,
					'remoteip' => TFWP_IP::client_ip(),
				),
			)
		);

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}

		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || ! array_key_exists( 'success', $body ) ) {
			return null;
		}

		return true === $body['success'];
	}

	/**
	 * The error for a failed challenge, or null to carry on.
	 *
	 * Cloudflare being unreachable lets the login through. The challenge is an
	 * extra layer; an outage at a third party must not become an outage of
	 * every login on the site, and the jails are still counting.
	 *
	 * @return WP_Error|null
	 */
	private static function challenge_error() {
		$passed = self::challenge_passed();
		if ( false === $passed ) {
			return new WP_Error( 'tfwp_challenge_failed', '<strong>Error:</strong> Please complete the check that shows you are not a robot.' );
		}
		if ( null === $passed ) {
			TFWP_Failsafe::log(
				'challenge_unverified',
				array(
					'ip'     => TFWP_IP::client_ip(),
					'reason' => 'The challenge could not be verified with Cloudflare, so the request was let through.',
				)
			);
		}
		return null;
	}

	public static function check_challenge( $user, $username = '', $password = '' ) {
		unset( $password );

		if ( ! self::challenge_enabled() || ! self::is_form_login() || '' === (string) $username ) {
			return $user;
		}
		// The form WordPress itself draws. A plugin's own login form does not
		// carry the widget, and refusing it would break that plugin's login.
		if ( ! isset( $GLOBALS['pagenow'] ) || 'wp-login.php' !== $GLOBALS['pagenow'] ) {
			return $user;
		}

		$error = self::challenge_error();
		if ( null === $error ) {
			return $user;
		}

		// The later password check would otherwise replace this error with a
		// successful sign-in.
		remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
		remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );

		return $error;
	}

	public static function check_lostpassword( $errors ) {
		if ( ! self::challenge_enabled() || ! ( $errors instanceof WP_Error ) ) {
			return;
		}
		$error = self::challenge_error();
		if ( null !== $error ) {
			$errors->add( $error->get_error_code(), $error->get_error_message() );
		}
	}

	public static function check_registration( $errors ) {
		if ( ! self::challenge_enabled() || ! ( $errors instanceof WP_Error ) ) {
			return $errors;
		}
		$error = self::challenge_error();
		if ( null !== $error ) {
			$errors->add( $error->get_error_code(), $error->get_error_message() );
		}
		return $errors;
	}

	/* ===================================================== profile screen */

	/**
	 * The two-factor section of a user's profile.
	 *
	 * @param WP_User $user
	 */
	public static function render_profile( $user ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return;
		}

		$own      = ( get_current_user_id() === (int) $user->ID );
		$enrolled = self::is_enrolled( $user->ID );

		echo '<h2 id="tfwp-2fa">Two-factor authentication</h2>';

		if ( ! self::two_factor_active() ) {
			echo '<p><strong>Not being asked for at the moment:</strong> TFWP_DISABLE_2FA is set in wp-config.php.</p>';
		}

		echo '<table class="form-table" role="presentation"><tbody>';

		if ( $enrolled ) {
			$left = get_user_meta( $user->ID, self::META_BACKUP, true );
			$left = is_array( $left ) ? count( $left ) : 0;

			echo '<tr><th scope="row">Status</th><td><strong>On.</strong> Signing in needs the password and a code from the authenticator app. ';
			echo esc_html( sprintf( '%d backup code%s left.', $left, 1 === $left ? '' : 's' ) ) . '</td></tr>';
			echo '<tr><th scope="row">Change</th><td>';
			if ( $own ) {
				echo '<label><input type="checkbox" name="tfwp_2fa_new_backup" value="1" /> Replace my backup codes with new ones</label><br />';
			}
			echo '<label><input type="checkbox" name="tfwp_2fa_disable" value="1" /> Switch two-factor authentication off for this account</label>';
			if ( self::two_factor_active() && ( $own || self::is_enrolled( get_current_user_id() ) ) ) {
				echo '<p><label for="tfwp_2fa_disable_code">' . esc_html( $own ? 'Code from your app, or a backup code' : 'Your own authentication code' ) . '</label><br />';
				echo '<input type="text" name="tfwp_2fa_disable_code" id="tfwp_2fa_disable_code" value="" class="regular-text" autocomplete="one-time-code" maxlength="20" /></p>';
			}
			echo '<p class="description">Tick, enter a code if asked, and press Update. XML-RPC and REST clients must use an application password while two-factor is on.</p>';
			echo '</td></tr>';
		} elseif ( ! $own ) {
			echo '<tr><th scope="row">Status</th><td>Off. Only the account holder can switch it on, from their own profile.</td></tr>';
		} else {
			$secret = self::unseal( get_user_meta( $user->ID, self::META_PENDING, true ) );
			if ( '' === $secret ) {
				$secret = self::new_secret();
				update_user_meta( $user->ID, self::META_PENDING, self::seal( $secret ) );
			}

			$issuer = wp_parse_url( home_url(), PHP_URL_HOST );
			$issuer = $issuer ? (string) $issuer : 'WordPress';
			$uri    = 'otpauth://totp/' . rawurlencode( $issuer . ':' . $user->user_login )
				. '?secret=' . $secret . '&issuer=' . rawurlencode( $issuer ) . '&digits=' . self::DIGITS . '&period=' . self::STEP;

			echo '<tr><th scope="row">Status</th><td>Off. A password alone signs this account in.</td></tr>';
			echo '<tr><th scope="row">Switch it on</th><td>';
			echo '<ol style="margin-top:0"><li>Open an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password and others all work).</li>';
			echo '<li>Scan this code, or type the key in by hand.</li><li>Enter the six digits the app shows and press Update.</li></ol>';
			echo '<div id="tfwp-2fa-qr" data-uri="' . esc_attr( $uri ) . '" style="margin:8px 0;min-height:8px"></div>';
			echo '<p>Key: <code style="font-size:14px;letter-spacing:1px">' . esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ) . '</code></p>';
			echo '<p><label for="tfwp_2fa_confirm">Code from the app</label><br />';
			echo '<input type="text" name="tfwp_2fa_confirm" id="tfwp_2fa_confirm" value="" class="regular-text" inputmode="numeric" autocomplete="off" maxlength="12" /></p>';
			echo '<p class="description">Leave the box empty to keep two-factor off.</p>';
			echo '</td></tr>';

			// The QR code is drawn in the browser, so the key never leaves the
			// page to be turned into an image somewhere else.
			if ( defined( 'TFWP_URL' ) && defined( 'TFWP_VERSION' ) ) {
				wp_enqueue_script( 'tfwp-qrcode', TFWP_URL . 'assets/qrcode.js', array(), TFWP_VERSION, true );
				wp_add_inline_script(
					'tfwp-qrcode',
					'(function(){var el=document.getElementById("tfwp-2fa-qr");if(!el||typeof qrcode==="undefined"){return;}try{var q=qrcode(0,"M");q.addData(el.getAttribute("data-uri"));q.make();el.innerHTML=q.createSvgTag({cellSize:4,margin:4,scalable:false});}catch(e){}})();'
				);
			}
		}

		echo '</tbody></table>';
	}

	/**
	 * Act on the two-factor part of a profile save.
	 *
	 * WordPress has already checked the nonce and that the current user may
	 * edit this profile before this hook runs.
	 *
	 * @param WP_Error $errors
	 * @param bool     $update
	 * @param stdClass $user
	 */
	public static function save_profile( $errors, $update, $user ) {
		if ( ! $update || ! is_object( $user ) || empty( $user->ID ) || ! ( $errors instanceof WP_Error ) ) {
			return;
		}

		$user_id = (int) $user->ID;
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}

		$own  = ( get_current_user_id() === $user_id );
		$post = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

		// Switching off, or swapping the backup codes, needs a code: otherwise
		// whoever has a signed-in browser can remove the second factor with it.
		// An administrator helping someone who lost their phone proves who they
		// are with their own code, if they use two-factor.
		$disable = ! empty( $post['tfwp_2fa_disable'] ) && self::is_enrolled( $user_id );
		$replace = $own && ! $disable && ! empty( $post['tfwp_2fa_new_backup'] ) && self::is_enrolled( $user_id );
		if ( ( $disable || $replace ) && self::two_factor_active() && ( $own || self::is_enrolled( get_current_user_id() ) ) ) {
			$code    = isset( $post['tfwp_2fa_disable_code'] ) ? trim( (string) $post['tfwp_2fa_disable_code'] ) : '';
			$problem = self::confirm_code( get_current_user_id(), $code );
			if ( '' !== $problem ) {
				$errors->add( 'tfwp_2fa', '<strong>Two-factor authentication was not changed:</strong> ' . esc_html( $problem ) );
				return;
			}
		}

		if ( $disable ) {
			self::disable_for( $user_id );
			TFWP_Failsafe::log(
				'2fa_disabled',
				array(
					'reason' => sprintf( 'Two-factor switched off for user %d by user %d', $user_id, get_current_user_id() ),
				)
			);
			return;
		}

		if ( ! $own ) {
			return;
		}

		if ( $replace ) {
			set_transient( 'tfwp_2fa_codes_' . $user_id, self::new_backup_codes( $user_id ), 120 );
			TFWP_Failsafe::log( '2fa_backup_codes_regenerated', array( 'reason' => sprintf( 'New backup codes made for user %d by user %d', $user_id, get_current_user_id() ) ) );
			return;
		}

		$code = isset( $post['tfwp_2fa_confirm'] ) ? trim( (string) $post['tfwp_2fa_confirm'] ) : '';
		if ( '' === $code || self::is_enrolled( $user_id ) ) {
			return;
		}

		$secret = self::unseal( get_user_meta( $user_id, self::META_PENDING, true ) );
		$step   = ( '' === $secret ) ? 0 : self::matching_step( $secret, $code );
		if ( $step < 1 ) {
			$errors->add( 'tfwp_2fa', '<strong>Two-factor authentication was not switched on:</strong> that code does not match. Check the app is showing this site, and that the time on your phone is set automatically.' );
			return;
		}

		update_user_meta( $user_id, self::META_SECRET, self::seal( $secret ) );
		update_user_meta( $user_id, self::META_STEP, $step );
		update_user_meta( $user_id, self::META_ENABLED, '1' );
		delete_user_meta( $user_id, self::META_PENDING );
		self::refresh_in_use();

		set_transient( 'tfwp_2fa_codes_' . $user_id, self::new_backup_codes( $user_id ), 120 );

		TFWP_Failsafe::log( '2fa_enabled', array( 'reason' => sprintf( 'Two-factor switched on for user %d by user %d', $user_id, get_current_user_id() ) ) );
	}

	/**
	 * Show new backup codes once, to their owner, on the screen after the save.
	 */
	public static function backup_codes_notice() {
		$user_id = get_current_user_id();
		if ( $user_id < 1 ) {
			return;
		}

		$key   = 'tfwp_2fa_codes_' . $user_id;
		$codes = get_transient( $key );
		if ( ! is_array( $codes ) || empty( $codes ) ) {
			return;
		}
		delete_transient( $key );

		echo '<div class="notice notice-warning"><p><strong>Two-factor authentication is on. Save these backup codes now; they are not shown again.</strong></p>';
		echo '<p>Each one signs you in once if you do not have your phone. Type it in the authentication code box.</p><p>';
		foreach ( $codes as $code ) {
			echo '<code style="font-size:14px;margin-right:12px;display:inline-block">' . esc_html( (string) $code ) . '</code>';
		}
		echo '</p></div>';
	}

	public static function users_column( $columns ) {
		if ( is_array( $columns ) ) {
			$columns['tfwp_2fa'] = 'Two-factor';
		}
		return $columns;
	}

	public static function users_column_value( $value, $column, $user_id ) {
		if ( 'tfwp_2fa' !== $column ) {
			return $value;
		}
		return self::is_enrolled( $user_id ) ? 'On' : '&mdash;';
	}
}
