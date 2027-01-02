<?php
/**
 * Country rules.
 *
 * "Nobody in this business logs in from outside the country" is a rule a lot
 * of small sites can honestly state, and it removes most credential stuffing
 * at a stroke. This is that rule.
 *
 * The plugin carries no geolocation database: tens of megabytes to download,
 * store and keep current on every site. It learns the country two ways
 * instead.
 *
 *   From the Threatfeed server. A login, an XML-RPC call or a REST write is
 *   already checked upstream, and the answer now says which country the
 *   address is in. That costs nothing extra, and is why the default scope is
 *   exactly those requests.
 *
 *   From the web server or CDN, when one states the country on every request
 *   (Cloudflare's CF-IPCountry, the nginx and Apache GeoIP modules). Choose
 *   it under Settings, or name it in TFWP_COUNTRY_HEADER, and the rule can
 *   cover the whole site.
 *
 * There are two lists and one of them is in use at a time. The block list
 * names the countries to turn away. The allow list names the only countries
 * that are let in, and everywhere else is turned away: the stricter rule, for
 * a site whose users are all in a few known places. They are kept apart so
 * that switching from one to the other never turns a list of countries to
 * keep out into a list of the only countries let in.
 *
 * An address whose country is not known is never blocked by this rule, with
 * one exception the administrator has to ask for: see strict().
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Country {

	const SCOPE_LOGIN = 'login';
	const SCOPE_SITE  = 'site';

	const MODE_BLOCK = 'block';
	const MODE_ALLOW = 'allow';

	/** What verdict() returns for a visitor turned away for having no known country. */
	const UNKNOWN = '??';

	const SOURCE_THREATFEED = 'threatfeed';
	const SOURCE_CLOUDFLARE = 'cloudflare';
	const SOURCE_SERVER     = 'server';

	const CLOUDFLARE_HEADER = 'CF-IPCountry';
	const DEFAULT_VARIABLE  = 'TF_COUNTRY';

	/**
	 * Where the visitor's country comes from.
	 *
	 * TFWP_COUNTRY_HEADER in wp-config.php wins when it is set, so a site that
	 * was configured there keeps working and cannot be changed from the screen.
	 *
	 * @return array{kind:string,name:string,locked:bool}
	 */
	public static function source() {
		if ( defined( 'TFWP_COUNTRY_HEADER' ) && TFWP_COUNTRY_HEADER ) {
			$name = self::clean_name( (string) TFWP_COUNTRY_HEADER );
			return array(
				'kind'   => ( 0 === strcasecmp( $name, self::CLOUDFLARE_HEADER ) ) ? self::SOURCE_CLOUDFLARE : self::SOURCE_SERVER,
				'name'   => $name,
				'locked' => true,
			);
		}

		$kind = (string) TFWP_Settings::get( 'country_source', self::SOURCE_THREATFEED );

		if ( self::SOURCE_CLOUDFLARE === $kind ) {
			return array(
				'kind'   => self::SOURCE_CLOUDFLARE,
				'name'   => self::CLOUDFLARE_HEADER,
				'locked' => false,
			);
		}

		if ( self::SOURCE_SERVER === $kind ) {
			$name = self::clean_name( (string) TFWP_Settings::get( 'country_header', self::DEFAULT_VARIABLE ) );
			if ( '' !== $name ) {
				return array(
					'kind'   => self::SOURCE_SERVER,
					'name'   => $name,
					'locked' => false,
				);
			}
		}

		return array(
			'kind'   => self::SOURCE_THREATFEED,
			'name'   => '',
			'locked' => false,
		);
	}

	/**
	 * A header or server variable name, or '' when it is not one.
	 */
	public static function clean_name( $name ) {
		$name = trim( (string) $name );
		return preg_match( '/^[A-Za-z][A-Za-z0-9_-]{0,63}$/', $name ) ? $name : '';
	}

	/**
	 * Does the front end state the country on every request?
	 *
	 * No when the country can only arrive as a request header and no proxy has
	 * been declared: the header is then ignored, and saying otherwise would let
	 * strict() turn every visitor away.
	 */
	public static function covers_every_request() {
		$source = self::source();
		if ( '' === $source['name'] ) {
			return false;
		}
		if ( self::header_trust_declared() ) {
			return true;
		}

		$name = strtoupper( $source['name'] );
		if ( self::SOURCE_CLOUDFLARE === $source['kind'] || false !== strpos( $name, '-' ) || 0 === strpos( $name, 'HTTP_' ) ) {
			return isset( $_SERVER[ str_replace( '-', '_', $name ) ] ) && 0 !== strpos( $name, 'HTTP_' );
		}

		return isset( $_SERVER[ $name ] ) || ! isset( $_SERVER[ 'HTTP_' . $name ] );
	}

	/**
	 * Has the administrator said who may state the country in a header?
	 */
	private static function header_trust_declared() {
		if ( defined( 'TFWP_COUNTRY_HEADER_TRUSTED' ) && TFWP_COUNTRY_HEADER_TRUSTED ) {
			return true;
		}
		$proxies = TFWP_Settings::trusted_proxies();
		return ! empty( $proxies );
	}

	/**
	 * Is a country header on this request to be believed?
	 *
	 * Only when the connection comes from a declared proxy: anyone who can reach
	 * the server directly can send the header themselves.
	 * TFWP_COUNTRY_HEADER_TRUSTED is for a web server that has already replaced
	 * the proxy's address with the visitor's (mod_remoteip, nginx real_ip) and
	 * only lets the proxy set the header.
	 */
	public static function headers_trusted() {
		if ( defined( 'TFWP_COUNTRY_HEADER_TRUSTED' ) && TFWP_COUNTRY_HEADER_TRUSTED ) {
			return true;
		}
		$proxies = TFWP_Settings::trusted_proxies();
		return ! empty( $proxies ) && TFWP_IP::in_ranges( TFWP_IP::remote_addr(), $proxies );
	}

	/**
	 * Did this request carry the country header from somewhere that is not
	 * trusted to state it?
	 */
	public static function header_ignored() {
		$source = self::source();
		if ( '' === $source['name'] ) {
			return false;
		}

		$name = strtoupper( str_replace( '-', '_', $source['name'] ) );
		if ( 0 !== strpos( $name, 'HTTP_' ) ) {
			if ( isset( $_SERVER[ $name ] ) ) {
				return false;
			}
			$name = 'HTTP_' . $name;
		}

		return isset( $_SERVER[ $name ] ) && ! self::headers_trusted();
	}

	/**
	 * What a named header or server variable says on this request, or ''.
	 *
	 * @param string $name
	 * @return string Two-letter code, upper case.
	 */
	public static function read( $name ) {
		$name = strtoupper( str_replace( '-', '_', self::clean_name( $name ) ) );
		if ( '' === $name ) {
			return '';
		}

		$value = '';
		if ( 0 !== strpos( $name, 'HTTP_' ) && isset( $_SERVER[ $name ] ) ) {
			$value = (string) $_SERVER[ $name ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		} else {
			$key = ( 0 === strpos( $name, 'HTTP_' ) ) ? $name : 'HTTP_' . $name;
			if ( isset( $_SERVER[ $key ] ) && self::headers_trusted() ) {
				$value = (string) $_SERVER[ $key ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			}
		}

		$value = strtoupper( trim( $value ) );

		// XX and T1 are Cloudflare's "unknown" and "Tor": not countries.
		return ( preg_match( '/^[A-Z]{2}$/', $value ) && 'XX' !== $value && 'T1' !== $value ) ? $value : '';
	}

	/**
	 * Which list is in use: the countries to turn away, or the only countries
	 * let in.
	 */
	public static function mode() {
		return self::MODE_ALLOW === TFWP_Settings::get( 'country_mode', self::MODE_BLOCK ) ? self::MODE_ALLOW : self::MODE_BLOCK;
	}

	/**
	 * Is a visitor whose country is not known turned away too?
	 *
	 * Only ever when the list names the countries let in, the administrator
	 * asked for it, and the web server or CDN states the country on every
	 * request. With the Threatfeed server as the source a country is missing
	 * whenever the server cannot be reached, and this would then lock every
	 * user out of the login form at once.
	 */
	public static function strict() {
		return self::MODE_ALLOW === self::mode()
			&& 'block' === TFWP_Settings::get( 'country_unknown', 'allow' )
			&& self::covers_every_request();
	}

	/**
	 * The allow list: the only countries let in when MODE_ALLOW is in use.
	 *
	 * @return string[]
	 */
	public static function allowed() {
		$list = TFWP_Settings::get( 'allowed_countries', array() );
		return is_array( $list ) ? self::clean_codes( $list ) : array();
	}

	/**
	 * The list that is in use. Empty means the rule is switched off.
	 *
	 * @return string[]
	 */
	public static function active() {
		return self::MODE_ALLOW === self::mode() ? self::allowed() : self::blocked();
	}

	/**
	 * The block list: the countries turned away when MODE_BLOCK is in use.
	 *
	 * @return string[]
	 */
	public static function blocked() {
		$list = TFWP_Settings::get( 'blocked_countries', array() );
		return is_array( $list ) ? self::clean_codes( $list ) : array();
	}

	/**
	 * Where the rule applies: logins, XML-RPC and REST writes, or everything.
	 */
	public static function scope() {
		return self::SCOPE_SITE === TFWP_Settings::get( 'country_scope', self::SCOPE_LOGIN ) ? self::SCOPE_SITE : self::SCOPE_LOGIN;
	}

	/**
	 * Is this a comment or a contact-form post the rule has been asked to cover?
	 *
	 * Only with the setting on, a list in use and the login-paths scope: the
	 * whole-site scope covers these anyway.
	 *
	 * @return bool
	 */
	public static function covers_form_request() {
		if ( ! TFWP_Settings::get( 'country_forms', 0 ) || self::SCOPE_LOGIN !== self::scope() ) {
			return false;
		}
		$list = self::active();
		return ! empty( $list ) && self::is_form_request();
	}

	/** Fields that mark a post as a submission of a common form plugin. */
	const FORM_FIELDS = array( '_wpcf7', 'wpforms', 'gform_submit', 'contact-form-id' );

	/** admin-ajax.php actions that submit a common form plugin's form. */
	const FORM_ACTIONS = array( 'wpforms_submit', 'nf_ajax_submit', 'fluentform_submit', 'forminator_submit_form_custom-forms', 'elementor_pro_forms_send_form', 'frm_entries_create' );

	/**
	 * A post to comments or trackbacks, or a form one of the common form plugins
	 * would recognise as its own. Anything submitted over the REST API is a REST
	 * write and needs no rule here.
	 *
	 * @return bool
	 */
	public static function is_form_request() {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only compared with fixed names; nothing is stored.
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) ) {
			return false;
		}

		// The script PHP is running and the path asked for: either is enough.
		$names = array();
		foreach ( array( 'SCRIPT_FILENAME', 'REQUEST_URI' ) as $key ) {
			if ( isset( $_SERVER[ $key ] ) ) {
				$path    = (string) $_SERVER[ $key ];
				$names[] = strtolower( basename( rawurldecode( substr( $path, 0, strcspn( $path, '?#' ) ) ) ) );
			}
		}

		$found = (bool) array_intersect( array( 'wp-comments-post.php', 'wp-trackback.php' ), $names );

		if ( ! $found && in_array( 'admin-ajax.php', $names, true ) ) {
			$action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? $_REQUEST['action'] : '';
			$found  = in_array( $action, self::FORM_ACTIONS, true );
		}

		if ( ! $found ) {
			$found = (bool) array_intersect( self::FORM_FIELDS, array_keys( $_POST ) )
				|| ( isset( $_POST['frm_action'] ) && 'create' === $_POST['frm_action'] );
		}
		// phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput

		return (bool) apply_filters( 'tfwp_country_form_request', $found );
	}

	/**
	 * Keep only things that look like country codes.
	 *
	 * @param array $codes
	 * @return string[]
	 */
	public static function clean_codes( array $codes ) {
		$out = array();
		foreach ( $codes as $code ) {
			$code = strtoupper( trim( (string) $code ) );
			if ( preg_match( '/^[A-Z]{2}$/', $code ) ) {
				$out[ $code ] = $code;
			}
		}
		return array_values( $out );
	}

	/**
	 * The country the web server or CDN states for this request, or ''.
	 *
	 * Choosing a source under Settings, or naming a header in wp-config, is the
	 * administrator's statement that the front end sets it on every request,
	 * overwriting anything a visitor sent. A server variable, as the GeoIP
	 * modules set, is something a visitor cannot send at all and is read as it
	 * is. A request header is read only from a declared proxy: see
	 * headers_trusted().
	 *
	 * @return string
	 */
	public static function from_server() {
		$source = self::source();
		return ( '' === $source['name'] ) ? '' : self::read( $source['name'] );
	}

	/**
	 * The country of an address as far as the plugin knows it, or ''.
	 *
	 * Never makes a network call: it reads what the web server stated or what
	 * an earlier lookup brought back.
	 *
	 * @param string $ip
	 * @return string
	 */
	public static function of( $ip ) {
		if ( TFWP_IP::client_ip() === $ip ) {
			$stated = self::from_server();
			if ( '' !== $stated ) {
				return $stated;
			}
		}

		if ( ! class_exists( 'TFWP_Lookup' ) ) {
			return '';
		}

		$details = TFWP_Lookup::cached_details( $ip );
		$country = ( is_array( $details ) && isset( $details['country'] ) ) ? strtoupper( (string) $details['country'] ) : '';

		return preg_match( '/^[A-Z]{2}$/', $country ) ? $country : '';
	}

	/**
	 * Should this request be turned away for where it comes from?
	 *
	 * @param string $ip
	 * @param bool   $high_value A login, an XML-RPC call or a REST write.
	 * @return string The country code when it should, UNKNOWN when it is turned
	 *                away for having no known country, '' when it is let in.
	 */
	public static function verdict( $ip, $high_value ) {
		$list = self::active();
		if ( empty( $list ) ) {
			// An empty list is the rule switched off, in either mode: "let in
			// nobody" is never what an empty box means.
			return '';
		}
		if ( self::SCOPE_LOGIN === self::scope() && ! $high_value && ! self::covers_form_request() ) {
			return '';
		}

		$country = self::of( $ip );

		if ( self::MODE_ALLOW !== self::mode() ) {
			return ( '' !== $country && in_array( $country, $list, true ) ) ? $country : '';
		}

		if ( '' === $country ) {
			// Private and loopback addresses have no country and never will:
			// they are the server talking to itself (WP-Cron, health checks).
			return ( self::strict() && TFWP_IP::is_public( $ip ) ) ? self::UNKNOWN : '';
		}

		return in_array( $country, $list, true ) ? '' : $country;
	}

	/**
	 * The sentence recorded in the activity log for a verdict.
	 *
	 * @param string $verdict What verdict() returned, not ''.
	 * @return string
	 */
	public static function reason( $verdict ) {
		if ( self::UNKNOWN === $verdict ) {
			return 'Country rule: country not known, and only listed countries are allowed';
		}
		if ( self::MODE_ALLOW === self::mode() ) {
			return 'Country rule: ' . $verdict . ' is not an allowed country';
		}
		return 'Country rule: ' . $verdict;
	}
}
