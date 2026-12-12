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
 * An address whose country is not known is never blocked by this rule.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Country {

	const SCOPE_LOGIN = 'login';
	const SCOPE_SITE  = 'site';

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
	 */
	public static function covers_every_request() {
		$source = self::source();
		return '' !== $source['name'];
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
			if ( isset( $_SERVER[ $key ] ) ) {
				$value = (string) $_SERVER[ $key ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			}
		}

		$value = strtoupper( trim( $value ) );

		// XX and T1 are Cloudflare's "unknown" and "Tor": not countries.
		return ( preg_match( '/^[A-Z]{2}$/', $value ) && 'XX' !== $value && 'T1' !== $value ) ? $value : '';
	}

	/**
	 * Two-letter codes that are turned away, upper case.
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
	 * overwriting anything a visitor
	 * sent. Cloudflare does that for CF-IPCountry; the GeoIP modules set a
	 * server variable a visitor cannot send at all. The peer address is not
	 * checked as well, because the usual setup (mod_remoteip, nginx real_ip)
	 * has already replaced it with the visitor's by the time PHP runs.
	 *
	 * If the origin can be reached directly, a visitor who adds the header by
	 * hand can claim another country and step round the rule. They cannot use
	 * it to get anyone else blocked.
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
	 * @return string The country code when it should, '' when not.
	 */
	public static function verdict( $ip, $high_value ) {
		$blocked = self::blocked();
		if ( empty( $blocked ) ) {
			return '';
		}
		if ( self::SCOPE_LOGIN === self::scope() && ! $high_value ) {
			return '';
		}

		$country = self::of( $ip );

		return ( '' !== $country && in_array( $country, $blocked, true ) ) ? $country : '';
	}
}
