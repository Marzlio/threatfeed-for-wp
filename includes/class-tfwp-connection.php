<?php
/**
 * The server address and API key, when they are entered in the admin screens
 * rather than defined in wp-config.php.
 *
 * wp-config.php stays the stronger place and always wins. This exists because
 * many site owners cannot edit that file, and a plugin nobody can connect
 * protects nobody.
 *
 * What is stored is sealed with AES-256-GCM under a key made from the secret
 * keys in wp-config.php. That keeps the property the constants were chosen
 * for: someone who can write to the database but cannot read wp-config.php
 * cannot point this plugin at their own server, because a value they write
 * will not open. They can delete it, and then the plugin is unconnected and
 * says so; they cannot replace it.
 *
 * A site whose wp-config.php has no secret keys keeps its sealing key in the
 * database instead. There the seal only hides the API key from a casual read
 * of the options table, and the screen says so.
 *
 * Nothing here calls a pluggable function, so it works on the earliest
 * request the firewall handles.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Connection {

	const OPTION        = 'tfwp_connection';
	const SECRET_OPTION = 'tfwp_connection_secret';

	const CIPHER  = 'aes-256-gcm';
	const VERSION = 'v1';
	const CONTEXT = 'tfwp-connection-v1';

	/** Names WordPress asks every wp-config.php to define. */
	const SALTS = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );

	/** @var array|null */
	private static $cache = null;

	/**
	 * Whether this PHP can seal a value at all.
	 */
	public static function available() {
		return function_exists( 'openssl_encrypt' )
			&& function_exists( 'openssl_get_cipher_methods' )
			&& in_array( self::CIPHER, openssl_get_cipher_methods(), true );
	}

	/**
	 * The stored connection.
	 *
	 * @return array {url:string, key:string, state:string} state is "none",
	 *               "ok" or "unreadable" (something is stored and will not open).
	 */
	public static function get() {
		if ( null !== self::$cache ) {
			return self::$cache;
		}

		$empty = array(
			'url'   => '',
			'key'   => '',
			'state' => 'none',
		);

		$stored = get_option( self::OPTION, '' );
		if ( ! is_string( $stored ) || '' === $stored ) {
			self::$cache = $empty;
			return self::$cache;
		}

		$opened = self::open( $stored );
		if ( null === $opened ) {
			$empty['state'] = 'unreadable';
			self::$cache    = $empty;
			return self::$cache;
		}

		self::$cache = array(
			'url'   => $opened['url'],
			'key'   => $opened['key'],
			'state' => 'ok',
		);
		return self::$cache;
	}

	/**
	 * Store the address and key.
	 *
	 * @param string $url
	 * @param string $key
	 * @return bool
	 */
	public static function save( $url, $key ) {
		if ( ! self::available() ) {
			return false;
		}

		$sealed = self::seal(
			array(
				'url' => (string) $url,
				'key' => (string) $key,
			),
			true
		);
		if ( '' === $sealed ) {
			return false;
		}

		update_option( self::OPTION, $sealed, true );
		self::$cache = null;
		return 'ok' === self::get()['state'];
	}

	public static function clear() {
		delete_option( self::OPTION );
		delete_option( self::SECRET_OPTION );
		self::$cache = null;
	}

	public static function flush() {
		self::$cache = null;
	}

	/**
	 * Where the sealing key comes from: "wp-config" or "database".
	 */
	public static function protected_by() {
		return '' !== self::config_material() ? 'wp-config' : 'database';
	}

	/**
	 * The last four characters of a key, for showing which one is stored.
	 *
	 * @param string $key
	 * @return string
	 */
	public static function hint( $key ) {
		$key = (string) $key;
		return strlen( $key ) >= 12 ? substr( $key, -4 ) : '';
	}

	/* ------------------------------------------------------------ internals */

	/**
	 * @param array $data
	 * @param bool  $create Make the database secret if this site needs one.
	 * @return string '' on failure.
	 */
	public static function seal( array $data, $create = false ) {
		$key = self::sealing_key( $create );
		if ( '' === $key || ! self::available() ) {
			return '';
		}

		$plain = function_exists( 'wp_json_encode' ) ? wp_json_encode( $data ) : json_encode( $data ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- runs before WordPress in the unit tests.
		if ( ! is_string( $plain ) ) {
			return '';
		}

		try {
			$nonce = random_bytes( 12 );
		} catch ( Exception $e ) {
			return '';
		}

		$tag    = '';
		$cipher = openssl_encrypt( $plain, self::CIPHER, $key, OPENSSL_RAW_DATA, $nonce, $tag, self::CONTEXT, 16 );
		if ( false === $cipher || 16 !== strlen( (string) $tag ) ) {
			return '';
		}

		return self::VERSION . ':' . base64_encode( $nonce . $tag . $cipher ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- binary ciphertext in a text option.
	}

	/**
	 * @param string $sealed
	 * @return array|null {url, key}, or null when it will not open.
	 */
	public static function open( $sealed ) {
		$sealed = (string) $sealed;
		$prefix = self::VERSION . ':';
		if ( 0 !== strpos( $sealed, $prefix ) || ! self::available() ) {
			return null;
		}

		$raw = base64_decode( substr( $sealed, strlen( $prefix ) ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see seal().
		if ( false === $raw || strlen( $raw ) < 29 ) {
			return null;
		}

		$key = self::sealing_key( false );
		if ( '' === $key ) {
			return null;
		}

		$plain = openssl_decrypt( substr( $raw, 28 ), self::CIPHER, $key, OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ), self::CONTEXT );
		if ( false === $plain ) {
			return null;
		}

		$data = json_decode( $plain, true );
		if ( ! is_array( $data ) || ! isset( $data['url'], $data['key'] ) || ! is_string( $data['url'] ) || ! is_string( $data['key'] ) ) {
			return null;
		}

		return array(
			'url' => $data['url'],
			'key' => $data['key'],
		);
	}

	/**
	 * The secret keys defined in wp-config.php, joined, or '' when there are
	 * too few of them to be worth calling a secret.
	 */
	private static function config_material() {
		$material = '';
		foreach ( self::SALTS as $name ) {
			if ( ! defined( $name ) ) {
				continue;
			}
			$value = (string) constant( $name );
			// The line WordPress ships in wp-config-sample.php is not a secret.
			if ( '' === $value || 'put your unique phrase here' === $value ) {
				continue;
			}
			$material .= $name . '=' . $value . "\n";
		}
		return strlen( $material ) >= 64 ? $material : '';
	}

	/**
	 * @param bool $create
	 * @return string 32 raw bytes, or ''.
	 */
	private static function sealing_key( $create ) {
		$material = self::config_material();

		if ( '' === $material ) {
			$material = get_option( self::SECRET_OPTION, '' );
			if ( ! is_string( $material ) || strlen( $material ) < 32 ) {
				if ( ! $create ) {
					return '';
				}
				try {
					$material = bin2hex( random_bytes( 32 ) );
				} catch ( Exception $e ) {
					return '';
				}
				update_option( self::SECRET_OPTION, $material, true );
			}
		}

		return hash_hmac( 'sha256', self::CONTEXT, $material, true );
	}
}
