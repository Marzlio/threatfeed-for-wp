<?php
/**
 * Address resolution and arithmetic.
 *
 * This is the piece most worth getting right. Trust a forwarded header too
 * readily and any visitor can claim to be someone else, which both evades every
 * jail and lets an attacker get an innocent address banned. Trust it too little
 * behind a CDN and every visitor resolves to the same edge address, so the first
 * jail trip locks the whole internet out of the site.
 *
 * The rule is the one Caddy uses server-side: a forwarded header counts only
 * when the socket peer is itself a configured proxy.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_IP {

	/** IPv4-mapped IPv6 prefix, so v4 and v6 share one 16-byte comparison space. */
	const V4_PREFIX = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";

	/** @var string|null */
	private static $resolved = null;

	/**
	 * The address the socket connected from.
	 */
	public static function remote_addr() {
		// Accepted only if it parses as an address, which is stricter than any text sanitiser.
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return self::is_valid( $remote ) ? $remote : '';
	}

	/**
	 * The address to hold responsible for this request.
	 */
	public static function client_ip() {
		if ( null !== self::$resolved ) {
			return self::$resolved;
		}

		$remote  = self::remote_addr();
		$trusted = TFWP_Settings::trusted_proxies();

		// No declared proxies, or a peer that is not one of them: the peer is the
		// client and any forwarded header it sent is just a claim.
		if ( empty( $trusted ) || '' === $remote || ! self::in_ranges( $remote, $trusted ) ) {
			self::$resolved = $remote;
			return self::$resolved;
		}

		$chain = self::forwarded_chain();
		if ( empty( $chain ) ) {
			self::$resolved = $remote;
			return self::$resolved;
		}

		// Walk right to left, discarding hops that are proxies we run or trust.
		// The first address that is not one of ours is the earliest hop we can
		// still vouch for; everything left of it was written by an untrusted party.
		for ( $i = count( $chain ) - 1; $i >= 0; $i-- ) {
			$candidate = $chain[ $i ];
			if ( ! self::is_valid( $candidate ) ) {
				continue;
			}
			if ( ! self::in_ranges( $candidate, $trusted ) ) {
				self::$resolved = $candidate;
				return self::$resolved;
			}
		}

		// Every hop was a trusted proxy — including the leftmost, which an
		// attacker can write when the trusted list is too broad (e.g. 0.0.0.0/0).
		// The socket peer is the only address we did not take on faith from a header.
		self::$resolved = $remote;
		return self::$resolved;
	}

	/**
	 * Addresses declared by the configured forwarded header, left to right.
	 */
	private static function forwarded_chain() {
		$header = TFWP_Settings::client_ip_header();
		if ( '' === $header ) {
			return array();
		}

		$key = ( 0 === strpos( $header, 'HTTP_' ) ) ? $header : 'HTTP_' . $header;
		if ( empty( $_SERVER[ $key ] ) ) {
			return array();
		}

		$raw   = (string) wp_unslash( $_SERVER[ $key ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$parts = array_map( 'trim', explode( ',', $raw ) );

		// Strip any :port an upstream tacked on, but leave bare IPv6 alone.
		$parts = array_map(
			static function ( $part ) {
				if ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $part, $m ) ) {
					return $m[1];
				}
				if ( preg_match( '/^\[(.+)\]:\d+$/', $part, $m ) ) {
					return $m[1];
				}
				return $part;
			},
			$parts
		);

		return array_values( array_filter( $parts ) );
	}

	/**
	 * Reset the memoised address. Only useful in tests and WP-CLI.
	 */
	public static function reset() {
		self::$resolved = null;
	}

	public static function is_valid( $ip ) {
		return is_string( $ip ) && '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}

	/**
	 * Routable on the public internet, so worth reporting upstream.
	 */
	public static function is_public( $ip ) {
		$ip = self::unmap_v4( $ip );
		return false !== filter_var(
			$ip,
			FILTER_VALIDATE_IP,
			FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
		);
	}

	/**
	 * Collapse IPv4-mapped IPv6 back to a dotted quad.
	 *
	 * ::ffff:10.0.0.1 and 10.0.0.1 are the same host. filter_var does not
	 * know that, so callers that care about "is this routable" have to
	 * unmap first.
	 *
	 * @param string $ip
	 * @return string
	 */
	private static function unmap_v4( $ip ) {
		if ( ! is_string( $ip ) || '' === $ip ) {
			return $ip;
		}

		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on input that is simply not an address; the result is checked.
		if ( false === $packed || 16 !== strlen( $packed ) ) {
			return $ip;
		}
		if ( 0 !== strncmp( $packed, self::V4_PREFIX, 12 ) ) {
			return $ip;
		}

		$v4 = @inet_ntop( substr( $packed, 12 ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on input that is simply not an address; the result is checked.
		return ( false === $v4 ) ? $ip : $v4;
	}

	/**
	 * Is this a native IPv6 address (not an IPv4 one written in IPv6 form)?
	 */
	public static function is_native_v6( $ip ) {
		if ( ! self::is_valid( $ip ) ) {
			return false;
		}
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on input that is simply not an address; the result is checked.
		return false !== $packed && 16 === strlen( $packed ) && 0 !== strncmp( $packed, self::V4_PREFIX, 12 );
	}

	/**
	 * Prefix length IPv6 visitors are grouped by. 64 unless filtered; 128 turns
	 * grouping off.
	 */
	public static function v6_prefix() {
		$prefix = function_exists( 'apply_filters' ) ? (int) apply_filters( 'tfwp_ipv6_prefix', 64 ) : 64;
		return ( $prefix >= 32 && $prefix <= 128 ) ? $prefix : 64;
	}

	/**
	 * Who to hold responsible: the address itself for IPv4, the /64 for IPv6.
	 *
	 * One IPv6 customer is handed a /64 at the least, which is more addresses
	 * than the whole of IPv4 squared. Counting and banning single IPv6 addresses
	 * therefore does nothing: an attacker uses a fresh one for every request, no
	 * jail ever reaches its threshold, and a ban is left behind the moment it is
	 * written. The /64 is the smallest unit that actually identifies a
	 * subscriber, so jails count it, bans cover it and reports name it.
	 *
	 * Returned as the network's first address (2001:db8:1:2::), which is itself
	 * a valid address, so everything that stores or compares addresses works on
	 * it unchanged.
	 *
	 * @param string $ip
	 * @return string The actor address, or $ip unchanged when it is not IPv6.
	 */
	public static function actor( $ip ) {
		if ( ! self::is_native_v6( $ip ) ) {
			return $ip;
		}
		$prefix = self::v6_prefix();
		if ( $prefix >= 128 ) {
			return $ip;
		}
		$network = @inet_ntop( self::apply_mask( inet_pton( $ip ), $prefix, false ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on input that is simply not an address; the result is checked.
		return ( false === $network ) ? $ip : $network;
	}

	/**
	 * How to show an actor to a person: IPv6 networks with their prefix.
	 */
	public static function label( $ip ) {
		if ( self::is_native_v6( $ip ) && self::v6_prefix() < 128 && self::actor( $ip ) === $ip ) {
			return $ip . '/' . self::v6_prefix();
		}
		return (string) $ip;
	}

	/**
	 * Pack an address into the 16-byte form used for range comparison.
	 *
	 * IPv4 is mapped into IPv6 space rather than stored as four bytes, because
	 * comparing a 4-byte string against a 16-byte one would order them by length
	 * and quietly break every range query.
	 *
	 * @return string|false
	 */
	public static function to_binary( $ip ) {
		if ( ! self::is_valid( $ip ) ) {
			return false;
		}
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on input that is simply not an address; the result is checked.
		if ( false === $packed ) {
			return false;
		}
		if ( 4 === strlen( $packed ) ) {
			$packed = self::V4_PREFIX . $packed;
		}
		return ( 16 === strlen( $packed ) ) ? $packed : false;
	}

	/**
	 * Unpack a 16-byte address, collapsing IPv4-mapped values back to dotted quad.
	 *
	 * @return string|false
	 */
	public static function from_binary( $bin ) {
		if ( ! is_string( $bin ) || 16 !== strlen( $bin ) ) {
			return false;
		}
		if ( 0 === strncmp( $bin, self::V4_PREFIX, 12 ) ) {
			$bin = substr( $bin, 12 );
		}
		$ip = @inet_ntop( $bin ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on input that is simply not an address; the result is checked.
		return ( false === $ip ) ? false : $ip;
	}

	/**
	 * First and last address of a single address or CIDR, both 16 bytes.
	 *
	 * @return array{0:string,1:string}|false
	 */
	public static function bounds( $value ) {
		if ( ! is_string( $value ) ) {
			return false;
		}
		$value = trim( $value );
		if ( '' === $value ) {
			return false;
		}

		if ( false === strpos( $value, '/' ) ) {
			$bin = self::to_binary( $value );
			return ( false === $bin ) ? false : array( $bin, $bin );
		}

		list( $network, $prefix ) = array_pad( explode( '/', $value, 2 ), 2, '' );
		if ( ! is_numeric( $prefix ) ) {
			return false;
		}

		$bin = self::to_binary( $network );
		if ( false === $bin ) {
			return false;
		}

		$prefix = (int) $prefix;
		$is_v4  = ( false !== strpos( $network, '.' ) );
		$max    = $is_v4 ? 32 : 128;
		if ( $prefix < 0 || $prefix > $max ) {
			return false;
		}

		// A v4 prefix describes the last 32 bits of the mapped 128-bit address.
		$bits = $is_v4 ? ( 96 + $prefix ) : $prefix;

		return array( self::apply_mask( $bin, $bits, false ), self::apply_mask( $bin, $bits, true ) );
	}

	/**
	 * Integer prefix of a CIDR string, or null for a bare address / unparseable input.
	 *
	 * @param string $value
	 * @return int|null
	 */
	public static function prefix_of( $value ) {
		if ( ! is_string( $value ) ) {
			return null;
		}

		$value = trim( $value );
		$slash = strpos( $value, '/' );
		if ( false === $slash ) {
			return null;
		}

		$prefix = substr( $value, $slash + 1 );
		if ( ! is_numeric( $prefix ) ) {
			return null;
		}

		return (int) $prefix;
	}

	/**
	 * Zero (or set) every bit past the prefix length.
	 */
	private static function apply_mask( $bin, $bits, $fill_high ) {
		$out = '';
		for ( $i = 0; $i < 16; $i++ ) {
			$remaining = $bits - ( $i * 8 );
			if ( $remaining >= 8 ) {
				$out .= $bin[ $i ];
				continue;
			}
			if ( $remaining <= 0 ) {
				$out .= $fill_high ? "\xff" : "\x00";
				continue;
			}
			$mask = ( 0xFF << ( 8 - $remaining ) ) & 0xFF;
			$byte = ord( $bin[ $i ] );
			$out .= chr( $fill_high ? ( $byte | ( ~$mask & 0xFF ) ) : ( $byte & $mask ) );
		}
		return $out;
	}

	/**
	 * Is $ip inside $range, where $range is an address or a CIDR?
	 */
	public static function in_range( $ip, $range ) {
		$needle = self::to_binary( $ip );
		if ( false === $needle ) {
			return false;
		}
		$bounds = self::bounds( $range );
		if ( false === $bounds ) {
			return false;
		}
		return ( strcmp( $needle, $bounds[0] ) >= 0 && strcmp( $needle, $bounds[1] ) <= 0 );
	}

	public static function in_ranges( $ip, array $ranges ) {
		foreach ( $ranges as $range ) {
			if ( self::in_range( $ip, $range ) ) {
				return true;
			}
		}
		return false;
	}
}
