<?php
/**
 * Sharing presets: one choice for how much this site does and sends.
 *
 * A preset only writes settings the owner could tick by hand, and only when
 * they ask. Nothing applies one on install or update, so a site keeps exactly
 * what it had.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Preset {

	/** Settings every preset decides. */
	const SWITCHES = array( 'lookup_enabled', 'report_enabled', 'report_blocks', 'vuln_check' );

	/**
	 * @return array<string,array{label:string,text:string,send:int,detect:int}>
	 */
	public static function all() {
		return array(
			'feed'  => array(
				'label'  => 'Feed only',
				'text'   => 'Download the blocklist and block. No detectors. The check-in is all that describes this site to your server.',
				'send'   => 0,
				'detect' => 0,
			),
			'local' => array(
				'label'  => 'Local observation',
				'text'   => 'Also detect and ban attackers on this site. No reports, sightings, lookups or software check.',
				'send'   => 0,
				'detect' => 1,
			),
			'full'  => array(
				'label'  => 'Full',
				'text'   => 'Detect, report attackers and sightings, look up unknown addresses and check installed software. What a new installation does.',
				'send'   => 1,
				'detect' => 1,
			),
		);
	}

	/**
	 * The detectors a preset switches. The request-rate limit is the owner's own
	 * decision, so only "Feed only" touches it, to switch it off.
	 *
	 * @return array<string,bool> Jail name => whether it is on now.
	 */
	private static function detectors() {
		$out = array();
		foreach ( TFWP_Jail_Manager::jails() as $name => $jail ) {
			$config       = TFWP_Settings::jail( $name, $jail->defaults() );
			$out[ $name ] = ! empty( $config['enabled'] );
		}
		return $out;
	}

	/**
	 * Which preset the settings match, or '' when they match none.
	 *
	 * @return string
	 */
	public static function current() {
		$detectors = self::detectors();
		foreach ( self::all() as $key => $preset ) {
			foreach ( self::SWITCHES as $switch ) {
				if ( (int) (bool) TFWP_Settings::get( $switch, 1 ) !== $preset['send'] ) {
					continue 2;
				}
			}
			foreach ( $detectors as $name => $on ) {
				if ( 'rate_limit' === $name && $preset['detect'] ) {
					continue;
				}
				if ( (int) $on !== $preset['detect'] ) {
					continue 2;
				}
			}
			return $key;
		}
		return '';
	}

	/**
	 * @param string $key
	 * @return bool False for a preset that does not exist.
	 */
	public static function apply( $key ) {
		$all = self::all();
		if ( ! isset( $all[ $key ] ) ) {
			return false;
		}
		$preset = $all[ $key ];

		foreach ( self::SWITCHES as $switch ) {
			TFWP_Settings::set( $switch, $preset['send'] );
		}

		$jails = TFWP_Settings::get( 'jails', array() );
		$jails = is_array( $jails ) ? $jails : array();
		foreach ( array_keys( self::detectors() ) as $name ) {
			if ( 'rate_limit' === $name && $preset['detect'] ) {
				continue;
			}
			$own            = isset( $jails[ $name ] ) && is_array( $jails[ $name ] ) ? $jails[ $name ] : array();
			$own['enabled'] = $preset['detect'];
			$jails[ $name ] = $own;
		}
		TFWP_Settings::set( 'jails', $jails );

		// Switched off means not sent later either.
		if ( ! $preset['send'] ) {
			TFWP_Stats::forget_pending();
		}

		return true;
	}

	/** The card on the Settings screen. */
	public static function render( $action_url, $nonce ) {
		$current = self::current();

		echo '<section class="tfwp-card"><header><h2>Sharing preset</h2></header><div class="tfwp-card-body">';
		echo '<form method="post" action="' . esc_url( $action_url ) . '">';
		wp_nonce_field( $nonce );
		echo '<input type="hidden" name="tfwp_action" value="apply_preset" />';
		foreach ( self::all() as $key => $preset ) {
			printf(
				'<p><label><input type="radio" name="tfwp_preset" value="%s"%s /> <strong>%s</strong></label><br />%s</p>',
				esc_attr( $key ),
				checked( $current, $key, false ),
				esc_html( $preset['label'] ),
				esc_html( $preset['text'] )
			);
		}
		echo '<p class="description">' . esc_html( '' === $current ? 'Your settings match none of these. ' : '' ) . 'Applying one changes live lookups, both reporting switches, the vulnerability check and the detectors below. Mode, country rule, allowlist, thresholds, health reports and daily totals stay as they are. Without live lookups, a country rule that uses the Threatfeed server stops learning countries.</p>';
		submit_button( 'Apply preset', 'secondary', 'submit', false );
		echo '</form></div></section>';
	}
}
