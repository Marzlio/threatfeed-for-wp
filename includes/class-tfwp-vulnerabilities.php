<?php
/**
 * Known vulnerabilities in what this site has installed.
 *
 * Blocking attackers by address protects a site from the ones already known.
 * The usual way in is different: a plugin with a published hole, exploited by
 * an address nobody has seen before. So once a day the site asks the
 * Threatfeed server whether anything it runs has a known vulnerability in the
 * version installed, and says so where the owner will see it.
 *
 * What is sent is the WordPress version, the folder name and version of each
 * installed plugin and theme, and the site's hostname. No content, users,
 * settings or keys. Commercial and private plugins and themes are sent too:
 * only one whose header says it updates from somewhere other than
 * wordpress.org, or one named in the exclusion list under Settings, is left
 * out.
 *
 * It can be switched off under Settings. It never blocks or changes anything.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Vulnerabilities {

	const HOOK         = 'tfwp_vuln_check';
	const STATE_OPTION = 'tfwp_vuln_state';

	/** Set when the server has no such endpoint, so it is not asked again for a day. */
	const UNSUPPORTED_KEY = 'tfwp_vuln_unsupported';

	const MAX_ITEMS = 400;

	public static function boot() {
		add_action( self::HOOK, array( __CLASS__, 'check' ) );

		// An update is the one event that changes the answer, so ask again
		// shortly after one instead of leaving a fixed warning up until tomorrow.
		add_action( 'upgrader_process_complete', array( __CLASS__, 'check_soon' ), 20, 0 );
		add_action( 'activated_plugin', array( __CLASS__, 'check_soon' ), 20, 0 );
		add_action( 'switch_theme', array( __CLASS__, 'check_soon' ), 20, 0 );

		if ( wp_installing() ) {
			return;
		}

		$scheduled = wp_next_scheduled( self::HOOK );
		if ( self::is_enabled() && ! $scheduled ) {
			wp_schedule_event( time() + 10 * MINUTE_IN_SECONDS, 'tfwp_daily', self::HOOK );
		} elseif ( ! self::is_enabled() && $scheduled ) {
			wp_clear_scheduled_hook( self::HOOK );
		}
	}

	public static function is_enabled() {
		if ( ! TFWP_Settings::get( 'vuln_check', 1 ) || ! TFWP_Settings::configured() ) {
			return false;
		}
		return ! TFWP_Failsafe::is_disabled();
	}

	public static function check_soon() {
		if ( ! self::is_enabled() ) {
			return;
		}
		// The argument keeps this apart from the daily event, which would
		// otherwise count as a duplicate and suppress it.
		wp_schedule_single_event( time() + 2 * MINUTE_IN_SECONDS, self::HOOK, array( 'after-change' ) );
	}

	/* ------------------------------------------------------------- inventory */

	/**
	 * What is installed: {core, plugins[], themes[]}, each item {slug, version}.
	 *
	 * Inactive plugins and themes are included. Their files are still on the
	 * server, and a vulnerable file does not need its plugin switched on to be
	 * requested.
	 *
	 * @return array
	 */
	public static function inventory() {
		global $wp_version;

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$excluded = self::excluded();

		$plugins = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug = self::plugin_slug( $file );
			if ( '' === $slug || empty( $data['Version'] ) || self::updates_elsewhere( $data ) || in_array( $slug, $excluded, true ) ) {
				continue;
			}
			$plugins[ $slug ] = array(
				'slug'    => $slug,
				'version' => substr( (string) $data['Version'], 0, 40 ),
			);
		}

		$themes = array();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$slug    = strtolower( (string) $slug );
			$version = (string) $theme->get( 'Version' );
			if ( ! self::is_slug( $slug ) || '' === $version || in_array( $slug, $excluded, true ) ) {
				continue;
			}
			$update_uri = (string) $theme->get( 'UpdateURI' );
			if ( '' !== $update_uri && false === strpos( $update_uri, 'wordpress.org' ) ) {
				continue;
			}
			$themes[ $slug ] = array(
				'slug'    => $slug,
				'version' => substr( $version, 0, 40 ),
			);
		}

		return array(
			'core'    => isset( $wp_version ) ? (string) $wp_version : '',
			'plugins' => array_slice( array_values( $plugins ), 0, self::MAX_ITEMS - 100 ),
			'themes'  => array_slice( array_values( $themes ), 0, 100 ),
		);
	}

	/**
	 * The folder names the owner asked to keep out of the check.
	 *
	 * @return string[]
	 */
	public static function excluded() {
		$list = TFWP_Settings::get( 'vuln_exclude', array() );
		return is_array( $list ) ? self::clean_slugs( implode( ' ', array_map( 'strval', $list ) ) ) : array();
	}

	/**
	 * Folder names out of whatever was typed: one per line, or separated by
	 * commas or spaces.
	 *
	 * @param string $text
	 * @return string[]
	 */
	public static function clean_slugs( $text ) {
		$out = array();
		foreach ( preg_split( '/[\s,]+/', strtolower( (string) $text ), -1, PREG_SPLIT_NO_EMPTY ) as $slug ) {
			if ( self::is_slug( $slug ) ) {
				$out[ $slug ] = $slug;
			}
		}
		return array_slice( array_values( $out ), 0, self::MAX_ITEMS );
	}

	/**
	 * The wordpress.org name of a plugin: its folder, or its file name when it
	 * sits directly in the plugins directory.
	 */
	private static function plugin_slug( $file ) {
		$file = (string) $file;
		$slug = ( false !== strpos( $file, '/' ) ) ? dirname( $file ) : basename( $file, '.php' );
		$slug = strtolower( $slug );
		return self::is_slug( $slug ) ? $slug : '';
	}

	private static function is_slug( $slug ) {
		return 1 === preg_match( '/^[a-z0-9][a-z0-9._-]{0,99}$/', (string) $slug );
	}

	/**
	 * Does this plugin say it updates from somewhere other than wordpress.org?
	 */
	private static function updates_elsewhere( array $data ) {
		$uri = isset( $data['UpdateURI'] ) ? trim( (string) $data['UpdateURI'] ) : '';
		if ( '' === $uri ) {
			return false;
		}
		return false === strpos( $uri, 'wordpress.org' ) && false === strpos( $uri, 'w.org' );
	}

	/* ----------------------------------------------------------------- check */

	/**
	 * Ask the server, and remember the answer.
	 *
	 * @return array {ok:bool, message:string}
	 */
	public static function check() {
		if ( ! self::is_enabled() ) {
			return self::outcome( false, 'The vulnerability check is switched off, unconfigured or halted by the kill switch.' );
		}
		if ( get_transient( self::UNSUPPORTED_KEY ) ) {
			return self::outcome( false, 'This Threatfeed server does not answer vulnerability checks yet; it will be tried again tomorrow.' );
		}

		$inventory                = self::inventory();
		$inventory['source_host'] = TFWP_API::source_host();

		$response = TFWP_API::vulnerabilities( $inventory );

		if ( is_wp_error( $response ) ) {
			$data   = $response->get_error_data();
			$status = ( is_array( $data ) && isset( $data['status'] ) ) ? (int) $data['status'] : 0;
			if ( in_array( $status, array( 404, 405 ), true ) ) {
				set_transient( self::UNSUPPORTED_KEY, 1, DAY_IN_SECONDS );
				return self::outcome( false, 'This Threatfeed server does not answer vulnerability checks yet.' );
			}
			return self::outcome( false, $response->get_error_message() );
		}

		if ( ! isset( $response['status'], $response['vulnerable'] ) || 'checked' !== $response['status'] || ! is_array( $response['vulnerable'] ) ) {
			return self::outcome( false, 'Threatfeed answered, but not with a vulnerability report.' );
		}

		$findings = array();
		foreach ( array_slice( $response['vulnerable'], 0, 200 ) as $row ) {
			if ( ! is_array( $row ) || empty( $row['slug'] ) || empty( $row['kind'] ) ) {
				continue;
			}
			$findings[] = array(
				'kind'     => substr( (string) $row['kind'], 0, 10 ),
				'slug'     => substr( (string) $row['slug'], 0, 100 ),
				'version'  => isset( $row['version'] ) ? substr( (string) $row['version'], 0, 40 ) : '',
				'severity' => isset( $row['severity'] ) ? substr( (string) $row['severity'], 0, 12 ) : 'unknown',
				'title'    => isset( $row['title'] ) ? substr( wp_strip_all_tags( (string) $row['title'] ), 0, 200 ) : '',
				'id'       => isset( $row['id'] ) ? substr( (string) $row['id'], 0, 64 ) : '',
				'link'     => ( isset( $row['link'] ) && 0 === strpos( (string) $row['link'], 'https://' ) ) ? substr( (string) $row['link'], 0, 300 ) : '',
				'fixed_in' => isset( $row['fixed_in'] ) ? substr( (string) $row['fixed_in'], 0, 40 ) : '',
				'unfixed'  => ! empty( $row['unfixed'] ),
				'count'    => isset( $row['count'] ) ? max( 1, (int) $row['count'] ) : 1,
			);
		}

		$before = self::state();
		$known  = array();
		foreach ( (array) $before['findings'] as $row ) {
			$known[ $row['kind'] . '|' . $row['slug'] . '|' . $row['version'] ] = true;
		}
		$new = array();
		foreach ( $findings as $row ) {
			if ( ! isset( $known[ $row['kind'] . '|' . $row['slug'] . '|' . $row['version'] ] ) ) {
				$new[] = $row;
			}
		}

		$pending = isset( $response['pending'] ) ? max( 0, (int) $response['pending'] ) : 0;

		update_option(
			self::STATE_OPTION,
			array(
				'checked_at' => time(),
				'last_try'   => time(),
				'error'      => '',
				'findings'   => $findings,
				'checked'    => isset( $response['checked'] ) ? (int) $response['checked'] : 0,
				'pending'    => $pending,
			),
			false
		);

		if ( $pending > 0 ) {
			// The server had not seen some of these names before and fetches
			// them a few at a time. Ask again soon rather than tomorrow.
			wp_schedule_single_event( time() + 15 * MINUTE_IN_SECONDS, self::HOOK, array( 'pending' ) );
		}

		if ( ! empty( $new ) ) {
			self::notify( $new );
		}

		return array(
			'ok'      => true,
			'message' => sprintf( '%d checked, %d with a known vulnerability, %d still to be answered.', isset( $response['checked'] ) ? (int) $response['checked'] : 0, count( $findings ), $pending ),
		);
	}

	private static function outcome( $ok, $message ) {
		$state             = self::state();
		$state['last_try'] = time();
		$state['error']    = $ok ? '' : substr( (string) $message, 0, 255 );
		update_option( self::STATE_OPTION, $state, false );

		return array(
			'ok'      => (bool) $ok,
			'message' => (string) $message,
		);
	}

	/**
	 * The last answer.
	 *
	 * @return array {checked_at, last_try, error, findings[], checked, pending}
	 */
	public static function state() {
		$state = get_option( self::STATE_OPTION, array() );
		$state = array_merge(
			array(
				'checked_at' => 0,
				'last_try'   => 0,
				'error'      => '',
				'findings'   => array(),
				'checked'    => 0,
				'pending'    => 0,
			),
			is_array( $state ) ? $state : array()
		);
		if ( ! is_array( $state['findings'] ) ) {
			$state['findings'] = array();
		}
		return $state;
	}

	/**
	 * Findings that still apply.
	 *
	 * The stored answer is from the last check, and the owner may have updated
	 * since. Anything whose installed version has changed is dropped here, so
	 * a warning disappears the moment the update is done rather than at the
	 * next check.
	 *
	 * @return array[]
	 */
	public static function findings() {
		if ( ! TFWP_Settings::get( 'vuln_check', 1 ) ) {
			return array();
		}

		$state = self::state();
		if ( empty( $state['findings'] ) ) {
			return array();
		}

		$inventory = self::inventory();
		$installed = array( 'core|wordpress' => (string) $inventory['core'] );
		foreach ( array(
			'plugin' => 'plugins',
			'theme'  => 'themes',
		) as $kind => $key ) {
			foreach ( $inventory[ $key ] as $item ) {
				$installed[ $kind . '|' . $item['slug'] ] = (string) $item['version'];
			}
		}

		$out = array();
		foreach ( $state['findings'] as $row ) {
			$key = $row['kind'] . '|' . $row['slug'];
			if ( isset( $installed[ $key ] ) && strtolower( $installed[ $key ] ) === strtolower( (string) $row['version'] ) ) {
				$out[] = $row;
			}
		}

		return $out;
	}

	/**
	 * A plain description of one finding.
	 */
	public static function describe( array $row ) {
		$what = 'core' === $row['kind'] ? 'WordPress' : ucfirst( $row['kind'] ) . ' ' . $row['slug'];
		$line = sprintf( '%s %s: %s severity', $what, $row['version'], $row['severity'] );
		if ( ! empty( $row['id'] ) ) {
			$line .= ' (' . $row['id'] . ')';
		}
		if ( ! empty( $row['unfixed'] ) ) {
			$line .= '. No fixed version has been published; consider removing it.';
		} elseif ( ! empty( $row['fixed_in'] ) ) {
			$line .= '. Fixed in ' . $row['fixed_in'] . '.';
		} else {
			$line .= '. Update to the latest version.';
		}
		return $line;
	}

	/**
	 * Email the owner about findings not seen before.
	 *
	 * Uses the weekly summary's recipients and switch: someone who asked not to
	 * be emailed by this plugin is not emailed by this either.
	 *
	 * @param array[] $new
	 */
	private static function notify( array $new ) {
		if ( ! class_exists( 'TFWP_Dashboard' ) || ! TFWP_Settings::get( 'vuln_email', 1 ) ) {
			return;
		}
		$to = TFWP_Dashboard::summary_recipients();
		if ( empty( $to ) ) {
			return;
		}

		$host    = TFWP_API::source_host();
		$lines   = array();
		$lines[] = sprintf( 'Software on %s has a known vulnerability:', $host );
		$lines[] = '';
		foreach ( $new as $row ) {
			$lines[] = '  ' . self::describe( $row );
			if ( ! empty( $row['link'] ) ) {
				$lines[] = '    ' . $row['link'];
			}
		}
		$lines[] = '';
		$lines[] = 'Update under Dashboard > Updates: ' . admin_url( 'update-core.php' );
		$lines[] = 'This is sent once per finding. To stop these emails, untick "Email me about new vulnerabilities" under Threatfeed > Settings.';

		wp_mail(
			$to,
			sprintf( '[Threatfeed] %s: %d known vulnerabilit%s to fix', $host, count( $new ), 1 === count( $new ) ? 'y' : 'ies' ),
			implode( "\n", $lines )
		);
	}
}
