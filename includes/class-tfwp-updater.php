<?php
/**
 * Off-.org updates from GitHub Releases.
 *
 * WordPress only checks wordpress.org unless something else fills the update
 * transient. This talks to the public Marzlio/threatfeed-for-wp releases API
 * and offers the attached threatfeed-wp.zip, whose top-level folder is the
 * plugin slug. GitHub's automatic source zip is never used: it unpacks as
 * threatfeed-for-wp-<tag> and WordPress would then install a second copy.
 *
 * The repo is public, so no token is required. Define TFWP_DISABLE_UPDATES to
 * turn this off.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Updater {

	const REPO        = 'Marzlio/threatfeed-for-wp';
	const SLUG        = 'threatfeed-wp';
	const ZIP_NAME    = 'threatfeed-wp.zip';
	const CACHE_KEY   = 'tfwp_github_release';
	const CACHE_TTL   = 43200; // 12 hours
	const API_TIMEOUT = 15;

	public static function boot() {
		if ( defined( 'TFWP_DISABLE_UPDATES' ) && TFWP_DISABLE_UPDATES ) {
			return;
		}

		add_filter( 'pre_set_site_transient_update_plugins', array( __CLASS__, 'inject' ) );
		add_filter( 'plugins_api', array( __CLASS__, 'information' ), 10, 3 );
		add_filter( 'upgrader_source_selection', array( __CLASS__, 'fix_source_dir' ), 10, 4 );
	}

	/**
	 * Put this plugin into the update transient so the Plugins screen can
	 * offer an update, and so Enable auto-updates appears at all.
	 *
	 * @param object|false $transient
	 * @return object|false
	 */
	public static function inject( $transient ) {
		if ( ! is_object( $transient ) ) {
			return $transient;
		}
		if ( ! isset( $transient->response ) || ! is_array( $transient->response ) ) {
			$transient->response = array();
		}
		if ( ! isset( $transient->no_update ) || ! is_array( $transient->no_update ) ) {
			$transient->no_update = array();
		}

		$release = self::latest();
		if ( ! $release ) {
			return $transient;
		}

		$item   = self::item( $release );
		$plugin = plugin_basename( TFWP_FILE );

		if ( version_compare( $release['version'], TFWP_VERSION, '>' ) ) {
			$transient->response[ $plugin ] = $item;
			unset( $transient->no_update[ $plugin ] );
		} else {
			$transient->no_update[ $plugin ] = $item;
			unset( $transient->response[ $plugin ] );
		}

		return $transient;
	}

	/**
	 * View details popup on the Plugins screen.
	 *
	 * @param mixed  $result
	 * @param string $action
	 * @param object $args
	 * @return mixed
	 */
	public static function information( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || ! isset( $args->slug ) || self::SLUG !== $args->slug ) {
			return $result;
		}

		$release = self::latest();
		if ( ! $release ) {
			return $result;
		}

		$changelog = isset( $release['body'] ) ? $release['body'] : '';
		if ( '' === $changelog ) {
			$changelog = 'See the release notes on GitHub.';
		}

		return (object) array(
			'name'          => 'Threatfeed WP',
			'slug'          => self::SLUG,
			'version'       => $release['version'],
			'author'        => 'Threatfeed',
			'homepage'      => 'https://github.com/' . self::REPO,
			'download_link' => $release['zip'],
			'requires'      => '5.8',
			'requires_php'  => '7.4',
			'sections'      => array(
				'description' => 'Blocks traffic from addresses on your Threatfeed blocklist and reports attackers back, so a detection on one site protects the rest.',
				'changelog'   => nl2br( esc_html( $changelog ) ),
			),
		);
	}

	/**
	 * WordPress unpacks the zip then copies the inner folder over the installed
	 * plugin directory. If those names differ, the update lands next to the
	 * running copy instead of on top of it. Rename the unpacked folder to
	 * whatever this install actually uses.
	 *
	 * @param string      $source
	 * @param string      $remote_source
	 * @param WP_Upgrader $upgrader
	 * @param array       $hook_extra
	 * @return string|WP_Error
	 */
	public static function fix_source_dir( $source, $remote_source, $upgrader, $hook_extra = array() ) {
		global $wp_filesystem;

		if ( ! isset( $hook_extra['plugin'] ) || plugin_basename( TFWP_FILE ) !== $hook_extra['plugin'] ) {
			return $source;
		}
		if ( ! $wp_filesystem ) {
			return $source;
		}

		$desired = trailingslashit( $remote_source ) . dirname( plugin_basename( TFWP_FILE ) );
		$current = untrailingslashit( $source );
		$wanted  = untrailingslashit( $desired );
		if ( $current === $wanted ) {
			return $source;
		}

		if ( $wp_filesystem->move( $current, $wanted ) ) {
			return trailingslashit( $wanted );
		}

		return new WP_Error(
			'tfwp_update_folder',
			'Could not rename the unpacked plugin folder to match this install.'
		);
	}

	/**
	 * @return array{version:string,zip:string,url:string,body:string}|null
	 */
	private static function latest() {
		$force = isset( $_GET['force-check'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$cached = get_site_transient( self::CACHE_KEY );
		if ( ! $force && is_array( $cached ) && isset( $cached['version'], $cached['zip'] ) ) {
			return $cached;
		}

		$response = wp_safe_remote_get(
			'https://api.github.com/repos/' . self::REPO . '/releases/latest',
			array(
				'timeout'    => self::API_TIMEOUT,
				'user-agent' => 'threatfeed-wp/' . TFWP_VERSION,
				'headers'    => array(
					'Accept' => 'application/vnd.github+json',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return is_array( $cached ) ? $cached : null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			return is_array( $cached ) ? $cached : null;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || empty( $body['tag_name'] ) || empty( $body['assets'] ) || ! is_array( $body['assets'] ) ) {
			return is_array( $cached ) ? $cached : null;
		}

		$zip = '';
		foreach ( $body['assets'] as $asset ) {
			if ( ! is_array( $asset ) || ! isset( $asset['name'], $asset['browser_download_url'] ) ) {
				continue;
			}
			if ( self::ZIP_NAME === $asset['name'] ) {
				$zip = (string) $asset['browser_download_url'];
				break;
			}
		}
		if ( '' === $zip ) {
			return is_array( $cached ) ? $cached : null;
		}

		$release = array(
			'version' => ltrim( (string) $body['tag_name'], 'v' ),
			'zip'     => $zip,
			'url'     => isset( $body['html_url'] ) ? (string) $body['html_url'] : 'https://github.com/' . self::REPO . '/releases',
			'body'    => isset( $body['body'] ) ? (string) $body['body'] : '',
		);

		set_site_transient( self::CACHE_KEY, $release, self::CACHE_TTL );
		return $release;
	}

	/**
	 * @param array{version:string,zip:string,url:string,body:string} $release
	 * @return object
	 */
	private static function item( array $release ) {
		return (object) array(
			'slug'         => self::SLUG,
			'plugin'       => plugin_basename( TFWP_FILE ),
			'new_version'  => $release['version'],
			'url'          => $release['url'],
			'package'      => $release['zip'],
			'requires'     => '5.8',
			'requires_php' => '7.4',
		);
	}
}
