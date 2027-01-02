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
 * Off-directory plugins must appear in the transient's no_update list or the
 * Plugins screen Enable auto-updates request fails. That entry is written even
 * when GitHub has not been reached yet.
 *
 * The repo is public, so no token is required. Define TFWP_DISABLE_UPDATES to
 * turn this off.
 *
 * WordPress never installs an update of this plugin that has not been checked
 * here: the package has to be a release asset of REPO on github.com, each
 * redirect has to stay on GitHub's asset hosts, and the bytes have to match the
 * published checksum. Anything else is refused. These guards stay on when
 * updates are disabled, because WordPress may still hold an earlier offer.
 *
 * GitHub's /releases/latest endpoint hides prereleases. A site on the default
 * full channel still uses that endpoint. A site on the pre-release channel
 * lists recent releases and is offered the newest one that carries the zip,
 * whether that release is marked prerelease or not. Auto-updates are not
 * decided here: WordPress still installs only when that site has enabled them.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Updater {

	const REPO        = 'Marzlio/threatfeed-for-wp';
	const SLUG        = 'threatfeed-wp';
	const ZIP_NAME    = 'threatfeed-wp.zip';
	const CACHE_KEY   = 'tfwp_github_release';
	const ERROR_KEY   = 'tfwp_github_release_error';
	const CACHE_TTL   = 43200; // 12 hours — page-view reads only
	const API_TIMEOUT = 15;
	const LIST_LIMIT  = 1048576;

	/** Redirects followed for one download, each one checked. */
	const MAX_REDIRECTS = 3;

	/** True once a download of this plugin passed, until it is installed. */
	private static $verified = false;

	/**
	 * Base64 Ed25519 public key releases are signed with. Empty until the owner
	 * makes a key pair offline; the checksum is checked either way.
	 */
	const SIGNING_KEY = '';

	/**
	 * Release fetched during this request, so the hostname filter and pre_set
	 * share one GitHub round trip.
	 *
	 * @var array{version:string,zip:string,url:string,body:string,published?:string}|null
	 */
	private static $memo = null;

	/** @var bool */
	private static $memo_set = false;

	public static function boot() {
		// Last for the download, so no other filter's file replaces the checked
		// one. First before installing, so a refusal comes before WordPress
		// deactivates the plugin to update it.
		add_filter( 'upgrader_pre_download', array( __CLASS__, 'verified_download' ), PHP_INT_MAX, 4 );
		add_filter( 'upgrader_pre_install', array( __CLASS__, 'guard_install' ), 1, 2 );
		add_filter( 'upgrader_source_selection', array( __CLASS__, 'guard_source' ), PHP_INT_MAX, 4 );

		if ( defined( 'TFWP_DISABLE_UPDATES' ) && TFWP_DISABLE_UPDATES ) {
			return;
		}

		// WordPress 5.8+ official path for plugins with an Update URI. Without
		// this, wp_update_plugins() asks github.com, gets false, and never
		// records an offer of its own. pre_set below is the fallback for when
		// the wordpress.org request fails and that loop never runs.
		add_filter( 'update_plugins_github.com', array( __CLASS__, 'offer' ), 10, 4 );

		// pre_set runs during a real update check and may call GitHub.
		add_filter( 'pre_set_site_transient_update_plugins', array( __CLASS__, 'inject' ) );
		// Reading the transient (Plugins screen, auto-update toggle) must still
		// see this plugin, without waiting for that check or hitting GitHub.
		add_filter( 'site_transient_update_plugins', array( __CLASS__, 'inject_on_read' ) );
		add_filter( 'plugins_api', array( __CLASS__, 'information' ), 10, 3 );
		add_filter( 'upgrader_source_selection', array( __CLASS__, 'fix_source_dir' ), 10, 4 );
	}

	/**
	 * Is this exactly the zip of a release of REPO? The whole address is
	 * matched as text, so another host, path, scheme, port, credentials, query
	 * or any encoding fails.
	 *
	 * @param mixed       $url
	 * @param string|null $tag Require this release tag.
	 * @return bool
	 */
	public static function is_release_url( $url, $tag = null ) {
		$pattern = '#\Ahttps://github\.com/' . preg_quote( self::REPO, '#' ) . '/releases/download/(v?[0-9][0-9A-Za-z._+-]{0,63})/' . preg_quote( self::ZIP_NAME, '#' ) . '\z#';
		return is_string( $url ) && 1 === preg_match( $pattern, $url, $m ) && ( null === $tag || $m[1] === $tag );
	}

	/**
	 * Is this where GitHub sends a release asset download?
	 *
	 * @param mixed $url The Location header of a redirect.
	 * @return bool
	 */
	public static function is_asset_url( $url ) {
		// No "%" in the path, so a dot segment cannot be hidden by encoding.
		return is_string( $url )
			&& 1 === preg_match( '#\Ahttps://(?:release-assets|objects)\.githubusercontent\.com(/github-production-release-asset[A-Za-z0-9._/-]*)(?:\?[^\s\#\\\\]*)?\z#', $url, $m )
			&& 0 === preg_match( '#/\.{1,2}(?:/|\z)#', $m[1] );
	}

	/**
	 * Download this plugin's own package and check it before WordPress unpacks
	 * it.
	 *
	 * Every release carries threatfeed-wp.zip.sha256. A download that does not
	 * match, or a release without that file, is not installed. When a signing
	 * key is configured (SIGNING_KEY, or TFWP_UPDATE_PUBLIC_KEY) the release
	 * must also carry threatfeed-wp.zip.sig, an Ed25519 signature of the
	 * checksum file made offline with the matching private key.
	 *
	 * An update of this plugin is refused unless it comes through here. A new
	 * install from a release address is checked too. A zip an administrator
	 * uploads, or another address they install from, is their own choice and
	 * has no published checksum to compare with.
	 *
	 * @param mixed       $reply      What an earlier filter answered, or false.
	 * @param string      $package    Where the update is to be fetched from.
	 * @param WP_Upgrader $upgrader
	 * @param array       $hook_extra
	 * @return mixed The path of the checked file, a WP_Error, or $reply.
	 */
	public static function verified_download( $reply, $package, $upgrader = null, $hook_extra = array() ) {
		unset( $upgrader );
		if ( isset( $hook_extra['plugin'] ) ) {
			if ( ! self::is_this_plugin( $hook_extra ) ) {
				return $reply;
			}
			self::$verified = false;
		} elseif ( ! self::is_release_url( $package ) ) {
			return $reply;
		}
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		if ( ! self::is_release_url( $package ) ) {
			return self::refuse( 'tfwp_update_source', 'The update address is not a release of ' . self::REPO . ' on github.com, so it was not installed.', $package );
		}

		$checksum = self::release_file( $package . '.sha256' );
		if ( is_wp_error( $checksum ) ) {
			return $checksum;
		}
		if ( null === $checksum ) {
			return self::refuse( 'tfwp_update_checksum', 'The checksum file for this Threatfeed WP release could not be downloaded, so the update was not installed.', $package );
		}

		$key       = self::signing_key();
		$signature = '';
		if ( '' !== $key ) {
			$signature = self::release_file( $package . '.sig' );
			if ( is_wp_error( $signature ) ) {
				return $signature;
			}
			if ( null === $signature ) {
				return self::refuse( 'tfwp_update_signature', 'The signature of this Threatfeed WP release could not be downloaded, so the update was not installed.', $package );
			}
		}

		$file = self::download_release( $package );
		if ( is_wp_error( $file ) ) {
			return $file;
		}

		$problem = self::verify_file( $file, $checksum, $signature, $key );
		if ( '' !== $problem ) {
			wp_delete_file( $file );
			return self::refuse( 'tfwp_update_verify', $problem, $package );
		}

		self::$verified = true;
		return $file;
	}

	/**
	 * Refuse to install over this plugin unless its download was checked.
	 *
	 * @param mixed $response
	 * @param array $hook_extra
	 * @return mixed
	 */
	public static function guard_install( $response, $hook_extra = array() ) {
		if ( is_wp_error( $response ) || self::$verified || ! self::is_this_plugin( $hook_extra ) ) {
			return $response;
		}
		return self::refuse( 'tfwp_update_unverified', 'This Threatfeed WP update was not checked against its release checksum, so it was not installed.' );
	}

	/**
	 * The same guard once the package is unpacked, after every other filter.
	 * One checked download allows one install.
	 *
	 * @param mixed       $source
	 * @param string      $remote_source
	 * @param WP_Upgrader $upgrader
	 * @param array       $hook_extra
	 * @return mixed
	 */
	public static function guard_source( $source, $remote_source = '', $upgrader = null, $hook_extra = array() ) {
		unset( $remote_source, $upgrader );
		$source         = self::guard_install( $source, $hook_extra );
		self::$verified = self::$verified && ! self::is_this_plugin( $hook_extra );
		return $source;
	}

	private static function is_this_plugin( $hook_extra ) {
		return isset( $hook_extra['plugin'] ) && plugin_basename( TFWP_FILE ) === $hook_extra['plugin'];
	}

	/**
	 * @return WP_Error
	 */
	private static function refuse( $code, $message, $url = '' ) {
		self::log_refusal( $message, $url );
		return new WP_Error( $code, $message );
	}

	/**
	 * One line in the activity log. Only the host of the address is kept: the
	 * rest could carry a token.
	 */
	private static function log_refusal( $message, $url = '' ) {
		if ( ! class_exists( 'TFWP_Failsafe' ) ) {
			return;
		}
		$host = is_string( $url ) ? preg_replace( '/[^a-z0-9.-]/', '', strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) ) ) : '';
		TFWP_Failsafe::audit( 'update_refused', ( '' === $host ? '' : 'From ' . substr( $host, 0, 80 ) . ': ' ) . $message );
	}

	/**
	 * GET a release address, following only redirects to GitHub's asset hosts.
	 *
	 * @param string $url  An address already known to be a release asset.
	 * @param array  $args Request arguments.
	 * @return array|WP_Error The 200 response.
	 */
	private static function release_get( $url, array $args ) {
		$args['redirection'] = 0;
		$args['user-agent']  = 'threatfeed-wp/' . TFWP_VERSION;

		for ( $hop = 0; $hop <= self::MAX_REDIRECTS; $hop++ ) {
			$response = wp_safe_remote_get( $url, $args );
			if ( is_wp_error( $response ) ) {
				return $response;
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( 200 === $code ) {
				return $response;
			}
			if ( ! in_array( $code, array( 301, 302, 303, 307, 308 ), true ) ) {
				return new WP_Error( 'tfwp_update_http', sprintf( 'The release download was answered with HTTP %d, so the update was not installed.', $code ) );
			}
			$url = wp_remote_retrieve_header( $response, 'location' );
			if ( ! self::is_asset_url( $url ) ) {
				return self::refuse( 'tfwp_update_redirect', 'The release download was redirected away from GitHub, so the update was not installed.', $url );
			}
		}

		return self::refuse( 'tfwp_update_redirect', 'The release download was redirected too many times, so the update was not installed.', $url );
	}

	/**
	 * The release zip in a temporary file.
	 *
	 * @return string|WP_Error
	 */
	private static function download_release( $url ) {
		$file = wp_tempnam( self::ZIP_NAME );
		if ( ! $file ) {
			return new WP_Error( 'tfwp_update_temp', 'A temporary file for the update could not be created.' );
		}
		$response = self::release_get(
			$url,
			array(
				'timeout'  => 300,
				'stream'   => true,
				'filename' => $file,
			)
		);
		if ( is_wp_error( $response ) ) {
			wp_delete_file( $file );
			return $response;
		}
		return $file;
	}

	/**
	 * Why a downloaded release is not to be installed, or '' when it is.
	 *
	 * @param string $file       The downloaded zip.
	 * @param string $checksum   Body of the .sha256 file, as published.
	 * @param string $signature  Body of the .sig file: base64. Unused without a key.
	 * @param string $public_key Base64 Ed25519 public key, or ''.
	 * @return string
	 */
	public static function verify_file( $file, $checksum, $signature = '', $public_key = '' ) {
		if ( ! preg_match( '/^([0-9a-fA-F]{64})(\s|$)/', trim( (string) $checksum ), $m ) ) {
			return 'The release checksum file is not a SHA-256 checksum, so the update was not installed.';
		}
		$actual = is_readable( $file ) ? hash_file( 'sha256', $file ) : false;
		if ( false === $actual || ! hash_equals( strtolower( $m[1] ), $actual ) ) {
			return 'The downloaded update does not match the release checksum, so it was not installed.';
		}
		if ( '' === $public_key ) {
			return '';
		}

		$key = base64_decode( $public_key, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions
		$sig = base64_decode( trim( (string) $signature ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions
		if ( ! is_string( $key ) || 32 !== strlen( $key ) || ! is_string( $sig ) || 64 !== strlen( $sig )
			|| ! function_exists( 'sodium_crypto_sign_verify_detached' )
			|| ! sodium_crypto_sign_verify_detached( $sig, (string) $checksum, $key ) ) {
			return 'The release signature does not verify, so the update was not installed.';
		}
		return '';
	}

	private static function signing_key() {
		if ( defined( 'TFWP_UPDATE_PUBLIC_KEY' ) && TFWP_UPDATE_PUBLIC_KEY ) {
			return trim( (string) TFWP_UPDATE_PUBLIC_KEY );
		}
		return self::SIGNING_KEY;
	}

	/**
	 * A small text file published beside the zip.
	 *
	 * @return string|WP_Error|null Null when it could not be downloaded, an error
	 *                              when a redirect was refused.
	 */
	private static function release_file( $url ) {
		$response = self::release_get(
			$url,
			array(
				'timeout'             => self::API_TIMEOUT,
				'limit_response_size' => 1024,
			)
		);
		if ( is_wp_error( $response ) ) {
			return 'tfwp_update_redirect' === $response->get_error_code() ? $response : null;
		}
		return (string) wp_remote_retrieve_body( $response );
	}

	/**
	 * Installed vs GitHub latest, for the status screen.
	 *
	 * @return array{installed:string,latest:string,newer:bool,error:string,disabled:bool,channel:string}
	 */
	public static function status() {
		$cached = self::cached();
		$error  = get_site_transient( self::ERROR_KEY );
		$latest = ( null !== $cached ) ? (string) $cached['version'] : '';

		// The plugin's own copy of the release expires on its own clock, so it
		// can be missing while WordPress still holds the answer from its last
		// update check. That is the same answer, so say it rather than "not
		// checked yet" beside an update the Plugins screen is offering.
		if ( '' === $latest ) {
			$latest = self::recorded_version();
		}

		return array(
			'installed' => TFWP_VERSION,
			'latest'    => $latest,
			'newer'     => ( '' !== $latest && version_compare( $latest, TFWP_VERSION, '>' ) ),
			'error'     => is_string( $error ) ? $error : '',
			'disabled'  => defined( 'TFWP_DISABLE_UPDATES' ) && TFWP_DISABLE_UPDATES,
			'channel'   => self::channel(),
		);
	}

	/**
	 * Drop the cached GitHub answer so the next check uses the current channel.
	 */
	public static function forget_cache() {
		self::$memo     = null;
		self::$memo_set = false;

		$clear = static function () {
			delete_site_transient( self::CACHE_KEY );
			delete_site_transient( self::ERROR_KEY );
			$updates = get_site_transient( 'update_plugins' );
			if ( ! is_object( $updates ) ) {
				return;
			}
			$plugin = plugin_basename( TFWP_FILE );
			if ( isset( $updates->response ) && is_array( $updates->response ) ) {
				unset( $updates->response[ $plugin ] );
			}
			if ( isset( $updates->no_update ) && is_array( $updates->no_update ) ) {
				unset( $updates->no_update[ $plugin ] );
			}
			set_site_transient( 'update_plugins', $updates );
		};

		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'get_sites' ) ) {
			$sites = get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			);
			foreach ( (array) $sites as $site_id ) {
				switch_to_blog( (int) $site_id );
				$clear();
				restore_current_blog();
			}
			return;
		}

		$clear();
	}

	/**
	 * full or prerelease.
	 *
	 * @return string
	 */
	public static function channel() {
		if ( class_exists( 'TFWP_Settings' ) ) {
			return TFWP_Settings::release_channel();
		}
		return 'full';
	}

	/**
	 * The release kept from the last GitHub answer, or null.
	 *
	 * @return array{version:string,zip:string,url:string,body:string,published?:string}|null
	 */
	private static function cached() {
		$stored = get_site_transient( self::CACHE_KEY );
		if ( ! is_array( $stored ) || ! isset( $stored['version'], $stored['zip'] ) ) {
			return null;
		}
		$channel = isset( $stored['channel'] ) ? (string) $stored['channel'] : 'full';
		return ( self::channel() === $channel ) ? $stored : null;
	}

	/**
	 * The latest version WordPress itself recorded for this plugin at its
	 * last update check, or ''. The placeholder planted for a plugin that has
	 * never been checked carries no package, and does not count.
	 *
	 * @return string
	 */
	private static function recorded_version() {
		$updates = get_site_transient( 'update_plugins' );
		$plugin  = plugin_basename( TFWP_FILE );

		foreach ( array( 'response', 'no_update' ) as $group ) {
			if ( ! is_object( $updates ) || ! isset( $updates->$group ) || ! is_array( $updates->$group ) || ! isset( $updates->{$group}[ $plugin ] ) ) {
				continue;
			}
			$item = (object) $updates->{$group}[ $plugin ];
			if ( ! empty( $item->package ) && ! empty( $item->new_version ) ) {
				return (string) $item->new_version;
			}
		}

		return '';
	}

	/**
	 * Ask GitHub now, and record the answer where WordPress keeps its update
	 * offers.
	 *
	 * wp_update_plugins() is not enough on its own: it does nothing when it
	 * last ran within the past twelve hours, which is most of the time. The
	 * button then deleted the plugin's copy of the release and fetched nothing
	 * to replace it, and the screen read "not checked yet" for an update the
	 * Plugins screen was offering. Saving WordPress's record again always runs
	 * inject(), which is the GitHub request.
	 *
	 * The copy of the last release is left in place. A real check never trusts
	 * it, and when GitHub cannot be reached it is still the best answer there
	 * is: better shown with the error than thrown away.
	 *
	 * @return array
	 */
	public static function check_now() {
		self::$memo     = null;
		self::$memo_set = false;
		delete_site_transient( self::ERROR_KEY );

		wp_update_plugins();

		if ( ! self::$memo_set ) {
			$updates = get_site_transient( 'update_plugins' );
			if ( ! is_object( $updates ) ) {
				$updates = new stdClass();
			}
			set_site_transient( 'update_plugins', $updates );
		}

		return self::status();
	}

	/**
	 * Official Update URI response. WordPress requires a `version` field here
	 * (it copies that onto `new_version` itself). Returning `new_version` only
	 * is ignored and the plugin stays off the updates list.
	 *
	 * @param array|false $update
	 * @param array       $plugin_data
	 * @param string      $plugin_file
	 * @param string[]    $locales
	 * @return array|false
	 */
	public static function offer( $update, $plugin_data, $plugin_file, $locales = array() ) {
		unset( $locales );

		if ( plugin_basename( TFWP_FILE ) !== $plugin_file ) {
			return $update;
		}
		if ( ! empty( $update ) ) {
			return $update;
		}

		$release = self::latest( true );
		if ( ! $release ) {
			return false;
		}

		return array(
			'id'           => isset( $plugin_data['UpdateURI'] ) ? (string) $plugin_data['UpdateURI'] : ( 'https://github.com/' . self::REPO ),
			'slug'         => self::SLUG,
			'plugin'       => $plugin_file,
			'version'      => $release['version'],
			'url'          => $release['url'],
			'package'      => $release['zip'],
			'requires'     => '5.8',
			'requires_php' => '7.4',
			'icons'        => self::icons(),
			'banners'      => self::banners(),
		);
	}

	/**
	 * Inject during WordPress's scheduled/forced update check. May network.
	 *
	 * @param object|false $transient
	 * @return object|false
	 */
	public static function inject( $transient ) {
		return self::apply( $transient, true );
	}

	/**
	 * Inject when the transient is read. Cache or a placeholder only — a GitHub
	 * round trip on every admin page would be the wrong default.
	 *
	 * @param object|false $transient
	 * @return object|false
	 */
	public static function inject_on_read( $transient ) {
		if ( ! is_object( $transient ) ) {
			return $transient;
		}
		return self::apply( $transient, false );
	}

	/**
	 * @param object|false $transient
	 * @param bool         $network Allow a GitHub fetch when the cache is cold.
	 * @return object|false
	 */
	private static function apply( $transient, $network ) {
		if ( ! is_object( $transient ) ) {
			return $transient;
		}
		if ( ! isset( $transient->response ) || ! is_array( $transient->response ) ) {
			$transient->response = array();
		}
		if ( ! isset( $transient->no_update ) || ! is_array( $transient->no_update ) ) {
			$transient->no_update = array();
		}

		$plugin  = plugin_basename( TFWP_FILE );
		$release = self::latest( $network );

		if ( self::offer_is_other_channel( $transient, $plugin ) ) {
			unset( $transient->response[ $plugin ], $transient->no_update[ $plugin ] );
		}

		if ( ! $release ) {
			// Nothing is known: a cold cache on a page view, or GitHub not
			// answering on a real check. Neither may hide an update that an
			// earlier check stored. Only plant a placeholder when WordPress
			// has never heard of this plugin, so the auto-update toggle appears.
			if ( ! isset( $transient->response[ $plugin ] ) && ! isset( $transient->no_update[ $plugin ] ) ) {
				$transient->no_update[ $plugin ] = self::placeholder();
			}
			return $transient;
		}

		if ( version_compare( $release['version'], TFWP_VERSION, '>' ) ) {
			$transient->response[ $plugin ] = self::item( $release );
			unset( $transient->no_update[ $plugin ] );
		} else {
			$transient->no_update[ $plugin ] = self::item( $release );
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

		$release = self::latest( true );
		$version = $release ? $release['version'] : TFWP_VERSION;
		// This is what a new install by name downloads, so only a release address.
		$zip   = ( $release && self::is_release_url( $release['zip'] ) ) ? $release['zip'] : '';
		$notes = ( $release && '' !== trim( $release['body'] ) ) ? $release['body'] : self::bundled_notes();

		$info = array(
			'name'          => 'Threatfeed WP',
			'slug'          => self::SLUG,
			'version'       => $version,
			'author'        => '<a href="https://github.com/' . self::REPO . '">Security Tools</a>',
			'homepage'      => 'https://github.com/' . self::REPO,
			'download_link' => $zip,
			'requires'      => '5.8',
			'requires_php'  => '7.4',
			'icons'         => self::icons(),
			'banners'       => self::banners(),
			'sections'      => array(
				'description'  => self::description_html(),
				'installation' => self::installation_html(),
				'screenshots'  => self::screenshots_html(),
				'changelog'    => '' !== $notes
					? self::notes_html( $notes )
					: '<p>See the release notes on GitHub.</p>',
			),
		);

		if ( $release && ! empty( $release['published'] ) ) {
			$stamp = strtotime( $release['published'] );
			if ( $stamp ) {
				$info['last_updated'] = gmdate( 'Y-m-d H:i:s', $stamp );
			}
		}

		return (object) $info;
	}

	/**
	 * What the plugin does, for the details popup. Kept here and not fetched,
	 * so it describes the copy that is installed.
	 *
	 * @return string
	 */
	private static function description_html() {
		$features = array(
			'Shared blocklist'      => 'Turns away addresses on your Threatfeed blocklist before WordPress loads the page.',
			'Jails'                 => 'Bans addresses that attack this site: failed logins, XML-RPC amplification, probe scanning, username enumeration and REST authentication abuse.',
			'Reporting'             => 'Sends attackers back to your Threatfeed server, so a detection on one site protects the rest.',
			'Login hardening'       => 'Two-factor codes for any user, an optional login challenge, and login messages that do not reveal which usernames exist.',
			'Known vulnerabilities' => 'Warns when the installed WordPress, plugin or theme versions have published vulnerabilities, with the version that fixes them.',
			'Country rule'          => 'Turns chosen countries away, or lets only chosen countries in, on the login paths or the whole site.',
			'What was blocked'      => 'Daily totals, a 30-day chart and the most persistent addresses, on the Status screen and the dashboard.',
			'Monitor mode'          => 'Records what would be blocked without blocking it, so a site can be checked before enforcement is switched on.',
		);

		$html  = '<p>Threatfeed WP connects this site to your Threatfeed server. It blocks addresses the server already knows are hostile, bans the ones that attack this site, and reports them back so every other site and firewall on the same server is protected too.</p>';
		$html .= '<ul>';
		foreach ( $features as $name => $text ) {
			$html .= '<li><strong>' . esc_html( $name ) . '.</strong> ' . esc_html( $text ) . '</li>';
		}
		$html .= '</ul>';
		$html .= '<p>It needs a Threatfeed server and a client token from it. It is not a malware scanner and does not replace backups or updates.</p>';

		return $html;
	}

	/**
	 * @return string
	 */
	private static function screenshots_html() {
		$shots = array(
			'overview.png'      => 'Overview: what was blocked, a 30-day chart and anything that needs attention.',
			'firewall-bans.png' => 'Firewall: test or block an address, and see the addresses this site has banned.',
			'activity.png'      => 'Activity: every decision, with the address, the reason and the path.',
			'country-rule.png'  => 'Country rule: a block list and an allow list, with a picker that finds countries as you type.',
			'help-panel.png'    => 'Every setting has an "i" that says what it does, what is recommended and the default.',
		);
		$html  = '<ol>';
		foreach ( $shots as $file => $caption ) {
			$url   = plugins_url( 'docs/images/' . $file, TFWP_FILE );
			$html .= '<li><a href="' . esc_url( $url ) . '"><img src="' . esc_url( $url ) . '" alt="' . esc_attr( $caption ) . '" /></a><p>' . esc_html( $caption ) . '</p></li>';
		}
		return $html . '</ol>';
	}

	/**
	 * How to install, for the details popup.
	 *
	 * @return string
	 */
	private static function installation_html() {

		return '<ol>'
			. '<li>Add the server address and client token to <code>wp-config.php</code>, as shown in <code>wp-config.sample.php</code>.</li>'
			. '<li>Activate the plugin. It starts in monitor mode and blocks nothing yet.</li>'
			. '<li>Open Threatfeed → Overview and confirm the blocklist has synced and that the address it shows for you is correct.</li>'
			. '<li>Read the decision log for a few days, allowlist anything that should not be blocked, then switch to enforce.</li>'
			. '</ol>'
			. '<p>The README on the plugin homepage covers proxies, cron and troubleshooting in full.</p>';
	}

	/**
	 * Notes for the installed version from the CHANGELOG.md shipped with the
	 * plugin. Used when GitHub cannot be reached or the release has no notes.
	 *
	 * @return string
	 */
	private static function bundled_notes() {
		$file = dirname( TFWP_FILE ) . '/CHANGELOG.md';
		if ( ! is_readable( $file ) ) {
			return '';
		}
		$text = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( ! is_string( $text ) ) {
			return '';
		}
		return self::section_for( $text, TFWP_VERSION );
	}

	/**
	 * The body of one `## <version>` section of a changelog.
	 *
	 * @param string $text
	 * @param string $version
	 * @return string
	 */
	public static function section_for( $text, $version ) {
		$lines = preg_split( '/\r\n|\r|\n/', (string) $text );
		$out   = array();
		$in    = false;
		foreach ( $lines as $line ) {
			if ( preg_match( '/^##\s+v?([0-9][^\s]*)\s*$/', $line, $m ) ) {
				if ( $in ) {
					break;
				}
				$in = ( $m[1] === $version );
				continue;
			}
			if ( $in ) {
				$out[] = $line;
			}
		}
		return trim( implode( "\n", $out ) );
	}

	/**
	 * Release notes are written in a small subset of Markdown: headings,
	 * bullets, bold, inline code and https links. Everything is escaped first,
	 * so nothing in a release body can reach the admin screen as markup.
	 *
	 * @param string $markdown
	 * @return string
	 */
	public static function notes_html( $markdown ) {
		$lines   = preg_split( '/\r\n|\r|\n/', (string) $markdown );
		$html    = '';
		$in_list = false;

		foreach ( $lines as $line ) {
			$line = rtrim( $line );

			if ( preg_match( '/^\s*[-*]\s+(.+)$/', $line, $m ) ) {
				if ( ! $in_list ) {
					$html   .= '<ul>';
					$in_list = true;
				}
				$html .= '<li>' . self::inline_html( $m[1] ) . '</li>';
				continue;
			}

			if ( $in_list ) {
				$html   .= '</ul>';
				$in_list = false;
			}

			if ( '' === trim( $line ) ) {
				continue;
			}
			if ( preg_match( '/^#{1,6}\s+(.+)$/', $line, $m ) ) {
				$html .= '<h4>' . self::inline_html( $m[1] ) . '</h4>';
				continue;
			}
			$html .= '<p>' . self::inline_html( $line ) . '</p>';
		}

		if ( $in_list ) {
			$html .= '</ul>';
		}

		return $html;
	}

	/**
	 * @param string $text
	 * @return string
	 */
	private static function inline_html( $text ) {
		$text = esc_html( $text );

		// Markdown links first, then any bare addresses that are left.
		$text = preg_replace_callback(
			'/\[([^\]]+)\]\((https:\/\/[^\s)]+)\)/',
			static function ( $m ) {
				return '<a href="' . esc_url( $m[2] ) . '">' . $m[1] . '</a>';
			},
			$text
		);
		$text = preg_replace_callback(
			'/(?<![">])\bhttps:\/\/[^\s<]+[^\s<.,;:)]/',
			static function ( $m ) {
				return '<a href="' . esc_url( $m[0] ) . '">' . $m[0] . '</a>';
			},
			$text
		);

		$text = preg_replace( '/\*\*([^*]+)\*\*/', '<strong>$1</strong>', $text );
		$text = preg_replace( '/`([^`]+)`/', '<code>$1</code>', $text );

		return $text;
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
	 * @param bool $network
	 * @return array{version:string,zip:string,url:string,body:string,published?:string}|null
	 */
	private static function latest( $network ) {
		if ( self::$memo_set ) {
			return self::$memo;
		}

		$cached = self::cached();
		$have   = null !== $cached;

		// Page views must not hit GitHub. A real update check must: cron never
		// sends force-check=1, so treating the 12-hour cache as authoritative
		// here hid every release published after the last fetch.
		if ( ! $network ) {
			return $have ? $cached : null;
		}

		$fetched = self::fetch();
		if ( $fetched ) {
			self::$memo     = $fetched;
			self::$memo_set = true;
			set_site_transient( self::CACHE_KEY, $fetched, self::CACHE_TTL );
			delete_site_transient( self::ERROR_KEY );
			return $fetched;
		}

		self::$memo     = $have ? $cached : null;
		self::$memo_set = true;
		return self::$memo;
	}

	/**
	 * @return array{version:string,zip:string,url:string,body:string,published?:string,channel?:string}|null
	 */
	private static function fetch() {
		if ( 'prerelease' === self::channel() ) {
			return self::fetch_prerelease();
		}

		$body = self::github_json( 'https://api.github.com/repos/' . self::REPO . '/releases/latest' );
		if ( null === $body ) {
			return null;
		}

		$release = self::release_from_body( $body );
		if ( null === $release ) {
			self::remember_error( 'GitHub latest release had no tag or ' . self::ZIP_NAME . ' asset.' );
			return null;
		}

		$release['channel'] = 'full';
		return $release;
	}

	/**
	 * Newest release this pre-release site may install, including GitHub
	 * prereleases. Drafts are ignored. A full release newer than the latest
	 * prerelease is preferred, so a site is not left on an old candidate after
	 * the matching full release is published.
	 *
	 * @return array{version:string,zip:string,url:string,body:string,published?:string,channel?:string}|null
	 */
	private static function fetch_prerelease() {
		$body = self::github_json(
			'https://api.github.com/repos/' . self::REPO . '/releases?per_page=30',
			self::LIST_LIMIT
		);
		if ( null === $body ) {
			return null;
		}
		if ( ! isset( $body[0] ) || ! is_array( $body[0] ) ) {
			self::remember_error( 'GitHub releases list was empty or not a list.' );
			return null;
		}

		$release = self::pick_release( $body, 'prerelease' );
		if ( null === $release ) {
			self::remember_error( 'No GitHub release with a ' . self::ZIP_NAME . ' asset was found.' );
			return null;
		}

		$release['channel'] = 'prerelease';
		return $release;
	}

	/**
	 * Choose a release from a GitHub /releases list.
	 *
	 * @param array  $releases Decoded GitHub release objects.
	 * @param string $channel  full or prerelease.
	 * @return array{version:string,zip:string,url:string,body:string,published?:string}|null
	 */
	public static function pick_release( array $releases, $channel ) {
		$best = null;
		foreach ( $releases as $body ) {
			if ( ! is_array( $body ) || ! empty( $body['draft'] ) ) {
				continue;
			}
			if ( 'prerelease' !== $channel && ! empty( $body['prerelease'] ) ) {
				continue;
			}
			$parsed = self::release_from_body( $body );
			if ( null === $parsed ) {
				continue;
			}
			if ( null === $best || version_compare( $parsed['version'], $best['version'], '>' ) ) {
				$best = $parsed;
			}
		}
		return $best;
	}

	/**
	 * One GitHub release object reduced to the fields the updater uses.
	 *
	 * @param array $body
	 * @return array{version:string,zip:string,url:string,body:string,published?:string}|null
	 */
	public static function release_from_body( array $body ) {
		if ( empty( $body['tag_name'] ) || empty( $body['assets'] ) || ! is_array( $body['assets'] ) ) {
			return null;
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
			return null;
		}
		$tag = (string) $body['tag_name'];
		if ( ! self::is_release_url( $zip, $tag ) ) {
			self::log_refusal( 'Release ' . substr( $tag, 0, 40 ) . ' lists a zip that is not its own asset on github.com, so it is not offered.', $zip );
			return null;
		}

		return array(
			'version'   => ltrim( $tag, 'v' ),
			'zip'       => $zip,
			'url'       => isset( $body['html_url'] ) ? (string) $body['html_url'] : 'https://github.com/' . self::REPO . '/releases',
			'body'      => isset( $body['body'] ) ? (string) $body['body'] : '',
			'published' => isset( $body['published_at'] ) ? (string) $body['published_at'] : '',
		);
	}

	/**
	 * GET a GitHub JSON document, or null after recording why.
	 *
	 * @param string $url
	 * @param int    $limit Maximum response bytes, or 0 for the HTTP API default.
	 * @return array|null
	 */
	private static function github_json( $url, $limit = 0 ) {
		$args = array(
			'timeout'    => self::API_TIMEOUT,
			'user-agent' => 'threatfeed-wp/' . TFWP_VERSION,
			'headers'    => array(
				'Accept' => 'application/vnd.github+json',
			),
		);
		if ( $limit > 0 ) {
			$args['limit_response_size'] = (int) $limit;
		}

		$response = wp_safe_remote_get( $url, $args );

		if ( is_wp_error( $response ) ) {
			self::remember_error( $response->get_error_message() );
			return null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			self::remember_error( sprintf( 'GitHub releases API returned HTTP %d.', $code ) );
			return null;
		}

		$raw = (string) wp_remote_retrieve_body( $response );
		if ( $limit > 0 && strlen( $raw ) > $limit ) {
			self::remember_error( 'GitHub releases list was larger than the plugin will read.' );
			return null;
		}

		$body = json_decode( $raw, true );
		if ( ! is_array( $body ) ) {
			self::remember_error( 'GitHub releases API returned a response that was not JSON.' );
			return null;
		}

		return $body;
	}

	private static function remember_error( $message ) {
		set_site_transient( self::ERROR_KEY, (string) $message, self::CACHE_TTL );
	}

	/**
	 * @param array{version:string,zip:string,url:string,body:string,published?:string} $release
	 * @return object
	 */
	private static function item( array $release ) {
		$plugin = plugin_basename( TFWP_FILE );
		return (object) array(
			'id'           => $plugin,
			'slug'         => self::SLUG,
			'plugin'       => $plugin,
			'new_version'  => $release['version'],
			'version'      => $release['version'],
			'url'          => $release['url'],
			'package'      => $release['zip'],
			'requires'     => '5.8',
			'requires_php' => '7.4',
			'icons'        => self::icons(),
			'banners'      => self::banners(),
			'tfwp_channel' => self::channel(),
		);
	}

	/**
	 * True when a stored offer belongs to a different release channel.
	 *
	 * A wp-config.php change can switch the channel without a settings save.
	 * The full channel must not keep offering a prerelease from the old channel.
	 *
	 * @param object $transient
	 * @param string $plugin
	 * @return bool
	 */
	private static function offer_is_other_channel( $transient, $plugin ) {
		foreach ( array( 'response', 'no_update' ) as $group ) {
			if ( empty( $transient->{$group}[ $plugin ] ) ) {
				continue;
			}
			$item = (object) $transient->{$group}[ $plugin ];
			if ( ! empty( $item->tfwp_channel ) && self::channel() !== (string) $item->tfwp_channel ) {
				return true;
			}
			$version = '';
			if ( ! empty( $item->new_version ) ) {
				$version = (string) $item->new_version;
			} elseif ( ! empty( $item->version ) ) {
				$version = (string) $item->version;
			}
			if ( 'full' === self::channel() && '' !== $version && preg_match( '/-/', $version ) ) {
				return true;
			}
		}
		$cached = get_site_transient( self::CACHE_KEY );
		if ( is_array( $cached ) && isset( $cached['channel'] ) && self::channel() !== (string) $cached['channel'] ) {
			return true;
		}
		return false;
	}

	/**
	 * The plugin's icon, for the Updates screen and the plugin lists. The
	 * files ship with the plugin, so nothing is loaded from another site.
	 *
	 * @return array<string,string>
	 */
	private static function icons() {
		return array(
			'svg' => plugins_url( 'assets/brand/mark.svg', TFWP_FILE ),
			'2x'  => plugins_url( 'assets/brand/icon-256.png', TFWP_FILE ),
			'1x'  => plugins_url( 'assets/brand/icon-128.png', TFWP_FILE ),
		);
	}

	/**
	 * The picture across the top of the "View details" popup.
	 *
	 * @return array<string,string>
	 */
	private static function banners() {
		return array(
			'low'  => plugins_url( 'assets/brand/banner-772x250.jpg', TFWP_FILE ),
			'high' => plugins_url( 'assets/brand/banner-1544x500.jpg', TFWP_FILE ),
		);
	}

	/**
	 * Enough of an update object for WordPress to treat this as a known plugin
	 * when GitHub has not been contacted yet.
	 *
	 * @return object
	 */
	private static function placeholder() {
		$plugin = plugin_basename( TFWP_FILE );
		return (object) array(
			'id'           => $plugin,
			'slug'         => self::SLUG,
			'plugin'       => $plugin,
			'new_version'  => TFWP_VERSION,
			'url'          => 'https://github.com/' . self::REPO,
			'package'      => '',
			'requires'     => '5.8',
			'requires_php' => '7.4',
			'icons'        => self::icons(),
			'banners'      => self::banners(),
		);
	}
}
