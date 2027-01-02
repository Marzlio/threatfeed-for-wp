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
 * installed plugin and theme, and the site's hostname. For those with an
 * update waiting, also the display name and the version offered. No content, users,
 * settings or keys. Commercial and private plugins and themes are sent too:
 * only one whose header says it updates from somewhere other than
 * wordpress.org, or one named in the exclusion list under Settings, is left
 * out. With "only approved" on, only software hosted on wordpress.org or
 * approved by the owner is sent.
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

	/** Most waiting updates listed in one check. */
	const MAX_PENDING = 200;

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
		$collected = self::collect();
		return $collected['inventory'];
	}

	/**
	 * Installed names held back because nobody has approved them. Stays local.
	 *
	 * @return string[]
	 */
	public static function unapproved() {
		$collected = self::collect();
		return $collected['unapproved'];
	}

	/**
	 * Items not checked that the owner did not choose to leave out. Counted for
	 * the screen only; never sent.
	 *
	 * @return array{over_limit:int,bad_name:int,no_version:int}
	 */
	public static function dropped() {
		$collected = self::collect();
		return $collected['dropped'];
	}

	/**
	 * The inventory, and what was left out of it for reasons worth showing.
	 *
	 * @return array {inventory:array, unapproved:string[], dropped:array<string,int>}
	 */
	private static function collect() {
		global $wp_version;

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$excluded   = self::excluded();
		$unapproved = array();
		$dropped    = array(
			'over_limit' => 0,
			'bad_name'   => 0,
			'no_version' => 0,
		);

		$plugins = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug = self::plugin_slug( $file );
			if ( self::updates_elsewhere( $data ) || in_array( $slug, $excluded, true ) ) {
				continue;
			}
			if ( '' === $slug || empty( $data['Version'] ) ) {
				++$dropped[ '' === $slug ? 'bad_name' : 'no_version' ];
				continue;
			}
			if ( ! self::may_send( 'plugins', $file, $slug, (string) ( $data['UpdateURI'] ?? '' ) ) ) {
				$unapproved[] = $slug;
				continue;
			}
			$plugins[ $slug ] = array(
				'slug'    => $slug,
				'version' => substr( (string) $data['Version'], 0, 40 ),
			);
		}

		$themes = array();
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$slug       = strtolower( (string) $stylesheet );
			$version    = (string) $theme->get( 'Version' );
			$update_uri = (string) $theme->get( 'UpdateURI' );
			if ( ( '' !== $update_uri && false === strpos( $update_uri, 'wordpress.org' ) ) || in_array( $slug, $excluded, true ) ) {
				continue;
			}
			if ( ! self::is_slug( $slug ) || '' === $version ) {
				++$dropped[ self::is_slug( $slug ) ? 'no_version' : 'bad_name' ];
				continue;
			}
			if ( ! self::may_send( 'themes', $stylesheet, $slug, $update_uri ) ) {
				$unapproved[] = $slug;
				continue;
			}
			$themes[ $slug ] = array(
				'slug'    => $slug,
				'version' => substr( $version, 0, 40 ),
			);
		}

		$dropped['over_limit'] = max( 0, count( $plugins ) - ( self::MAX_ITEMS - 100 ) ) + max( 0, count( $themes ) - 100 );

		return array(
			'dropped'    => $dropped,
			'inventory'  => array(
				'core'    => isset( $wp_version ) ? (string) $wp_version : '',
				'plugins' => array_slice( array_values( $plugins ), 0, self::MAX_ITEMS - 100 ),
				'themes'  => array_slice( array_values( $themes ), 0, 100 ),
			),
			'unapproved' => array_values( array_unique( $unapproved ) ),
		);
	}

	/**
	 * With approval on, may this plugin or theme be named to the server?
	 *
	 * Yes when the owner approved it, when its header points at wordpress.org,
	 * or when WordPress's stored update check says wordpress.org hosts it. That
	 * last record is missing until WordPress has checked for updates, and then
	 * the answer is no. Nothing is fetched here.
	 *
	 * @param string $kind       plugins or themes.
	 * @param string $key        Plugin file or theme directory.
	 * @param string $slug       Name it would be sent under.
	 * @param string $update_uri The header's Update URI.
	 * @return bool
	 */
	private static function may_send( $kind, $key, $slug, $update_uri ) {
		if ( ! TFWP_Settings::get( 'vuln_approval', 0 ) || in_array( $slug, self::approved(), true ) ) {
			return true;
		}
		$wporg = array( 'wordpress.org', 'w.org' );
		if ( in_array( strtolower( (string) wp_parse_url( $update_uri, PHP_URL_HOST ) ), $wporg, true ) ) {
			return true;
		}

		$record = get_site_transient( 'update_' . $kind );
		foreach ( array( 'response', 'no_update' ) as $list ) {
			if ( ! isset( $record->{$list}[ $key ] ) ) {
				continue;
			}
			$row = (array) $record->{$list}[ $key ];
			// Commercial updaters add their own rows here, so the row has to name wordpress.org.
			if ( 'plugins' === $kind && 0 === strpos( (string) ( $row['id'] ?? '' ), 'w.org/plugins/' ) ) {
				return true;
			}
			if ( 'themes' === $kind && 'wordpress.org' === wp_parse_url( (string) ( $row['url'] ?? '' ), PHP_URL_HOST ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Folder names the owner approved for sending.
	 *
	 * @return string[]
	 */
	public static function approved() {
		$list = TFWP_Settings::get( 'vuln_approved', array() );
		return is_array( $list ) ? self::clean_slugs( implode( ' ', array_map( 'strval', $list ) ) ) : array();
	}

	/**
	 * Which of the items in the check have an update waiting.
	 *
	 * Read from the answers WordPress already holds from its own update checks;
	 * none is started here. Only items in the inventory are listed, so the
	 * exclusion list and the "updates elsewhere" rule apply.
	 *
	 * @param array $inventory See inventory().
	 * @return array[]|null {kind, slug, name, version, new_version}, or null
	 *                      when WordPress holds no update data at all.
	 */
	public static function pending_items( array $inventory ) {
		$core    = get_site_transient( 'update_core' );
		$plugins = get_site_transient( 'update_plugins' );
		$themes  = get_site_transient( 'update_themes' );
		if ( ! is_object( $core ) && ! is_object( $plugins ) && ! is_object( $themes ) ) {
			return null;
		}

		$out = array();

		// WordPress lists the offer it prefers first.
		foreach ( isset( $core->updates ) ? (array) $core->updates : array() as $offer ) {
			if ( isset( $offer->response, $offer->current ) && 'upgrade' === $offer->response ) {
				self::add_pending( $out, 'core', 'wordpress', 'WordPress', $inventory['core'], $offer->current ); // phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- the slug.
				break;
			}
		}

		$reported = array_flip( array_column( $inventory['plugins'], 'slug' ) );
		$offers   = isset( $plugins->response ) ? (array) $plugins->response : array();
		foreach ( get_plugins() as $file => $data ) {
			$slug  = self::plugin_slug( $file );
			$offer = isset( $offers[ $file ] ) ? (object) $offers[ $file ] : null;
			if ( null === $offer || ! isset( $reported[ $slug ], $offer->new_version ) || self::updates_elsewhere( $data )
				|| ! self::may_send( 'plugins', $file, $slug, (string) ( $data['UpdateURI'] ?? '' ) ) ) {
				continue;
			}
			self::add_pending( $out, 'plugin', $slug, $data['Name'] ?? $slug, $data['Version'] ?? '', $offer->new_version );
		}

		$reported = array_flip( array_column( $inventory['themes'], 'slug' ) );
		$offers   = isset( $themes->response ) ? (array) $themes->response : array();
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$slug  = strtolower( (string) $stylesheet );
			$offer = isset( $offers[ $stylesheet ] ) ? (array) $offers[ $stylesheet ] : array();
			if ( ! isset( $reported[ $slug ], $offer['new_version'] )
				|| ! self::may_send( 'themes', $stylesheet, $slug, (string) $theme->get( 'UpdateURI' ) ) ) {
				continue;
			}
			self::add_pending( $out, 'theme', $slug, $theme->get( 'Name' ), $theme->get( 'Version' ), $offer['new_version'] );
		}

		return array_slice( $out, 0, self::MAX_PENDING );
	}

	/**
	 * Add one row, unless the stored offer is not newer than what is installed.
	 */
	private static function add_pending( array &$out, $kind, $slug, $name, $version, $new_version ) {
		$version     = substr( (string) $version, 0, 40 );
		$new_version = substr( (string) $new_version, 0, 40 );
		if ( '' === $version || ! version_compare( $new_version, $version, '>' ) ) {
			return;
		}
		$name  = mb_substr( trim( wp_strip_all_tags( (string) $name ) ), 0, 100 );
		$out[] = array(
			'kind'        => $kind,
			'slug'        => $slug,
			'name'        => '' === $name ? $slug : $name,
			'version'     => $version,
			'new_version' => $new_version,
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

		// Left out, not sent empty, when WordPress has nothing to say.
		$pending_items = self::pending_items( $inventory );
		if ( null !== $pending_items ) {
			$inventory['pending_items'] = $pending_items;
		}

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
