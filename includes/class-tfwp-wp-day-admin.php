<?php
/** Separate consent and local status. Never display either credential. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class TFWP_WP_Day_Admin {
	const SLUG = 'tfwp-wp-day';

	public static function menu() {
		$title = __( 'Daily reporting', 'threatfeed-wp' );
		add_submenu_page( TFWP_Admin::MENU_SLUG, $title, $title, 'manage_options', self::SLUG, array( __CLASS__, 'render' ) );
	}

	/** Create on explicit enrolment only. No DDL in the request or cron path. */
	private static function ensure_table() {
		global $wpdb;
		$table    = TFWP_WP_Day::table();
		$counters = '';
		foreach ( TFWP_WP_Day::COUNTS as $column ) {
			$counters .= "$column int unsigned NOT NULL DEFAULT 0,\n";
		}
		$sql = "CREATE TABLE IF NOT EXISTS $table (
			generation char(32) NOT NULL,
			day_utc date NOT NULL,
			config_version int unsigned NOT NULL,
			mode_flags tinyint unsigned NOT NULL,
			status_flags tinyint unsigned NOT NULL,
			last_probe smallint unsigned NOT NULL DEFAULT 0,
			last_verified smallint unsigned NOT NULL DEFAULT 0,
			coverage_minutes smallint unsigned NOT NULL DEFAULT 0,
			$counters
			serial_no bigint unsigned NOT NULL DEFAULT 1,
			snapshot_no bigint unsigned NOT NULL DEFAULT 0,
			revision int unsigned NOT NULL DEFAULT 0,
			pending varchar(2048) NOT NULL DEFAULT '',
			attempts int unsigned NOT NULL DEFAULT 0,
			next_at bigint unsigned NOT NULL DEFAULT 0,
			held varchar(16) NOT NULL DEFAULT '',
			PRIMARY KEY (generation, day_utc)
		) ENGINE=InnoDB DEFAULT CHARSET=ascii";
		return false !== $wpdb->query( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- CREATE TABLE identifiers cannot be placeholders; columns are the closed COUNTS list.
	}

	/** The random generation distinguishes a new enrolment, even for the same site. */
	public static function consent( $enable ) {
		global $wpdb;
		if ( ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		$option = TFWP_WP_Day::OPTION;
		$token  = get_option( $option, '' );
		if ( $enable ) {
			$site = TFWP_WP_Day::provisioning();
			if ( ! $site || $token || TFWP_Failsafe::is_disabled() || ! self::ensure_table() ) {
				return false;
			}
			$start = max( $site['daily_from'], gmdate( 'Y-m-d', time() + DAY_IN_SECONDS ) );
			return add_option( $option, bin2hex( random_bytes( 16 ) ) . ':' . $site['binding'] . ':' . $start, '', 'no' );
		}
		// Revoke first, including when the original credentials are unavailable.
		if ( $token && ! delete_option( $option ) ) {
			return false;
		}
		$table = TFWP_WP_Day::table();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
		$deleted = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM $table WHERE NOT EXISTS
				(SELECT 1 FROM $wpdb->options WHERE option_name = %s AND LEFT(option_value,32) = $table.generation)",
				$option
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return false !== $deleted;
	}

	public static function save() {
		if ( ! current_user_can( 'manage_options' ) || 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			wp_die( esc_html__( 'Administrator access required.', 'threatfeed-wp' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::nonce_action() );
		if ( ! in_array( $_POST['enable'] ?? null, array( '0', '1' ), true ) ) {
			wp_die( esc_html__( 'Invalid daily reporting preference.', 'threatfeed-wp' ) );
		}
		$enable = '1' === $_POST['enable'];
		$ok     = false;
		try {
			$ok = self::consent( $enable );
		} catch ( Throwable $ignored ) {
			unset( $ignored );
			// No exception content, headers or request details in the UI.
		}
		if ( ! $ok ) {
			wp_die( esc_html__( 'The change could not be completed. Check provisioning, consent and database access.', 'threatfeed-wp' ) );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG ) );
		exit;
	}

	// A form opened before a destination or enrolment change cannot opt in a different site.
	private static function nonce_action() {
		$token = get_option( TFWP_WP_Day::OPTION, '' );
		$id    = $token ? $token : ( TFWP_WP_Day::provisioning()['binding'] ?? '' );
		return 'tfwp_wp_day_consent_' . get_current_blog_id() . '_' . $id;
	}

	public static function render() {
		global $wpdb;
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$enabled = (bool) get_option( TFWP_WP_Day::OPTION, '' );
		$active  = TFWP_WP_Day::active( true );
		$site    = TFWP_WP_Day::provisioning();
		$ready   = $site && ! TFWP_Failsafe::is_disabled();
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Private daily reporting', 'threatfeed-wp' ); ?></h1>
			<p><?php esc_html_e( 'Send the registered site ID, UTC day, decision and detector totals, sync results, configuration version, mode and verified minutes to the configured Threatfeed server. Coverage stays partial without continuous monitoring. This stream excludes visitor data. Collection starts no earlier than the next UTC midnight.', 'threatfeed-wp' ); ?></p>
			<p><?php esc_html_e( 'Independent of attacker reporting, firewall settings and community analytics. Turning it off stops collection and deletes this local queue. A request already in flight may complete. Contact the operator to revoke server consent or request withdrawal of previous reports.', 'threatfeed-wp' ); ?></p>
			<?php if ( $active ) : ?>
				<p><?php echo esc_html( $active['server'] . ' / ' . $active['site_id'] ); ?></p>
				<p><?php echo esc_html( __( 'Effective from', 'threatfeed-wp' ) . ' ' . $active['daily_from'] . ' UTC' ); ?></p>
				<?php
				$table = TFWP_WP_Day::table();
				$rows  = $wpdb->get_results(
					$wpdb->prepare(
						// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from TFWP_WP_Day::table().
						"SELECT day_utc, revision, attempts, held, next_at, serial_no, snapshot_no, pending <> '' AS waiting
					FROM $table WHERE generation = %s ORDER BY day_utc DESC LIMIT 15",
						// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
						$active['generation']
					),
					ARRAY_A
				);
				?>
				<ul>
				<?php foreach ( (array) $rows as $row ) : ?>
					<?php
					if ( $row['held'] ) {
						$state = __( 'Held for reconciliation', 'threatfeed-wp' ) . ' (' . $row['held'] . ')';
					} elseif ( $row['waiting'] ) {
						$state = __( 'Retry after', 'threatfeed-wp' ) . ' ' . gmdate( 'Y-m-d H:i', (int) $row['next_at'] ) . ' UTC';
					} elseif ( $row['serial_no'] !== $row['snapshot_no'] ) {
						$state = __( 'Collecting or queued', 'threatfeed-wp' );
					} else {
						$state = __( 'Acknowledged', 'threatfeed-wp' );
					}
					?>
					<li><?php echo esc_html( $row['day_utc'] . ' UTC · ' . $state ); ?></li>
				<?php endforeach; ?>
				</ul>
			<?php elseif ( $enabled || ! $ready ) : ?>
				<p><?php esc_html_e( 'Inactive. Verify site provisioning and server settings before enabling.', 'threatfeed-wp' ); ?></p>
			<?php else : ?>
				<p><?php echo esc_html( $site['server'] . ' / ' . $site['site_id'] ); ?></p>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="tfwp_wp_day_consent">
				<?php wp_nonce_field( self::nonce_action() ); ?>
				<?php if ( $enabled ) : ?>
					<input type="hidden" name="enable" value="0">
					<?php submit_button( __( 'Turn off and clear local daily reports', 'threatfeed-wp' ), 'secondary' ); ?>
				<?php elseif ( $ready ) : ?>
					<input type="hidden" name="enable" value="1">
					<?php submit_button( __( 'Enable private daily reporting', 'threatfeed-wp' ) ); ?>
				<?php endif; ?>
			</form>
		</div>
		<?php
	}
}
