<?php
/**
 * Edge enforcement export.
 *
 * PHP blocking happens after WordPress has bootstrapped, so it stops IOCs but
 * costs a full request to do it. This class pushes the same blocklist out to the
 * edge, where a drop is free, in one of two forms:
 *
 * 1. An nginx `deny` include. The file is written to a temp file in the same
 *    directory and renamed into place, because nginx reads the include while
 *    parsing configuration and a half-written file is a syntax error that makes
 *    a reload fail — a rename is atomic on the same filesystem, so nginx sees
 *    either the whole old file or the whole new one. Wiring it up is the
 *    operator's job and is deliberately not automated: add
 *
 *        include /path/to/tfwp-deny.conf;
 *
 *    inside the `http` or `server` block, then `nginx -t && nginx -s reload`.
 *    Rewriting the file does nothing on its own — nginx only re-reads its
 *    configuration on reload, so a cron export needs a matching reload (a
 *    scheduled `nginx -t && systemctl reload nginx`) or the edge list goes
 *    stale. Prefer a path outside the document root; when the default under
 *    wp-content/uploads is used we drop an Apache-style deny file beside it,
 *    which does nothing on nginx itself, so treat "not web-readable" as
 *    something you verify rather than something this class guarantees.
 *
 * 2. A Cloudflare account-level IP list, replaced wholesale through
 *    PUT /accounts/{account}/rules/lists/{list}/items. That endpoint is
 *    asynchronous: it returns an operation id and applies in the background, so
 *    a successful call means "accepted", not "live". The list itself and any
 *    rule referencing it must already exist; this only ever replaces items.
 *
 * Both targets have the same hard problem. The blocklist table holds hundreds of
 * thousands of ranges and neither target can take all of them, so:
 *
 * - Rows are streamed with a keyset (`WHERE id > ? ORDER BY id LIMIT n`). OFFSET
 *   paging re-scans everything it skipped, and one unbounded query would buffer
 *   the whole table in PHP.
 * - Each ip_start/ip_end pair is converted back to the *tightest* set of CIDRs
 *   covering exactly that range. Rounding out to a wider block would deny
 *   innocent addresses at the edge with no application-level appeal, which is
 *   the worst failure this feature can have, so a non-aligned range becomes
 *   several exact CIDRs instead.
 * - A cap applies to both targets. The nginx target streams to disk and drops
 *   the overflow; the Cloudflare target keeps the broadest blocks it has seen,
 *   because a list slot spent on a /24 denies 256 times what a slot spent on a
 *   single host does.
 *
 * Nothing here runs on a front-end request, everything is driven by cron or
 * WP-CLI, and every failure lands in a stored error string rather than an
 * exception. Credentials come from wp-config constants only, matching how
 * TFWP_API reads TFWP_API_KEY: an options-table credential is a credential an
 * attacker with a database write can retarget.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Export {

	/** Cron hook the plugin bootstrap should schedule. */
	const CRON_HOOK = 'tfwp_export_cron';

	const TARGET_NGINX      = 'nginx';
	const TARGET_CLOUDFLARE = 'cloudflare';

	/** Where run results are kept for the admin screen. */
	const STATUS_KEY = 'export_status';

	/** Held while an export runs so an overlapping cron tick does not double-write. */
	/** Transient used as the export lock before TFWP_Lock. Kept so uninstall can remove it. */
	const LOCK_KEY = 'tfwp_export_lock';

	const DEFAULT_NGINX_CAP = 250000;
	const DEFAULT_CF_CAP    = 10000;

	/** Free-plan ceiling on Cloudflare list items; paid plans raise it by filter. */
	const CF_MAX_ITEMS = 10000;

	const CF_API_BASE = 'https://api.cloudflare.com/client/v4';

	/**
	 * Broadest block we will ever emit, as a prefix length per family.
	 *
	 * A single bad row describing a huge range would otherwise become one
	 * enormous deny at the edge. Refusing to emit it loses coverage, which is
	 * recoverable; emitting it takes the site off the internet for a large slice
	 * of the world, which is not.
	 */
	const DEFAULT_MIN_PREFIX_V4 = 8;
	const DEFAULT_MIN_PREFIX_V6 = 32;

	/* Handler verdicts used by walk(). */
	const ACCEPTED = 1;
	const SKIPPED  = 0;
	const STOP     = -1;

	/* ------------------------------------------------------------------ cron */

	/**
	 * Cron callback. Exports whichever targets are switched on.
	 */
	public static function cron() {
		self::run( 'all', false );
	}

	/**
	 * Targets enabled in settings.
	 *
	 * @return string[]
	 */
	public static function targets() {
		$raw = TFWP_Settings::get( 'export_targets', array() );
		if ( is_string( $raw ) ) {
			$raw = explode( ',', $raw );
		}
		if ( ! is_array( $raw ) ) {
			return array();
		}

		$valid = array( self::TARGET_NGINX, self::TARGET_CLOUDFLARE );
		$out   = array();
		foreach ( $raw as $candidate ) {
			$candidate = strtolower( trim( (string) $candidate ) );
			if ( in_array( $candidate, $valid, true ) && ! in_array( $candidate, $out, true ) ) {
				$out[] = $candidate;
			}
		}
		return $out;
	}

	/**
	 * Run one target, or every enabled target.
	 *
	 * An explicit target runs whether or not it is enabled in settings, because
	 * asking for it by name (CLI, admin button) is explicit operator intent;
	 * 'all' respects the settings.
	 *
	 * @param string $target  'all', 'nginx' or 'cloudflare'.
	 * @param bool   $dry_run Produce the output without writing or calling out.
	 *
	 * @return array<string,array> Report keyed by target.
	 */
	public static function run( $target = 'all', $dry_run = false ) {
		$dry_run = (bool) $dry_run;
		$target  = strtolower( trim( (string) $target ) );

		if ( 'all' === $target || '' === $target ) {
			$list = self::targets();
			if ( empty( $list ) ) {
				return array(
					'none' => self::finish( self::report( 'none', $dry_run, 'No export target is enabled.' ) ),
				);
			}
		} elseif ( in_array( $target, array( self::TARGET_NGINX, self::TARGET_CLOUDFLARE ), true ) ) {
			$list = array( $target );
		} else {
			return array(
				'none' => self::finish( self::report( 'none', $dry_run, sprintf( 'Unknown export target "%s".', $target ) ) ),
			);
		}

		// The kill switch means the plugin does nothing, and that includes
		// pushing a list to the edge. It cannot take back what the edge already
		// has, so the message says so: nginx and Cloudflare keep denying the last
		// list they were given until it is removed there.
		if ( ! $dry_run && TFWP_Failsafe::is_disabled() ) {
			return array(
				'none' => self::finish(
					self::report(
						'none',
						$dry_run,
						'Plugin is disabled by kill switch, so nothing was exported. The edge still holds the last list it was given: remove the nginx include or empty the Cloudflare list to stop it being enforced there.'
					)
				),
			);
		}

		// A dry run neither writes nor calls out, so it cannot collide with
		// anything and must not be blocked by a stale lock.
		$export_lock = '';
		$sync_lock   = '';
		if ( ! $dry_run ) {
			$export_lock = TFWP_Lock::acquire( 'export', 15 * MINUTE_IN_SECONDS );
			if ( false === $export_lock ) {
				return array(
					'none' => self::finish( self::report( 'none', $dry_run, 'Another export is already running.' ) ),
				);
			}

			// The export reads the blocklist in pages. A sync swapping the table
			// partway through would leave it with half of the old list and half
			// of the new, so the sync is held off for as long as the export
			// reads. If a sync is already running the export waits for the next
			// tick rather than reading a table that is about to be replaced.
			$sync_lock = TFWP_Lock::acquire( 'sync', 15 * MINUTE_IN_SECONDS );
			if ( false === $sync_lock ) {
				TFWP_Lock::release( 'export', $export_lock );
				return array(
					'none' => self::finish( self::report( 'none', $dry_run, 'A blocklist sync is running; the export will run after it.' ) ),
				);
			}
		}

		// A quarter of a million rows can outlast the default limit, and this
		// only ever runs from cron or the CLI, never from a visitor request.
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}

		$results = array();
		try {
			foreach ( $list as $one ) {
				try {
					if ( self::TARGET_NGINX === $one ) {
						$results[ $one ] = self::export_nginx( $dry_run );
					} else {
						$results[ $one ] = self::export_cloudflare( $dry_run );
					}
				} catch ( Throwable $e ) {
					// An export is a background nicety. Whatever went wrong, it is
					// recorded and the request or cron tick carries on.
					$results[ $one ] = self::finish( self::report( $one, $dry_run, 'Unexpected failure: ' . $e->getMessage() ) );
				}
			}
		} finally {
			if ( ! $dry_run ) {
				TFWP_Lock::release( 'sync', $sync_lock );
				TFWP_Lock::release( 'export', $export_lock );
			}
		}

		return $results;
	}

	/* ----------------------------------------------------------------- nginx */

	/**
	 * Write the nginx deny include.
	 *
	 * Entries are written as they are read so the list never exists in a PHP
	 * array; a 250k-line include is around 6MB of text and building it in memory
	 * first is the difference between working and exhausting the memory limit.
	 *
	 * @param bool $dry_run
	 * @return array
	 */
	public static function export_nginx( $dry_run = false ) {
		$dry_run = (bool) $dry_run;
		$report  = self::report( self::TARGET_NGINX, $dry_run, '' );

		$path = self::nginx_path();
		if ( '' === $path ) {
			$report['error'] = 'No usable export path: could not determine the uploads directory.';
			return self::finish( $report );
		}
		$report['path'] = $path;

		$cap     = self::cap( self::TARGET_NGINX );
		$handle  = null;
		$tmp     = '';
		$preview = array();
		$bytes   = 0;
		$failed  = '';

		if ( ! $dry_run ) {
			$dir = dirname( $path );
			if ( ! wp_mkdir_p( $dir ) ) {
				$report['error'] = sprintf( 'Cannot create export directory %s.', $dir );
				return self::finish( $report );
			}
			self::protect_directory( $dir );

			// Same directory, so the later rename stays on one filesystem and is
			// therefore atomic. A temp file in the system temp dir would make it
			// a copy, which is exactly the half-written read we are avoiding.
			$tmp    = $path . '.tmp-' . wp_generate_password( 8, false, false );
			$handle = @fopen( $tmp, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged -- written beside the target and renamed, so nginx never reads half a file; failures are reported below.
			if ( ! $handle ) {
				$report['error'] = sprintf( 'Cannot open %s for writing.', $tmp );
				return self::finish( $report );
			}
		}

		$write = static function ( $line ) use ( $handle, $dry_run, &$bytes, &$preview, &$failed ) {
			$bytes += strlen( $line );
			if ( count( $preview ) < 25 ) {
				$preview[] = rtrim( $line, "\n" );
			}
			if ( $dry_run ) {
				return true;
			}
			$written = @fwrite( $handle, $line ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $written ) {
				$failed = 'Write failed part way through the include.';
				return false;
			}
			return true;
		};

		$write( self::nginx_header( $cap ) );

		$exported = 0;
		$handler  = static function ( $cidr ) use ( $write, $cap, &$exported, &$failed ) {
			if ( '' !== $failed ) {
				return self::STOP;
			}
			if ( $exported >= $cap ) {
				// Keep walking rather than stopping, so the skipped count is the
				// real overflow and tells the operator how much to raise the cap
				// by. Order here is table order, so which entries are dropped is
				// arbitrary — that is the trade for never holding the list in
				// memory, and the nginx cap is set high enough that a site should
				// not reach it.
				return self::SKIPPED;
			}
			if ( ! $write( 'deny ' . $cidr . ";\n" ) ) {
				return self::STOP;
			}
			++$exported;
			return self::ACCEPTED;
		};

		$walk = self::walk( $handler );

		$report['rows']     = $walk['rows'];
		$report['exported'] = $exported;
		$report['skipped']  = $walk['skipped'];

		if ( '' === $failed && '' === $walk['error'] ) {
			$write( sprintf( "# entries: %d, skipped: %d\n", $exported, $walk['skipped'] ) );
		}

		if ( ! $dry_run ) {
			@fflush( $handle ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			@fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged
		}

		$error = ( '' !== $walk['error'] ) ? $walk['error'] : $failed;
		if ( '' !== $error ) {
			if ( '' !== $tmp ) {
				wp_delete_file( $tmp );
			}
			$report['error'] = $error;
			return self::finish( $report );
		}

		if ( $dry_run ) {
			$report['bytes']   = $bytes;
			$report['preview'] = $preview;
			return self::finish( $report );
		}

		@chmod( $tmp, 0644 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- WP_Filesystem may be FTP-backed and cannot give an atomic local rename.
		if ( ! @rename( $tmp, $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- the atomic step; see above.
			wp_delete_file( $tmp );
			$report['error'] = sprintf( 'Could not move the include into place at %s.', $path );
			return self::finish( $report );
		}

		$report['bytes']   = $bytes;
		$report['preview'] = $preview;
		$report['note']    = 'nginx must be reloaded before this takes effect.';

		return self::finish( $report );
	}

	/**
	 * Absolute path of the nginx include.
	 *
	 * Set only by the TFWP_EXPORT_NGINX_PATH constant. It used to be a setting
	 * as well, which meant anyone able to write the options table -- an SQL
	 * injection in any plugin, a compromised admin account -- could choose where
	 * on the server this class creates and overwrites a file. "Must end in
	 * .conf" does not make that safe: plenty of services load every .conf in a
	 * directory. A path that decides where files are written belongs in
	 * wp-config.php, with the API key.
	 *
	 * Without the constant the file goes to the plugin's own folder under
	 * uploads.
	 */
	public static function nginx_path() {
		if ( defined( 'TFWP_EXPORT_NGINX_PATH' ) && TFWP_EXPORT_NGINX_PATH ) {
			return (string) TFWP_EXPORT_NGINX_PATH;
		}

		return self::default_nginx_path();
	}

	/**
	 * A path left in the settings by an older version, which is no longer used.
	 * For the admin screen, so the change is visible rather than silent.
	 */
	public static function ignored_nginx_path() {
		if ( defined( 'TFWP_EXPORT_NGINX_PATH' ) && TFWP_EXPORT_NGINX_PATH ) {
			return '';
		}
		return trim( (string) TFWP_Settings::get( 'export_nginx_path', '' ) );
	}

	private static function default_nginx_path() {
		$uploads = wp_upload_dir();
		if ( ! is_array( $uploads ) || empty( $uploads['basedir'] ) ) {
			return '';
		}

		return rtrim( $uploads['basedir'], '/\\' ) . '/threatfeed-wp/tfwp-deny.conf';
	}

	private static function nginx_header( $cap ) {
		$lines = array(
			'# Generated by threatfeed-wp. Do not edit: rewritten on every export run.',
			'# Generated: ' . gmdate( 'Y-m-d H:i:s' ) . ' UTC',
			'# Cap: ' . (int) $cap . ' entries.',
			'#',
			'# Include this from an http or server block, then reload nginx:',
			'#   include ' . self::nginx_path() . ';',
			'#   nginx -t && nginx -s reload',
			'#',
			'# nginx only re-reads its configuration on reload, so refreshing this',
			'# file changes nothing until a reload happens.',
			'',
		);
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Best-effort Apache deny beside the include.
	 *
	 * The default location is inside uploads, which is web-served. This does
	 * nothing on nginx, which is the whole point of the target, so the docblock
	 * tells operators to move the file out of the document root.
	 */
	private static function protect_directory( $dir ) {
		// Only ever in the plugin's own folder. With a configured path this used
		// to drop "Require all denied" into whatever directory held the file,
		// and for a path inside the document root that takes the site offline;
		// for /etc/nginx/conf.d it litters a system directory.
		$own = dirname( self::default_nginx_path() );
		if ( '' === $own || '.' === $own || rtrim( $dir, '/\\' ) !== rtrim( $own, '/\\' ) ) {
			return;
		}

		$htaccess = rtrim( $dir, '/\\' ) . '/.htaccess';
		if ( file_exists( $htaccess ) ) {
			return;
		}
		$rules = "# Not a public file: it lists every address we deny.\n"
			. "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n"
			. "<IfModule !mod_authz_core.c>\n\tOrder allow,deny\n\tDeny from all\n</IfModule>\n";
		@file_put_contents( $htaccess, $rules ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/* ------------------------------------------------------------ cloudflare */

	/**
	 * Replace the contents of the configured Cloudflare IP list.
	 *
	 * Unlike the nginx target this one does hold its output in memory, but the
	 * cap bounds that at 10k strings. The selection keeps the broadest blocks
	 * seen anywhere in the table rather than the first 10k rows, so a truncated
	 * export still denies as much attacker capacity as the list can hold.
	 *
	 * @param bool $dry_run
	 * @return array
	 */
	public static function export_cloudflare( $dry_run = false ) {
		$dry_run = (bool) $dry_run;
		$report  = self::report( self::TARGET_CLOUDFLARE, $dry_run, '' );

		$missing = self::cloudflare_missing();
		if ( ! empty( $missing ) ) {
			$report['error'] = 'Cloudflare export is not configured: define ' . implode( ', ', $missing ) . ' in wp-config.php.';
			return self::finish( $report );
		}

		$cap       = self::cap( self::TARGET_CLOUDFLARE );
		$selection = self::selection_new( $cap );

		$handler = static function ( $cidr, $score ) use ( &$selection ) {
			return self::selection_add( $selection, $cidr, $score );
		};

		$walk = self::walk( $handler );

		// walk() counts candidates the selection turned away; the selection counts
		// entries it took and later dropped for something broader. Both are
		// blocklist entries the edge will not see.
		$report['rows']    = $walk['rows'];
		$report['skipped'] = $walk['skipped'] + $selection['evicted'];

		if ( '' !== $walk['error'] ) {
			$report['error'] = $walk['error'];
			return self::finish( $report );
		}

		$cidrs              = self::selection_values( $selection );
		$report['exported'] = count( $cidrs );

		if ( empty( $cidrs ) ) {
			// Replacing the list with nothing would silently disarm the edge, and
			// an empty result almost always means the blocklist has not synced
			// yet rather than that there is nothing to block.
			$report['error'] = 'Refusing to replace the Cloudflare list with an empty set.';
			return self::finish( $report );
		}

		if ( $dry_run ) {
			$report['preview'] = array_slice( $cidrs, 0, 25 );
			return self::finish( $report );
		}

		$result = self::cloudflare_put( $cidrs );
		if ( is_wp_error( $result ) ) {
			$report['error'] = $result->get_error_message();
			return self::finish( $report );
		}

		$report['operation_id'] = isset( $result['operation_id'] ) ? (string) $result['operation_id'] : '';
		$report['note']         = 'Cloudflare applies bulk list replacements asynchronously; the operation id above is the receipt.';

		return self::finish( $report );
	}

	/**
	 * Constants the Cloudflare target needs but does not have.
	 *
	 * @return string[]
	 */
	public static function cloudflare_missing() {
		$missing = array();
		foreach ( array( 'TFWP_CF_API_TOKEN', 'TFWP_CF_ACCOUNT_ID', 'TFWP_CF_LIST_ID' ) as $name ) {
			if ( ! defined( $name ) || ! constant( $name ) ) {
				$missing[] = $name;
			}
		}
		return $missing;
	}

	public static function cloudflare_configured() {
		return array() === self::cloudflare_missing();
	}

	/**
	 * Bulk-replace call. Returns {operation_id:string} or WP_Error.
	 *
	 * @param string[] $cidrs
	 * @return array|WP_Error
	 */
	private static function cloudflare_put( array $cidrs ) {
		$comment = (string) apply_filters( 'tfwp_export_cf_comment', 'threatfeed-wp' );

		$items = array();
		foreach ( $cidrs as $cidr ) {
			$item = array( 'ip' => $cidr );
			if ( '' !== $comment ) {
				$item['comment'] = $comment;
			}
			$items[] = $item;
		}

		$body = wp_json_encode( $items );
		if ( false === $body ) {
			return new WP_Error( 'tfwp_export_json', 'Could not encode the Cloudflare payload.' );
		}

		$url = sprintf(
			'%s/accounts/%s/rules/lists/%s/items',
			self::CF_API_BASE,
			rawurlencode( (string) TFWP_CF_ACCOUNT_ID ),
			rawurlencode( (string) TFWP_CF_LIST_ID )
		);

		$response = wp_remote_request(
			$url,
			array(
				'method'     => 'PUT',
				'headers'    => array(
					'Authorization' => 'Bearer ' . (string) TFWP_CF_API_TOKEN,
					'Content-Type'  => 'application/json',
					'Accept'        => 'application/json',
				),
				'body'       => $body,
				'timeout'    => (int) apply_filters( 'tfwp_export_cf_timeout', 60 ),
				'user-agent' => 'threatfeed-wp/' . ( defined( 'TFWP_VERSION' ) ? TFWP_VERSION : '0' ),
			)
		);

		$decoded = self::cloudflare_decode( $response );
		if ( is_wp_error( $decoded ) ) {
			return $decoded;
		}

		$operation = '';
		if ( isset( $decoded['result']['operation_id'] ) ) {
			$operation = (string) $decoded['result']['operation_id'];
		}

		return array( 'operation_id' => $operation );
	}

	/**
	 * Where a previous bulk replace got to.
	 *
	 * Optional: the export does not wait on it, but the admin screen can show
	 * whether the last replacement actually landed.
	 *
	 * @param string $operation_id Defaults to the one from the last run.
	 * @return array|WP_Error {status:string, error:string}
	 */
	public static function cloudflare_operation_status( $operation_id = '' ) {
		$operation_id = (string) $operation_id;
		if ( '' === $operation_id ) {
			$status       = self::status( self::TARGET_CLOUDFLARE );
			$operation_id = isset( $status['operation_id'] ) ? (string) $status['operation_id'] : '';
		}
		if ( '' === $operation_id ) {
			return new WP_Error( 'tfwp_export_no_operation', 'No Cloudflare operation id is on record.' );
		}

		$missing = self::cloudflare_missing();
		if ( ! empty( $missing ) ) {
			return new WP_Error( 'tfwp_export_unconfigured', 'Cloudflare export is not configured.' );
		}

		$url = sprintf(
			'%s/accounts/%s/rules/lists/bulk_operations/%s',
			self::CF_API_BASE,
			rawurlencode( (string) TFWP_CF_ACCOUNT_ID ),
			rawurlencode( $operation_id )
		);

		$response = wp_remote_get(
			$url,
			array(
				'headers' => array(
					'Authorization' => 'Bearer ' . (string) TFWP_CF_API_TOKEN,
					'Accept'        => 'application/json',
				),
				'timeout' => (int) apply_filters( 'tfwp_export_cf_timeout', 15 ),
			)
		);

		$decoded = self::cloudflare_decode( $response );
		if ( is_wp_error( $decoded ) ) {
			return $decoded;
		}

		$result = isset( $decoded['result'] ) && is_array( $decoded['result'] ) ? $decoded['result'] : array();

		return array(
			'status' => isset( $result['status'] ) ? (string) $result['status'] : 'unknown',
			'error'  => isset( $result['error'] ) ? (string) $result['error'] : '',
		);
	}

	/**
	 * @return array|WP_Error
	 */
	private static function cloudflare_decode( $response ) {
		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code    = (int) wp_remote_retrieve_response_code( $response );
		$decoded = json_decode( (string) wp_remote_retrieve_body( $response ), true );

		if ( ! is_array( $decoded ) ) {
			return new WP_Error(
				'tfwp_export_cf_bad_json',
				sprintf( 'Cloudflare returned HTTP %d with a body that was not JSON.', $code )
			);
		}

		if ( $code < 200 || $code >= 300 || empty( $decoded['success'] ) ) {
			// Cloudflare puts the useful part in errors[], not in the status line:
			// "list not found" and "token lacks permission" are both 4xx.
			$detail = array();
			if ( ! empty( $decoded['errors'] ) && is_array( $decoded['errors'] ) ) {
				foreach ( $decoded['errors'] as $item ) {
					if ( is_array( $item ) && isset( $item['message'] ) ) {
						$detail[] = (string) $item['message'];
					}
				}
			}
			return new WP_Error(
				'tfwp_export_cf_http_' . $code,
				sprintf(
					'Cloudflare returned HTTP %d%s',
					$code,
					empty( $detail ) ? '.' : ': ' . implode( '; ', array_slice( $detail, 0, 3 ) )
				)
			);
		}

		return $decoded;
	}

	/* ------------------------------------------------------------- streaming */

	/**
	 * Stream the blocklist, converting rows to CIDRs and offering each to $handler.
	 *
	 * @param callable $handler fn(string $cidr, int $score, int $family): int verdict.
	 * @return array{rows:int,cidrs:int,skipped:int,error:string}
	 */
	private static function walk( $handler ) {
		global $wpdb;

		$out = array(
			'rows'    => 0,
			'cidrs'   => 0,
			'skipped' => 0,
			'error'   => '',
		);

		if ( ! class_exists( 'TFWP_Install' ) ) {
			$out['error'] = 'TFWP_Install is not loaded, so the blocklist table name is unknown.';
			return $out;
		}

		$table = TFWP_Install::table( 'blocklist' );
		if ( ! is_string( $table ) || '' === $table || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
			$out['error'] = 'Blocklist table name is not usable.';
			return $out;
		}

		// The sync swaps a staging table into place by rename, so the live table
		// can be missing for an instant. Checking first turns that race into a
		// recorded error and a retry on the next run rather than a DB warning.
		if ( method_exists( 'TFWP_Install', 'table_exists' ) ) {
			$exists = TFWP_Install::table_exists( 'blocklist' );
		} else {
			$exists = (bool) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		if ( ! $exists ) {
			$out['error'] = sprintf( 'Blocklist table %s does not exist yet; run a sync first.', $table );
			return $out;
		}

		$batch      = (int) apply_filters( 'tfwp_export_batch_size', 2000 );
		$batch      = max( 100, min( 10000, $batch ) );
		$min_v4     = self::min_prefix( 4 );
		$min_v6     = self::min_prefix( 6 );
		$last_id    = 0;
		$keep_going = true;

		while ( $keep_going ) {
			// Keyset paging: the index walk continues from where it stopped, so
			// page 200 costs the same as page 1. OFFSET would re-read every row
			// it skipped, turning a full export into quadratic work.
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->prepare(
					"SELECT id, ip_start, ip_end FROM `{$table}` WHERE id > %d ORDER BY id ASC LIMIT %d", // phpcs:ignore WordPress.DB.PreparedSQL
					$last_id,
					$batch
				),
				ARRAY_A
			);

			if ( ! empty( $wpdb->last_error ) ) {
				$out['error'] = 'Blocklist query failed: ' . $wpdb->last_error;
				return $out;
			}
			if ( empty( $rows ) ) {
				break;
			}

			foreach ( $rows as $row ) {
				$last_id = (int) $row['id'];
				++$out['rows'];

				$start = isset( $row['ip_start'] ) ? (string) $row['ip_start'] : '';
				$end   = isset( $row['ip_end'] ) ? (string) $row['ip_end'] : '';
				if ( 16 !== strlen( $start ) || 16 !== strlen( $end ) || strcmp( $start, $end ) > 0 ) {
					++$out['skipped'];
					continue;
				}

				// Cheap reject before doing the CIDR maths: an endpoint that is
				// not routable means the row covers private or reserved space,
				// and denying that at the edge is a self-inflicted outage.
				$start_text = TFWP_IP::from_binary( $start );
				$end_text   = TFWP_IP::from_binary( $end );
				if ( false === $start_text || false === $end_text
					|| ! TFWP_IP::is_public( $start_text ) || ! TFWP_IP::is_public( $end_text ) ) {
					++$out['skipped'];
					continue;
				}

				foreach ( self::split_range( $start, $end ) as $piece ) {
					++$out['cidrs'];

					$family = $piece['family'];
					$prefix = $piece['prefix'];

					// A range can straddle reserved space in the middle even when
					// both endpoints are routable, so every emitted block gets
					// checked too, not just the row.
					if ( ! TFWP_IP::is_public( $piece['network'] ) || ! TFWP_IP::is_public( $piece['last'] ) ) {
						++$out['skipped'];
						continue;
					}

					$floor = ( 4 === $family ) ? $min_v4 : $min_v6;
					if ( $prefix < $floor ) {
						++$out['skipped'];
						continue;
					}

					$width = ( 4 === $family ) ? ( 32 - $prefix ) : ( 128 - $prefix );
					$score = (int) apply_filters( 'tfwp_export_cidr_score', $width, $piece['cidr'], $family );

					$verdict = call_user_func( $handler, $piece['cidr'], $score, $family );
					if ( self::ACCEPTED !== $verdict ) {
						++$out['skipped'];
					}
					if ( self::STOP === $verdict ) {
						$keep_going = false;
						break 2;
					}
				}
			}

			if ( count( $rows ) < $batch ) {
				break;
			}
		}

		return $out;
	}

	/* --------------------------------------------------------- range to CIDR */

	/**
	 * Tightest CIDRs covering exactly the range, as strings.
	 *
	 * @param string $start_bin 16 bytes.
	 * @param string $end_bin   16 bytes.
	 * @return string[]
	 */
	public static function range_to_cidrs( $start_bin, $end_bin ) {
		$out = array();
		foreach ( self::split_range( $start_bin, $end_bin ) as $piece ) {
			$out[] = $piece['cidr'];
		}
		return $out;
	}

	/**
	 * Decompose a range into aligned blocks.
	 *
	 * At each step take the largest block that both starts on an alignment
	 * boundary the start address allows and ends inside the range. Widening
	 * either constraint would cover addresses outside the range, which at the
	 * edge means denying people who did nothing.
	 *
	 * The block size is found by testing candidate sizes rather than by
	 * subtracting the endpoints, because the range can be up to 2^128 addresses
	 * wide and PHP integers stop at 2^63.
	 *
	 * @return array<int,array{cidr:string,prefix:int,family:int,network:string,last:string}>
	 */
	private static function split_range( $start_bin, $end_bin ) {
		if ( ! is_string( $start_bin ) || ! is_string( $end_bin )
			|| 16 !== strlen( $start_bin ) || 16 !== strlen( $end_bin )
			|| strcmp( $start_bin, $end_bin ) > 0 ) {
			return array();
		}

		$pieces  = array();
		$cursor  = $start_bin;
		$guard   = 0;
		$maximum = 260; // A 128-bit range needs at most 2*127 blocks; this only catches bugs.

		while ( strcmp( $cursor, $end_bin ) <= 0 && $guard < $maximum ) {
			++$guard;

			$bits      = self::trailing_zero_bits( $cursor );
			$block_end = self::set_low_bits( $cursor, $bits );
			while ( $bits > 0 && strcmp( $block_end, $end_bin ) > 0 ) {
				--$bits;
				$block_end = self::set_low_bits( $cursor, $bits );
			}

			$prefix = 128 - $bits;
			$text   = self::format_cidr( $cursor, $prefix );
			if ( false !== $text ) {
				$pieces[] = array(
					'cidr'    => $text['cidr'],
					'prefix'  => $text['prefix'],
					'family'  => $text['family'],
					'network' => $text['network'],
					'last'    => $text['last'],
				);
			}

			$next = self::increment( $block_end );
			if ( false === $next ) {
				break; // Ran off the top of the address space.
			}
			$cursor = $next;
		}

		return $pieces;
	}

	/**
	 * Render an aligned block as printable CIDR notation.
	 *
	 * @param string $network 16 bytes, already masked.
	 * @param int    $prefix  0-128, in 128-bit space.
	 * @return array|false {cidr, prefix, family, network, last}
	 */
	private static function format_cidr( $network, $prefix ) {
		$last = self::set_low_bits( $network, 128 - $prefix );

		$mapped = ( 0 === strncmp( $network, TFWP_IP::V4_PREFIX, 12 ) );

		// Only treat it as IPv4 when the whole block stays inside the mapped /96.
		// A shorter prefix reaches below ::ffff:0:0 into real IPv6 space, and
		// calling that "0.0.0.0/x" would be a wildly wrong block.
		if ( $mapped && $prefix >= 96 ) {
			$ip = TFWP_IP::from_binary( $network );
			if ( false === $ip || false !== strpos( $ip, ':' ) ) {
				return false;
			}
			$last_ip = TFWP_IP::from_binary( $last );
			if ( false === $last_ip ) {
				return false;
			}
			return array(
				'cidr'    => $ip . '/' . ( $prefix - 96 ),
				'prefix'  => $prefix - 96,
				'family'  => 4,
				'network' => $ip,
				'last'    => $last_ip,
			);
		}

		$ip      = @inet_ntop( $network ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$last_ip = @inet_ntop( $last ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $ip || false === $last_ip ) {
			return false;
		}

		// A block that straddles the IPv4-mapped prefix boundary has no honest
		// notation either target would accept. Dropping it loses coverage of a
		// range no real feed produces; guessing at it would deny the wrong hosts.
		if ( false !== strpos( $ip, '.' ) ) {
			return false;
		}

		return array(
			'cidr'    => $ip . '/' . $prefix,
			'prefix'  => $prefix,
			'family'  => 6,
			'network' => $ip,
			'last'    => $last_ip,
		);
	}

	/**
	 * Number of low zero bits, i.e. the largest aligned block starting here.
	 */
	private static function trailing_zero_bits( $bin ) {
		$bits = 0;
		for ( $i = 15; $i >= 0; $i-- ) {
			$byte = ord( $bin[ $i ] );
			if ( 0 === $byte ) {
				$bits += 8;
				continue;
			}
			for ( $b = 0; $b < 8; $b++ ) {
				if ( $byte & ( 1 << $b ) ) {
					break;
				}
				++$bits;
			}
			break;
		}
		return $bits;
	}

	/**
	 * Set the lowest $bits bits, giving the last address of a block.
	 */
	private static function set_low_bits( $bin, $bits ) {
		$bits = max( 0, min( 128, (int) $bits ) );
		$full = intdiv( $bits, 8 );
		$rem  = $bits % 8;

		for ( $i = 0; $i < $full; $i++ ) {
			$bin[ 15 - $i ] = "\xff";
		}
		if ( $rem > 0 ) {
			$index         = 15 - $full;
			$bin[ $index ] = chr( ord( $bin[ $index ] ) | ( ( 1 << $rem ) - 1 ) );
		}
		return $bin;
	}

	/**
	 * Next address, or false at the top of the space.
	 *
	 * @return string|false
	 */
	private static function increment( $bin ) {
		for ( $i = 15; $i >= 0; $i-- ) {
			$byte = ord( $bin[ $i ] ) + 1;
			if ( $byte <= 255 ) {
				$bin[ $i ] = chr( $byte );
				return $bin;
			}
			$bin[ $i ] = "\x00";
		}
		return false;
	}

	/* ------------------------------------------------------------- selection */

	/**
	 * Bounded "keep the best N" collector.
	 *
	 * Entries are bucketed by score so the worst held entry can be evicted
	 * without sorting, which matters when the input is hundreds of thousands of
	 * candidates and memory has to stay at the cap. Score is the number of
	 * wildcard bits within the address family, so an IPv4 /24 and an IPv6 /120
	 * rank equally: ranking on raw address count would let a handful of IPv6
	 * aggregates evict every IPv4 entry.
	 */
	private static function selection_new( $cap ) {
		return array(
			'cap'     => max( 0, (int) $cap ),
			'buckets' => array(),
			'count'   => 0,
			'worst'   => PHP_INT_MAX,
			'evicted' => 0,
		);
	}

	private static function selection_add( array &$sel, $cidr, $score ) {
		$score = (int) $score;

		if ( $sel['cap'] < 1 ) {
			return self::STOP;
		}

		if ( $sel['count'] >= $sel['cap'] ) {
			if ( $score <= $sel['worst'] ) {
				return self::SKIPPED;
			}
			array_pop( $sel['buckets'][ $sel['worst'] ] );
			--$sel['count'];
			++$sel['evicted'];
			if ( empty( $sel['buckets'][ $sel['worst'] ] ) ) {
				unset( $sel['buckets'][ $sel['worst'] ] );
				$sel['worst'] = empty( $sel['buckets'] ) ? PHP_INT_MAX : min( array_keys( $sel['buckets'] ) );
			}
		}

		if ( ! isset( $sel['buckets'][ $score ] ) ) {
			$sel['buckets'][ $score ] = array();
		}
		$sel['buckets'][ $score ][] = $cidr;
		++$sel['count'];
		if ( $score < $sel['worst'] ) {
			$sel['worst'] = $score;
		}

		return self::ACCEPTED;
	}

	/**
	 * Selected entries, broadest blocks first.
	 *
	 * @return string[]
	 */
	private static function selection_values( array $sel ) {
		$buckets = $sel['buckets'];
		krsort( $buckets, SORT_NUMERIC );

		$out = array();
		foreach ( $buckets as $entries ) {
			foreach ( $entries as $cidr ) {
				$out[] = $cidr;
			}
		}
		return $out;
	}

	/* ---------------------------------------------------------------- limits */

	/**
	 * Entry cap for a target.
	 */
	public static function cap( $target ) {
		if ( self::TARGET_CLOUDFLARE === $target ) {
			$cap     = (int) TFWP_Settings::get( 'export_cf_cap', self::DEFAULT_CF_CAP );
			$ceiling = (int) apply_filters( 'tfwp_export_cf_max_items', self::CF_MAX_ITEMS );
			// Cloudflare rejects the whole bulk replace when it is over the plan
			// limit, so a too-large cap does not truncate, it fails everything.
			return max( 1, min( $cap > 0 ? $cap : self::DEFAULT_CF_CAP, max( 1, $ceiling ) ) );
		}

		$cap = (int) TFWP_Settings::get( 'export_nginx_cap', self::DEFAULT_NGINX_CAP );
		return $cap > 0 ? $cap : self::DEFAULT_NGINX_CAP;
	}

	/**
	 * Shortest prefix we are willing to emit for a family.
	 */
	private static function min_prefix( $family ) {
		if ( 4 === $family ) {
			$value = (int) TFWP_Settings::get( 'export_min_prefix_v4', self::DEFAULT_MIN_PREFIX_V4 );
			return max( 1, min( 32, $value ) );
		}
		$value = (int) TFWP_Settings::get( 'export_min_prefix_v6', self::DEFAULT_MIN_PREFIX_V6 );
		return max( 1, min( 128, $value ) );
	}

	/* ---------------------------------------------------------------- status */

	/**
	 * Last run per target, for the admin screen.
	 *
	 * @param string $target '' for every target.
	 * @return array
	 */
	public static function status( $target = '' ) {
		$all = TFWP_Settings::get( self::STATUS_KEY, array() );
		if ( ! is_array( $all ) ) {
			$all = array();
		}

		if ( '' === $target ) {
			return $all;
		}

		$empty = array(
			'target'       => $target,
			'last_run'     => 0,
			'exported'     => 0,
			'skipped'      => 0,
			'rows'         => 0,
			'error'        => '',
			'operation_id' => '',
			'path'         => '',
			'duration'     => 0.0,
		);

		return isset( $all[ $target ] ) && is_array( $all[ $target ] )
			? array_merge( $empty, $all[ $target ] )
			: $empty;
	}

	private static function report( $target, $dry_run, $error ) {
		return array(
			'target'       => $target,
			'dry_run'      => (bool) $dry_run,
			'started'      => time(),
			'micro'        => microtime( true ),
			'rows'         => 0,
			'exported'     => 0,
			'skipped'      => 0,
			'bytes'        => 0,
			'path'         => '',
			'operation_id' => '',
			'preview'      => array(),
			'note'         => '',
			'error'        => (string) $error,
			'duration'     => 0.0,
		);
	}

	/**
	 * Stamp the duration on a report and persist it unless this was a dry run.
	 */
	private static function finish( array $report ) {
		$report['duration'] = round( microtime( true ) - $report['micro'], 3 );
		unset( $report['micro'] );

		if ( empty( $report['dry_run'] ) ) {
			self::record( $report );
		}

		return $report;
	}

	/**
	 * Store the outcome. Never throws: a status write that fails must not turn a
	 * successful export into a failed one.
	 */
	private static function record( array $report ) {
		if ( 'none' === $report['target'] ) {
			return;
		}

		$all = TFWP_Settings::get( self::STATUS_KEY, array() );
		if ( ! is_array( $all ) ) {
			$all = array();
		}

		// The preview is only useful to the caller that asked for it; keeping it
		// would put thousands of bytes of CIDRs in an option on every run.
		$stored = $report;
		unset( $stored['preview'] );
		$stored['last_run'] = isset( $report['started'] ) ? (int) $report['started'] : time();

		$all[ $report['target'] ] = $stored;

		TFWP_Settings::set( self::STATUS_KEY, $all );
	}
}
