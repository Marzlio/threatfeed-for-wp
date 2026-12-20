<?php
/** Optional, site-bound diagnostic requests. No report is retained locally. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class TFWP_Sharing {
	const OPTION = 'tfwp_diagnostic_state';
	const HOOK   = 'tfwp_diagnostic_poll';

	private static function key() {
		$url = TFWP_Settings::api_url();
		$map = defined( 'TFWP_DIAGNOSTICS_KEYS' ) ? TFWP_DIAGNOSTICS_KEYS : array();
		$key = $map[ $url ][ TFWP_API::source_host() ] ?? '';
		return 0 === strpos( $url, 'https://' ) && is_string( $key ) && preg_match( '/\A[0-9a-f]{64}\z/i', $key )
			&& '' !== TFWP_Settings::api_key() && 0 !== strcasecmp( $key, TFWP_Settings::api_key() ) ? $key : '';
	}

	private static function binding() {
		return hash_hmac( 'sha256', wp_json_encode( array( TFWP_Settings::api_url(), TFWP_API::source_host(), TFWP_Settings::api_key(), self::key() ) ), wp_salt() );
	}

	private static function state() {
		$s = get_option( self::OPTION, array() );
		if ( ( $s['binding'] ?? '' ) !== self::binding() ) {
			$s = array( 'binding' => self::binding() );
		}
		$s += array(
			'enabled' => false,
			'history' => array(),
			'next'    => 0,
		);
		if ( isset( $s['pending'] ) && $s['pending']['expires_at'] <= time() ) {
			$expired = $s['pending']['expires_at'];
			unset( $s['pending'] );
			self::record( $s, 'request', 'expired', $expired );
		}
		return $s;
	}

	private static function record( &$s, $action, $status, $at = null ) {
		// An hourly idle poll replaces the previous idle poll, so it cannot push approvals out of the 20 lines.
		if ( 'poll' === $action && 'idle' === $status && isset( $s['history'][0] ) && ' UTC — poll — idle' === substr( $s['history'][0], 19 ) ) {
			array_shift( $s['history'] );
		}
		array_unshift( $s['history'], gmdate( 'Y-m-d H:i:s', $at ?? time() ) . " UTC — $action — $status" );
		$s['history'] = array_slice( $s['history'], 0, 20 );
	}

	/** Reflect the current site and credential binding, including the global stop switch. */
	public static function polling_status() {
		if ( TFWP_Failsafe::is_disabled() ) {
			return 'paused';
		}
		if ( '' === self::key() ) {
			return 'unavailable';
		}
		return self::state()['enabled'] ? 'enabled' : 'disabled';
	}

	public static function schedule() {
		if ( ! wp_next_scheduled( self::HOOK ) && ! empty( get_option( self::OPTION, array() )['enabled'] ) && 'enabled' === self::polling_status() ) {
			wp_schedule_event( time() + 60, 'hourly', self::HOOK );
		}
	}

	public static function poll() {
		self::run( 'poll' );
	}

	/**
	 * Diagnostics report, or null when the queue count is not an integer.
	 *
	 * The mailbox accepts report_queue only as an integer from 0 through
	 * 100000000. A missing table must not be submitted as zero.
	 *
	 * @return array|null
	 */
	private static function payload() {
		$queue = TFWP_Reporter::queue_size();
		if ( ! is_int( $queue ) ) {
			return null;
		}

		$sync = TFWP_Sync::state();
		return array(
			'kind'     => 'wordpress',
			'instance' => TFWP_API::source_host(),
			'report'   => array(
				'blocklist_rows' => (int) $sync['rows'],
				'sync_failures'  => (int) $sync['failures'],
				'report_queue'   => $queue,
				'sync_stale'     => (bool) TFWP_Sync::is_stale(),
				'sync_verified'  => (bool) $sync['verified'],
			),
		);
	}

	private static function post( $route, $json ) {
		$failed = array( 'status' => 'failed' );
		if ( TFWP_Failsafe::is_disabled() ) {
			return $failed;
		}
		try {
			$response = wp_remote_post(
				TFWP_Settings::api_url() . '/api/client/diagnostics/' . $route,
				array(
					'headers'             => array(
						'Authorization'     => 'Bearer ' . TFWP_Settings::api_key(),
						'X-Diagnostics-Key' => self::key(),
						'Content-Type'      => 'application/json',
						'Accept-Encoding'   => 'identity',
						'Accept'            => 'application/json',
					),
					'user-agent'          => 'threatfeed-wp/' . TFWP_VERSION,
					'body'                => $json,
					'timeout'             => 5,
					'redirection'         => 0,
					'limit_response_size' => 4097,
					'decompress'          => false,
				)
			);
			$code     = (int) wp_remote_retrieve_response_code( $response );
			if ( in_array( $code, array( 404, 405, 501 ), true ) ) {
				return array( 'status' => 'unsupported' );
			}
			$body = wp_remote_retrieve_body( $response );
			if ( $code < 200 || $code >= 300 || strlen( $body ) > 4096 ) {
				return $failed;
			}
			$r = json_decode( $body, true, 4 );
			if ( ! is_array( $r ) || array_diff( array_keys( $r ), array( 'request_id', 'status', 'expires_at' ) ) ) {
				return $failed;
			}
			$status = $r['status'] ?? '';
			// After a report is received or a request lapses, the server keeps answering a poll with that
			// closed request for seven days. Nothing is waiting, so this is not a failure.
			if ( 'poll' === $route && in_array( $status, array( 'idle', 'received', 'expired' ), true ) ) {
				return array( 'status' => 'idle' );
			}
			$id = $r['request_id'] ?? '';
			if ( ! is_string( $id ) || ! preg_match( '/\A[a-f0-9]{32}\z/', $id ) ) {
				return $failed;
			}
			if ( $route === $id && in_array( $status, array( 'received', 'expired' ), true ) ) {
				return $r;
			}
			if ( ! in_array( $route, array( 'manual', 'poll' ), true ) || ! is_int( $r['expires_at'] ?? null ) ) {
				return $failed;
			}
			if ( 'expired' === $status || $r['expires_at'] <= time() ) {
				return array( 'status' => 'expired' );
			}
			return 'pending' === $status ? $r : $failed;
		} catch ( Throwable $e ) {
			return $failed;
		}
	}

	private static function token( $s, $action, $json ) {
		return 'tfwp_share_' . hash( 'sha256', $s['binding'] . $action . ( $s['pending']['request_id'] ?? '' ) . $json );
	}

	// Admin actions arrive after TFWP_Admin's capability and action nonce checks.
	public static function run( $action ) {
		$lock = TFWP_Lock::acquire( 'diagnostics', 30 );
		if ( ! $lock ) {
			return 'busy';
		}
		try {
			$s = self::state();
			if ( 'clear' === $action ) {
				$s['history'] = array();
				$status       = 'cleared';
			} elseif ( 'disable' === $action || '' === self::key() ) {
				$s['enabled'] = false;
				unset( $s['pending'] );
				wp_clear_scheduled_hook( self::HOOK );
				$status = 'disabled';
			} elseif ( 'enable' === $action ) {
				$s['enabled'] = true;
				$s['next']    = 0;
				$status       = 'enabled';
			} else {
				$identity = wp_json_encode(
					array(
						'kind'     => 'wordpress',
						'instance' => TFWP_API::source_host(),
					)
				);
				if ( 'poll' === $action ) {
					if ( ! $s['enabled'] ) {
						wp_clear_scheduled_hook( self::HOOK );
						return 'disabled';
					}
					if ( $s['next'] > time() || isset( $s['pending'] ) ) {
						return 'skipped';
					}
					$r         = self::post( 'poll', $identity );
					$status    = $r['status'];
					$s['next'] = time() + ( 'unsupported' === $status ? DAY_IN_SECONDS : HOUR_IN_SECONDS );
					if ( 'pending' === $status ) {
						$s['pending'] = $r;
					}
				} else {
					$body = self::payload();
					if ( ! is_array( $body ) ) {
						return 'unavailable';
					}
					$json  = wp_json_encode( $body );
					$proof = $_POST['tfwp_preview'] ?? '';
					if ( ! is_string( $proof ) || ! wp_verify_nonce( $proof, self::token( $s, $action, $json ) ) ) {
						return 'preview changed, review again';
					}
					if ( 'approve' === $action && $s['enabled'] && isset( $s['pending'] ) ) {
						$r = $s['pending'];
					} elseif ( 'manual' === $action && ! isset( $s['pending'] ) ) {
						$r = self::post( 'manual', $identity );
					} else {
						return 'unavailable';
					}
					$status = $r['status'];
					if ( 'pending' === $status ) {
						$status = 'expired';
						if ( $r['expires_at'] > time() && self::binding() === $s['binding'] ) {
							$status = self::post( $r['request_id'], $json )['status'];
						}
						if ( in_array( $status, array( 'received', 'expired' ), true ) ) {
							unset( $s['pending'] );
						}
					}
				}
			}
			if ( 'clear' !== $action ) {
				self::record( $s, $action, $status );
			}
			update_option( self::OPTION, $s, false );
			if ( 'enable' === $action ) {
				self::schedule();
			}
			return $status;
		} finally {
			TFWP_Lock::release( 'diagnostics', $lock );
		}
	}

	public static function render( $button ) {
		$s = self::state();
		echo '<p>Site <code>' . esc_html( TFWP_API::source_host() ) . '</code> · Server <code>' . esc_html( TFWP_Settings::api_url() ) . '</code></p>';
		if ( '' === self::key() ) {
			echo '<p>Sharing unavailable. Configure the HTTPS connection and add this site’s portal key to TFWP_DIAGNOSTICS_KEYS in wp-config.php. See the plugin readme for an example.</p>';
		} else {
			echo '<p>Hourly polling sends the site identifier and plugin type. Each requested report requires your approval. You can also send a report once with polling off.</p>';
			echo '<p>Polling <strong>' . esc_html( self::polling_status() ) . '</strong></p>';
			$button( $s['enabled'] ? 'disable' : 'enable', $s['enabled'] ? 'Stop polling and discard request' : 'Enable hourly polling' );
			$action = 'manual';
			if ( isset( $s['pending'] ) ) {
				$action = 'approve';
				echo '<p>Pending request <code>' . esc_html( $s['pending']['request_id'] ) . '</code> expires ' . esc_html( gmdate( 'Y-m-d H:i:s', $s['pending']['expires_at'] ) ) . ' UTC.</p>';
			}
			$body = self::payload();
			if ( ! is_array( $body ) ) {
				echo '<p>The report queue could not be read, so no health report is offered. This is not an empty queue.</p>';
			} else {
				$json = wp_json_encode( $body );
				echo '<p>Exact report body</p><pre style="white-space:pre-wrap;overflow-wrap:anywhere">' . esc_html( $json ) . '</pre>';
				$button( $action, 'manual' === $action ? 'Send this report once' : 'Approve and send this report', array( 'tfwp_preview' => wp_create_nonce( self::token( $s, $action, $json ) ) ) );
			}
		}
		if ( $s['history'] ) {
			echo '<details><summary>Recent activity · ' . esc_html( $s['history'][0] ) . '</summary><ul>';
			foreach ( $s['history'] as $line ) {
				echo '<li>' . esc_html( $line ) . '</li>';
			}
			echo '</ul></details>';
			$button( 'clear', 'Clear local history' );
		}
	}
}
