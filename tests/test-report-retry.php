<?php
/**
 * Ordinary report retries, receipt accounting and enforcement evidence.
 *
 * Offline, no WordPress and no network:
 *   docker run --rm --network none -v "$PWD":/app -w /app php:8.3-cli php tests/test-report-retry.php
 */
define( 'ABSPATH', '/tmp/' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'ARRAY_A', 'ARRAY_A' );

$GLOBALS['opts'] = array();
$fail            = 0;

function check( $label, $cond ) {
	global $fail;
	echo ( $cond ? 'PASS  ' : 'FAIL  ' ) . $label . "\n";
	if ( ! $cond ) {
		$fail++;
	}
}

function get_option( $key, $default = null ) {
	return array_key_exists( $key, $GLOBALS['opts'] ) ? $GLOBALS['opts'][ $key ] : $default;
}
function maybe_unserialize( $v ) {
	return unserialize( $v );
}
function maybe_serialize( $v ) {
	return serialize( $v );
}
function wp_cache_delete( $key, $group ) {}
function wp_generate_uuid4() {
	static $seq = 0;
	return sprintf( '00000000-0000-4000-8000-%012d', ++$seq );
}
function add_option( $key, $value ) {
	return ! isset( $GLOBALS['opts'][ $key ] ) && update_option( $key, $value );
}
function update_option( $key, $value ) {
	if ( ! empty( $GLOBALS['fail_receipt_write'] ) && isset( $value['receipt'] ) ) {
		return false;
	}
	$GLOBALS['opts'][ $key ] = $value;
	return true;
}
function delete_option( $key ) {
	if ( ! empty( $GLOBALS['fail_delete'] ) ) {
		return 'pretend' === $GLOBALS['fail_delete'];
	}
	unset( $GLOBALS['opts'][ $key ] );
	return true;
}
function absint( $number ) {
	return abs( (int) $number );
}
function wp_json_encode( $value ) {
	return json_encode( $value );
}
function wp_installing() {
	return false;
}
function wp_schedule_single_event() {
	return true;
}
function apply_filters( $hook, $value ) {
	if ( 'tfwp_report_alert_to' === $hook && ! empty( $GLOBALS['alerts'] ) ) {
		return 'test@wp.test';
	}
	return $value;
}
function is_email( $value ) {
	return 'test@wp.test' === $value;
}
function is_wp_error( $value ) {
	return $value instanceof WP_Error;
}
function wp_mail() {
	++$GLOBALS['mails'];
	return true;
}

class WP_Error {
	private $code;
	private $message;
	public function __construct( $code, $message ) {
		$this->code    = $code;
		$this->message = $message;
	}
	public function get_error_code() {
		return $this->code;
	}
	public function get_error_message() {
		return $this->message;
	}
}

function wp_salt() { return 'test-salt'; }
class TFWP_Settings {
	public static $recipient = 'first';
	public static $excluded = false;
	public static function api_url() { return 'https://api.test'; }
	public static function api_key() { return self::$recipient; }
	public static function report_option_hashes() {
		return array(
			'tfwp_connection' => hash( 'sha256', self::$recipient ),
			'tfwp_settings'   => hash( 'sha256', (string) self::$excluded ),
		);
	}
	public static function get( $key ) {
		unset( $key );
		return true;
	}
	public static function configured() {
		return true;
	}
	public static function allowlist() {
		return array();
	}
}
class TFWP_Failsafe {
	public static function is_disabled() {
		return false;
	}
	public static function log( $code, $data ) {
		unset( $code, $data );
	}
}
class TFWP_Install {
	public static function table_exists( $key ) {
		unset( $key );
		return true;
	}
	public static function table( $key ) {
		unset( $key );
		return 'tfwp_report_queue';
	}
}
class TFWP_Lock {
	const PREFIX = 'tfwp_lock_';
	public static $owner = '';
	public static function acquire( $name, $ttl ) {
		unset( $name, $ttl );
		self::$owner = wp_generate_uuid4();
		return self::$owner;
	}
	public static function owned( $name, $lock ) {
		return self::$owner === $lock;
	}
	public static function extend( $name, $lock, $ttl ) {
		return self::owned( $name, $lock );
	}
	public static function release( $name, $lock ) {
		if ( self::owned( $name, $lock ) ) {
			self::$owner = '';
		}
	}
}
class TFWP_IP {
	public static function is_valid( $ip ) {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}
	public static function is_public( $ip ) {
		return self::is_valid( $ip );
	}
	public static function in_ranges( $ip, $ranges ) {
		unset( $ip, $ranges );
		return TFWP_Settings::$excluded;
	}
	public static function is_native_v6( $ip ) {
		unset( $ip );
		return false;
	}
}
class TFWP_API {
	public static $calls  = array();
	public static $script = array();
	public static function breaker_open( $key ) {
		unset( $key );
		return false;
	}
	public static function source_host() {
		return 'sensor.example';
	}
	public static function is_payload_error( $error ) {
		return is_wp_error( $error ) && in_array( $error->get_error_code(), array( 'tfwp_http_400', 'tfwp_http_413', 'tfwp_http_422' ), true );
	}
	public static function report( array $items, $batch_id = '', $current = null ) {
		if ( ! $current() ) {
			return new WP_Error( 'tfwp_lock_lost', 'Lost before dispatch' );
		}
		self::$calls[] = array(
			'items'    => $items,
			'batch_id' => (string) $batch_id,
		);
		if ( empty( self::$script ) ) {
			return new WP_Error( 'http_request_failed', 'interrupted before a response' );
		}
		$next = array_shift( self::$script );
		return is_callable( $next ) ? $next( $items, $batch_id ) : $next;
	}
}

class FakeWpdb {
	public $interleave;
	public $after_read;
	public function esc_like( $text ) { return $text; }
	public $options = 'wp_options';
	public $fail_option_read = 0;
	public $rows = array();
	public $seq  = 0;
	public $last_error = '';
	public $fail_next_read = false;
	public $last_result = array();
	public $lost_connection = false;
	public $fail_retirement = 0;

	public function prepare( $query, ...$args ) {
		if ( 1 === count( $args ) && is_array( $args[0] ) ) {
			$args = $args[0];
		}
		return array(
			'sql'  => $query,
			'args' => array_values( $args ),
		);
	}

	public function suppress_errors( $on = true ) { return ! $on; }
	public function get_var( $query ) {
		$sql  = is_array( $query ) ? $query['sql'] : $query;
		$rows = $this->get_results( is_array( $query ) ? $query : array( 'sql' => $query, 'args' => array() ) );
		if ( false !== strpos( $sql, 'MIN(created_at)' ) ) {
			return $rows ? min( array_column( $rows, 'created_at' ) ) : null;
		}
		return count( $rows );
	}

	public function get_results( $prepared, $mode = null ) {
		unset( $mode );
		$this->last_error = '';
		if ( $this->fail_next_read ) {
			// wpdb::get_results( ..., ARRAY_A ) can return [] on a SQL error.
			$this->fail_next_read = false;
			$this->last_error     = 'synthetic database error';
			return array();
		}
		$sql  = $prepared['sql'];
		$args = $prepared['args'];
		$rows = $this->rows;
		if ( false !== strpos( $sql, 'id IN' ) ) {
			// The destination filter's three values follow the ids.
			$ids  = array_map( 'intval', preg_grep( '/_tfwp_destination/', array_filter( $args, 'is_string' ) ) ? array_slice( $args, 0, -3 ) : $args );
			$rows = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $ids ) {
						return in_array( (int) $row['id'], $ids, true );
					}
				)
			);
		}
		if ( false !== strpos( $sql, 'sent_at = 0' ) ) {
			$rows = array_values(
				array_filter(
					$rows,
					static function ( $row ) {
						return 0 === (int) $row['sent_at'];
					}
				)
			);
		}
		usort(
			$rows,
			static function ( $left, $right ) {
				$created = (int) $left['created_at'] <=> (int) $right['created_at'];
				return 0 !== $created ? $created : ( (int) $left['id'] <=> (int) $right['id'] );
			}
		);
		// The destination filter: this connection's rows, plus unstamped ones when they are its own.
		$like = array_values( preg_grep( '/_tfwp_destination/', array_filter( $args, 'is_string' ) ) );
		if ( $like ) {
			$legacy = (bool) $args[ array_search( $like[0], $args, true ) + 1 ];
			$mine   = trim( $like[0], '%' );
			$stamp  = trim( $like[1], '%' );
			$not    = false !== strpos( $sql, 'AND NOT (' );
			$rows   = array_values(
				array_filter(
					$rows,
					static function ( $row ) use ( $mine, $stamp, $legacy, $not ) {
						$evidence = (string) $row['evidence'];
						$match    = false !== strpos( $evidence, $mine ) || ( $legacy && false === strpos( $evidence, $stamp ) );
						return $match !== $not;
					}
				)
			);
		}
		if ( false !== strpos( $sql, 'LIMIT' ) ) {
			$limit = (int) $args[ count( $args ) - 1 ];
			$rows  = array_slice( $rows, 0, $limit );
		}
		return $rows;
	}

	public function query( $prepared ) {
		$sql  = $prepared['sql'];
		$args = $prepared['args'];
		if ( $this->interleave && false !== strpos( $sql, $this->interleave[0] ) ) {
			$run = $this->interleave[1];
			$this->interleave = null;
			$run();
		}
		// Emulate the predicates *after* the injected concurrent request.
		// The upgrade suite runs the same interleavings against MariaDB.
		if ( false !== strpos( $sql, ' AS lease' ) ) {
			$this->last_error = '';
			$this->last_result = array();
			$offset = array_search( 'tfwp_lock_report', $args, true );
			if ( false === $offset || ! TFWP_Lock::$owner || '%:' . TFWP_Lock::$owner !== $args[ $offset + 1 ] ) {
				return 0;
			}
			$expected = TFWP_Settings::report_option_hashes();
			if ( false !== strpos( $sql, "option_name = 'tfwp_report_pending_batch'" ) ) {
				if ( null !== pending_option() ) {
					$expected['batch'] = hash( 'sha256', maybe_serialize( pending_option() ) );
				}
				if ( ( null === pending_option() ) !== ( false !== strpos( $sql, 'option_id IS NULL' ) ) ) {
					return 0;
				}
			}
			if ( array_values( $expected ) !== array_slice( $args, $offset + 2, count( $expected ) ) ) {
				return 0;
			}
			$args = array_slice( $args, 0, $offset );
			if ( 0 === strpos( $sql, 'SELECT lease.option_id' ) ) {
				$this->last_result = array( (object) array( 'option_id' => 1 ) );
				return 1;
			}
		}
		if ( 0 === strpos( ltrim( $sql ), 'SELECT' ) ) {
			$this->last_result = array();
			if ( false !== strpos( $sql, 'SELECT option_value' ) ) {
				$this->last_error = '';
				if ( TFWP_Reporter::PENDING_BATCH_OPTION === $args[0] && $this->fail_option_read && 0 === --$this->fail_option_read ) {
					return false;
				}
				if ( isset( $GLOBALS['opts'][ $args[0] ] ) ) {
					$this->last_result[] = (object) array( 'option_value' => maybe_serialize( $GLOBALS['opts'][ $args[0] ] ) );
				}
				return count( $this->last_result );
			}
			if ( $this->lost_connection ) {
				$this->last_error      = '';
				$this->lost_connection = false;
				return false;
			}
			$selected = $this->get_results( $prepared );
			if ( $this->after_read ) {
				$run = $this->after_read;
				$this->after_read = null;
				$run();
				$this->last_result = array();
			}
			foreach ( $selected as $row ) {
				$this->last_result[] = (object) $row;
			}
			return '' === $this->last_error ? count( $this->last_result ) : false;
		}
		if ( false !== strpos( $sql, $this->options ) && false === strpos( $sql, ' AS queued' ) ) {
			if ( 0 === strpos( $sql, 'INSERT' ) ) {
				return (int) add_option( $args[0], maybe_unserialize( $args[1] ) );
			}
			$expected = maybe_unserialize( array_pop( $args ) );
			$key      = array_pop( $args );
			if ( $expected !== get_option( $key ) || false === strpos( $sql, 'CONVERT(target.option_value' ) ) {
				return 0;
			}
			return (int) ( $args ? update_option( $key, maybe_unserialize( $args[0] ) ) : delete_option( $key ) );
		}
		if ( $this->fail_retirement && 0 === --$this->fail_retirement ) {
			return false;
		}
		if ( false !== strpos( $sql, 'INSERT INTO' ) ) {
			return $this->insert_row( $args );
		}
		if ( false !== strpos( $sql, 'attempts = attempts + 1' ) ) {
			foreach ( $this->rows as $index => $row ) {
				if ( $this->lock_matches( $row, $sql, $args, 0 ) ) {
					++$this->rows[ $index ]['attempts'];
					return 1;
				}
			}
			return 0;
		}
		if ( false !== strpos( $sql, 'SET sent_at' ) ) {
			return $this->retire( $sql, $args, true );
		}
		if ( false !== strpos( $sql, 'DELETE' ) && false !== strpos( $sql, 'ip_text' ) ) {
			return $this->retire( $sql, $args, false );
		}
		if ( false !== strpos( $sql, 'DELETE' ) && false !== strpos( $sql, 'id IN' ) ) {
			return $this->delete_ids( $args );
		}
		return false;
	}

	private function insert_row( array $args ) {
		$ip        = (string) $args[0];
		$category  = (string) $args[1];
		$reason    = (string) $args[2];
		$evidence  = (string) $args[3];
		$created   = (int) $args[4];
		foreach ( $this->rows as $index => $row ) {
			if ( $row['ip_text'] === $ip && $row['category'] === $category ) {
				$this->rows[ $index ]['reason']     = $reason;
				$this->rows[ $index ]['evidence']   = $evidence;
				$this->rows[ $index ]['created_at'] = $created;
				$this->rows[ $index ]['sent_at']    = 0;
				return 1;
			}
		}
		$this->rows[] = array(
			'id'         => ++$this->seq,
			'ip_text'    => $ip,
			'category'   => $category,
			'reason'     => $reason,
			'evidence'   => $evidence,
			'created_at' => $created,
			'attempts'   => 0,
			'sent_at'    => 0,
		);
		return 1;
	}

	private function delete_ids( array $args ) {
		$ids = array_map( 'intval', $args );
		$hit = 0;
		foreach ( $this->rows as $index => $row ) {
			if ( in_array( (int) $row['id'], $ids, true ) ) {
				unset( $this->rows[ $index ] );
				$hit++;
			}
		}
		$this->rows = array_values( $this->rows );
		return $hit;
	}

	private function retire( $sql, array $args, $keep ) {
		$offset = $keep ? 1 : 0;
		$when   = $keep ? (int) $args[0] : 0;
		$hit    = 0;
		foreach ( $this->rows as $index => $row ) {
			if ( ! $this->lock_matches( $row, $sql, $args, $offset ) ) {
				continue;
			}
			if ( $keep ) {
				$this->rows[ $index ]['sent_at'] = $when;
			} else {
				unset( $this->rows[ $index ] );
			}
			$hit++;
		}
		$this->rows = array_values( $this->rows );
		return $hit;
	}

	private function lock_matches( array $row, $sql, array $args, $offset ) {
		if ( false !== strpos( $sql, 'AND attempts = %d' ) && $row['attempts'] !== end( $args ) ) {
			return false;
		}
		if ( (int) $row['id'] !== (int) $args[ $offset ] || (string) $row['ip_text'] !== (string) $args[ $offset + 1 ] || (string) $row['category'] !== (string) $args[ $offset + 2 ] ) {
			return false;
		}
		if ( 0 !== (int) $row['sent_at'] ) {
			return false;
		}
		$cursor = $offset + 3;
		return $this->column_matches( $row['reason'], $sql, 'reason', $args, $cursor )
			&& $this->column_matches( $row['evidence'], $sql, 'evidence', $args, $cursor );
	}

	private function column_matches( $actual, $sql, $column, array $args, &$cursor ) {
		if ( false !== strpos( $sql, $column . ' IS NULL' ) ) {
			return null === $actual;
		}
		$expected = (string) $args[ $cursor ];
		$cursor++;
		return (string) $actual === $expected;
	}
}

$wpdb = new FakeWpdb();

require __DIR__ . '/../includes/class-tfwp-reporter.php';

function reset_lab() {
	global $wpdb;
	$GLOBALS['alerts'] = false;
	$GLOBALS['mails'] = 0;
	$GLOBALS['fail_delete'] = false;
	TFWP_Settings::$recipient = 'first';
	$wpdb->last_error     = '';
	$wpdb->fail_next_read = false;
	$wpdb->rows       = array();
	$wpdb->seq        = 0;
	$GLOBALS['opts']  = array();
	TFWP_API::$calls  = array();
	TFWP_API::$script = array();
}

function seed_row( $ip, $category, $reason, $evidence ) {
	global $wpdb;
	$wpdb->rows[] = array(
		'id'         => ++$wpdb->seq,
		'ip_text'    => $ip,
		'category'   => $category,
		'reason'     => $reason,
		'evidence'   => $evidence,
		'created_at' => time() - ( 10 * $wpdb->seq ),
		'attempts'   => 0,
		'sent_at'    => 0,
	);
	return (int) $wpdb->seq;
}

function row_by_ip( $ip ) {
	global $wpdb;
	foreach ( $wpdb->rows as $row ) {
		if ( $row['ip_text'] === $ip ) {
			return $row;
		}
	}
	return null;
}

function pending_option() {
	return get_option( TFWP_Reporter::PENDING_BATCH_OPTION, null );
}

function recorded( $batch_id, $accepted, $rejected, $duplicates = null ) {
	$body = array(
		'status'   => 'recorded',
		'accepted' => $accepted,
		'rejected' => $rejected,
		'batch_id' => $batch_id,
	);
	if ( null !== $duplicates ) {
		$body['receipt_version'] = 2;
		$body['duplicates']      = $duplicates;
	}
	return $body;
}

function ack( $accepted, $rejected, $duplicates = null ) {
	return static function ( $items, $batch_id ) use ( $accepted, $rejected, $duplicates ) {
		unset( $items );
		return recorded( $batch_id, $accepted, $rejected, $duplicates );
	};
}

$observation = '{"jail":"login","weight":4,"threshold":4,"window":60}';
$rewritten   = '{"jail":"login","weight":9,"threshold":4,"window":60}';

echo "== enforcement is not evidence ==\n";
reset_lab();
check(
	'manual ban is not queued',
	false === TFWP_Reporter::queue(
		'203.0.113.8',
		'other',
		'Manual ban',
		array(
			'jail' => 'manual',
			'days' => 7,
			'mode' => 'enforce',
		)
	)
);
check( 'manual ban writes no row', array() === $wpdb->rows );
check(
	'enforcement-only detail is not queued',
	false === TFWP_Reporter::queue( '203.0.113.8', 'other', 'policy', array( 'mode' => 'enforce', 'days' => 1 ) )
);
check(
	'an observation is queued without the site mode',
	true === TFWP_Reporter::queue(
		'203.0.113.10',
		'login_fail',
		'login: weight 5',
		array(
			'jail'      => 'login',
			'weight'    => 5,
			'threshold' => 4,
			'window'    => 60,
			'strikes'   => 1,
			'mode'      => 'enforce',
		)
	)
);
$stored = json_decode( (string) row_by_ip( '203.0.113.10' )['evidence'], true );
check( 'stored evidence keeps the weight', is_array( $stored ) && 5 === $stored['weight'] );
check( 'stored evidence omits mode', is_array( $stored ) && ! array_key_exists( 'mode', $stored ) );

reset_lab();
seed_row( '203.0.113.8', 'other', 'Manual ban', '{"jail":"manual","days":7,"mode":"enforce"}' );
seed_row( '203.0.113.11', 'login_fail', 'login: weight 4', '{"jail":"login","weight":4,"mode":"enforce"}' );
TFWP_API::$script = array( ack( 1, 0, 0 ) );
$mixed            = TFWP_Reporter::flush();
$mixed_call       = TFWP_API::$calls[0];
check( 'manual row is not posted', 1 === count( $mixed_call['items'] ) && '203.0.113.11' === $mixed_call['items'][0]['value'] );
check( 'posted evidence has no mode', ! array_key_exists( 'mode', $mixed_call['items'][0]['evidence'] ) );
check( 'posted evidence keeps the observation', 4 === $mixed_call['items'][0]['evidence']['weight'] );
check( 'manual row is dropped locally', null === row_by_ip( '203.0.113.8' ) );
check( 'observation row is retired on a balanced receipt', null === row_by_ip( '203.0.113.11' ) && 1 === $mixed['sent'] && 1 === $mixed['skipped'] );

echo "== interrupted response, then the same payload ==\n";
reset_lab();
seed_row( '203.0.113.21', 'login_fail', 'first', $observation );
seed_row( '203.0.113.22', 'path_scan', 'scan', '{"jail":"path","weight":3}' );
$lost = TFWP_Reporter::flush();
$pending_id = pending_option()['id'];
check( 'a lost response keeps both rows', 2 === count( $wpdb->rows ) && 0 === (int) $wpdb->rows[0]['attempts'] );
check( 'a lost response keeps the batch', 2 === $lost['failed'] && is_string( $pending_id ) && '' !== $pending_id );
check( 'no selection can replace that batch', false !== strpos( TFWP_Reporter::flush( 10, array( 999 ), false )['error'], 'pending report batch' ) );
check( 'the refused selection made no request', 1 === count( TFWP_API::$calls ) );

TFWP_Settings::$recipient = 'second';
check( 'changed recipient holds the batch', 2 === TFWP_Reporter::flush()['failed'] && 1 === count( TFWP_API::$calls ) );
TFWP_Settings::$recipient = 'first';
TFWP_Settings::$excluded = true;
check( 'changed allowlist holds the batch', 2 === TFWP_Reporter::flush()['failed'] && 1 === count( TFWP_API::$calls ) );
TFWP_Settings::$excluded = false;
check( 'feed deny with copied jail is not observed', null === TFWP_Reporter::evidence_for_report( array( 'jail'=>'login_fail', 'source'=>'blocklist' ) ) );
$wpdb->rows[0]['reason']   = 'rewritten reason';
$wpdb->rows[0]['evidence'] = $rewritten;
$GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ]['created'] = time() - 90000;
TFWP_API::$script = array( ack( 2, 0, 0 ) );
$replay           = TFWP_Reporter::flush();
check( '25 hours later the same batch id is reused', TFWP_API::$calls[1]['batch_id'] === $pending_id );
check( 'the retry posts the original payload, not the rewritten row', TFWP_API::$calls[0]['items'] === TFWP_API::$calls[1]['items'] );
check( 'acknowledgement retires only the row that still matches', 1 === $replay['sent'] && '' === $replay['error'] );
check( 'the rewritten row stays queued', null !== row_by_ip( '203.0.113.21' ) && $rewritten === row_by_ip( '203.0.113.21' )['evidence'] );
check( 'the unchanged row is gone', null === row_by_ip( '203.0.113.22' ) );
check( 'the acknowledged batch is closed', null === pending_option() );

TFWP_API::$script = array( ack( 1, 0, 0 ) );
$follow           = TFWP_Reporter::flush();
check( 'the rewritten row leaves under a new batch id', TFWP_API::$calls[2]['batch_id'] !== $pending_id && 1 === $follow['sent'] );
check( 'the new batch carries the rewritten weight', 9 === TFWP_API::$calls[2]['items'][0]['evidence']['weight'] );
check( 'the queue is empty after the new observation is recorded', array() === $wpdb->rows && null === pending_option() );

echo "== upgrades with an outstanding report ==\n";
reset_lab();
$old_row = seed_row( '203.0.113.25', 'login_fail', 'old observation', $observation );
// 0.2.11 and RC1 stored the selection, but no immutable copy of the payload.
$old_batch = array(
	'id'      => 'wp-0123456789abcdef01234567',
	'ids'     => array( $old_row ),
	'created' => time() - 60,
);
update_option( TFWP_Reporter::PENDING_BATCH_OPTION, $old_batch );
seed_row( '203.0.113.26', 'login_fail', 'new observation', $rewritten );
$before             = reset( $wpdb->rows );
TFWP_API::$script[] = ack( 1, 0, 0 );
$result             = TFWP_Reporter::flush();
$parked             = TFWP_Reporter::held();
check( 'an old batch is set aside for reconciliation', 1 === count( $parked ) && $old_batch['id'] === $parked[0]['id'] && false !== strpos( $parked[0]['reason'], 'no saved payload' ) );
check( 'a scheduled retry neither rebuilds nor sends the old batch', $before === reset( $wpdb->rows ) && 1 === count( TFWP_API::$calls ) && 1 === count( TFWP_API::$calls[0]['items'] ) );
check( 'newer reports pass the held batch', 1 === $result['sent'] && array( $old_row ) === array_values( array_column( $wpdb->rows, 'id' ) ) );
TFWP_Reporter::flush();
check( 'the held row is not picked up by a later run', 1 === count( TFWP_API::$calls ) && array( $old_row ) === array_values( array_column( $wpdb->rows, 'id' ) ) );

$discard = TFWP_Reporter::resolve_held( true );
check( 'discarding drops the held batch and its row', $discard['ok'] && array() === TFWP_Reporter::held() && array() === $wpdb->rows );

echo "== a held batch can be sent again as a new one ==\n";
reset_lab();
$old_row = seed_row( '203.0.113.25', 'login_fail', 'old observation', $observation );
update_option(
	TFWP_Reporter::PENDING_BATCH_OPTION,
	array(
		'id'      => 'wp-0123456789abcdef01234567',
		'ids'     => array( $old_row ),
		'created' => time() - 60,
	)
);
TFWP_Reporter::flush();
check( 'a lone old batch is held without a call', 1 === count( TFWP_Reporter::held() ) && array() === TFWP_API::$calls );
$retry = TFWP_Reporter::resolve_held( false );
check( 'retrying releases it', $retry['ok'] && array() === TFWP_Reporter::held() );
TFWP_API::$script[] = ack( 1, 0, 0 );
TFWP_Reporter::flush();
check( 'and it goes out under a new batch id', 1 === count( TFWP_API::$calls ) && 'wp-0123456789abcdef01234567' !== TFWP_API::$calls[0]['batch_id'] && array() === $wpdb->rows );

echo "== failed reads are not empty queues ==\n";
reset_lab();
seed_row( '203.0.113.27', 'login_fail', 'lost response', $observation );
TFWP_Reporter::flush();
$saved = pending_option();
$before = $wpdb->rows;
$wpdb->fail_next_read = true;
$read_error = TFWP_Reporter::flush();
check( 'a failed queue read is reported without database details', false !== strpos( $read_error['error'], 'Unable to read' ) && false === strpos( $read_error['error'], 'synthetic' ) );
check( 'queue read failure reaches scheduled status', $read_error['error'] === TFWP_Reporter::state()['last_error'] );
check( 'a failed read retains the batch and rows without sending', $saved === pending_option() && $before === $wpdb->rows && 1 === count( TFWP_API::$calls ) );
TFWP_API::$script = array( ack( 0, 0, 1 ) );
$recovered = TFWP_Reporter::flush();
check( 'recovery clears the queue error', ! TFWP_Reporter::state()['last_error'] );
check( 'recovery retries the exact request', TFWP_API::$calls[0] === TFWP_API::$calls[1] && 1 === $recovered['sent'] && null === pending_option() );

reset_lab();
seed_row( '203.0.113.28', 'login_fail', 'receipt', $observation );
TFWP_API::$script = array(
	static function ( $items, $batch_id ) use ( $wpdb ) {
		$wpdb->fail_next_read = true;
		return recorded( $batch_id, count( $items ), 0, 0 );
	},
);
$uncertain = TFWP_Reporter::flush();
check( 'a failed verification read leaves the acknowledged batch pending', '' !== $uncertain['error'] && is_array( pending_option() ) );
$empty = TFWP_Reporter::flush();
check( 'a confirmed empty selection closes it without resending', '' === $empty['error'] && null === pending_option() && 1 === count( TFWP_API::$calls ) );

echo "== recover without losing or replaying a batch ==\n";
reset_lab();
seed_row( '203.0.113.81', 'login_fail', 'manual', $observation );
TFWP_Reporter::flush( 1, array(), true );
$saved = pending_option();
$wpdb->lost_connection = true;
$failed = TFWP_Reporter::flush();
check( 'false without a database error preserves the request', '' !== $failed['error'] && $saved === pending_option() && 1 === count( TFWP_API::$calls ) );
TFWP_API::$script = array( ack( 1, 0, 0 ) );
TFWP_Reporter::flush();
check( 'scheduled retry honours the original manual sent marker', TFWP_API::$calls[0] === TFWP_API::$calls[1] && row_by_ip( '203.0.113.81' )['sent_at'] > 0 );

reset_lab();
seed_row( '203.0.113.82', 'login_fail', 'A', $observation );
seed_row( '203.0.113.83', 'login_fail', 'B', $observation );
TFWP_API::$script = array(
	static function ( $items, $batch_id ) use ( $wpdb, $rewritten ) {
		$wpdb->rows[0]['evidence'] = $rewritten;
		$wpdb->lost_connection = true;
		return recorded( $batch_id, 2, 0, 0 ) + array( 'rejected_details' => array( 'private' ) );
	},
);
$failed = TFWP_Reporter::flush();
$acknowledged = pending_option();
check( 'A changed, B retired and only receipt accounting was saved', '' !== $failed['error'] && 1 === count( $wpdb->rows ) && isset( $acknowledged['receipt'] ) && ! isset( $acknowledged['receipt']['rejected_details'] ) );
seed_row( '203.0.113.84', 'login_fail', 'C', $observation );
$GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ]['receipt']['batch_id'] = 'wrong';
check( 'invalid saved receipt cannot send or retire rows', '' !== TFWP_Reporter::flush()['error'] && 2 === count( $wpdb->rows ) && 1 === count( TFWP_API::$calls ) );
$GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ] = $acknowledged;
TFWP_Reporter::flush();
check( 'recovery completes the old receipt locally', null === pending_option() && 2 === count( $wpdb->rows ) && 1 === count( TFWP_API::$calls ) );
TFWP_API::$script = array( ack( 2, 0, 0 ) );
TFWP_Reporter::flush();
check( 'A and C drain under a new batch', array() === $wpdb->rows && 2 === count( TFWP_API::$calls ) && TFWP_API::$calls[0]['batch_id'] !== TFWP_API::$calls[1]['batch_id'] );

reset_lab();
seed_row( '203.0.113.85', 'login_fail', 'one', $observation );
seed_row( '203.0.113.86', 'login_fail', 'two', $observation );
$GLOBALS['fail_receipt_write'] = true;
TFWP_API::$script = array( ack( 2, 0, 0 ), ack( 0, 0, 2 ) );
$failed = TFWP_Reporter::flush();
check( 'failed receipt save leaves both rows intact', '' !== $failed['error'] && 2 === count( $wpdb->rows ) && ! isset( pending_option()['receipt'] ) );
check( 'cron exposes the failed receipt write', TFWP_Reporter::state()['last_error'] === $failed['error'] );
$GLOBALS['fail_receipt_write'] = false;
$wpdb->fail_retirement = 2;
$failed = TFWP_Reporter::flush();
check( 'partial retirement retains the validated receipt', '' !== $failed['error'] && 1 === count( $wpdb->rows ) && isset( pending_option()['receipt'] ) );
TFWP_Reporter::flush();
check( 'local repair of partial retirement sends nothing', null === pending_option() && array() === $wpdb->rows && 2 === count( TFWP_API::$calls ) && TFWP_API::$calls[0] === TFWP_API::$calls[1] );

echo "== identical reopens, local completion and rotation ==\n";
foreach ( array( false, true ) as $keep ) {
	reset_lab();
	TFWP_Reporter::queue( '203.0.113.87', 'other', 'same' );
	$first = $wpdb->rows[0];
	TFWP_API::$script = array(
		static function ( $items, $id ) use ( $wpdb, $keep ) {
			if ( ! $keep ) {
				TFWP_Reporter::queue( '203.0.113.87', 'other', 'same' );
			}
			$wpdb->lost_connection = true;
			return recorded( $id, 1, 0 );
		},
		ack( 1, 0 ),
	);
	$failed = TFWP_Reporter::flush( 1, array(), $keep );
	check( 'receipt saved before failed verification', '' !== $failed['error'] && isset( pending_option()['receipt'] ) );
	if ( $keep ) {
		check( 'first manual marker written', $wpdb->rows[0]['sent_at'] > 0 );
		TFWP_Reporter::queue( '203.0.113.87', 'other', 'same' );
	}
	$wpdb->rows[0]['created_at'] = $first['created_at'];
	$latest = $wpdb->rows[0];
	check( 'same second and row ID with a distinct generation', $first['id'] === $latest['id'] && $first['evidence'] !== $latest['evidence'] );
	$done = TFWP_Reporter::flush();
	check( 'old receipt cannot retire identical reopen', '' === $done['error'] && ! pending_option() && $latest === $wpdb->rows[0] && ! $latest['sent_at'] && 1 === count( TFWP_API::$calls ) );
	TFWP_Reporter::flush();
	list( $old, $new ) = TFWP_API::$calls;
	check( 'identical report gets a new batch, generation stays local', $old['batch_id'] !== $new['batch_id'] && $old['items'] === $new['items'] && ! isset( $new['items'][0]['evidence']['_tfwp_generation'] ) && ! $wpdb->rows );
}

reset_lab();
TFWP_Reporter::queue( '203.0.113.88', 'other', '', array( 'detail' => str_repeat( 'X', 4100 ), '_tfwp_generation' => 'supplied' ) );
$detail = json_decode( $wpdb->rows[0]['evidence'], true );
check( 'oversized detail still gets a local ID', ! isset( $detail['detail'] ) && isset( $detail['_tfwp_generation'] ) && 'supplied' !== $detail['_tfwp_generation'] );
TFWP_Reporter::flush();
$saved = pending_option();
$wpdb->fail_option_read = 1;
$error = TFWP_Reporter::flush();
check( 'silent option read failure cannot overwrite or send', $error['error'] && $saved === pending_option() && 1 === count( TFWP_API::$calls ) );
$wpdb->fail_option_read = 2;
check( 'failed preflight retains the original request', TFWP_Reporter::flush()['error'] && $saved === pending_option() && 1 === count( TFWP_API::$calls ) );
$GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ] = 'malformed';
check( 'invalid option is held', TFWP_Reporter::flush()['error'] && 'malformed' === pending_option() && 1 === count( TFWP_API::$calls ) );

reset_lab();
$key = TFWP_Reporter::PENDING_BATCH_OPTION;
seed_row( '203.0.113.89', 'other', 'pre-upgrade', $observation );
TFWP_Reporter::flush();
unset( $GLOBALS['opts'][ $key ]['snapshot_version'] );
TFWP_API::$script = array( ack( 1, 0 ) );
$held = TFWP_Reporter::flush();
check( 'old snapshot retries the original request but cannot retire an ambiguous observation', $held['error'] && isset( pending_option()['receipt'] ) && 1 === count( $wpdb->rows ) && TFWP_API::$calls[0] === TFWP_API::$calls[1] );
TFWP_Reporter::queue( '203.0.113.89', 'other', 'pre-upgrade', json_decode( $observation, true ) );
check( 'old receipt closes after a proven rewrite without retiring it', ! TFWP_Reporter::flush()['error'] && ! pending_option() && 1 === count( $wpdb->rows ) && 2 === count( TFWP_API::$calls ) );

reset_lab();
$GLOBALS['alerts'] = true;
seed_row( '203.0.113.90', 'other', 'one', $observation );
TFWP_API::$script = array( ack( 1, 0 ) );
foreach ( array( true, 'pretend' ) as $failure ) {
	$GLOBALS['fail_delete'] = $failure;
	$failed = TFWP_Reporter::flush();
	check( 'failed or ineffective delete cannot announce success', $failed['error'] && ! $failed['sent'] && $failed['failed'] && ! TFWP_Reporter::state()['last_success'] && ! $GLOBALS['mails'] && isset( pending_option()['receipt'] ) && 1 === count( TFWP_API::$calls ) );
}
$GLOBALS['fail_delete'] = false;
TFWP_Reporter::flush();
TFWP_Reporter::flush();
check( 'verified closure announces the receipt once', 1 === $GLOBALS['mails'] && 1 === count( TFWP_API::$calls ) && ! pending_option() && TFWP_Reporter::state()['last_success'] );

reset_lab();
$GLOBALS['alerts'] = true;
seed_row( '203.0.113.93', 'other', 'readback', $observation );
TFWP_API::$script = array( ack( 1, 0 ) );
$wpdb->fail_option_read = 1;
check( 'cannot prove absence on a fresh flush', TFWP_Reporter::flush()['error'] && ! pending_option() && ! TFWP_API::$calls && 1 === count( $wpdb->rows ) );
$wpdb->fail_option_read = 3;
check( 'failed receipt readback leaves rows untouched', TFWP_Reporter::flush()['error'] && isset( pending_option()['receipt'] ) && 1 === count( $wpdb->rows ) && ! $GLOBALS['mails'] );
$wpdb->fail_option_read = 2;
$uncertain = TFWP_Reporter::flush();
check( 'failed post-delete readback withholds success even after actual removal', $uncertain['error'] && ! $uncertain['sent'] && ! pending_option() && ! $wpdb->rows && ! $GLOBALS['mails'] && ! TFWP_Reporter::state()['last_success'] );
TFWP_Reporter::flush();
check( 'healthy empty retry clears the closure error without recording success', ! TFWP_Reporter::state()['last_error'] && ! TFWP_Reporter::state()['last_success'] && ! $GLOBALS['mails'] );
check( 'no replay after uncertain completion', ! TFWP_Reporter::flush()['error'] && 1 === count( TFWP_API::$calls ) );

reset_lab();
seed_row( '203.0.113.91', 'other', 'old', $observation );
TFWP_API::$script = array( ack( 1, 0 ), ack( 1, 0 ) );
$wpdb->fail_retirement = 1;
TFWP_Reporter::flush();
TFWP_Settings::$recipient = 'second';
check( 'rotation holds unchanged rows without replay', TFWP_Reporter::flush()['error'] && pending_option() && 1 === count( $wpdb->rows ) && 1 === count( TFWP_API::$calls ) );
TFWP_Settings::$recipient = 'first';
$wpdb->lost_connection = true;
TFWP_Reporter::flush();
seed_row( '203.0.113.92', 'other', 'next', $observation );
TFWP_Settings::$recipient = 'second';
$wpdb->lost_connection = true;
check( 'rotation cannot bypass failed verification', TFWP_Reporter::flush()['error'] && pending_option() && 1 === count( TFWP_API::$calls ) );
check( 'rotation permits verified local closure', ! TFWP_Reporter::flush()['error'] && ! pending_option() && 1 === count( TFWP_API::$calls ) );
check( 'only subsequent observations reach the new destination', 1 === TFWP_Reporter::flush()['sent'] && '203.0.113.92' === TFWP_API::$calls[1]['items'][0]['value'] && TFWP_API::$calls[0]['batch_id'] !== TFWP_API::$calls[1]['batch_id'] );

echo "== expiry holds the original id ==\n";
reset_lab();
seed_row( '203.0.113.30', 'login_fail', 'aged', $observation );
TFWP_Reporter::flush();
$aged_id = pending_option()['id'];
$GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ]['created'] = time() - ( 2 * DAY_IN_SECONDS );
$expired = TFWP_Reporter::flush();
check( 'at 48 hours no further request is made', 1 === count( TFWP_API::$calls ) );
check( 'expiry keeps the row and the original id', 1 === $expired['failed'] && false !== strpos( $expired['error'], 'receipt window expired' ) && pending_option()['id'] === $aged_id );
check( 'expiry does not drop the queued report', null !== row_by_ip( '203.0.113.30' ) );
$GLOBALS['opts'][ TFWP_Reporter::PENDING_BATCH_OPTION ]['created'] = time() + 60;
$future = TFWP_Reporter::flush();
check( 'a future receipt timestamp is not retried under a new id', 1 === count( TFWP_API::$calls ) && pending_option()['id'] === $aged_id && false !== strpos( $future['error'], 'receipt window expired' ) );

echo "== duplicate, rejected and incomplete receipts ==\n";
reset_lab();
seed_row( '203.0.113.41', 'login_fail', 'one', $observation );
seed_row( '203.0.113.42', 'user_enum', 'two', '{"jail":"enum","weight":2}' );
TFWP_API::$script = array( ack( 1, 0, 1 ) );
$dup              = TFWP_Reporter::flush();
check( 'separate categories are both submitted', 2 === count( TFWP_API::$calls[0]['items'] ) && TFWP_API::$calls[0]['items'][0]['category'] !== TFWP_API::$calls[0]['items'][1]['category'] );
check( 'accepted plus duplicates retires the batch', 2 === $dup['sent'] && array() === $wpdb->rows && null === pending_option() );

reset_lab();
seed_row( '203.0.113.51', 'login_fail', 'refused', $observation );
TFWP_API::$script = array( ack( 0, 1, 0 ) );
$rejected         = TFWP_Reporter::flush();
check( 'a rejected-only version 2 receipt retires the row', 1 === $rejected['sent'] && 1 === $rejected['rejected'] && 0 === $rejected['failed'] && array() === $wpdb->rows );

reset_lab();
seed_row( '203.0.113.52', 'login_fail', 'legacy refusal', $observation );
TFWP_API::$script = array( ack( 0, 1, null ) );
$legacy           = TFWP_Reporter::flush();
check( 'a legacy rejected receipt that accounts for the row retires it', 1 === $legacy['sent'] && 1 === $legacy['rejected'] && array() === $wpdb->rows );

reset_lab();
seed_row( '203.0.113.61', 'login_fail', 'half', $observation );
seed_row( '203.0.113.62', 'path_scan', 'other half', '{"jail":"path","weight":1}' );
TFWP_API::$script = array( ack( 1, 0, null ) );
$short            = TFWP_Reporter::flush();
check( 'an incomplete count keeps the rows and the batch', 2 === $short['failed'] && 2 === count( $wpdb->rows ) && is_array( pending_option() ) && 0 === (int) $wpdb->rows[0]['attempts'] );

reset_lab();
seed_row( '203.0.113.63', 'login_fail', 'wrong id', $observation );
TFWP_API::$script = array(
	static function () {
		return recorded( 'someone-else', 1, 0, 0 );
	},
);
$wrong = TFWP_Reporter::flush();
check( 'a receipt for another batch is not an acknowledgement', 1 === $wrong['failed'] && null !== row_by_ip( '203.0.113.63' ) && is_array( pending_option() ) );

reset_lab();
seed_row( '203.0.113.64', 'login_fail', 'conflict', $observation );
TFWP_API::$script = array( new WP_Error( 'tfwp_http_409', 'batch_id already used for a different payload' ) );
$conflict         = TFWP_Reporter::flush();
check( 'HTTP 409 does not drop or retarget the saved payload', 1 === $conflict['failed'] && 0 === $conflict['dropped'] && 0 === (int) row_by_ip( '203.0.113.64' )['attempts'] && is_array( pending_option() ) && isset( pending_option()['items'] ) );

reset_lab();
seed_row( '203.0.113.71', 'login_fail', 'kept', $observation );
TFWP_API::$script = array( ack( 1, 0, 0 ) );
$kept             = TFWP_Reporter::flush( 1, array(), true );
check( 'a manual report marks the matching row sent', 1 === $kept['sent'] && (int) row_by_ip( '203.0.113.71' )['sent_at'] > 0 && null === pending_option() );

echo "== refusal recovery and expired workers ==\n";
foreach ( array( 0, 4 ) as $attempts ) {
	reset_lab();
	TFWP_Reporter::queue( '203.0.113.81', 'other', 'same' );
	$wpdb->rows[0]['attempts'] = $attempts;
	TFWP_API::$script = array(
		static function () {
			TFWP_Reporter::queue( '203.0.113.81', 'other', 'same' );
			return new WP_Error( 'tfwp_http_422', 'invalid' );
		},
		ack( 1, 0 ),
	);
	$GLOBALS['fail_delete'] = ! $attempts;
	for ( $i = 0; $i < ( $attempts ? 1 : 5 ); ++$i ) {
		TFWP_Reporter::flush();
	}
	$replacement = row_by_ip( '203.0.113.81' );
	check( 'refusal does not charge the identical replacement', $replacement && $attempts === $replacement['attempts'] && 1 === count( TFWP_API::$calls ) );
	if ( ! $attempts ) {
		$GLOBALS['fail_delete'] = false;
		TFWP_Reporter::flush();
	}
	check( 'replacement drains with a fresh ID', 1 === TFWP_Reporter::flush()['sent'] && TFWP_API::$calls[0]['batch_id'] !== TFWP_API::$calls[1]['batch_id'] );
}
reset_lab();
seed_row( '203.0.113.82', 'other', 'same', $observation );
seed_row( '203.0.113.83', 'other', 'other', $observation );
$wpdb->fail_retirement = 2;
$GLOBALS['fail_delete'] = true;
TFWP_API::$script = array( new WP_Error( 'tfwp_http_422', 'invalid' ) );
for ( $i = 0; $i < 6; ++$i ) {
	TFWP_Reporter::flush();
}
check( 'partial refusal and failed closures each apply once', array( 1, 1 ) === array_column( $wpdb->rows, 'attempts' ) && 1 === count( TFWP_API::$calls ) && isset( pending_option()['refusal'] ) );
$GLOBALS['fail_delete'] = false;
TFWP_Reporter::flush();
for ( $i = 0; $i < 4; ++$i ) {
	TFWP_API::$script = array( new WP_Error( 'tfwp_http_422', 'invalid' ) );
	$refused = TFWP_Reporter::flush();
}
check( 'fifth distinct refusal drops only the exhausted observations', 2 === $refused['dropped'] && ! $wpdb->rows && 5 === count( TFWP_API::$calls ) );

foreach ( array( false, true ) as $refuse ) {
	reset_lab();
	TFWP_Reporter::queue( '203.0.113.84', 'other', 'old' );
	TFWP_API::$script = array(
		static function ( $items, $id ) use ( $refuse ) {
			TFWP_Reporter::flush(); // Worker two finishes A after worker one's lock expires.
			TFWP_Reporter::queue( '203.0.113.85', 'other', 'new' );
			TFWP_Reporter::flush(); // B loses its response.
			$GLOBALS['new_pending'] = pending_option();
			return $refuse ? new WP_Error( 'tfwp_http_422', 'stale' ) : recorded( $id, 1, 0 );
		},
		ack( 1, 0 ),
		new WP_Error( 'offline', 'lost' ),
		ack( 1, 0 ),
	);
	$stale = TFWP_Reporter::flush();
	check( 'a stale worker cannot replace the newer request', $stale['error'] && pending_option() && $GLOBALS['new_pending'] === pending_option() );
	check( 'newer lost request retains its ID and payload', 1 === TFWP_Reporter::flush()['sent'] && TFWP_API::$calls[2] === TFWP_API::$calls[3] );
}
reset_lab();
TFWP_Reporter::queue( '203.0.113.86', 'other', 'retry' );
$wpdb->rows[0]['attempts'] = 4;
$wpdb->fail_retirement = 1;
$GLOBALS['alerts'] = true;
TFWP_API::$script = array( new WP_Error( 'tfwp_http_422', 'invalid' ) );
TFWP_Reporter::flush();
TFWP_Settings::$recipient = 'second';
$held = TFWP_Reporter::flush();
check( 'rotated credential cannot retire or mail a refusal', $held['error'] && isset( pending_option()['refusal'] ) && 4 === $wpdb->rows[0]['attempts'] && ! $GLOBALS['mails'] && 1 === count( TFWP_API::$calls ) );
TFWP_Reporter::queue( '203.0.113.86', 'other', 'new' );
TFWP_Reporter::flush();
check( 'rotated refusal closes silently after a rewrite', ! TFWP_Reporter::state()['last_error'] && ! TFWP_Reporter::state()['last_success'] && ! pending_option() && 4 === $wpdb->rows[0]['attempts'] && ! $GLOBALS['mails'] && 1 === count( TFWP_API::$calls ) );

reset_lab();
TFWP_Reporter::queue( '203.0.113.87', 'other', 'waiting' );
$wpdb->fail_option_read = 1;
$error = TFWP_Reporter::flush()['error'];
TFWP_Reporter::flush( 1, array( 999 ), true );
check( 'empty selection cannot clear a scheduled error', $error && TFWP_Reporter::state()['last_error'] === $error && ! TFWP_API::$calls );

reset_lab();
TFWP_Reporter::queue( '203.0.113.88', 'other', 'old' );
$wpdb->interleave = array( 'INSERT INTO wp_options', static function () { TFWP_Reporter::flush(); } );
TFWP_API::$script = array( ack( 1, 0 ) );
$late = TFWP_Reporter::flush();
check( 'lost lock before claim prevents stale second ID', $late['error'] && ! pending_option() && ! $wpdb->rows && 1 === count( TFWP_API::$calls ) && ! TFWP_Reporter::state()['last_error'] );

reset_lab();
TFWP_Reporter::queue( '203.0.113.89', 'other', 'skip' );
TFWP_Settings::$excluded = true;
$wpdb->interleave = array( 'DELETE queued FROM tfwp_report_queue', static function () {
	TFWP_Settings::$excluded = false;
	TFWP_Reporter::queue( '203.0.113.89', 'other', 'eligible' );
} );
TFWP_Reporter::flush();
check( 'skip cannot remove an eligible rewrite', 1 === count( $wpdb->rows ) && 'eligible' === $wpdb->rows[0]['reason'] && ! TFWP_API::$calls );

reset_lab();
TFWP_Reporter::queue( '203.0.113.90', 'other', 'completed' );
TFWP_API::$script = array(
	static function ( $items, $id ) {
		TFWP_Reporter::flush();
		return recorded( $id, 1, 0 );
	},
	ack( 1, 0 ),
);
$late = TFWP_Reporter::flush();
check( 'late receipt leaves current healthy status alone', $late['error'] && ! pending_option() && ! $wpdb->rows && ! TFWP_Reporter::state()['last_error'] );

reset_lab();
$wpdb->after_read = static function () {
	TFWP_Reporter::queue( '203.0.113.91', 'other', 'new' );
	TFWP_API::$script = array( ack( 1, 0 ) );
	$GLOBALS['fail_receipt_write'] = true;
	$GLOBALS['new_error'] = TFWP_Reporter::flush()['error'];
	$GLOBALS['fail_receipt_write'] = false;
};
TFWP_Reporter::flush();
check( 'late empty flush preserves the current receipt error', $GLOBALS['new_error'] && TFWP_Reporter::state()['last_error'] === $GLOBALS['new_error'] && pending_option() && 1 === count( $wpdb->rows ) );

echo "== ownership at the write ==\n";
foreach ( array( false, true ) as $takeover ) {
	reset_lab();
	$GLOBALS['alerts'] = true;
	TFWP_Reporter::queue( '203.0.113.92', 'other', 'first refusal' );
	TFWP_Reporter::queue( '203.0.113.93', 'other', 'last refusal' );
	$wpdb->rows[1]['attempts'] = 4;
	TFWP_API::$script = array( new WP_Error( 'tfwp_http_422', 'invalid' ), ack( 2, 0 ) );
	$wpdb->interleave = array( 'DELETE queued FROM', static function () use ( $takeover ) {
		TFWP_Settings::$recipient = 'rotated';
		if ( $takeover ) {
			$GLOBALS['hold'] = TFWP_Reporter::flush();
		}
	} );
	$late = TFWP_Reporter::flush();
	check( 'rotation leaves partial [1,4] refusal intact', $late['error'] && array( 1, 4 ) === array_column( $wpdb->rows, 'attempts' )
		&& isset( pending_option()['refusal'] ) && ! $GLOBALS['mails'] && 1 === count( TFWP_API::$calls ) );
	if ( $takeover ) {
		check( 'original worker cannot replace successor hold', $GLOBALS['hold']['error'] && $GLOBALS['hold']['error'] === TFWP_Reporter::state()['last_error'] );
	}
	TFWP_Reporter::queue( '203.0.113.93', 'other', 'changed' );
	$resolved = TFWP_Reporter::flush();
	check( 'resolved partial hold clears only the hold', ! $resolved['error'] && ! TFWP_Reporter::state()['last_error'] && ! TFWP_Reporter::state()['last_success']
		&& ! pending_option() && ! $GLOBALS['mails'] && array( 1, 4 ) === array_column( $wpdb->rows, 'attempts' ) );
	// The rewritten row was collected under the new key; the other one was not.
	TFWP_API::$script = array( ack( 1, 0 ) );
	check( 'remaining rows use a fresh request', 1 === TFWP_Reporter::flush()['sent'] && TFWP_API::$calls[0]['batch_id'] !== TFWP_API::$calls[1]['batch_id'] );
	check( 'the row from the old key stays here', array( '203.0.113.92' ) === array_column( $wpdb->rows, 'ip_text' ) );
}

reset_lab();
TFWP_Reporter::queue( '203.0.113.94', 'other', 'unchanged' );
$before = $wpdb->rows;
TFWP_Settings::$excluded = true;
$wpdb->interleave = array( 'DELETE queued FROM', static function () {
	TFWP_Settings::$excluded = false;
	$GLOBALS['replacement'] = TFWP_Reporter::flush();
} );
$late = TFWP_Reporter::flush();
check( 'stale skip preserves same-generation eligibility and the new pending request', $late['error'] && $before === $wpdb->rows && pending_option()
	&& $GLOBALS['replacement']['error'] === TFWP_Reporter::state()['last_error'] && 1 === count( TFWP_API::$calls ) );
TFWP_API::$script = array( ack( 1, 0 ) );
check( 'same-ID retry only retires once', 1 === TFWP_Reporter::flush()['sent'] && TFWP_API::$calls[0] === TFWP_API::$calls[1] && ! $wpdb->rows && ! pending_option() );

foreach ( array( 'UPDATE wp_options AS target', 'DELETE queued FROM', 'SET sent_at =', 'DELETE target FROM' ) as $boundary ) {
	reset_lab();
	$GLOBALS['alerts'] = true;
	TFWP_Reporter::queue( '203.0.113.95', 'other', 'ack' );
	TFWP_API::$script = array( ack( 1, 0 ), ack( 1, 0 ) );
	$wpdb->interleave = array( $boundary, static function () {
		TFWP_Lock::$owner = 'successor';
		update_option( TFWP_Reporter::STATE_OPTION, array( 'last_error' => 'new failure' ) );
	} );
	$late = TFWP_Reporter::flush( 1, array(), 'SET sent_at =' === $boundary );
	check( "lock loss blocks $boundary", $late['error'] && pending_option() && ! $GLOBALS['mails'] && 'new failure' === TFWP_Reporter::state()['last_error']
		&& ( 'DELETE target FROM' === $boundary || ( 1 === count( $wpdb->rows ) && ! $wpdb->rows[0]['sent_at'] ) )
		&& ( 'UPDATE wp_options AS target' !== $boundary || ! isset( pending_option()['receipt'] ) ) );
	check( 'only the new owner announces recovery', ! TFWP_Reporter::flush()['error'] && ! pending_option() && ! TFWP_Reporter::state()['last_error'] && 1 === $GLOBALS['mails'] );
}

reset_lab();
$GLOBALS['alerts'] = true;
TFWP_Reporter::queue( '203.0.113.96', 'other', 'completed' );
TFWP_API::$script = array( ack( 1, 0 ), new WP_Error( 'offline', 'new outage' ) );
$wpdb->interleave = array( 'DELETE target FROM', static function () use ( $wpdb ) {
	$wpdb->interleave = array( 'INSERT INTO wp_options', static function () {
		TFWP_Reporter::queue( '203.0.113.97', 'other', 'new' );
		TFWP_Reporter::flush();
	} );
} );
$late = TFWP_Reporter::flush();
check( 'late first status INSERT cannot clear the newer outage or mail success', $late['error'] && 'new outage' === TFWP_Reporter::state()['last_error']
	&& pending_option() && 1 === $GLOBALS['mails'] && ! TFWP_Reporter::state()['last_success'] );

echo "== rows queued for one server are never sent to another ==\n";
reset_lab();
TFWP_Reporter::queue( '203.0.113.60', 'login_fail', 'login', array( 'jail' => 'login', 'weight' => 4 ) );
TFWP_Settings::$recipient = 'second';
TFWP_Reporter::queue( '203.0.113.61', 'login_fail', 'login', array( 'jail' => 'login', 'weight' => 4 ) );
TFWP_API::$script = array( ack( 1, 0, 0 ) );
TFWP_Reporter::flush();
$sent = array();
foreach ( TFWP_API::$calls as $call ) {
	$sent = array_merge( $sent, array_column( $call['items'], 'value' ) );
}
check( 'only the row collected for the new connection is sent', array( '203.0.113.61' ) === $sent );
check( 'the destination stamp stays off the wire', isset( TFWP_API::$calls[0] ) && false === strpos( json_encode( TFWP_API::$calls[0]['items'] ), '_tfwp' ) );
check( 'the older row is kept', null !== row_by_ip( '203.0.113.60' ) );
$held = TFWP_Reporter::held();
check( 'and shown as held', 1 === count( $held ) && 1 === $held[0]['count'] && ! empty( $held[0]['foreign'] ) );
check( 'it is not counted as waiting to send', 0 === TFWP_Reporter::queue_size() );
$again = TFWP_Reporter::resolve_held( false );
check( 'sending again is refused for another server', ! $again['ok'] && null !== row_by_ip( '203.0.113.60' ) && 1 === count( TFWP_Reporter::held() ) );
$gone = TFWP_Reporter::resolve_held( true );
check( 'the owner can discard it', $gone['ok'] && null === row_by_ip( '203.0.113.60' ) && array() === TFWP_Reporter::held() );

reset_lab();
TFWP_Reporter::queue( '203.0.113.62', 'login_fail', 'login', array( 'jail' => 'login', 'weight' => 4 ) );
TFWP_Settings::$recipient = 'second';
TFWP_Reporter::flush();
TFWP_Settings::$recipient = 'first';
TFWP_API::$script = array( ack( 1, 0, 0 ) );
TFWP_Reporter::flush();
check( 'restoring the connection sends it to the server it was for', 1 === count( TFWP_API::$calls ) && array() === $wpdb->rows );

reset_lab();
seed_row( '203.0.113.63', 'login_fail', 'login', $observation );
TFWP_Reporter::remember_destination();
TFWP_Settings::$recipient = 'second';
TFWP_Reporter::remember_destination();
TFWP_API::$script = array( ack( 1, 0, 0 ) );
TFWP_Reporter::flush();
check( 'a row from before the upgrade stays with the connection first seen', array() === TFWP_API::$calls && 1 === count( TFWP_Reporter::held() ) );

// A batch in flight when the key changes, with an unbatched row behind it.
reset_lab();
TFWP_Reporter::queue( '203.0.113.64', 'login_fail', 'login', array( 'jail' => 'login', 'weight' => 4 ) );
TFWP_Reporter::flush();
TFWP_Reporter::queue( '203.0.113.65', 'login_fail', 'login', array( 'jail' => 'login', 'weight' => 4 ) );
TFWP_Settings::$recipient = 'second';
TFWP_API::$calls  = array();
TFWP_API::$script = array( ack( 1, 0, 0 ), ack( 1, 0, 0 ) );
TFWP_Reporter::flush();
check( 'neither the batch nor the row behind it reaches the new server', array() === TFWP_API::$calls );
check( 'both are listed once', 2 === array_sum( array_column( TFWP_Reporter::held(), 'count' ) ) );
TFWP_Reporter::resolve_held( false );
TFWP_Reporter::flush();
check( 'send again does not move them to the new server', array() === TFWP_API::$calls && 2 === count( $wpdb->rows ) );
TFWP_Reporter::resolve_held( true );
check( 'discard clears both', array() === $wpdb->rows && array() === TFWP_Reporter::held() );

echo ( 0 === $fail ? "All report retry checks passed\n" : "$fail report retry checks failed\n" );
exit( 0 === $fail ? 0 : 1 );
