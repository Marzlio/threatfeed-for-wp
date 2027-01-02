<?php
/**
 * The ranges of a downloaded feed, put in order and merged without holding
 * them all in memory and without writing them to the database.
 *
 * Ranges are collected in sorted runs on disk, in a private directory, and read
 * back as one ordered list with overlaps merged: the same list the staging
 * table holds after TFWP_Store::merge_import(). The sync compares it with the
 * live table and writes only the difference.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Ranges {

	/** Ranges held in memory before a run is written. */
	const RUN = 20000;

	/** @var string Directory with trailing slash. */
	private $dir;
	/** @var string[] */
	private $runs = array();
	/** @var string[] Each a start and an end as 32 hex digits. */
	private $held   = array();
	private $failed = false;

	public function __construct( $dir ) {
		$this->dir = $dir;
	}

	public function __destruct() {
		foreach ( $this->runs as $path ) {
			if ( is_file( $path ) ) {
				@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			}
		}
	}

	/**
	 * @param array $rows Each a two-element array of 16-byte bounds.
	 * @return int|false Ranges taken, or false when they could not be written.
	 */
	public function add( array $rows ) {
		foreach ( $rows as $row ) {
			$this->held[] = bin2hex( $row[0] ) . bin2hex( $row[1] );
		}
		if ( count( $this->held ) >= self::RUN && ! $this->write_run() ) {
			return false;
		}
		return count( $rows );
	}

	/** Write what is still held. False when any run could not be written. */
	public function close() {
		if ( $this->held ) {
			$this->write_run();
		}
		return ! $this->failed;
	}

	private function write_run() {
		sort( $this->held, SORT_STRING );
		$path         = $this->dir . 'feed-ranges-' . uniqid( '', true );
		$this->runs[] = $path;
		$body         = implode( "\n", $this->held ) . "\n";
		$this->held   = array();
		if ( strlen( $body ) !== @file_put_contents( $path, $body ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions
			$this->failed = true;
		}
		return ! $this->failed;
	}

	/**
	 * The merged ranges in order, as array( start hex, end hex ). May be read
	 * more than once.
	 *
	 * @return Generator
	 * @throws RuntimeException When a run cannot be read back.
	 */
	public function merged() {
		$heap    = new SplMinHeap();
		$handles = array();
		foreach ( $this->runs as $index => $path ) {
			$handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $handle ) {
				throw new RuntimeException( 'A sorted part of the feed could not be read.' );
			}
			$handles[ $index ] = $handle;
			$line              = fgets( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false !== $line ) {
				// The letter keeps PHP from comparing hex such as "0001e5" as a number.
				$heap->insert( array( 'x' . rtrim( $line ), $index ) );
			}
		}

		$open = null;
		while ( ! $heap->isEmpty() ) {
			list( $line, $index ) = $heap->extract();
			$next                 = fgets( $handles[ $index ] ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false !== $next ) {
				$heap->insert( array( 'x' . rtrim( $next ), $index ) );
			}
			$start = substr( $line, 1, 32 );
			$end   = substr( $line, 33, 32 );
			// Overlapping ranges merge; ranges that only touch are left alone.
			if ( null !== $open && strcmp( $start, $open[1] ) <= 0 ) {
				if ( strcmp( $end, $open[1] ) > 0 ) {
					$open[1] = $end;
				}
				continue;
			}
			if ( null !== $open ) {
				yield $open;
			}
			$open = array( $start, $end );
		}
		if ( null !== $open ) {
			yield $open;
		}
		foreach ( $handles as $handle ) {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
	}
}
