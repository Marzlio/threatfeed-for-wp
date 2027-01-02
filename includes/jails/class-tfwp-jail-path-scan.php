<?php
/**
 * Probe scanning.
 *
 * Fires on 404s, but only for paths nobody requests by accident. An ordinary
 * missing page is a broken link, a stale search engine result or a visitor
 * mistyping a URL, and banning for those would eventually ban a customer. A
 * request for /.env, /wp-config.php.bak or a webshell filename in the uploads
 * directory has no innocent explanation at all.
 *
 * The list is deliberately curated rather than pattern-based. Anything broad
 * enough to catch every scanner is broad enough to catch a real visitor.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class TFWP_Jail_Path_Scan extends TFWP_Jail {

	public function name() {
		return 'path_scan';
	}

	public function label() {
		return 'Probe scanning';
	}

	public function description() {
		return 'Fires on 404s for known probe paths: exposed configuration, version control directories, database tools and webshell filenames.';
	}

	public function defaults() {
		return array_merge(
			parent::defaults(),
			array(
				// Four points in ten minutes. A conclusive probe is worth three, so a
				// single stray request from a monitoring tool or a security scan the
				// owner is running does not ban anything, while two do -- and a real
				// scanner makes dozens in seconds.
				'threshold'   => 4,
				'window'      => 600,
				'ban_ttl'     => 21600,  // 6 hours
				'ban_ttl_max' => 604800, // 7 days
				'high_weight' => 3,
			)
		);
	}

	public function register() {
		// template_redirect rather than the 404 template: it runs for every 404
		// including ones a theme handles itself, and only for front-end requests,
		// which is where scanners land.
		add_action( 'template_redirect', array( $this, 'on_request' ), 1 );
	}

	public function on_request() {
		if ( ! is_404() ) {
			return;
		}

		$path = $this->request_path();
		if ( '' === $path ) {
			return;
		}

		$weight = $this->weigh( $path );
		if ( $weight < 1 ) {
			return;
		}

		// The kind of probe, never the path: a missing URL can carry names,
		// tokens or anything else the visitor typed.
		$this->record_hit( '', $weight, 'probe=' . $this->kind( $path ) );
	}

	/**
	 * A coarse name for what a probe was after.
	 *
	 * @param string $path
	 * @return string
	 */
	public function kind( $path ) {
		$kinds = array(
			'version-control' => array( '/.git/', '/.svn/', '/.hg/', '/.bzr/' ),
			'configuration'   => array( '/wp-config', '/.env', '/.ht', '/.ssh/', '/.aws/', '/.npmrc', '/.docker', '/id_rsa', '/.bash_history', '/.vscode/', '/.idea/', '/composer.', '/package.json', '/phpinfo', '/info.php', '/server-' ),
			'database-tool'   => array( '/adminer', '/phpmyadmin', '/mysqladmin', '/myadmin', '/pma/', '/dbadmin' ),
			'plugin-exploit'  => array( '/wp-content/plugins/', '/vendor/phpunit/' ),
		);
		foreach ( $kinds as $kind => $needles ) {
			foreach ( $needles as $needle ) {
				if ( false !== strpos( $path, $needle ) ) {
					return $kind;
				}
			}
		}
		if ( $this->looks_like_backup_archive( $path ) || preg_match( '/\.(sql|bak|old|orig|save|sw[po])(\.(gz|bz2))?$/', $path ) ) {
			return 'backup-file';
		}
		if ( $this->ends_with( $path, '.php' ) ) {
			return 'script';
		}
		return 'other';
	}

	/**
	 * How suspicious this path is: 0 for "not a probe".
	 *
	 * @return int
	 */
	public function weigh( $path ) {
		$high = max( 1, (int) $this->config( 'high_weight', 3 ) );

		foreach ( $this->conclusive_paths() as $needle ) {
			if ( false !== strpos( $path, $needle ) ) {
				return $high;
			}
		}

		// A .php file under uploads is either an attacker checking whether their
		// shell survived or an attacker looking for someone else's.
		if ( 0 === strpos( $path, '/wp-content/uploads/' ) && $this->ends_with( $path, '.php' ) ) {
			return $high;
		}

		foreach ( $this->probe_paths() as $needle ) {
			if ( false !== strpos( $path, $needle ) ) {
				return 1;
			}
		}

		foreach ( $this->probe_suffixes() as $suffix ) {
			if ( $this->ends_with( $path, $suffix ) ) {
				return 1;
			}
		}

		// Archive extensions are common enough as genuine missing downloads that
		// they only count when the filename also reads like somebody's site backup.
		if ( $this->looks_like_backup_archive( $path ) ) {
			return 1;
		}

		return 0;
	}

	/**
	 * Paths where one request is already proof of intent.
	 *
	 * @return string[]
	 */
	private function conclusive_paths() {
		$paths = array(
			// Credentials and configuration that is never web-served.
			'/wp-config',
			'/.env',
			'/.htpasswd',
			'/.ssh/',
			'/.aws/',
			'/.npmrc',
			'/.dockercfg',
			'/.docker/config.json',
			'/.bash_history',
			'/id_rsa',
			// Source control checked out into the document root.
			'/.git/',
			'/.svn/',
			'/.hg/',
			'/.bzr/',
			'/.vscode/sftp.json',
			'/.idea/workspace.xml',
			// Database and application admin tools.
			'/adminer',
			'/phpmyadmin',
			'/mysqladmin',
			'/myadmin',
			'/pma/',
			'/dbadmin',
			'/manager/html',
			'/solr/admin/info/system',
			'/api/jsonws/invoke',
			'/actuator/env',
			'/telescope/requests',
			'/_ignition/execute-solution',
			'/cgi-bin/',
			// Webshell filenames, from the lists that get uploaded post-compromise.
			'/shell.php',
			'/alfa.php',
			'/alfanew.php',
			'/wso.php',
			'/c99.php',
			'/r57.php',
			'/mini.php',
			'/moon.php',
			'/byp.php',
			'/xleet',
			'/wp-conflg.php',
			'/radio.php',
			// Plugin paths that only exist in an exploit for that plugin.
			'/wp-content/plugins/wp-file-manager/lib/php/',
			'/wp-content/plugins/revslider/temp/',
			'/wp-content/plugins/ait-csv-import-export/',
			'/wp-content/plugins/simple-file-list/ee-upload-engine.php',
			'/wp-content/plugins/duplicator/installer/',
			'/wp-content/plugins/wp-symposium/server/php/',
			'/wp-content/plugins/wp-automatic/',
			'/wp-content/plugins/apikey/',
			'/wp-content/plugins/hellopress/',
			'/wp-content/plugins/core-plugin/',
			'/vendor/phpunit/phpunit/src/util/php/eval-stdin.php',
		);

		/**
		 * Paths that count as a conclusive probe.
		 *
		 * @param string[] $paths
		 */
		return (array) apply_filters( 'tfwp_probe_paths_conclusive', $paths );
	}

	/**
	 * Paths that are suspicious but could conceivably be something else.
	 *
	 * @return string[]
	 */
	private function probe_paths() {
		$paths = array(
			'/xmlrpc.php.',
			'/wp-login.php.',
			'/wlwmanifest.xml',
			'/.ds_store',
			'/server-status',
			'/server-info',
			'/phpinfo',
			'/info.php',
			'/composer.json',
			'/composer.lock',
			'/package.json',
			'/vendor/composer/installed.json',
			'/wp-content/debug.log',
			'/wp-content/uploads/dump',
			'/database.sql',
			'/db.sql',
			'/dump.sql',
			'/backup.sql',
			'/administrator/index.php',
			'/autodiscover/autodiscover.xml',
			'/owa/auth/logon.aspx',
		);

		/**
		 * Paths that count as an ordinary probe.
		 *
		 * @param string[] $paths
		 */
		return (array) apply_filters( 'tfwp_probe_paths', $paths );
	}

	/**
	 * Extensions that only exist in the document root by mistake.
	 *
	 * @return string[]
	 */
	private function probe_suffixes() {
		$suffixes = array( '.bak', '.old', '.orig', '.save', '.swp', '.swo', '.sql', '.sql.gz', '.sql.bz2', '.inc', '.pem', '.key~', '.php~', '.php.txt', '.php.bak', '.aspx', '.asp', '.jsp', '.cfm' );

		/**
		 * File extensions that count as a probe on a 404.
		 *
		 * @param string[] $suffixes
		 */
		return (array) apply_filters( 'tfwp_probe_suffixes', $suffixes );
	}

	/**
	 * An archive named like a site backup: site.zip, WordPress.tar.gz, db.rar.
	 */
	private function looks_like_backup_archive( $path ) {
		$archive = false;
		foreach ( array( '.zip', '.tar', '.tar.gz', '.tgz', '.rar', '.7z', '.gz' ) as $extension ) {
			if ( $this->ends_with( $path, $extension ) ) {
				$archive = true;
				break;
			}
		}
		if ( ! $archive ) {
			return false;
		}

		$name = basename( $path );
		foreach ( array( 'backup', 'wordpress', 'wp-content', 'wp-admin', 'database', 'dump', 'public_html', 'htdocs', 'www', 'site', 'db' ) as $hint ) {
			if ( false !== strpos( $name, $hint ) ) {
				return true;
			}
		}

		return false;
	}

	private function ends_with( $haystack, $needle ) {
		$length = strlen( $needle );
		if ( 0 === $length || strlen( $haystack ) < $length ) {
			return false;
		}
		return substr( $haystack, -$length ) === $needle;
	}
}
