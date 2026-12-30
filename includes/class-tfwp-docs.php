<?php
/**
 * The bundled guides, readable inside wp-admin.
 *
 * The guides ship with the plugin as Markdown in docs/, so what an owner reads
 * always matches the version they run and nothing is fetched from anywhere.
 * This class turns those files into HTML for the Documentation tab.
 *
 * @package Threatfeed_WP
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lists and renders the guides in docs/.
 */
class TFWP_Docs {

	const INDEX = 'index';

	/**
	 * Every page the tab can show. A request can only ever pick a key from
	 * this list, so no path is built from input.
	 *
	 * @return array<string,array{file:string,title:string,group:string}>
	 */
	public static function pages() {
		return array(
			'index'            => array(
				'file'  => 'docs/README.md',
				'title' => 'Overview',
				'group' => 'Start here',
			),
			'getting-started'  => array(
				'file'  => 'docs/getting-started.md',
				'title' => 'Getting started',
				'group' => 'Start here',
			),
			'proxies'          => array(
				'file'  => 'docs/proxies.md',
				'title' => 'Visitor addresses and proxies',
				'group' => 'Start here',
			),
			'admin-screens'    => array(
				'file'  => 'docs/admin-screens.md',
				'title' => 'Admin screens',
				'group' => 'Start here',
			),
			'firewall'         => array(
				'file'  => 'docs/firewall.md',
				'title' => 'The firewall',
				'group' => 'Protection',
			),
			'jails'            => array(
				'file'  => 'docs/jails.md',
				'title' => 'Jails',
				'group' => 'Protection',
			),
			'country-rule'     => array(
				'file'  => 'docs/country-rule.md',
				'title' => 'Country rule',
				'group' => 'Protection',
			),
			'country-codes'    => array(
				'file'  => 'docs/country-codes.md',
				'title' => 'Country codes',
				'group' => 'Protection',
			),
			'login-security'   => array(
				'file'  => 'docs/login-security.md',
				'title' => 'Login security',
				'group' => 'Protection',
			),
			'vulnerabilities'  => array(
				'file'  => 'docs/vulnerabilities.md',
				'title' => 'Known vulnerabilities',
				'group' => 'Protection',
			),
			'edge-export'      => array(
				'file'  => 'docs/edge-export.md',
				'title' => 'Edge export',
				'group' => 'Protection',
			),
			'configuration'    => array(
				'file'  => 'docs/configuration.md',
				'title' => 'Configuration reference',
				'group' => 'Reference',
			),
			'operations'       => array(
				'file'  => 'docs/operations.md',
				'title' => 'Running it',
				'group' => 'Reference',
			),
			'data-and-privacy' => array(
				'file'  => 'docs/data-and-privacy.md',
				'title' => 'What it stores and sends',
				'group' => 'Reference',
			),
			'troubleshooting'  => array(
				'file'  => 'docs/troubleshooting.md',
				'title' => 'Troubleshooting',
				'group' => 'Reference',
			),
			'changelog'        => array(
				'file'  => 'CHANGELOG.md',
				'title' => 'Changelog',
				'group' => 'Reference',
			),
		);
	}

	/**
	 * The guide that explains each admin tab.
	 *
	 * @param string $tab Status tab key, or "settings".
	 * @return string Page key, or an empty string when the tab has no guide.
	 */
	public static function page_for_tab( $tab ) {
		$map = array(
			'overview'        => 'getting-started',
			'firewall'        => 'firewall',
			'login'           => 'login-security',
			'vulnerabilities' => 'vulnerabilities',
			'activity'        => 'admin-screens',
			'server'          => 'operations',
			'diagnostics'     => 'troubleshooting',
			'settings'        => 'configuration',
		);
		return isset( $map[ $tab ] ) ? $map[ $tab ] : '';
	}

	/**
	 * A requested page key, reduced to one that exists.
	 *
	 * @param string $page Requested key.
	 * @return string
	 */
	public static function clean_page( $page ) {
		$page = is_string( $page ) ? strtolower( $page ) : '';
		return array_key_exists( $page, self::pages() ) ? $page : self::INDEX;
	}

	/**
	 * The raw Markdown of one page.
	 *
	 * @param string $page Page key.
	 * @return string Empty when the file is missing or unreadable.
	 */
	public static function source( $page ) {
		$pages = self::pages();
		if ( ! isset( $pages[ $page ] ) ) {
			return '';
		}
		$path = TFWP_DIR . $pages[ $page ]['file'];
		if ( ! is_readable( $path ) ) {
			return '';
		}
		// A local file that ships with the plugin; nothing remote is read.
		$text = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		return is_string( $text ) ? $text : '';
	}

	/**
	 * One page as HTML.
	 *
	 * @param string $page     Page key.
	 * @param string $base_url Address of the Documentation tab, without a page.
	 * @return string
	 */
	public static function html( $page, $base_url ) {
		$source = self::source( $page );
		if ( '' === $source ) {
			return '';
		}
		return self::to_html( $source, $base_url );
	}

	/**
	 * Markdown to HTML, for the subset the guides use: headings, paragraphs,
	 * bullet and numbered lists (with paragraphs and code inside an item),
	 * fenced code, tables, quotes, and inline code, bold, emphasis and links.
	 *
	 * Text is escaped before any markup is added, so the output is safe to
	 * print as it is.
	 *
	 * @param string $markdown Markdown source.
	 * @param string $base_url Address of the Documentation tab, without a page.
	 * @return string
	 */
	public static function to_html( $markdown, $base_url = '' ) {
		$lines = preg_split( '/\r\n|\r|\n/', (string) $markdown );
		return self::blocks( $lines, $base_url, 0 );
	}

	/**
	 * Render a run of lines as block elements.
	 *
	 * @param string[] $lines    Lines without their line endings.
	 * @param string   $base_url Address of the Documentation tab.
	 * @param int      $depth    Nesting level, to bound recursion.
	 * @return string
	 */
	private static function blocks( array $lines, $base_url, $depth ) {
		$html  = '';
		$count = count( $lines );
		$i     = 0;
		$para  = array();

		$flush = static function () use ( &$para, &$html, $base_url ) {
			if ( $para ) {
				$html .= '<p>' . self::inline( implode( ' ', $para ), $base_url ) . '</p>';
				$para  = array();
			}
		};

		while ( $i < $count ) {
			$line = rtrim( $lines[ $i ] );

			if ( '' === trim( $line ) ) {
				$flush();
				++$i;
				continue;
			}

			// Fenced code.
			if ( preg_match( '/^\s*```/', $line ) ) {
				$flush();
				$indent = strlen( $line ) - strlen( ltrim( $line ) );
				$code   = array();
				++$i;
				while ( $i < $count && ! preg_match( '/^\s*```\s*$/', $lines[ $i ] ) ) {
					$row    = rtrim( $lines[ $i ], "\r\n" );
					$lead   = strlen( $row ) - strlen( ltrim( $row, ' ' ) );
					$code[] = substr( $row, min( $indent, $lead ) );
					++$i;
				}
				++$i;
				$html .= '<pre><code>' . esc_html( implode( "\n", $code ) ) . '</code></pre>';
				continue;
			}

			// Heading.
			if ( preg_match( '/^(#{1,6})\s+(.+?)\s*#*$/', $line, $m ) ) {
				$flush();
				$level = min( 5, strlen( $m[1] ) + 1 );
				$html .= sprintf(
					'<h%1$d id="%2$s">%3$s</h%1$d>',
					$level,
					esc_attr( self::anchor( $m[2] ) ),
					self::inline( $m[2], $base_url )
				);
				++$i;
				continue;
			}

			// Table: a row of cells followed by a row of dashes.
			if ( '|' === substr( ltrim( $line ), 0, 1 ) && isset( $lines[ $i + 1 ] ) && preg_match( '/^\s*\|?\s*:?-{2,}/', $lines[ $i + 1 ] ) ) {
				$flush();
				$head  = self::cells( $line );
				$i    += 2;
				$html .= '<div class="tfwp-doc-scroll"><table class="tfwp-table"><thead><tr>';
				foreach ( $head as $cell ) {
					$html .= '<th>' . self::inline( $cell, $base_url ) . '</th>';
				}
				$html .= '</tr></thead><tbody>';
				while ( $i < $count && '|' === substr( ltrim( $lines[ $i ] ), 0, 1 ) ) {
					$html .= '<tr>';
					foreach ( self::cells( $lines[ $i ] ) as $cell ) {
						$html .= '<td>' . self::inline( $cell, $base_url ) . '</td>';
					}
					$html .= '</tr>';
					++$i;
				}
				$html .= '</tbody></table></div>';
				continue;
			}

			// Quote.
			if ( preg_match( '/^>\s?(.*)$/', $line, $m ) ) {
				$flush();
				$inner = array();
				while ( $i < $count && preg_match( '/^>\s?(.*)$/', rtrim( $lines[ $i ] ), $q ) ) {
					$inner[] = $q[1];
					++$i;
				}
				$html .= '<blockquote>' . ( $depth < 4 ? self::blocks( $inner, $base_url, $depth + 1 ) : esc_html( implode( ' ', $inner ) ) ) . '</blockquote>';
				continue;
			}

			// List.
			if ( preg_match( '/^(\s*)([-*]|\d+\.)\s+/', $line, $m ) && $depth < 4 ) {
				$flush();
				$ordered = ctype_digit( substr( $m[2], 0, 1 ) );
				$base    = strlen( $m[1] );
				$items   = array();

				while ( $i < $count ) {
					$row = rtrim( $lines[ $i ] );
					if ( ! preg_match( '/^(\s*)([-*]|\d+\.)(\s+)(.*)$/', $row, $it ) || strlen( $it[1] ) !== $base || ctype_digit( substr( $it[2], 0, 1 ) ) !== $ordered ) {
						break;
					}
					$inside = $base + strlen( $it[2] ) + strlen( $it[3] );
					$body   = array( $it[4] );
					++$i;

					// Lines that belong to this item: indented ones, and blank
					// lines that are followed by an indented one.
					while ( $i < $count ) {
						$next = rtrim( $lines[ $i ] );
						if ( '' === trim( $next ) ) {
							$peek = $i + 1;
							while ( $peek < $count && '' === trim( $lines[ $peek ] ) ) {
								++$peek;
							}
							if ( $peek < $count && ( strlen( $lines[ $peek ] ) - strlen( ltrim( $lines[ $peek ], ' ' ) ) ) > $base ) {
								$body[] = '';
								++$i;
								continue;
							}
							break;
						}
						$lead = strlen( $next ) - strlen( ltrim( $next, ' ' ) );
						if ( $lead <= $base ) {
							break;
						}
						$body[] = substr( $next, min( $lead, $inside ) );
						++$i;
					}
					$items[] = $body;
				}

				$tag   = $ordered ? 'ol' : 'ul';
				$html .= '<' . $tag . '>';
				foreach ( $items as $body ) {
					$inner = self::blocks( $body, $base_url, $depth + 1 );
					// A one-paragraph item reads better without the paragraph.
					if ( 1 === substr_count( $inner, '<p>' ) && 0 === strpos( $inner, '<p>' ) && '</p>' === substr( $inner, -4 ) ) {
						$inner = substr( $inner, 3, -4 );
					}
					$html .= '<li>' . $inner . '</li>';
				}
				$html .= '</' . $tag . '>';

				// Blank lines between items of one list.
				continue;
			}

			$para[] = trim( $line );
			++$i;
		}

		$flush();
		return $html;
	}

	/**
	 * The cells of one table row.
	 *
	 * @param string $line Table row.
	 * @return string[]
	 */
	private static function cells( $line ) {
		$line = trim( $line );
		$line = preg_replace( '/^\||\|$/', '', $line );

		// A pipe inside inline code or after a backslash is not a separator.
		$cells = array();
		$cell  = '';
		$code  = false;
		$len   = strlen( $line );
		for ( $k = 0; $k < $len; $k++ ) {
			$ch = $line[ $k ];
			if ( '\\' === $ch && $k + 1 < $len && '|' === $line[ $k + 1 ] ) {
				$cell .= '|';
				++$k;
				continue;
			}
			if ( '`' === $ch ) {
				$code = ! $code;
			}
			if ( '|' === $ch && ! $code ) {
				$cells[] = trim( $cell );
				$cell    = '';
				continue;
			}
			$cell .= $ch;
		}
		$cells[] = trim( $cell );
		return $cells;
	}

	/**
	 * The id GitHub gives a heading, so links written for GitHub work here.
	 *
	 * @param string $heading Heading text.
	 * @return string
	 */
	public static function anchor( $heading ) {
		$text = strtolower( wp_strip_all_tags( str_replace( '`', '', $heading ) ) );
		$text = preg_replace( '/[^a-z0-9 _-]/', '', $text );
		return str_replace( ' ', '-', trim( $text ) );
	}

	/**
	 * Inline markup: code, links, bold and emphasis.
	 *
	 * @param string $text     One block of text.
	 * @param string $base_url Address of the Documentation tab.
	 * @return string
	 */
	private static function inline( $text, $base_url ) {
		// Lift code spans out first so nothing inside them is treated as markup.
		$spans = array();
		$text  = preg_replace_callback(
			'/`([^`]+)`/',
			static function ( $m ) use ( &$spans ) {
				$spans[] = '<code>' . esc_html( $m[1] ) . '</code>';
				return "\x1A" . ( count( $spans ) - 1 ) . "\x1A";
			},
			(string) $text
		);

		$text = esc_html( $text );

		// Pictures that ship in docs/images. Anything else written as an image
		// is reduced to its text, so a guide can never load a file from another
		// site.
		$text = preg_replace_callback(
			'/!\[([^\]]*)\]\((images\/[a-z0-9-]+\.(?:png|jpg))\)/',
			static function ( $m ) use ( &$spans ) {
				$src     = ( function_exists( 'plugins_url' ) && defined( 'TFWP_FILE' ) ) ? plugins_url( 'docs/' . $m[2], TFWP_FILE ) : $m[2];
				$spans[] = '<img class="tfwp-doc-img" src="' . esc_url( $src ) . '" alt="' . esc_attr( html_entity_decode( $m[1], ENT_QUOTES ) ) . '" loading="lazy" />';
				return "\x1A" . ( count( $spans ) - 1 ) . "\x1A";
			},
			$text
		);
		$text = preg_replace( '/!\[([^\]]*)\]\([^)\s]+\)/', '$1', $text );

		$text = preg_replace_callback(
			'/\[([^\]]+)\]\(([^)\s]+)\)/',
			static function ( $m ) use ( $base_url ) {
				$href = self::href( html_entity_decode( $m[2], ENT_QUOTES ), $base_url );
				if ( '' === $href ) {
					return $m[1];
				}
				$external = 0 === strpos( $href, 'https://' ) && ( '' === $base_url || 0 !== strpos( $href, (string) $base_url ) );
				return '<a href="' . esc_url( $href ) . '"' . ( $external ? ' target="_blank" rel="noopener noreferrer"' : '' ) . '>' . $m[1] . '</a>';
			},
			$text
		);

		$text = preg_replace( '/\*\*([^*]+)\*\*/', '<strong>$1</strong>', $text );
		$text = preg_replace( '/(?<![*\w])\*([^*\s][^*]*?)\*(?![*\w])/', '<em>$1</em>', $text );

		return preg_replace_callback(
			'/\x1A(\d+)\x1A/',
			static function ( $m ) use ( $spans ) {
				return isset( $spans[ (int) $m[1] ] ) ? $spans[ (int) $m[1] ] : '';
			},
			$text
		);
	}

	/**
	 * Where a link in a guide should lead when it is read inside wp-admin.
	 *
	 * Links between guides stay inside the Documentation tab. Anything else
	 * must be https, or it is dropped and only its text is shown.
	 *
	 * @param string $target   Link target as written in the Markdown.
	 * @param string $base_url Address of the Documentation tab.
	 * @return string
	 */
	public static function href( $target, $base_url ) {
		if ( 0 === strpos( $target, 'https://' ) ) {
			return $target;
		}
		if ( 0 === strpos( $target, '#' ) ) {
			return '#' . self::anchor( substr( $target, 1 ) );
		}
		if ( ! preg_match( '/^(?:\.\.\/|\.\/)?([A-Za-z0-9-]+)\.md(?:#([A-Za-z0-9_-]+))?$/', $target, $m ) ) {
			return '';
		}

		$name = strtolower( $m[1] );
		if ( 'readme' === $name ) {
			// The top-level README holds installation, which Getting started covers here.
			$name = ( 0 === strpos( $target, '../' ) ) ? 'getting-started' : self::INDEX;
			$m[2] = '';
		}
		if ( ! array_key_exists( $name, self::pages() ) || '' === $base_url ) {
			return '';
		}

		$url = ( self::INDEX === $name ) ? $base_url : add_query_arg( 'doc', $name, $base_url );
		return $url . ( empty( $m[2] ) ? '' : '#' . $m[2] );
	}
}
