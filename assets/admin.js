/*
 * Threatfeed admin screens.
 *
 * Two small things, both optional: without this file the Settings screen
 * still works. The country field stays a box of two-letter codes, and the
 * "i" panels still open on hover and keyboard focus.
 *
 *   1. The country picker: type a name or a code, pick from the list.
 *   2. The "i" beside each setting: open by click, close with Escape.
 */
( function () {
	'use strict';

	var data = window.tfwpAdmin || {};

	/* ------------------------------------------------------------ helpers */

	// "Côte d'Ivoire" and "cote d ivoire" should find each other.
	function fold( text ) {
		var out = String( text ).toLowerCase();
		if ( out.normalize ) {
			out = out.normalize( 'NFD' ).replace( /[̀-ͯ]/g, '' );
		}
		return out.replace( /[^a-z0-9]+/g, ' ' ).replace( /^ +| +$/g, '' );
	}

	function el( tag, className, text ) {
		var node = document.createElement( tag );
		if ( className ) {
			node.className = className;
		}
		if ( undefined !== text ) {
			node.textContent = text;
		}
		return node;
	}

	/* ----------------------------------------------------- country picker */

	/**
	 * Countries matching what was typed, best first.
	 *
	 * For "r": names that start with R, then codes that start with R, then
	 * names with a later word starting with R (Costa Rica). From two letters
	 * on, names that merely contain the text are added at the end.
	 */
	function search( list, aliases, typed ) {
		var query = fold( typed );
		var seen  = {};
		var tiers = [ [], [], [], [], [], [] ];
		var out   = [];

		if ( '' === query ) {
			return list.slice();
		}

		list.forEach( function ( country ) {
			var code = country.code.toLowerCase();
			var name = country.folded;
			var tier = -1;

			if ( code === query ) {
				tier = 0;
			} else if ( 0 === name.indexOf( query ) ) {
				tier = 1;
			} else if ( 0 === code.indexOf( query ) ) {
				tier = 2;
			} else if ( -1 !== ( ' ' + name ).indexOf( ' ' + query ) ) {
				tier = 4;
			} else if ( query.length > 1 && -1 !== name.indexOf( query ) ) {
				tier = 5;
			}

			if ( tier >= 0 ) {
				tiers[ tier ].push( country );
				seen[ country.code ] = true;
			}
		} );

		// "uk", "holland", "burma": what people type for a country whose
		// listed name or code is something else.
		Object.keys( aliases ).forEach( function ( alias ) {
			var code = aliases[ alias ];
			if ( seen[ code ] || 0 !== fold( alias ).indexOf( query ) ) {
				return;
			}
			list.forEach( function ( country ) {
				if ( country.code === code && ! seen[ code ] ) {
					tiers[ 3 ].push( country );
					seen[ code ] = true;
				}
			} );
		} );

		tiers.forEach( function ( tier ) {
			out = out.concat( tier );
		} );
		return out;
	}

	function countryPicker( wrap ) {
		var field   = wrap.querySelector( 'input' );
		var names   = data.countries || {};
		var aliases = data.aliases || {};
		var list    = [];
		var chosen  = [];
		var shown   = [];
		var active  = -1;
		var uid;

		if ( ! field || ! Object.keys( names ).length ) {
			return;
		}
		uid = field.id;

		Object.keys( names ).forEach( function ( code ) {
			list.push( { code: code, name: names[ code ], folded: fold( names[ code ] ) } );
		} );
		list.sort( function ( a, b ) {
			return a.folded < b.folded ? -1 : ( a.folded > b.folded ? 1 : 0 );
		} );

		var chips  = el( 'ul', 'tfwp-chips' );
		var box    = el( 'div', 'tfwp-combo' );
		var input  = el( 'input', 'regular-text' );
		var menu   = el( 'ul', 'tfwp-combo-list' );
		var status = el( 'span', 'screen-reader-text' );
		var label  = document.querySelector( 'label[for="' + uid + '"]' );

		chips.setAttribute( 'aria-label', 'Countries chosen' );

		input.type = 'text';
		input.id   = uid + '_search';
		input.setAttribute( 'role', 'combobox' );
		input.setAttribute( 'aria-autocomplete', 'list' );
		input.setAttribute( 'aria-expanded', 'false' );
		input.setAttribute( 'aria-controls', uid + '_list' );
		input.setAttribute( 'autocomplete', 'off' );
		input.setAttribute( 'spellcheck', 'false' );
		input.placeholder = 'Type a country name or code';

		menu.id     = uid + '_list';
		menu.hidden = true;
		menu.setAttribute( 'role', 'listbox' );
		menu.setAttribute( 'aria-label', 'Countries' );

		status.setAttribute( 'aria-live', 'polite' );

		box.appendChild( input );
		box.appendChild( menu );
		wrap.appendChild( chips );
		wrap.appendChild( box );
		wrap.appendChild( status );
		wrap.classList.add( 'is-enhanced' );

		// The original box keeps carrying the value to the server.
		field.hidden = true;
		field.setAttribute( 'aria-hidden', 'true' );
		field.tabIndex = -1;
		if ( label ) {
			label.setAttribute( 'for', input.id );
		}

		function store() {
			field.value = chosen.join( ', ' );
		}

		function drawChips() {
			chips.textContent = '';
			chosen.forEach( function ( code ) {
				var item   = el( 'li', 'tfwp-chip' );
				var remove = el( 'button', 'tfwp-chip-x' );

				item.appendChild( el( 'span', 'tfwp-chip-name', names[ code ] || code ) );
				item.appendChild( el( 'span', 'tfwp-chip-code', code ) );

				remove.type = 'button';
				remove.setAttribute( 'aria-label', 'Remove ' + ( names[ code ] || code ) );
				remove.appendChild( el( 'span', '', '×' ) ).setAttribute( 'aria-hidden', 'true' );
				remove.addEventListener( 'click', function () {
					drop( code );
					input.focus();
				} );

				item.appendChild( remove );
				chips.appendChild( item );
			} );
			chips.hidden = ! chosen.length;
		}

		function add( code ) {
			if ( ! names[ code ] || -1 !== chosen.indexOf( code ) ) {
				return false;
			}
			chosen.push( code );
			chosen.sort();
			store();
			drawChips();
			status.textContent = names[ code ] + ' added.';
			return true;
		}

		function drop( code ) {
			var at = chosen.indexOf( code );
			if ( -1 === at ) {
				return;
			}
			chosen.splice( at, 1 );
			store();
			drawChips();
			status.textContent = ( names[ code ] || code ) + ' removed.';
			if ( ! menu.hidden ) {
				draw();
			}
		}

		function setActive( index ) {
			var options = menu.querySelectorAll( '[role="option"]' );
			active = index;
			Array.prototype.forEach.call( options, function ( option, at ) {
				option.classList.toggle( 'is-active', at === index );
			} );
			if ( index >= 0 && options[ index ] ) {
				input.setAttribute( 'aria-activedescendant', options[ index ].id );
				if ( options[ index ].scrollIntoView ) {
					options[ index ].scrollIntoView( { block: 'nearest' } );
				}
			} else {
				input.removeAttribute( 'aria-activedescendant' );
			}
		}

		function draw() {
			shown = search( list, aliases, input.value );
			menu.textContent = '';

			if ( ! shown.length ) {
				menu.appendChild( el( 'li', 'tfwp-combo-none', 'No country matches "' + input.value + '".' ) );
			}

			shown.forEach( function ( country, index ) {
				var option = el( 'li', 'tfwp-combo-item' );
				var taken  = -1 !== chosen.indexOf( country.code );

				option.id = uid + '_opt_' + country.code;
				option.setAttribute( 'role', 'option' );
				option.setAttribute( 'aria-selected', taken ? 'true' : 'false' );
				option.appendChild( el( 'span', 'tfwp-combo-name', country.name ) );
				if ( taken ) {
					option.appendChild( el( 'span', 'tfwp-combo-taken', 'Added' ) );
				}
				option.appendChild( el( 'span', 'tfwp-combo-code', country.code ) );

				// mousedown, not click, so the input does not lose focus first.
				option.addEventListener( 'mousedown', function ( event ) {
					event.preventDefault();
					pick( index );
				} );
				menu.appendChild( option );
			} );

			menu.hidden = false;
			input.setAttribute( 'aria-expanded', 'true' );
			setActive( shown.length && '' !== input.value ? 0 : -1 );
		}

		function close() {
			menu.hidden = true;
			input.setAttribute( 'aria-expanded', 'false' );
			setActive( -1 );
		}

		function pick( index ) {
			var country = shown[ index ];
			if ( ! country ) {
				return;
			}
			if ( -1 !== chosen.indexOf( country.code ) ) {
				drop( country.code );
			} else {
				add( country.code );
			}
			input.value = '';
			draw();
		}

		// "CN, RU, KP" typed or pasted in one go.
		function takeCodes( text ) {
			var parts = String( text ).toUpperCase().split( /[\s,;]+/ );
			var every = parts.length > 0;
			var codes = [];

			parts.forEach( function ( part ) {
				if ( '' === part ) {
					return;
				}
				if ( /^[A-Z]{2}$/.test( part ) && names[ part ] ) {
					codes.push( part );
				} else {
					every = false;
				}
			} );

			if ( ! every || ! codes.length ) {
				return false;
			}
			codes.forEach( add );
			return true;
		}

		input.addEventListener( 'input', function () {
			// A separator after a code means "that one, next".
			if ( /[\s,;]$/.test( input.value ) && takeCodes( input.value ) ) {
				input.value = '';
			}
			draw();
		} );

		input.addEventListener( 'paste', function ( event ) {
			var text = ( event.clipboardData || window.clipboardData ).getData( 'text' );
			if ( takeCodes( text ) ) {
				event.preventDefault();
				input.value = '';
				draw();
			}
		} );

		input.addEventListener( 'focus', draw );
		input.addEventListener( 'click', function () {
			if ( menu.hidden ) {
				draw();
			}
		} );
		input.addEventListener( 'blur', close );

		input.addEventListener( 'keydown', function ( event ) {
			var key = event.key;

			if ( 'ArrowDown' === key || 'ArrowUp' === key ) {
				event.preventDefault();
				if ( menu.hidden ) {
					draw();
				}
				if ( shown.length ) {
					setActive( ( active + ( 'ArrowDown' === key ? 1 : -1 ) + shown.length ) % shown.length );
				}
			} else if ( 'Enter' === key ) {
				// Never let Enter in this box submit the whole settings form.
				if ( ! menu.hidden && active >= 0 ) {
					event.preventDefault();
					pick( active );
				} else if ( '' !== input.value ) {
					event.preventDefault();
					if ( takeCodes( input.value ) ) {
						input.value = '';
						draw();
					}
				}
			} else if ( 'Escape' === key ) {
				if ( ! menu.hidden ) {
					event.preventDefault();
					close();
				}
			} else if ( 'Backspace' === key && '' === input.value && chosen.length ) {
				drop( chosen[ chosen.length - 1 ] );
			}
		} );

		// Start from what is stored.
		String( field.value ).toUpperCase().split( /[\s,;]+/ ).forEach( function ( code ) {
			if ( names[ code ] && -1 === chosen.indexOf( code ) ) {
				chosen.push( code );
			}
		} );
		chosen.sort();
		store();
		drawChips();
		status.textContent = '';
	}

	/* -------------------------------------------------------- "i" panels */

	function helpPanels() {
		var open = null;

		// Keep the panel inside the window: it normally hangs to the right
		// of the button, and flips to the left near the right-hand edge.
		function place( help ) {
			var panel = help.querySelector( '.tfwp-help-pop' );
			var rect;

			help.classList.remove( 'is-flipped' );
			rect = panel.getBoundingClientRect();
			if ( rect.width && rect.right > document.documentElement.clientWidth - 8 ) {
				help.classList.add( 'is-flipped' );
			}
		}

		function shut() {
			if ( open ) {
				open.classList.remove( 'is-open' );
				open.querySelector( '.tfwp-help-btn' ).setAttribute( 'aria-expanded', 'false' );
				open = null;
			}
		}

		Array.prototype.forEach.call( document.querySelectorAll( '.tfwp-help' ), function ( help ) {
			var button = help.querySelector( '.tfwp-help-btn' );

			button.addEventListener( 'click', function ( event ) {
				var was = help === open;
				event.preventDefault();
				event.stopPropagation();
				shut();
				if ( ! was ) {
					help.classList.add( 'is-open' );
					button.setAttribute( 'aria-expanded', 'true' );
					open = help;
					place( help );
				}
			} );

			help.addEventListener( 'mouseenter', function () {
				place( help );
			} );
		} );

		document.addEventListener( 'click', function ( event ) {
			if ( open && ! open.contains( event.target ) ) {
				shut();
			}
		} );

		document.addEventListener( 'keydown', function ( event ) {
			if ( 'Escape' === event.key && open ) {
				var button = open.querySelector( '.tfwp-help-btn' );
				shut();
				button.focus();
			}
		} );
	}

	/* ------------------------------------------- block list or allow list */

	// Marks which of the two country lists is in use as the choice changes,
	// before the settings are saved.
	function countryLists() {
		var radios = document.querySelectorAll( 'input[name="tfwp_country_mode"]' );
		var rows   = document.querySelectorAll( '[data-tfwp-country-list]' );

		function mark() {
			var mode = '';
			Array.prototype.forEach.call( radios, function ( radio ) {
				if ( radio.checked ) {
					mode = radio.value;
				}
			} );
			Array.prototype.forEach.call( rows, function ( row ) {
				row.classList.toggle( 'is-in-use', row.getAttribute( 'data-tfwp-country-list' ) === mode );
			} );
		}

		Array.prototype.forEach.call( radios, function ( radio ) {
			radio.addEventListener( 'change', mark );
		} );
	}

	/* ------------------------------------------------- destructive actions */

	// A form that loses something says what, and asks first.
	function confirmations() {
		Array.prototype.forEach.call( document.querySelectorAll( 'form[data-tfwp-confirm]' ), function ( form ) {
			form.addEventListener( 'submit', function ( event ) {
				if ( ! window.confirm( form.getAttribute( 'data-tfwp-confirm' ) ) ) {
					event.preventDefault();
				}
			} );
		} );
	}

	function start() {
		// With this file running, the panels open by click rather than by
		// keyboard focus, so Escape can close one without moving the focus.
		Array.prototype.forEach.call( document.querySelectorAll( '.tfwp' ), function ( screen ) {
			screen.classList.add( 'tfwp-js' );
		} );
		Array.prototype.forEach.call( document.querySelectorAll( '[data-tfwp-countries]' ), countryPicker );
		countryLists();
		helpPanels();
		confirmations();
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', start );
	} else {
		start();
	}
}() );
