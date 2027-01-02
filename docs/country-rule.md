# Country rule

![The Country rule settings: two lists, with a picker that finds countries as you type](images/country-rule.png)

"Nobody in this business logs in from outside the country" is a rule many
small sites can honestly state, and it removes most credential stuffing at a
stroke. The country rule decides who gets in by country. It has two lists, kept
separately, and uses one of them at a time:

- **Block list.** The countries on it are refused. Everyone else is let in.
- **Allow list.** Only the countries on it are let in, and every other country
  is refused. This is the stricter, "deny by default" rule.

The rule is off while the list in use is empty.

## What you set

Under **Threatfeed → Settings → Country rule**:

1. **List in use.** The block list or the allow list. Switching changes which
   one the rule uses and leaves both lists as they are, so you can go back
   without retyping anything. See
   [Letting only some countries in](#letting-only-some-countries-in).
2. **Block list** and **Allow list.** Each is marked *In use* or *Not in use*.
   Start typing a country's name or its
   two-letter code and choose it from the list: typing `R` lists Romania,
   Russia, Rwanda and the others that start with R. Each country you choose
   becomes a tag you can remove again. Leave it empty to switch the rule off.
   All 250 codes are on the [Country codes](country-codes.md) page.
3. **Country not known.** Only for the allow list: whether a visitor
   whose country is not known is turned away too. Off by default.
4. **Where the country comes from.** One of three sources, described below.
5. **Applies to.** The login paths only (logins, XML-RPC and REST writes), or
   every request.
6. **Comments and contact forms.** Off by default. See
   [Comments and contact forms](#comments-and-contact-forms).

The current state is shown on the **Firewall** tab, under Rules.

## Comments and contact forms

The login-paths scope does not include a comment or a contact form, which are
ordinary posts to the site. Tick **Comments and contact forms** to add them
while *Applies to* stays on the login paths. Every request already includes
them.

Covered when it is a `POST` to:

- `wp-comments-post.php` or `wp-trackback.php`;
- `admin-ajax.php` with the submit action of WPForms, Ninja Forms, Fluent
  Forms, Forminator, Elementor Pro or Formidable;
- any page, carrying the form field of Contact Form 7, WPForms, Gravity Forms,
  Formidable or Jetpack.

A form submitted over the REST API, as Contact Form 7 normally does, is a REST
write and is covered by the login paths already. A form plugin that is not in
this list is not recognised; `tfwp_country_form_request` lets a site add one.

With the Threatfeed server as the source, the plugin asks the server about each
address that posts, as it does for a login. An address the server lists is then
turned away as well, and ordinary page views are still never looked up.
Cloudflare or your web server as the source needs no such call.

## Where the country comes from

The plugin carries no geolocation database of its own. It learns a visitor's
country from one of three places, and which one you can use depends on how the
site is hosted.

| Source | Covers | Use it when | Setup |
|---|---|---|---|
| Threatfeed server | Logins, XML-RPC and REST writes | Any site. This is the default. | None |
| Cloudflare | Every request | The site is proxied through Cloudflare | Choose it on the Settings screen |
| My web server | Every request | You run nginx or Apache and can add a GeoIP module | Module, database and one line of web server configuration |

Each option on the Settings screen shows **Seen on this request** with the
country it found, or **Not seen on this request**. That tells you, before you
save, whether the source is actually arriving. If you choose a source that is
not arriving, the save goes through with a warning.

### Threatfeed server

A login, an XML-RPC call or a REST write is already checked against the
Threatfeed server, and the answer says which country the address is in. That
costs nothing extra and needs no setup.

The limit is that ordinary page views are never looked up, so their country is
never known. With this source, setting *Applies to* to every request still only
acts on the login paths, and the screen warns you of that.

### Cloudflare

Cloudflare adds a `CF-IPCountry` header to every request it passes to your
site, on every plan. Cloudflare does not block anyone here: it only states the
country, and the plugin compares it with your list.

1. In the Cloudflare dashboard, confirm the site is proxied (orange cloud) and
   that **IP Geolocation** is on. It is on by default.
2. Make sure the plugin sees real visitor addresses, not Cloudflare's, and that
   Cloudflare's ranges are in `TFWP_TRUSTED_PROXIES`. The header is ignored
   without that. See the
   [Cloudflare example](proxies.md#worked-example-behind-cloudflare).
3. On the Settings screen, choose **Cloudflare**. It should read *Seen on this
   request* with your own country.
4. Restrict the origin server to Cloudflare. Allow ports 80 and 443 only from
   [Cloudflare's address ranges](https://www.cloudflare.com/ips/) on the host
   firewall. See [Why the origin must be closed](#why-the-origin-must-be-closed).

### My web server

A GeoIP module in the web server looks up each visitor's country and hands it
to PHP. This needs access to the web server's configuration, so it suits a
server you run, not shared hosting.

**nginx**, with the GeoIP2 module (`ngx_http_geoip2_module`; the
`libnginx-mod-http-geoip2` package on Debian and Ubuntu) and a country database
on the host:

```nginx
# In the http block.
geoip2 /etc/nginx/geoip/GeoLite2-Country.mmdb {
    $tf_country country iso_code;
}
```

```nginx
# In the location that passes PHP to FastCGI, with the other fastcgi_param lines.
fastcgi_param TF_COUNTRY $tf_country;
```

If nginx is a reverse proxy in front of another web server, send a header
instead. `proxy_set_header` replaces anything the visitor sent under that name:

```nginx
proxy_set_header X-Country-Code $tf_country;
```

**Apache**, with `mod_maxminddb`:

```apache
MaxMindDBEnable On
MaxMindDBFile COUNTRY_DB /etc/apache2/geoip/GeoLite2-Country.mmdb
MaxMindDBEnv TF_COUNTRY COUNTRY_DB/country/iso_code
```

Then on the Settings screen choose **My web server** and enter the name you
used: `TF_COUNTRY` for the server variable, or `X-Country-Code` for the header.
`TF_COUNTRY` is the default.

Two things to keep in mind:

- **Prefer a server variable to a header.** A visitor cannot set a FastCGI
  parameter or an Apache environment variable. A header is safe only if the web
  server overwrites it on every request.
- **Keep the database current.** Addresses change country more often than you
  would expect. Refresh the file at least monthly.

The country database is yours to obtain. MaxMind's free GeoLite2 Country file
is a common choice; read its licence before you use it.

### Setting it in wp-config.php instead

`TFWP_COUNTRY_HEADER` names the header or server variable directly:

```php
define( 'TFWP_COUNTRY_HEADER', 'CF-IPCountry' );
```

When it is defined it decides the source, and the choice on the Settings
screen is shown but cannot be changed. Use it when you want the source fixed in
a file that the database cannot override.

## Checking that it works

1. Open **Threatfeed → Settings**. The source you chose should read *Seen on
   this request* with your own country code.
2. Try to add your own country to the list and save. It is refused, and the
   message names the country. That proves the country is arriving and being
   read.
3. Test an address from a listed country under **Firewall → Test an
   address**. For Cloudflare and web server sources the tester can only judge
   the country of the address making the current request, so the real proof is
   the activity log: blocked requests show `Country rule: XX` as the reason.
4. Run in [monitor mode](getting-started.md) first if you are unsure. The log
   then shows `would-block` entries for the rule without turning anyone away.

## Letting only some countries in

Under **List in use** choose the allow list, and put the countries your users
connect from on the **Allow list**. Your block list is kept as it is and simply
not used.
A request from any other country is refused with the usual 403 page, and the
activity log records it as, for example, `Country rule: RU is not an allowed
country`.

This suits a site whose users are all in known places: a company intranet, a
shop that sells in one country, a members' site. Used on the login paths it
removes almost all login attacks, because they come from everywhere.

What to know before switching it on:

- **Your own country is added for you.** If the country you are connecting from
  is not on the allow list when you save, it is added, with a message saying so.
- **An empty allow list is still "off".** It never means "let nobody in", and
  the save says so.
- **The lists do not mix.** A country on the block list is never treated as
  allowed, and switching back to the block list brings back exactly what was
  there.
- **Travellers are refused.** A user abroad cannot sign in until their country
  is added. Signed-in administrators and allowlisted addresses always get in,
  so an administrator who is already signed in can add it.
- **For the whole site, think about who else visits.** With *Applies to* set to
  every request, search engines, link previews when someone shares a page,
  payment callbacks and uptime monitors are refused too, unless their country
  is listed or their addresses are on the allowlist. Most of them connect from
  the United States. Keep the rule on the login paths unless the site is
  private.
- **Country data is not exact.** A user on a VPN or a roaming mobile network
  can appear to be somewhere else.

### Country not known

By default a visitor whose country cannot be worked out is let in, even with
the allow list in use. That keeps the site working when the country is
missing.

Ticking **Country not known** turns those visitors away too, so that nobody
gets in without a stated country. It has three conditions:

1. It only applies while the allow list is in use.
2. It needs Cloudflare or your web server as the source. With the Threatfeed
   server as the source the country is missing whenever that server cannot be
   reached, and every login would be refused; the Settings screen will not let
   you switch it on.
3. Your own request must carry a country when you save. If it does not, it is
   left off, because you would have locked yourself out.

Requests from private and loopback addresses, which is the server talking to
itself, are never refused for having no country.

If the country ever stops arriving (Cloudflare paused, a GeoIP module removed),
every visitor without one is refused until it is back. The way out is the
[kill switch](firewall.md#the-kill-switch), or unticking the box while signed
in as an administrator.

## What the rule will not do

- **It never blocks you.** The country you are connecting from is removed from
  the block list when you save, and added to the allow list when that is the
  one in use. Either way a message says so.
- **It does not block an unknown country unless you ask it to.** If the country
  of an address cannot be worked out, the request is let through, except with
  [Country not known](#country-not-known) ticked.
- **It never blocks the allowlist or signed-in administrators.**
- **It does not report anyone.** A country block is counted on this site and is
  not sent to Threatfeed as an attack: where someone lives is not evidence of
  one.

## Why the origin must be closed

Anyone who can reach the server directly can send `CF-IPCountry: ZA` by hand.
So a country that arrives in a request header is only believed when the
connection comes from a proxy listed in `TFWP_TRUSTED_PROXIES`. From anywhere
else it is ignored and the visitor's country is not known. A server variable
set by nginx or Apache cannot be sent by a visitor and is read as it is.

If your web server has already replaced the proxy's address with the visitor's
(Apache `mod_remoteip`, nginx `real_ip`), PHP never sees the proxy. Where that
server only lets the proxy set the header, say so in `wp-config.php`:

```php
define( 'TFWP_COUNTRY_HEADER_TRUSTED', true );
```

Closing the origin to everything but your proxy's address ranges is still worth
doing: it stops a direct visitor going round the proxy's other protections.

## Choosing countries

- Start with the login paths. Blocking a country from logging in affects almost
  no legitimate visitor on most sites. Blocking it from reading the site turns
  away customers, search engines hosted there, and services you may depend on.
- Before listing a country for the whole site, check where your payment
  provider, uptime monitor and any other callbacks come from, and put them on
  the allowlist.
- Country data is not exact. Addresses used by VPNs, mobile networks and cloud
  providers are often registered in a different country from the person using
  them.

## Troubleshooting

**The rule is on but nothing is blocked.** Look at the Firewall tab. If it
says the request carried no country, the source is not arriving: the site is
not proxied through Cloudflare, the web server is not setting the variable, or
the name on the Settings screen does not match the one in the web server
configuration.

**It works on the login page but not elsewhere.** The source is the Threatfeed
server, which only knows the country on the login paths. Choose Cloudflare or
your web server.

**The source cannot be changed.** `TFWP_COUNTRY_HEADER` is defined in
`wp-config.php`. Remove it to choose on the screen.

**Every visitor has the same country.** The plugin is seeing the proxy's
address, or the web server is looking up the proxy's address. Fix the
[trusted-proxy settings](proxies.md), and in nginx make sure the real-IP module
runs before the GeoIP lookup.
