# Login security

Three things protect the login form beyond the jails: two-factor codes, an optional challenge, and messages that do not give usernames away. The jails that count failed logins are described in [Jails](jails.md).

**Two-factor codes.** Any user can switch it on for their own account under
Users → Profile: scan the code with an authenticator app, confirm with one
code, keep the ten backup codes. From then on the login form asks for a code.
Standard TOTP, so any authenticator works. Secrets are encrypted in the
database and backup codes are stored as hashes.

- Application passwords are not asked for a code; that is what they are for.
  XML-RPC and REST logins with the account's real password are refused for an
  enrolled user, with a message saying to use an application password.
- Ten wrong codes lock the second step for that account for fifteen minutes.
- Lost authenticator: `wp tfwp twofactor disable <user>`, or
  `define( 'TFWP_DISABLE_2FA', true );` in `wp-config.php` to get in and fix it.
- The firewall kill switch does not stop codes being asked for. Only
  `TFWP_DISABLE_2FA` does.
- Switching two-factor off on a profile, or making new backup codes, needs a
  current code: your own, or for another person's account your own if you use
  two-factor. Nobody is made to enrol.

The two-factor marker on the Overview and the Login tab is green only when every
administrator (every role with `manage_options`, and super admins on a network)
has it on. Otherwise it is amber and says how many do.

**Login challenge.** With `TFWP_TURNSTILE_SITE_KEY` and `TFWP_TURNSTILE_SECRET`
set, Threatfeed → Settings → *Login protection* can put a Cloudflare Turnstile challenge on the login
form. If Cloudflare cannot be reached the login is allowed: an outage must not
lock everyone out.

**Messages.** By default a failed login says the same thing whether the
username exists or not, shows how many attempts are left before the address is
banned, and a banned visitor is told for how long.

## XML-RPC

WordPress answers XML-RPC at `xmlrpc.php`, a second way to try a username and
password. While it accepts logins, the **Firewall** and **Login security** tabs
say so.

**Turn off XML-RPC** under Settings → *Login protection* is off by default. It
sets the WordPress `xmlrpc_enabled` filter to false, which refuses every method
that needs a login. What stops working: Jetpack, the WordPress mobile apps, and
publishing tools and integrations that post over XML-RPC.

It does not remove `xmlrpc.php`. Methods that need no login, pingbacks among
them, are still answered and still counted by the XML-RPC abuse jail. A refused
login never reaches the password check, so the failed-login jail has nothing to
count for it. The kill switch turns this setting off with the rest.

## Username listings

Two requests turn a user's number into a login name: `?author=1`, and the REST
users listing at `/wp-json/wp/v2/users`. The username enumeration
[jail](jails.md) counts them and bans an address that keeps asking.

**Close username listings** under Settings → *Login protection* is off by
default. Switched on, it refuses the first request too:

- `?author=N` from a signed-out visitor is answered "not found" (404).
- A signed-out `GET` of `/wp-json/wp/v2/users`, or of one user by number, is
  refused (401). This includes the author details other REST answers embed.

Signed-in users are not affected, and the jail goes on counting. A theme or
block that lists authors for visitors from the REST API stops showing them.
With plain permalinks, `?author=N` is the address of the author page itself, so
those pages stop working for signed-out visitors.

Other places a name can show are not closed by this: pretty author pages
(`/author/name/`), the users sitemap (`wp-sitemap-users-1.xml`), oEmbed answers,
feeds and whatever the theme prints beside a post. The kill switch turns this
setting off with the rest.
