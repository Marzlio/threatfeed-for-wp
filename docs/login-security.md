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

**Login challenge.** With `TFWP_TURNSTILE_SITE_KEY` and `TFWP_TURNSTILE_SECRET`
set, Threatfeed → Settings → *Login protection* can put a Cloudflare Turnstile challenge on the login
form. If Cloudflare cannot be reached the login is allowed: an outage must not
lock everyone out.

**Messages.** By default a failed login says the same thing whether the
username exists or not, shows how many attempts are left before the address is
banned, and a banned visitor is told for how long.
