# Visitor addresses and trusted proxies

Everything the plugin does is a decision about an address, so it has to see the visitor's real one. Behind a CDN or a reverse proxy that takes configuration. Getting it wrong either blocks everyone or protects no one.

## Trusted proxies (read this one)

This is the highest-risk piece of configuration in the plugin, and it fails in
**both** directions.

The rule is the one Caddy and nginx use server-side: a forwarded header is
trusted only when the socket peer (`REMOTE_ADDR`) is itself a declared proxy.
With no proxies declared, `REMOTE_ADDR` is the client and any forwarded header is
treated as an unverifiable claim, which is the only safe default.

### If you trust too much

Reading a forwarded header without checking the peer lets **any** visitor claim
any address. That is two problems, not one:

- An attacker sets the header to something else and every jail counts their
  attempts against an innocent address, so they are never banned.
- The innocent address is then banned locally *and reported upstream*, which is
  how you end up nominating your own customers, or `8.8.8.8`, to a shared feed.

The plugin will not do this unless you tell it to: `TFWP_CLIENT_IP_HEADER` alone
does nothing, because the header is only read for a peer inside
`TFWP_TRUSTED_PROXIES`. Never put `0.0.0.0/0` in that list.

### If you trust too little

Behind a CDN or a load balancer, every request arrives from the same handful of
edge addresses. Without a trusted-proxy configuration, every visitor resolves to
the edge, so:

- All traffic is counted against one address, thresholds are reached in seconds,
  and the first jail trip bans **the edge itself**. In enforce mode that takes
  the whole site off the internet for everybody.
- Where the proxy is local (nginx on `127.0.0.1`, or a container network on
  `10.0.0.0/8`), the resolved address is private instead. The jails refuse to act
  on a non-public address, so nothing is banned — but nothing is *ever* banned,
  and the plugin looks healthy while every jail is useless. The symptom is
  `jail_skipped_private` in the decision log.

### Worked example: behind Cloudflare

Cloudflare terminates the connection, so `REMOTE_ADDR` is a Cloudflare address
and the real client is in `CF-Connecting-IP`.

```php
// Keep this list current: https://www.cloudflare.com/ips/
define( 'TFWP_TRUSTED_PROXIES', '173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32' );
define( 'TFWP_CLIENT_IP_HEADER', 'CF-Connecting-IP' );
```

If your origin also sits behind a local nginx or a container proxy, add that too,
because the peer the plugin actually sees is the *last* hop:

```php
// The local proxy first, then every Cloudflare range as above.
define(
	'TFWP_TRUSTED_PROXIES',
	'127.0.0.1,10.0.0.0/8,173.245.48.0/20,103.21.244.0/22' // ...and the rest
);
define( 'TFWP_CLIENT_IP_HEADER', 'X-Forwarded-For' );
```

With `X-Forwarded-For` the chain is walked right to left, discarding hops that
are themselves trusted; the first address that is not one of yours is the client.
Prefer `CF-Connecting-IP` when Cloudflare is the only proxy: it carries exactly
one address and cannot be extended by the visitor.

### Worked example: not behind a proxy

A site served directly by Apache, nginx or LiteSpeed on the same host needs
**nothing at all**. Do not set either constant:

```php
// No TFWP_TRUSTED_PROXIES, no TFWP_CLIENT_IP_HEADER.
// REMOTE_ADDR is the client, which is the truth in this arrangement.
```

If nginx proxies to PHP-FPM on the same host, that is still not a proxy for these
purposes — `REMOTE_ADDR` is already the real client, because FastCGI passes it
through. You only need the constants when something *terminates the connection*
on the client's behalf.

### Confirming it is right

The plugin records the address it resolved for every decision it makes, so
monitor mode is how you verify this before it can hurt anyone:

1. Leave the site in monitor mode.
2. From a phone on mobile data (a different public address from your office),
   fail a login two or three times.
3. Open **Threatfeed → Status** and look at the decision log. The `Address`
   column should show your phone's public address.

If it shows your CDN's address, or a `10.x`/`172.16.x`/`192.168.x`/`127.0.0.1`
address, the configuration is wrong. Fix it before enforcing.

### Your web server may have already rewritten the address

Everything above assumes `REMOTE_ADDR` is the address your server actually
accepted the connection from. On some hosts it is not, because the web server
rewrote it from a proxy header before PHP started. Apache does this with
`mod_remoteip` (and the older `mod_cloudflare`); nginx does it with the
`realip` module.

This is not something the plugin can detect or undo. By the time any PHP runs,
the substitution has already happened and looks identical to a genuine peer
address. Leaving `TFWP_TRUSTED_PROXIES` unset does not protect you here — it
only stops the plugin from reading headers itself.

The consequence depends on whether the rewrite is configured correctly. Done
properly, with the module trusting only your real CDN ranges, it is fine and
you can leave both `TFWP_TRUSTED_PROXIES` and `TFWP_CLIENT_IP_HEADER` unset:
the server hands PHP the true client address and the plugin uses it. Done
carelessly — a module trusting all private ranges, or trusting
`X-Forwarded-For` from anywhere — any visitor can set that header and choose
which address gets banned.

To find out which you have, check whether an obviously forged header changes
what the plugin sees:

```bash
# From a machine that is not behind your CDN.
curl -s -H 'X-Forwarded-For: 203.0.113.1' https://example.com/ -o /dev/null

# Then, on the server, look at the address the plugin resolved.
wp tfwp status
```

If `203.0.113.1` appears in the decision log for that request, your web server
is trusting forwarded headers from arbitrary clients. Fix that in the server
configuration, not here — restrict `RemoteIPTrustedProxy` (Apache) or
`set_real_ip_from` (nginx) to your CDN's ranges. Until it is fixed, enforcement
is unsafe on that host, because an attacker can pick who gets blocked.

## IPv6 visitors are counted by /64

An IPv6 customer is given at least a /64, and can use a different address in it
for every request. Counting single IPv6 addresses would mean no jail ever
reaches its threshold and no ban ever holds. So for IPv6 the plugin counts,
bans and reports the /64: six failed logins from six addresses in one /64 are
six failed logins from one visitor, and the ban covers the whole /64. Bans are
shown with their prefix, for example `2a01:4f8:aa:bb::/64`, and unbanning any
address in the network lifts it. IPv4 is unchanged.

To group more widely or not at all:

```php
add_filter( 'tfwp_ipv6_prefix', function () { return 56; } );  // 128 turns grouping off
```

The Threatfeed server records IPv6 offenders as /64 networks. With the default, or with
128, reports are sent as before. With a prefix wider than 64, such as the 56 above, IPv6
bans still work on your site but are not reported, because a /56 does not say which /64
the offender was in. IPv4 reports are unaffected.
