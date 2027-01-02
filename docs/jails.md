# Jails

A jail watches for one kind of attack. It counts hits per address, and when the
count passes a threshold inside a time window it bans the address on this site
and reports it to Threatfeed. The idea is fail2ban's, applied inside WordPress.

Jails are how one site's detection protects the others: a reported address
that a second site also reports reaches the shared feed.

## The six jails

| Jail | Counts | Bans after | Ban lasts | On by default |
|---|---|---|---|---|
| Failed logins (`login_fail`) | Failed authentication from the login form, XML-RPC and application passwords | 5 in 5 minutes | 1 hour | Yes |
| XML-RPC abuse (`xmlrpc_abuse`) | XML-RPC calls, weighting `system.multicall` batches and pingbacks far above ordinary calls | 30 in 5 minutes | 1 hour | Yes |
| Probe scanning (`path_scan`) | 404s for known probe paths: exposed configuration, version control directories, database tools, webshell filenames | 4 in 10 minutes | 6 hours | Yes |
| Username enumeration (`user_enum`) | `?author=N` redirect probes and anonymous requests to the REST users endpoint | 5 in 10 minutes | 6 hours | Yes |
| REST API abuse (`rest_abuse`) | Anonymous requests rejected by endpoints that need authentication, weighting writes above reads | 10 in 5 minutes | 1 hour | Yes |
| Request rate (`rate_limit`) | Every request from a visitor who is not signed in | 240 in 1 minute | 10 minutes | No |

The numbers are the defaults. All of them can be changed under **Threatfeed →
Settings → Jails**, and current activity is on the **Login security** tab.

## How a ban is reached

- **Hits are weighted.** One XML-RPC multicall can carry hundreds of login
  attempts, so it is worth more than one ordinary call. The threshold is
  compared with the total weight, not the number of requests.
- **The request that trips a jail is refused.** While the site and the jail
  enforce, the hit that earns a ban gets the same 403 a banned address gets,
  rather than being served first. Monitor mode refuses nothing, and neither do
  the kill switch, the allowlist or a signed-in administrator. A hit that is
  only counted after the response has gone out cannot be refused; the next
  request is.
- **Only the window counts.** Hits older than the window are ignored when
  judging, though they are kept for a few days so the admin screens can show
  them.
- **Repeat offenders are banned for longer.** Each time an address is banned
  again its ban is multiplied by the escalation factor (4 by default), up to
  the maximum ban (7 days by default, 1 day for the rate limit).
- **IPv6 is counted by network.** An IPv6 visitor is counted as their /64, so
  one subscriber cannot spread an attack across addresses. See
  [IPv6 visitors](proxies.md#ipv6-visitors-are-counted-by-64).

## What a jail never does

- Ban a signed-in administrator or an address on the allowlist.
- Ban a private or reserved address. If visitors are resolving to one, the
  trusted-proxy settings are wrong, and the overview says so. See
  [Visitor addresses and trusted proxies](proxies.md).
- Ban anyone while the site, or that jail, is in monitor mode. It records
  `jail_would_ban` in the activity log instead.

## Monitor only, per jail

Each jail has a *Monitor only* tick box. It pins that one jail to recording
while the rest of the site enforces, which is what you want for a detector that
turns out to be noisy on a particular site: an integration that hammers the
REST API, say. Fix or allowlist the cause, then untick it.

## Reporting

When a jail bans an address, the ban is queued and sent to your Threatfeed
server within a few minutes, with the kind of attack and a short reason.

- Reports go through the server's approval queue before they affect a feed.
- A hit that stays under the threshold is never reported.
- Reporting works in monitor mode too: a site that only watches is still a
  useful sensor.
- Switch it off under Settings → *Report attackers upstream*.

The queue and the last send are on **Sync and reporting**.

## The rate limit

The sixth jail is different in three ways.

- **It is off by default.** Set the threshold above your busiest real visitor
  first, and run it as *Monitor only* for a few days to see who would be caught.
- **It bans locally only.** Speed alone is not evidence of an attack, so a rate
  limit ban is not reported to Threatfeed.
- **Verified search engine crawlers are exempt.** A crawler that proves who it
  is by reverse DNS is not counted.

Signed-in visitors are never counted, so an editor working quickly in the admin
cannot trip it.

## Banning and unbanning by hand

- **Ban an address** on the Firewall tab bans it on this site for the number
  of days you give, even in monitor mode. A manual ban stays on this site and
  is not reported.
- **Unban** in the banned addresses table lifts a ban. It also clears the
  address's recorded hits and strike count, so it does not walk straight back
  into the same threshold.
- From a shell: `wp tfwp ban <ip>` and `wp tfwp unban <ip>`. The full command
  list is in [Running it](operations.md#wp-cli).

## When a jail is too eager

1. Find the address in **Activity** and look at the reason and the kind of request.
2. If it is something you run (a monitor, a payment callback, an office
   address), add it to the allowlist.
3. If the jail is simply too strict for this site, raise its threshold or
   lengthen its window under Settings.
4. If you need time to work it out, tick *Monitor only* for that jail.
