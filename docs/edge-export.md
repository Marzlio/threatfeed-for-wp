# Edge export

PHP blocking works, but it costs a full WordPress bootstrap to turn a request
away. The exporter pushes the same blocklist out to the edge, where a drop is
free. It is off by default, runs only from cron and WP-CLI, and never touches a
visitor request.

Both targets convert each stored range back into the *tightest* set of CIDRs
covering exactly that range. Rounding out to a wider block would deny innocent
addresses with no application-level appeal, which is the worst failure this
feature can have. Blocks broader than the configured minimum prefix (`/8` for
IPv4 by default) are dropped rather than emitted.

## nginx

1. Enable the `nginx` target in **Threatfeed → Settings**.
2. Choose a path **outside the document root**. The default is under
   `wp-content/uploads/threatfeed-wp/`, which is web-served; the plugin drops an
   Apache-style deny file there, which does nothing on nginx. Set the path in
   `wp-config.php`. This is the only place it can be set: it is not a setting on
   the admin screen, so that nobody who can write the database can choose where
   the plugin creates files.

   ```php
   define( 'TFWP_EXPORT_NGINX_PATH', '/etc/nginx/conf.d/tfwp-deny.conf' );
   ```

   The directory has to be writable by the user running the export.
3. Add the include to an `http` or `server` block — this is not automated, and
   the export does nothing until you do it:

   ```nginx
   server {
       # ...
       include /etc/nginx/conf.d/tfwp-deny.conf;
   }
   ```

4. Test and reload:

   ```sh
   nginx -t && systemctl reload nginx
   ```

**nginx only re-reads its configuration on reload.** Rewriting the include
changes nothing on its own, so a scheduled export needs a matching scheduled
reload or the edge list goes stale within a day. The export runs as the web
server user and the reload needs root, so they are usually two entries:

```cron
# as www-data
30 4 * * * cd /var/www/example.com && /usr/local/bin/wp tfwp export --target=nginx --quiet

# as root
40 4 * * * /usr/sbin/nginx -t && /bin/systemctl reload nginx
```

The file is written to a temporary name in the same directory and renamed into
place, so nginx never parses a half-written include: a rename on one filesystem
is atomic, and a truncated include is a syntax error that would make your next
reload fail.

## Cloudflare

The list and any rule referencing it must **already exist** in Cloudflare; the
export only ever replaces the list's items.

```php
define( 'TFWP_CF_API_TOKEN', '...' );   // rules-list write permission
define( 'TFWP_CF_ACCOUNT_ID', '...' );
define( 'TFWP_CF_LIST_ID', '...' );
```

Then enable the `cloudflare` target. Points to know:

- The free-plan ceiling is 10,000 items, and Cloudflare rejects an over-limit
  bulk replace **outright** rather than truncating it, so the cap is enforced
  locally. When the blocklist does not fit, the broadest blocks are kept, because
  a slot spent on a `/24` denies 256 times what a slot spent on one host does.
- The replace is asynchronous. A successful export means *accepted*, not *live*,
  and the receipt is an operation id:

  ```sh
  wp tfwp export-status --target=cloudflare
  ```

- The export refuses to replace the list with an empty set, since an empty result
  almost always means the blocklist has not synced yet rather than that there is
  nothing to block.

Always dry-run first — it produces the counts and a preview without writing or
calling anything:

```sh
wp tfwp export --dry-run
```
