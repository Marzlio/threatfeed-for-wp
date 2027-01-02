# Known vulnerabilities

Once a day, and shortly after anything is installed or updated, the plugin
sends the names and versions of WordPress, the installed plugins and the
installed themes to your Threatfeed server, which answers with the published
vulnerabilities that affect those versions. Findings appear on the status
screen, the dashboard widget and as an admin notice, with the version that
fixes each one where there is one. An email on new findings is optional.

Commercial and private plugins and themes are sent too, along with the site's
hostname. Two things are left out: anything whose header declares an update
source other than wordpress.org, and anything listed under Threatfeed →
Settings → *Leave out of the check*. The server asks the public
WPVulnerability database and caches the answers; your sites never contact it
directly. `wp tfwp vulnerabilities --check` asks now. Switch the whole thing off
under Threatfeed → Settings.

The check covers at most 300 plugins and 100 themes, and needs a version number
and a folder name made of letters, digits, dots, hyphens and underscores. The
vulnerabilities screen says how many items were not checked for one of those
reasons. That count stays on the site.

**Only send approved software** (off by default) narrows this. The check then
sends WordPress, the plugins and themes that wordpress.org hosts, and the folder
names listed under *Approved for the check*. Private and commercial packages with
no Update URI stay on the site, waiting updates included, and the
vulnerabilities screen lists them. "Hosted on wordpress.org" comes from the
header's Update URI or from WordPress's own stored update check, so on a site
that has not checked for updates yet, only approved ones are sent. A private
plugin that shares its folder name with one on wordpress.org can be counted as
hosted there by WordPress; list it under *Leave out of the check*.

Where one of those items, or WordPress itself, has an update waiting, the check
also sends its kind, folder name, display name, installed version and new
version (up to 200). This comes from the update information WordPress already
holds; the check starts no update check of its own.
