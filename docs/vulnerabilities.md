# Known vulnerabilities

Once a day, and shortly after anything is installed or updated, the plugin
sends the names and versions of WordPress, the installed plugins and the
installed themes to your Threatfeed server, which answers with the published
vulnerabilities that affect those versions. Findings appear on the status
screen, the dashboard widget and as an admin notice, with the version that
fixes each one where there is one. An email on new findings is optional.

Plugins and themes that declare an update source other than wordpress.org are
left out, so private code is not named to anyone. The server asks the public
WPVulnerability database and caches the answers; your sites never contact it
directly. `wp tfwp vulnerabilities --check` asks now. Switch the whole thing off
under Threatfeed → Settings.
