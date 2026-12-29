# protonproxy

[proton configs](https://account.proton.me/u/4/vpn/WireGuard) last for a year

Add the downloaded .conf file at location of exe, rename to proton.conf

Directs set domains through to this program which has a tunnel via [wireproxy](https://github.com/windtf/wireproxy) to get around geoipblock

Comma-separated domains routed through WireGuard. Subdomains are included. (e.g.)
domains=browserleaks.com,google.com,check-host.net

## Phone setup

Set the proxy to Automatic and enter `http://<pc-name>.local` (printed at startup).
The default port is 80. If you change `listen` in settings.txt, add `:port` to the URL.
