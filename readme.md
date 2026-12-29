# ProtonProxy
A small Windows HTTP/HTTPS proxy for your home network. Chosen domains leave through a WireGuard tunnel (such as Proton VPN); everything else connects directly. No VPN adapter or app is needed on the PC or phone.

1. Download a WireGuard eg. (config from your [Proton account](https://account.proton.me/u/0/vpn/WireGuard).)
2. Put the `.conf` file (any name) next to `protonproxy.exe`.
3. Run the exe. Allow it through Windows Firewall on private networks.
4. Add your domains to `settings.txt` and restart, e.g. `domains=browserleaks.com,check-host.net`. Subdomains are included.
5. On your phone, open the Wi-Fi proxy settings, choose **Automatic** and enter the URL the console prints, e.g. `http://my-pc.local`. Enter the username and password it shows if asked. It may only ask for password when you visit a url that is set within the settings
6. To test, open `https://browserleaks.com/ip`: it should show the VPN location.
- Known annoyance with console quick edit if you edit the console window the output will stall the programs other functions, just hit `esc` to fix 

## Settings

| Key | Default | Meaning |
|---|---|---|
| `listen` | `0.0.0.0:80` | Address and port. If not port 80, add `:port` to the URL. |
| `username`, `password` | Random 4 digits | Proxy login. An empty password turns it off. |
| `wireguard` | empty | Config file name. Empty uses the first valid `.conf` by name. |
| `keepalive` | `0` | Seconds between keepalive (0 = no keepalive). |
| `domains` | `browserleaks.com` | Comma-separated domains to tunnel. |

## Notes

- If the tunnel cannot connect, the program stops and shows why. Check your `.conf` file.
- When the program is not running set your proxy to **Off**, some phones won't load http with nothing at the automatic network location
- The 4-digit login is only for convenience. Only run this on a network you trust and never port forward this.

## Licence

[MIT](LICENSE).

Built on [wireguard-go](https://github.com/WireGuard/wireguard-go). Not affiliated with or endorsed by Proton AG or the WireGuard project. WireGuard is a registered trademark of Jason A. Donenfeld. Use in line with your VPN provider's terms and local law.
