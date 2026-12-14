# What to trust when running KeenProxy

KeenProxy runs with full privileges on your router and handles LAN DNS and traffic. Limit who can reach the panel, choose sources you trust, and keep a way to recover outside the panel.

## Keep management on a trusted network

1. Use the panel token. Anyone with full panel access can change routes, read configuration secrets, and install updates. Treat that access like administrator access to the router.
2. Keep the panel and KeenProxy's DNS and traffic listeners off the public internet. Check the router's firmware firewall for unsolicited access from WAN over **IPv4 and IPv6**, and isolate guest devices from router services. Do not forward these ports to the internet. The panel checks the peer's address, but a private address is not proof that a device is trusted.
3. Keep sign-in without a token off unless you trust every device and browser on the selected management network. It grants access to much of the panel from that network when opened by IP address or a supported local name. Sensitive changes, such as changing panel access or installing updates, still require the token.
4. HTTP is the default and does not protect the token at login or later browser requests. Use [panel HTTPS](panel-access.html) with a certificate your browser trusts when you need privacy and server authentication. HTTPS does not make it safe to expose the panel to WAN.

## Know what leaves your router

- **Direct traffic** uses the router's ordinary network path. A proxy or VPN provider operates the other end of its connection; choosing it changes who carries your traffic, not whether you need to trust that party. A tunnel does not replace HTTPS between your browser and the website.
- **DNS resolvers** can see the names you ask them to resolve. Choose a trusted resolver. Do not enable forwarding of client IP addresses to a DoH resolver unless you intend to disclose those addresses to that server.
- **Subscriptions and rule sources** are external inputs. A subscription provider chooses the servers it supplies; a list or database publisher can affect what goes Direct or gets blocked. Prefer HTTPS subscription URLs and review the sources you add. Treat raw profiles as trusted configuration: the engine runs as root, and raw profiles can reference local files.
- **Installer and updates** run as root. Use the official project sources and review the [update guidance](updates.html). Download checksums can detect a mismatch, but the router does not independently verify who published a release when both assets and checksums come from that release.

## Do not use routing rules as a firewall

Client policies are routing preferences, not proof of device identity or a way to isolate untrusted users. Use the router's firewall and separate networks for isolation. **Full tunnel** selects an exit for eligible intercepted traffic. It is not a kill switch: IPv6 is outside KeenProxy interception, ordinary UDP is not captured in REDIRECT mode, and a normal stop returns traffic to the router's usual routing. A firmware firewall rebuild can also leave a gap before interception is restored.

Strict [DNS through a connection](dns.html) fails instead of retrying directly when that path is unavailable. It applies only to lookups that reach KeenProxy. Browser DoH, other application resolvers, and DNS interception exceptions can still bypass it. Test from the device and application you care about. A green health badge or a successful HTTP check does not prove DNS privacy, HTTPS access, or that all UDP went through the tunnel.

## Prepare for recovery and share less

- Keep a working SSH recovery path and a private [backup](backup.html) before changing interception, DNS, or panel access. A full backup can contain keys, subscription URLs, and credentials; a redacted YAML export may still identify devices and reveal rule entries.
- For [support](support.html), prefer the diagnostic ZIP and inspect it before sharing. Journals can reveal client addresses, destinations, and browsing history. Never post tokens, private keys, or full configuration in a public issue or enter them into the browser demo.
- Report a suspected vulnerability through the project's [private reporting guidance](https://github.com/ordo-systems/keen-proxy/blob/main/SECURITY.md), not with technical details in a public issue.

See the [threat model](https://ordo-systems.github.io/keen-proxy/threat-model/) for the full list of assumptions and known limits.
