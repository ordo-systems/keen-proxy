# KeenProxy glossary

Use this glossary when a label in the panel or a term in another guide is new to you.

## Devices and addresses

| Term | What it means in practice |
| --- | --- |
| LAN, WAN | The LAN is your local network, such as your home Wi-Fi. The WAN is the upstream side of the router, usually toward your internet provider. A LAN entrance configured for interception is also called an **ingress interface**. |
| IPv4, IPv6 | Two versions of IP addressing. `192.168.10.24` is an example of a local IPv4 address. IPv6 uses addresses such as `2001:db8::24`; KeenProxy's IPv4 interception does not capture IPv6. |
| Subnet, CIDR | A subnet is a range of addresses. CIDR writes the range as an address and prefix length: `192.168.10.0/24` covers addresses beginning `192.168.10.`. A subnet policy can set a default for those devices. |
| MAC address | An identifier of a network interface. You select a device policy by MAC, but KeenProxy matches traffic using the device's current or configured IPv4 address. Neither is proof of identity. |
| Hostname, domain, subdomain | A hostname identifies a host, such as `shop.example.com`. A plain domain entry such as `example.com` in an ordinary routing group also matches its subdomains, including `shop.example.com`. Enter the name, not `https://` or a path. |
| Confirmed LAN, `additional_wans` | An explicit expert confirmation (`lan.confirmed_lans`) tells KeenProxy that an ambiguous LAN bridge with an on-link default route serves local clients rather than a provider uplink. `lan.additional_wans` marks standby or backup provider links as WAN exclusions without changing the primary WAN. |

See [Clients](clients.html) and [How a website request travels](traffic.html).

## Rules and connections

| Term | What it means in practice |
| --- | --- |
| Connection profile, outbound | A named way to send traffic out, such as a WireGuard profile called **Work VPN**. In the routing journal, the outbound is the exit selected for a flow. |
| Proxy, tunnel | A proxy relays supported connections through another server. A VPN tunnel carries traffic through a virtual link, for example to a WireGuard server. Both can be targets for routing rules. A [VPN on the router](router-vpn.html) uses a tunnel already configured on the router. |
| Rule group, preset, Native SRS | A group combines match conditions with a target, for example `shop.example` → **Work VPN**. A preset supplies prepared rules. A Native SRS file is a compiled rule set you can import and use as a routing match rather than typing its entries by hand. |
| Split, Full tunnel, Not included | **Split** uses matching routing groups and sends unmatched intercepted traffic Direct. **Full tunnel** uses the chosen connection after global checks. **Not included** skips application interception, but does not exempt the device from DNS interception. |
| Direct, Block | **Direct** routes without a configured KeenProxy tunnel or proxy. **Block** rejects matching traffic within the scope of the rule. Neither controls packets that never reached the rule. |
| GeoIP, All except these | GeoIP maps a destination IP to a country using a database. **All except these** inverts the match: excluding `RU` does not force Russian addresses to go Direct. Another rule can still match them. |
| Subscription, fallback | A subscription is a provider's feed of available servers. A fallback is another exit configured for a connection: for example, use the backup VPN if the primary fails. **Direct** as a fallback deliberately allows traffic without a tunnel. |
| Preset pin, manual subscription backups | A preset pin locks an installed preset rule to one specific server inside a subscription (blocking matching traffic if that server disappears or is disabled). Manual subscription backups (`manual_backups`) are an ordered list of fallback servers inside a manual-mode subscription. |
| Direct source address binding | A per-network or per-device setting (`direct_source_ipv4`, `direct_source_ipv6`) that chooses which router-side IP address KeenProxy binds to when opening intercepted **Direct** connections. |

See [Connections](connections.html), [Rules](rules.html), [Presets](presets.html), and [Failover](failover.html).

## DNS and interception

| Term | What it means in practice |
| --- | --- |
| DNS, resolver, upstream | DNS looks up information for names. An `A` answer carries an IPv4 address and an `AAAA` answer carries an IPv6 address. An upstream resolver is the server KeenProxy asks when it needs an answer. |
| DoH, DoT, bootstrap IP | DNS over HTTPS and DNS over TLS encrypt the exchange with the resolver. A bootstrap IP tells KeenProxy where to reach a named encrypted resolver without first asking DNS for its address. TLS still checks the configured name. |
| DNS filter, FakeIP | A DNS filter blocks lookups for names on a list. FakeIP gives eligible clients a synthetic IPv4 answer for a selected exact name so KeenProxy can recover the name later. For example, selecting `example.com` for FakeIP does not select `www.example.com`. |
| Interception, REDIRECT, TPROXY | The router's firewall hands eligible traffic to KeenProxy. REDIRECT captures application TCP; TPROXY adds eligible IPv4 UDP interception while TCP still uses REDIRECT. Ordinary DNS on port 53 is handled separately. |
| TCP, UDP, QUIC | TCP and UDP are ways for applications to send data. HTTPS often uses TCP, while QUIC, used for HTTP/3, runs over UDP. The same service can behave differently depending on which protocol the application uses. |
| UDP DNS fallback | An optional unencrypted UDP resolver (`dns.udp_fallback`), off by default, tried only when both the tunneled and direct encrypted DNS paths fail at the transport level. |
| Native routing exception (`interception_bypass`) | A firewall-level bypass for specific client IPv4 sources, destinations, and protocols that skips the KeenProxy engine (including routing and block rules) so the router handles forwarding and NAT natively. |
| Native nftables backend | An optional OpenWrt firewall backend (`firewall.backend: nftables`) that installs KeenProxy's interception hooks directly in its own `ip keenproxy` table instead of using `iptables` (the default). |

See [DNS](dns.html), [Full tunnel](full-tunnel.html), and [Security](security.html).

## Using the panel

| Term | What it means in practice |
| --- | --- |
| Draft, Apply, Review changes | Changes accumulate in a shared draft. **Review changes** shows what was added, changed, or removed across all screens before **Apply** submits all pending edits. |
| Panel token | The secret used for full panel access. It is not the router password or a VPN key. Do not share it. |
| Routing journal, Diagnostics | The routing journal tells you which rule and exit were selected. Diagnostics lets you check the connection itself. Seeing a route in the journal does not prove the page loaded. |
| Journal log level (`system.log_level`) | Controls which new routing, audit, and system events are written to disk (`silent`, `error`, `warning`, `info`, `debug`). Recent ordinary events still stay in memory for live viewing. |
| Raw vs package-managed installation | A **raw** installation places KeenProxy files directly via the bootstrap script (with panel rollback on supported releases). A **package-managed** installation uses the platform's package manager (`opkg` or `apk`) and signed package feeds, and does not offer panel rollback. |

See [Your first rule](first-rule.html), [Panel access](panel-access.html), [Journals](journal.html), and [Diagnostics](diagnostics.html).
