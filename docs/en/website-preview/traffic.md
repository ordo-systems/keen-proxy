# How a website request travels through KeenProxy

Follow a laptop opening `shop.example`. Finding the site's IP address and choosing how to connect to it are two separate decisions.

## 1. The laptop looks up the site

If the laptop needs a fresh lookup and sends ordinary IPv4 DNS on port 53 through a configured LAN interface, the router redirects the query to KeenProxy. That can happen even if the laptop picked a public DNS server or its client policy is **Not included**. A configured DNS source exception skips this redirect for that device's port 53 queries.

KeenProxy checks whether to block the name, then asks an upstream resolver if needed. The resolver can be reached directly or through an eligible connection, according to [DNS settings](dns.html). Encrypted DNS upstreams protect the leg **from the router to the resolver**; they do not encrypt an ordinary lookup between the laptop and the router. If encrypted direct fallback is enabled, you can also separately opt into an unencrypted UDP DNS fallback (`dns.udp_fallback`) used only when both encrypted paths fail at the transport level.

```text
DNS: laptop -> KeenProxy DNS -> upstream resolver
     laptop <- IP address or DNS error

Web: laptop -> router firewall -> KeenProxy routing -> Direct or selected connection
                        |                 |
                        |                 +-> Block: reject the connection
                        +-> Outside interception: normal router path
```

## 2. The browser connects to the returned address

On the ordinary setup, the firewall hands eligible IPv4 TCP from participating devices to KeenProxy across a range of local TCP REDIRECT ports (`7901–7932` by default, from `intercept.tcp_port` through `base + 31`) in both REDIRECT and TPROXY modes; TPROXY adds UDP interception on `intercept.udp_port` (`7902` by default). On OpenWrt with the optional native nftables backend, KeenProxy installs its IPv4 hooks in `ip keenproxy` after firewall4 destination NAT (prerouting `-99` for `dns`, `-98` for `tcp_redirect`, `-97` for `udp_tproxy`) and before firewall4 filter rules (`-6` for `dns_guard_forward`, `-5` for `quic_guard` and `dns_guard_input`).

If the connection exposes a hostname, KeenProxy can match it without changing the original destination. For HTTPS that name can come from TLS SNI, the server name sent when a secure connection starts. If there is no readable name, KeenProxy can use addresses it learned from DNS for a matching domain rule. It does not retry by learned IP just because the visible name did not match.

This distinction matters on shared hosting: several sites can use the same address. A stale DNS answer or a lookup outside KeenProxy can leave it without a usable mapping. Encrypted Client Hello (ECH) can hide the real name while exposing a different outer name, which also prevents matching by learned IP. On supported setups, [FakeIP](dns.html) instead gives eligible clients a synthetic address for selected exact names so KeenProxy can recover the name when they connect.

## 3. KeenProxy selects the exit

For ordinary intercepted traffic, private destinations go Direct before global block groups are checked. After those checks, a device override takes precedence over its subnet policy.

- **Full tunnel** uses the policy's selected connection for the remaining intercepted traffic.
- **Split** checks explicit domain, IP, and UDP port rules first. Then it checks DNS-derived IP matches for flows with no readable name, imported Native SRS rule sets, and finally country or category rules. If nothing matches, it goes **Direct**.
- **Not included** leaves application traffic to the router's normal routing rather than sending it through the KeenProxy engine. This does not turn off DNS interception.

Suppose your laptop is on **Split**, `shop.example` is in a **Direct** group, and a broader country rule sends traffic outside Russia through a tunnel. If the browser exposes `shop.example`, the explicit domain rule wins even when the IP is outside Russia. The country rule uses the destination IP's database label, not the domain suffix or the site's language. A different hostname used by the same page can take a different route.

## Exceptions you can notice

- **Local traffic, native routing exceptions, and IPv6:** traffic switched within the LAN may never reach the router's interception rules. [Native routing exceptions](settings.html) (`interception_bypass`) also skip the KeenProxy engine and its application routing or block rules so the router handles forwarding and NAT natively. KeenProxy's IPv4 interception does not cover IPv6, even in Full tunnel.
- **UDP, QUIC, and Direct source binding:** REDIRECT does not capture ordinary application UDP; TPROXY adds interception for eligible IPv4 UDP. Forwarded UDP/443 from participating clients is rejected in both modes, except for router port forwards. Browsers can often retry over TCP; some applications may fail instead. A [Direct source address binding](clients.html) applies to intercepted traffic routed **Direct** by the engine (not to bypassed traffic) and switches the shared TPROXY UDP listener to per-destination session grouping for all TPROXY traffic, which can use more memory and affect UDP hole punching.
- **Browser DNS and cached answers:** browser DNS over HTTPS can bypass KeenProxy's DNS filters. A cached answer can also mean there is no new DNS query to see. Neither tells you by itself which way the later web connection went.
- **An unavailable tunnel:** a connection can switch to a configured [fallback](failover.html). If KeenProxy cannot confirm a selector switch, the panel marks the exit as unconfirmed (`selector did not switch` in **Logs → System**) and retries alignment on subsequent probes. Direct is not an implicit backup for a tunnel, and DNS has its own failure setting. If KeenProxy stops normally, interception is removed and the router resumes its usual forwarding.

## Check one visit

Open a fresh connection from the affected laptop. In **Logs → Routing**, look up the laptop and check the recorded destination, matching rule, and exit. Then confirm the page loads: a route decision can be logged even if the remote connection fails. Use [Diagnostics](diagnostics.html) to check the selected connection and [site troubleshooting](site-problems.html) to separate DNS, routing, and connection failures.

Try [your first rule](first-rule.html), compare [client policies](clients.html), or read the [detailed network flow](https://ordo-systems.github.io/keen-proxy/network-flow/).
