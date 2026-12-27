# How traffic flows through KeenProxy

This guide follows a DNS lookup and a connection from a LAN device through a router running KeenProxy. It explains which traffic KeenProxy sees, which rule chooses the exit, and where failures can occur.

## Where interception happens

Devices keep their usual LAN gateway and can use ordinary DNS and application connections. When an IPv4 packet enters an active [ingress interface](user-guide.md#multiple-lan-interfaces), the router firewall decides whether to send it to a local KeenProxy listener or handle it normally.

[![LAN traffic branches into KeenProxy DNS, the routing engine, or the normal router path](network-diagrams/interception.svg)](network-diagrams/interception.svg)

| Traffic entering an active ingress interface | What the router does |
| --- | --- |
| UDP or TCP to port 53 | Redirects it to the KeenProxy DNS frontend, even when the device addresses the router itself or a public DNS server. This rule applies on each active ingress interface independently of device routing policy, except for configured [DNS source exclusions](routing.md#dns). |
| TCP from a participating source to a destination outside the bypass ranges | Uses REDIRECT to hand the connection to sing-box. The engine can recover the original destination and open a separate outbound connection. |
| Other UDP from a participating source | In TPROXY mode, eligible packets are marked and policy routing delivers them locally without rewriting the destination. In REDIRECT mode, ordinary UDP is outside application interception. |
| Forwarded UDP to port 443 from a participating source | Rejected in either mode, except for router port forwards. Browsers commonly retry over TCP, but an application that requires QUIC may fail. |
| Traffic outside the configured scope | Follows the router's usual path. Examples include bypassed local ranges for application traffic and IPv6, which this IPv4 interception does not cover. Traffic switched directly between LAN devices may never reach these firewall rules. |

The router still decides whether to allow its IPv4 port forwards. Application interception leaves the router's own IPv4 addresses available for hairpin NAT (LAN access to a service through the router's public address), even with just one LAN interface. UDP replies to forwarded connections bypass TPROXY, and UDP/443 on a forwarded connection bypasses KeenProxy's QUIC rejection in both directions. The native nftables DNS redirect also skips already DNATed connections. The separate DNS guards can still apply.

With the `iptables` backend, rules that match DNAT connections require the IPv4 `conntrack` match and an `iptables-restore` that supports `--test`. This includes the application rules above and DNS guards that need to recognize a DNS redirect. If the firewall rule preflight reports that `conntrack` is unavailable, check the router's packet-filter modules. On OpenWrt using legacy iptables, check `kmod-ipt-conntrack`; on Keenetic or Netcraze, check the firmware's **Kernel modules for Netfilter** component.

A network policy matches the source subnet. A device override is configured by MAC address and matched using its current IPv4 address learned through the router's neighbor table, or a configured static address. **Not included** excludes the device from application interception. It does not exempt it from the interface-wide DNS rule. Locally originated router traffic does not arrive through the LAN interception rules.

Previously, a standalone SOCKS profile with a literal IPv4 server address automatically excluded that address from LAN interception. Now a participating device that connects to that address follows its normal routing policy. An explicit IP rule can choose a different exit, country groups can match in Split mode, and a Full tunnel policy uses its selected exit. This does not change how KeenProxy itself connects to the SOCKS server. Destinations excluded by another bypass rule still bypass interception.

On startup, KeenProxy brings up the engine and DNS listeners before installing interception. On a normal shutdown it removes interception first. While running, it checks whether the router has removed its firewall rules and attempts to restore them. An intentional shutdown returns traffic to the router's usual forwarding rules, so it is distinct from a tunnel failing while KeenProxy is still running.

### Native OpenWrt hook order { #native-openwrt-hook-order }

With the [native nftables backend](getting-started.md#openwrt-firewall-backend), KeenProxy installs its IPv4 hooks in `ip keenproxy`. It does not insert jumps in `inet fw4`. On replacement, it checks ownership and uses the existing table's handle to delete and recreate the table in a single transaction. The prerouting hooks run after firewall4 destination NAT at priority `-100`, so already DNATed traffic can bypass interception. The guards run before firewall4's filter priority `0`; firewall4 still controls its own input and forwarding policy.

| Chain | Type and hook | Priority |
| --- | --- | ---: |
| `dns` | NAT prerouting | `-99` |
| `tcp_redirect` | NAT prerouting | `-98` |
| `udp_tproxy` (TPROXY mode only) | Filter prerouting | `-97` |
| `quic_guard` | Filter forward | `-5` |
| `dns_guard_input` (encrypted DNS blocking enabled) | Filter input | `-5` |
| `dns_guard_forward` (encrypted DNS blocking enabled) | Filter forward | `-6` |

### How TPROXY groups UDP sessions { #tproxy-udp-sessions }

If the compiled routing configuration includes at least one [Direct exit with a bound source address](user-guide.md#direct-source-address), including a Direct fallback, the engine keeps a separate UDP session for each combination of source IP and port and destination IP and port. Each session gets its own routing decision when it starts. This applies to the entire shared TPROXY listener, including clients that use the system source address and traffic routed through a tunnel, not just traffic that uses the binding.

If no bound Direct exit is created, KeenProxy keeps the existing mapping. Datagrams from the same client socket can share a session across destinations and reuse its initial route decision, even if another destination would match a different rule on its own. A saved binding that does not result in a bound exit, such as a binding for a device whose LAN address is not yet known, does not enable isolation on its own. This does not change which packets are intercepted or how REDIRECT handles traffic.

Separate sessions can consume more memory and outbound sockets when an application contacts many destinations from one socket. Different peers may see different source ports even though the client used the same socket. A source port learned from a STUN server may not work for another peer, which can affect games and calls that rely on UDP hole punching. Session grouping does not control how NAT rewrites addresses or ports.

### TCP REDIRECT ports { #tcp-redirect-ports }

In both interception modes, ordinary TCP REDIRECT uses the inclusive range from `intercept.tcp_port` (the base port) through `min(base + 31, 65535)`. The default is TCP `7901–7932`. KeenProxy must bind every TCP port in the range; if another service occupies any of them, the bind fails. UDP TPROXY is unchanged and still uses `intercept.udp_port` (UDP `7902` by default).

Keep the TCP range clear of the listener ports configured in `dns.listen` and `api.listen`. Exclude TCP port `853` when `dns.block_encrypted` is enabled, and TCP port `53` when `openwrt_scope` is enabled.

Before upgrading, check that the adjacent TCP ports required by the expanded range are free. If any required port is in use by another service, choose a different base (`intercept.tcp_port`) with no conflicts.

On older kernels, concurrent connections from the same client IPv4 address and source port to different destinations compete for the same local REDIRECT ports. The range gives those connections more room than a single port, but capacity for that source address and port is still limited. New connections can fail if the kernel cannot find a free mapping for them.

## How firewall rules recover after a firmware change

Router firmware may rebuild its firewall when port mappings, interfaces, or other network settings change. KeenProxy does not prevent that rebuild; it checks its own interception and attempts to repair it when necessary.

There are three ways to start that check:

| Trigger | Where it is available | What happens |
| --- | --- | --- |
| **Netfilter hook** | Compatible Keenetic/Netcraze NDM firmware on a managed installation | After an IPv4 `nat`, `filter`, or `mangle` table change, NDM runs KeenProxy's small callback. It notifies the running daemon, which checks its current entry jumps and repairs them if a check fails. The engine does not restart. |
| **Firewall4 netlink events** | A managed native OpenWrt installation where the kernel reports nftables table, chain, and rule events | A read-only watcher schedules the serialized check on table, chain, and rule additions or deletions in `inet fw4`. It ignores set updates and other tables, including `ip keenproxy`. If notifications are unavailable, the watchdog remains the only trigger. |
| **Watchdog timer** | Every supported runtime, including OpenWrt | The periodic check runs every 30 seconds by default. It remains enabled even when an optional trigger is active or unavailable. |

The optional NDM callback is enabled only for a root Linux process using the managed executable and configuration (equivalent configuration paths and symlinks are accepted), with the NDM core socket and OPKG hook infrastructure present. The firewall4 watcher uses the kernel interface directly; the subscription does not require another package or install a firewall4 include or UCI setting. The watcher itself does not write rules, reload the firewall, or restart the engine. It schedules the same check as the watchdog regardless of the [OpenWrt firewall backend](getting-started.md#openwrt-firewall-backend).

An ordinary `fw4 reload` rebuilds `inet fw4`, not KeenProxy's separate native table or its iptables rules. A notification prompts an early check; it does not establish that rules were lost or repaired. A change outside `inet fw4` may still be detected only by the timer.

Checks and repairs run sequentially while interception is active. Intentionally stopped interception is not reinstalled, and cancellation during shutdown is not reported as a failed recovery. Bursts of notifications are coalesced, but a single firmware action may rebuild several tables at different times and therefore produce more than one repair. With `iptables`, KeenProxy checks the entry jumps after repair and increments the restoration counter only when verification passes. A present jump does not prove every rule, policy route, or application connection is healthy.

In **Logs → Audit**, each repair attempt shows its trigger, affected rule, outcome and check-and-recovery time. Expand the entry for raw command errors. Older records without source metadata show **Not recorded**. Successful recovery is not duplicated in the system journal; trigger errors and failed recovery remain there. The recorded duration measures the check and repair, not a network outage. Notification queues and rule application still take time, so this mechanism does not promise zero packet loss.

Try the synthetic hook, timer and failure examples in the [browser demo](browser-demo.md). See [native firewall status](troubleshooting.md#openwrt-firewall-status) and [watchdog diagnostics](troubleshooting.md#why-does-the-watchdog-restore-interception-rules) for verification and export limits.

## DNS and the application connection are separate

[![A LAN device exchanges DNS messages with KeenProxy, which can query an upstream resolver and remember successful IPv4 answers](network-diagrams/dns.svg)](network-diagrams/dns.svg)

The flow below describes ordinary DNS answers. For exact names selected in [FakeIP groups](routing.md#fake-ip), eligible clients may instead receive a synthetic IPv4 address. For a connection to that address, KeenProxy recovers the domain from its stored mapping rather than inferring it from a shared real IPv4 address or TLS SNI.

1. The DNS frontend receives the query. A matching DNS block can produce a local answer before contacting an upstream. When suppression of AAAA answers is enabled, the frontend can also return an empty IPv6 address response.
2. Otherwise, the frontend tries the configured resolvers in order. UDP, DNS over TLS (DoT), and DNS over HTTPS (DoH) are transports for the **router-to-resolver** leg. The device-to-router leg can still be ordinary DNS. An explicit DNS policy can send upstream queries directly or through a selected connection. The bootstrap IP for a named resolver lets the router connect without first resolving that hostname through another resolver, while TLS still verifies the configured server name.
3. If the DNS connection uses a fallback chain, the frontend follows its selected tunnel. If the chain selects Direct, the DNS frontend rejects that exit. A connection path failure permits a direct encrypted retry only if DNS policy allows it. If that path also fails at the transport level, a client query that passes DNS filtering can use a separately enabled [unencrypted UDP fallback](routing.md#dns-udp-fallback). A valid DNS reply does not trigger a retry. Older configurations without an explicit DNS route can have a separate system-resolver fallback.
4. KeenProxy can learn IPv4 addresses from successful A replies, including through CNAME chains. It also resolves configured names in the background. The resulting addresses expire according to DNS TTLs, and the engine reloads the IP rules asynchronously.

For an intercepted A query matching an ordinary DNS-derived routing rule, KeenProxy sends the positive answer only once all its terminal IPv4 addresses are in the matching rule sets loaded by the routing engine. Already-covered addresses require no wait. Otherwise KeenProxy batches the update and waits up to **500 ms** in addition to normal DNS processing, with at most **32** waiting replies per listener. If coverage cannot be confirmed, all waiting slots are busy, or the answer has more than 32 distinct addresses, the client gets **SERVFAIL** instead of addresses without a confirmed rule. A zero-TTL A record or CNAME does not create a mapping; its address can be returned only if the active rules already cover it. Cache capacity can leave addresses out of the active sets even after publication.

If KeenProxy withholds answers while waiting for coverage, look for `DNS answer withheld: fallback route unavailable` in the System journal. The warning records the reason, not the queried name, at most once per minute per listener.

The check does not change routing precedence or guarantee coverage after a later policy change, expiry, or eviction. It does not apply to names served by the dedicated OpenWrt scope resolver.

Each name has its own background renewal deadline, taken from its most recent successful answer. Names are queried in deadline order, and a free resolver slot takes a newly due name even while a slower query is still running. A failed or empty answer is retried with exponential backoff starting at 30 seconds and capped at 5 minutes, and a retry keeps one slot when continuously expiring names fill the rest. Addresses retained from earlier client answers still route traffic, but they do not drive the refresh schedule.

TTLs run from when KeenProxy receives the DNS reply. The LAN client gets only the remaining lifetime, after observation, waiting, and route journaling. If the A/CNAME lifetime has already elapsed, KeenProxy returns SERVFAIL instead of a stale address. If retained client addresses fill the per-name limit, a bounded reserve holds still-valid client and current-answer addresses; when an expiring address frees a slot, KeenProxy rewrites the rule file while the reserve address is still valid, even without another DNS answer. The engine still reloads the files asynchronously. Under cache pressure, inactive names yield space without dropping matching client addresses that are still valid. Background refresh reserves cache capacity before a query leaves, so concurrent queries cannot overflow the cache or evict a route that a fresh client answer just protected. If the cache stays full, refresh keeps cached names and looks up at most one uncached name every 30 seconds. Live client answers and manual refreshes take priority and are never displaced by an older background result.

The next application connection carries its own destination IP and port. It may expose a hostname in an unencrypted HTTP Host header or TLS SNI. KeenProxy uses that name for matching while preserving the original destination. The DNS-derived IP rules are eligible only when the connection has **no readable hostname**. If a name is visible but matches no domain rule, KeenProxy does not retry domain matching by IP from DNS. Shared CDN addresses, stale answers, and resolvers invisible to the frontend make address inference imperfect.

## How the routing engine chooses the exit

[![After global checks, full tunnel and split routing select a route, which can point to an active member of a connection chain](network-diagrams/routing.svg)](network-diagrams/routing.svg)

1. The engine inspects the beginning of an intercepted flow for a usable name. It bypasses private destinations and then applies global block rules to the remaining traffic. These checks precede device and network routing.
2. A device override takes precedence over its network policy. **Full tunnel** selects the configured connection after the global checks. **Split** evaluates explicit domain, IP, and UDP port groups in group order, then DNS-derived IP matches for unnamed flows, then [Native SRS](user-guide.md#native-srs) in group order, then country and category groups. Unmatched split traffic goes Direct.
3. The selected route can open a direct connection or use a proxy or tunnel. A direct connection opened by the engine and a packet that bypassed interception can both exit without a VPN, but only the former passed through the engine's routing decision. For a tunnel or proxy route, the router connects to the configured remote endpoint, which carries or relays traffic toward the original destination.

[Direct source address settings](user-guide.md#direct-source-address) apply to the engine's built-in Direct exit, including a configured Direct failover. They do not affect packets that bypass the engine.

For example, suppose **Store → Direct** matches an explicit domain, and a broader country rule sends traffic outside a selected country through a tunnel. A connection whose TLS SNI is `store.example` matches the explicit rule first. A second connection to the same IP with no readable name can still match Store if KeenProxy has a usable DNS mapping. Without that mapping or an explicit IP rule, the country rule may win. When ECH exposes an outer SNI, that visible name can prevent DNS fallback even though the real inner name is hidden.

For domains and subdomains in enabled routing rules, KeenProxy removes `ech` from HTTPS records served by its DNS listener so clients can use an ordinary TLS SNI. It omits service bindings that require ECH. Names outside the rules keep ECH. KeenProxy leaves signed replies and DNSSEC queries with DO set unchanged, and preserves authenticated answers when the client requests the AD bit. This policy does not affect a previously cached ECH configuration or another resolver.

For an unsigned successful lookup outside the rules, KeenProxy omits entire HTTPS record sets from the DNS Additional section when they include service bindings for names inside the rules. It does not rewrite these hints or return partial sets. The requested record keeps its ECH policy; a client that needs an omitted hint can query its owner separately.

Suppose `routed.example` is in a rule and points by CNAME to `edge.cdn.example`. For a complete answer, KeenProxy returns the requested records under `routed.example` rather than exposing the CNAME. It caps the TTL by the shortest CNAME lifetime and strips `ech` only from HTTPS. If `unrelated.example` points to `routed.example`, KeenProxy also answers under `unrelated.example` but keeps ECH. This prevents a client cache from following the alias into a stripped HTTPS record. An independent alias that points straight to `edge.cdn.example` keeps its own CNAME chain, and the CDN's records are not rewritten in place. In a rewritten HTTPS or SVCB service binding, the target `.` is replaced with the original owner's name so the client reaches the same endpoint.

KeenProxy does not mark synthesized replies as authoritative. Explicit CNAME and ANY queries for a chain crossing a rule boundary get an empty answer without negative authority. Zone and subtree records such as SOA, NS, DNAME and DNSSEC records are not copied as answers. For other types, a negative answer keeps the upstream SOA only if its zone also contains the queried name, and its TTL is capped by the chain. For MX, confirmed absence of a terminal MX instead yields an implicit `MX 0` pointing to the terminal name, with a TTL limited by both the CNAME chain and the negative answer. This preserves the hostname used for SMTP. A rewritten reply that cannot fit in a TCP DNS message, even with compression, returns SERVFAIL.

An incomplete chain out of the rules is passed on so the client can continue the lookup. If the incomplete chain contains a link into the rules, KeenProxy returns SERVFAIL rather than sharing that link with the client cache. It also returns SERVFAIL if an unsigned NXDOMAIN response contains a chain crossing the rule boundary: the missing name is the terminal name, not the queried alias. An IPv4 result that already expired anywhere in the original chain still gets SERVFAIL. CNAMEs learned earlier or from another resolver can still affect lookups until they expire. With ECH active, the client can send the CDN's public name in the outer SNI, the domain rule may not match, and the remaining policy can select Direct. An explicit IP rule on a shared CDN address also matches other sites.

## What changes when a connection fails

A route can point to a connection with an ordered fallback chain. The rule still chooses the same logical target, while KeenProxy changes which member of that chain carries traffic. It periodically sends an HTTP request through each connection. After the active member has failed for the configured time, KeenProxy selects the first available alternative. It returns to a higher-priority member only after sustained success. If no alternative is available, it keeps the current selection. Direct is an eligible exit only if it was explicitly added to the chain.

An HTTP probe URL with a hostname needs a usable IPv4 answer from KeenProxy's protected DNS path. The probe uses neither the system-resolver fallback nor the unencrypted UDP fallback. At startup, there is no previously resolved address to reuse: if only system DNS is configured, or strict DNS goes through a primary connection that is already down, the probe stays **unknown** and cannot trigger switching. Use a reachable probe URL with an operator-approved literal IP address whose server accepts requests by IP, or configure a protected DNS path independent of that primary.

Ordinary probes reuse cached DNS addresses only within their TTL. If protected DNS depends on the failing VPN chain or a manually ordered subscription and cannot resolve the probe hostname, KeenProxy can reuse the last protected DNS address for the same probe target and DNS policy, even if its TTL was zero or has expired. The active VPN must fail for `down_after` while an alternative responds. A standalone chain can switch only to a later VPN. A manual subscription can switch only to its primary or an enabled backup in the configured order. This evidence can never select **Direct**.

Switching can close existing connections, so clients may need to reconnect. The probe reports reachability and response time for its test URL. It cannot establish that a particular website, UDP application, or DNS resolver works through the same connection.

If KeenProxy cannot undo a partially completed switch, [the panel marks the exit as unconfirmed](routing.md#fallback-chains). The last recorded selection does not prove which exit handled a request.

## How to trace one request { #how-to-trace-one-request }

| What you want to establish | What to inspect |
| --- | --- |
| Which DNS path the router used | Compare the configured path in **Diagnostics** with fallback events in **Logs → Audit**. KeenProxy records when live DNS starts trying `udp-fallback` and when an encrypted path recovers, without recording queried names in those events. A fallback event alone does not prove that the UDP resolver answered. Observe traffic on the router's external interface to verify the actual path. Blocking TCP/UDP port 853, if enabled, does not catch application DoH over HTTPS on port 443. |
| Which rule and exit matched | Reproduce the request from the affected device and inspect **Logs → Routing** for the client, destination, rule, and outbound. A route decision can be logged even if the remote request fails. |
| Whether the connection works end to end | Run an HTTPS or transfer check and reproduce the failing application request. For DNS privacy, test from the actual device and observe the router's external traffic under both normal operation and tunnel failure. |

See [Routing and DNS](routing.md) for policy configuration and [Troubleshooting](troubleshooting.md) for additional checks.
