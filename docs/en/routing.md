# Routing and DNS

For diagrams of interception, DNS, and route selection, see [How traffic flows](network-flow.md).

## Policy building blocks

| Item | Purpose |
| --- | --- |
| Connection | A named tunnel, proxy, or router-interface profile that can be selected as a target |
| Group | A domain/address list or country selector with a target |
| Direct | Connect without a configured tunnel, with optional [source address binding](user-guide.md#direct-source-address) |
| Block | Reject matching traffic |
| Network | Default policy for a subnet |
| Client | Per-device policy identified by MAC address |

Country **Except** selectors describe traffic outside the listed countries. Explicit domain lists and country rules express different levels of policy; inspect the routing journal to confirm which rule actually won for a request.

Connection and rule switches change the shared draft, not live traffic until **Apply**. A disabled group, domain/IP entry, country, or category selector is skipped while its saved value is retained. Later matching rules and the source policy still apply. If every geo selector is off, the group is inactive even with **Except** enabled.

## Country rules

Country groups match the **destination IP address** against the GeoIP database. They do not inspect the visitor's nationality, the website's language, or its domain suffix. A country selection also does not select an exit server: the **Connection** column chooses the route separately.

### Send everything except Russia through a tunnel

1. Create or import a working connection, then open **Rules → Whitelist**.
2. In **Countries and categories**, choose **Add country rule**. A new group starts with Russia (`RU`) selected and **All except these** enabled. Select the group name to rename it if needed.
3. In **Countries**, keep `RU`, or add more countries to exclude. Use **Only these countries** instead to match just the selected countries.
4. Set **Connection** to the desired profile, for example **Finland WG**. **Direct** bypasses the tunnel; **Block** rejects matching traffic.
5. Open **Connections → Clients** and ensure the relevant network or device uses **Split**. Review the shared draft and choose **Apply** once.

The browser demo already includes **All except Russia → Finland WG**. You can edit it, Apply, and reload to reset the synthetic session.

[![Country group excluding Russia and targeting Finland WG](../assets/screenshots/en-countries.png)](../assets/screenshots/en-countries.png)

Open the country selector to search by country name or ISO code. Selected countries appear as code chips; removing a chip changes the draft.

[![English country selector with Russia selected](../assets/screenshots/en-country-picker.png)](../assets/screenshots/en-country-picker.png)

### Understand which rule wins

Global block groups are evaluated first. Within a Split policy, explicit domain, address, and UDP port rules come first, then DNS-derived IP fallback, [Native SRS](user-guide.md#native-srs), and country and category rules. The [group priority editor](user-guide.md#group-priority) changes order within a phase, not which phase runs first. Device overrides take precedence over network defaults. **Full tunnel** uses its selected default connection and is a different policy from this split-routing recipe.

| Example with the demo configuration | Result |
| --- | --- |
| A Steam domain matches **Steam direct** | Direct, even if its destination is outside Russia |
| A domain matches **Video and social media** | Netherlands Reality, before the broad country rule |
| No earlier rule matches and the destination is outside `RU` | Finland WG |
| No earlier rule matches and the destination is in `RU` | The country exclusion does not match; the split policy falls back to Direct |

**All except these** is an inverted match, not a command that forces selected countries to Direct. An earlier explicit rule may still route a Russian destination through another connection. Keep specific exceptions in domain/address groups.

### Check the result

On a real installation, confirm that the country database is loaded in **Diagnostics**, Apply the configuration, and inspect **Logs → Routing** for the selected outbound and matching rule. Missing GeoIP data must be resolved before relying on country routing. CDN addresses and database updates can change an IP's assigned country; use explicit domains or addresses when that distinction matters.

The demo reports a synthetic loaded database and sample journal records. It demonstrates editing and Apply, but does not perform GeoIP lookups or verify real network traffic.

## Country databases

Country selectors use MMDB country databases, managed in **Rules → Country databases**. The list order is priority: the first enabled database that knows an address decides its country, and country rules follow the same precedence. Built-in sources can be enabled, disabled, and reordered. You can also add a custom database: an HTTPS link to `.mmdb`, `.mmdb.gz`, `.tar.gz`, or `.zip` (`{month}` expands to `YYYY-MM` and falls back to the previous month), or an absolute file path on the router. A database must be country-level: city-level databases such as GeoLite2-City exceed the supported network count and are rejected.

The router checks enabled databases daily. Files are downloaded over HTTPS only, checked against a published SHA-256 digest when the source has one, validated as a country MMDB, and then swapped in atomically. A failed download keeps the previous file and is retried after 10 minutes, with the delay doubling up to 6 hours. Changing the database list triggers a check right after **Apply**.

Category databases are a second kind of IP database. Instead of countries, they label networks, for example `RU-BLOCKED`, `RE-FILTER`, or `TELEGRAM`. They never take part in country lookups. Groups select labels under **Categories**, alone or together with countries and **All except these**. Enabled category databases are combined, so a label matches if any of them reports it. The built-in runetfreedom sources publish each network under a single label, so a network that appears in several upstream lists matches only one of them. Category groups require at least one enabled category database.

Use **Check an address** to see which country each database reports. A disabled database can be downloaded and checked on its own without affecting routing. A check covers database contents only; it does not show which routing rule won for a real connection.

### Choose the download connection { #download-connection }

In **Rules → Country databases**, choose **Download through**, select a standalone connection or a [subscription](user-guide.md#subscriptions), and choose **Apply**. **Direct** is the default. The applied setting covers scheduled checks and manual downloads for all remote country and category databases, including release metadata and HTTPS redirects. It does not change client DNS or routing, and it does not affect local MMDB files.

When a connection or subscription is selected, KeenProxy resolves download hostnames through that route. For downloads from named servers, configure a DNS-over-HTTPS or DNS-over-TLS upstream with a literal IP address or an explicit bootstrap IP. A disabled or unavailable standalone connection fails the update without using its fallback or a direct route. A subscription uses its active connection and also never falls back to Direct, failing the update when the subscription is disabled, has no active connection, or requires manual server selection. In all cases, the last installed database stays in use.

The YAML setting is `geoip.download_via`, set to a standalone connection ID or a subscription ID (`direct` or omission uses direct downloads). Individual subscription member IDs are not accepted; select the subscription ID instead. Removing this field does not convert the split storage back to the 0.x format. To return to 0.x after migration, follow the [manual offline downgrade](getting-started.md#offline-downgrade-to-0x).

`v1.2.0` rejects configurations whose `geoip.download_via` points to a subscription ID, so a raw rollback to `v1.2.0` fails candidate validation while a subscription is selected. Before rolling back to `v1.2.0`, switch **Download through** back to **Direct** or a compatible standalone connection, choose **Apply** on the newer release, and confirm the setting is saved (or restore a known-compatible backup).

## Fallback chains { #fallback-chains }

A connection can point to another connection or Direct as its immediate fallback. The interface displays the resulting chain. Edit the selected profile's immediate fallback; downstream inherited edges belong to their own profiles. Avoid cycles. Choosing Direct as a fallback intentionally allows a direct path when the primary connection fails.

Disabling a connection keeps its incoming group, client, network, and DNS references. Disabled chain members are skipped in favor of enabled configured backups, but the referring rule itself is not skipped. If none remain, traffic is blocked. There is no implicit Direct fallback. A disabled profile is not started or health-probed. Re-enable it and Apply to restore its saved settings. DNS remains subject to its separate strict/direct failure policy.

Periodic health checks measure HTTP requests, not ICMP ping. They are separate from the manual HTTPS and transfer checks in Diagnostics.

If a live failover switch fails and KeenProxy cannot restore a selector that already changed, the chain keeps its previous selection in status. Some traffic may still use the attempted exit, so the recorded selection is not confirmation of the live route. The connection details, **Failover** editor, and **Diagnostics** show **Could not confirm which route traffic is using.** instead of naming an active exit.

As subsequent probe results arrive, KeenProxy retries aligning the chain's selectors with the recorded choice, even if the probes do not call for a new switch. The warning clears once the selectors agree again, for example after a successful retry or engine replacement. For the switch failure, see `selector did not switch` in **Logs → System**; use the [routing journal and a test request](network-flow.md#how-to-trace-one-request) to check the affected traffic separately.

## DNS

DNS settings choose upstream resolvers and whether requests travel directly or through a connection. Bootstrap addresses help resolve encrypted resolver hostnames. Failure policy controls whether a failed selected path may use direct DNS. Filter lists and exceptions change DNS answers, not every possible form of application traffic.

On a network configured for sign-in without a token, KeenProxy can check and apply existing DNS destinations without asking for the token. For a new direct resolver, it must be able to identify a public numeric destination from the address or a bootstrap pin. A new private or unpinned resolver, a changed tunnel destination, or a changed system fallback requires the panel token. Confirming **Check** does not apply the draft or create a login session.

Routing DNS through a connection requires DoH or DoT upstreams. For a provider feed, select the [subscription](user-guide.md#subscriptions) rather than an individual server; the selected tunnel can change as the subscription switches servers.

An existing **VPN on the router** profile is eligible when KeenProxy can verify a native WireGuard interface with an IPv4 default route through it. The route can be in a policy table, but the router must be able to reach the resolver with the DNS socket bound to that interface. Interfaces configured as LAN or WAN, server-only WireGuard links without an outbound default route, and other or unverified devices are not selectable. **Check** uses the same binding as live DNS; apply changes to the connection profile before checking it. A named DoH or DoT server still uses its bootstrap IP and verifies TLS against the configured hostname.

Arbitrary `direct`, `selector`, and `shadowtls` outbounds remain ineligible, including in fallback chains. If the selected VPN disappears or cannot reach the resolver, strict mode fails rather than retrying the resolver over WAN. Only the explicit DNS fallback setting permits a direct retry, which is reported as fallback. The built-in **Direct** member of a connection chain does not override this DNS policy.

When you apply settings, each enabled router VPN in the DNS fallback chain must be verifiable. Disabled members are skipped. A previously saved configuration can start before its tunnel comes up; strict DNS still fails until an eligible tunnel can reach the resolver. Loopback and link-local resolver addresses are not supported over a router VPN.

Switching to DNS through a connection starts in strict mode and selects a compatible tunnel if one is available. If the selection stays empty, remove a **Direct** fallback from a tunnel or explicitly allow direct DNS before selecting a tunnel that needs it.

If KeenProxy uses a resolver on the LAN and that resolver forwards requests through this router on port 53, the router can send them back to the same resolver. In **Settings → DNS → Advanced settings**, add the resolver's source IPv4 address to the DNS interception exceptions and choose **Apply**. This is `dns.bypass_sources` in YAML, for example `bypass_sources: ["192.168.1.100"]` under `dns`. Use a fixed address or DHCP reservation for the resolver. An empty list preserves the default interception behavior.

The exception bypasses KeenProxy for all UDP/TCP port 53 queries from those addresses on the configured ingress interfaces, including DNS filtering for those queries. It does not affect other clients, application routing on other ports, or encrypted DNS rules. Only add trusted resolvers that need this exception; the router's own forwarding rules still apply.

The KeenProxy DNS listener may return `SERVFAIL` while **Apply** switches the running configuration or while KeenProxy restores a failed change. Normal replies resume when the configuration and its interception rules are ready.

Use your router's actual network test procedure to evaluate UDP/TCP interception and encrypted-DNS handling. Applications can use their own resolvers. The UI and demo do not establish universal DNS-leak protection.

### Local DNS records { #dns-records }

Local records give LAN hosts names without changing the router's own DNS. KeenProxy answers matching queries itself and does not send them upstream. To add records manually, use **Settings → DNS → Local DNS records** and choose **Apply**, or use `dns.records` in YAML:

```yaml
dns:
  records:
    - {name: nas.home.arpa, ip: 192.168.1.10}
    - {name: "*.apps.home.arpa", ip: 192.168.1.20}
```

- `name` is an exact name or `*.suffix`. A wildcard covers names at any depth below the suffix, such as `a.apps.home.arpa` and `b.a.apps.home.arpa`, but not `apps.home.arpa` itself. `*` is allowed only as the first label. An exact record takes precedence over a wildcard, and the longest matching wildcard suffix wins. Case and a trailing dot do not matter; duplicate names are rejected.
- `ip` is one unicast IPv4 address, private or public. Loopback addresses are not accepted. While [FakeIP](#fake-ip) is active, neither are addresses in its reserved `198.18.0.0/15` range.

On Keenetic, you can also turn on import from the router in the same section and choose **Apply**. The toggle is hidden on unsupported platforms unless the setting is already enabled. In YAML, `dns.ndms_records` is a boolean and defaults to `false`. It cannot be enabled together with `openwrt_scope`.

Opening **Settings → DNS** on Keenetic with import disabled reads the records from RCI on demand for a read-only preview. It does not change active DNS answers.

KeenProxy reads static `ip host` records from the router's local, read-only NDMS RCI endpoint (`/rci/show/rc/ip/host`) at startup if import is enabled, and on **Apply** if you are enabling it or no successful read has occurred yet. While import is enabled, KeenProxy polls about every 30 seconds without restarting the DNS listener. If a read fails after a successful one, the last loaded records stay active and the status is `stale` until the next successful read.

KeenProxy rejects the entire poll if the JSON is invalid, any record has a missing or non-string `domain` or `address` field, or the response exceeds 4096 records or 1 MiB. Previously loaded records stay active as `stale`; no partial result replaces them.

In a structurally valid response, KeenProxy skips ineligible records individually and keeps the remaining valid exact names with unicast IPv4 addresses. This excludes IPv6 and loopback addresses, wildcards, invalid names or addresses, and addresses in `198.18.0.0/15` while FakeIP is active. If the router has multiple entries for the same name, the first eligible entry wins. A manual `dns.records` entry with the same exact name overrides the imported entry; an imported exact name still takes precedence over a manual wildcard (`*.suffix`), following the general exact-before-wildcard rule.

Manual and imported records follow the same DNS rules:

- `A` queries return the address with a TTL of 60 seconds. `AAAA`, `HTTPS`, and other types return an empty `NOERROR` answer, so the name does not reach an upstream server. After a record changes or is removed, devices can keep the old answer for up to a minute.
- A local record takes precedence over **Block** groups and filter lists in DNS. The Firefox canary response, if enabled, is not affected.
- KeenProxy excludes names covered by local records from DNS-derived routing sets and background DNS refreshes, even if a routing group lists them. Connections to private addresses still bypass tunnels. If a record points to a public address, the usual [routing and block rules](user-guide.md#group-priority) apply to the connection.

You can use any suffix, but `home.arpa` is reserved for home networks. `.local` belongs to mDNS: some devices, notably Apple ones, may never ask a DNS server for such names. A record for a public domain replaces its public answer for these clients.

On a network configured for sign-in without a token, changing manual records or turning Keenetic import on or off requires the panel token: **Apply** asks for it and keeps the draft. Even if those settings stay unchanged, turning FakeIP on or off requires the token if it would change the effective set of imported Keenetic records.

Only clients whose queries reach the KeenProxy DNS frontend see the records. Sources in `dns.bypass_sources`, applications using their own DoH or DoT, and KeenProxy's own lookups, such as connection probes, do not use them. Full YAML backups include manual records and the import setting, not the records read from Keenetic. Support bundles omit `dns.records` and the imported records; the redacted YAML retains only the boolean import setting if enabled. The same names and addresses can still appear elsewhere in a support export, for example in routing group entries or client addresses, so inspect the file before sharing it.

Older versions reject YAML fields they do not recognize. Before rolling back to a version without Keenetic import, turn it off and choose **Apply** to remove `dns.ndms_records` from the saved YAML. If the target version does not support `dns.records` either, remove the manual records and apply that change as well. After either change is applied, `/api/config/previous` still contains the older manifest with those DNS fields until a second **changed** compatible configuration is saved and rotates the previous snapshot. Take an external backup first; `v1.2.2` cannot read that previous snapshot until it has been overwritten.

### Unencrypted UDP fallback { #dns-udp-fallback }

This last resort is available only with **Via connection** and **Allow encrypted direct fallback** (`dns.route: connection`, `dns.failure: direct`). In **Settings → DNS**, select **Allow unencrypted UDP DNS as a last resort**. No server is selected by default, and choosing a provider for the primary DNS servers does not set the UDP fallback. In **UDP fallback server**, choose a UDP provider from the catalog or select **Custom DNS server** and enter its IP address and port. Selecting a provider only sets its numeric IP address and port in the draft; it does not run **Check DNS** or **Apply**. Review the draft and choose **Apply**. The saved address and port work without the catalog. Your ISP or anyone else on the network path can read the queried names on this unencrypted leg.

For each client query that KeenProxy forwards upstream after DNS filtering, it tries the configured encrypted resolvers through the connection first, then directly if needed. KeenProxy tries the configured UDP resolver directly only if every configured encrypted resolver has failed at the transport level on both paths. A valid DNS reply, including `SERVFAIL`, `REFUSED`, or `NXDOMAIN`, ends the retries. The fallback does not bypass DNS filtering or routing policy.

With UDP fallback enabled, KeenProxy allows up to 4 seconds for upstream resolution, budgeting 1.5 seconds per encrypted path (3 seconds total). On each path, one configured resolver gets up to 1.5 seconds; with two or more, each attempt gets up to 750 ms. Fast failures leave time to try more resolvers within the path budget.

If the tunnel path runs out of time, KeenProxy still tries the direct encrypted path. In a shortened attempt, a non-timeout transport error before the deadline counts as a failure for UDP fallback and follows the usual cooldown rules; a timeout does not count. If neither path returns a valid reply and the path budget caused any attempt to be skipped or to run out of time before its normal deadline, KeenProxy returns `SERVFAIL` without sending a UDP query. Configure one or two encrypted resolvers if you need UDP fallback when none of them responds.

A transport failure starts a 30-second cooldown for that resolver on that path only. Cooldown changes only the order: on each encrypted path, KeenProxy tries resolvers outside cooldown first. A valid reply immediately restores the resolver's priority on that path; further failures during cooldown do not extend it.

If the UDP resolver returns a truncated reply (the TC flag is set), KeenProxy passes it on without retrying that resolver over TCP. If the client retries over TCP to KeenProxy, the same DNS fallback policy applies: if the query reaches the fallback resolver again, KeenProxy still uses UDP upstream. Large answers, such as DNSKEY records or large TXT records, may therefore remain truncated even when the client retries over TCP.

Client queries use only applied settings. The explicit **Check DNS** action tests the draft and can send its fixed `example.com` query in plaintext to the draft UDP resolver before **Apply** if both encrypted paths fail. Protected connection probes, background domain refreshes, domain previews, GeoIP lookups, internal FakeIP lookups for real IPv4 addresses, and other service calls do not use this UDP fallback. In a tokenless session, enabling the fallback or changing its address or port requires the panel token for both the check and **Apply**.

In YAML, `dns.udp_fallback` takes a literal unicast IP and a numeric port from 1 to 65535. Private IPs are allowed. Example address formats are `192.0.2.53:53` and `[2001:db8::53]:53`; replace these documentation addresses with your resolver's address. IPv6 requires brackets. Hostnames, IPv6 zones, IPv4-mapped IPv6, loopback, link-local, multicast, unspecified addresses, and addresses pointing to a KeenProxy DNS listener are not allowed.

Turn the option off and apply to remove the UDP fallback. In YAML, omit the field or set it to `""` to leave it off. Older configurations without this field keep their existing behavior. This is separate from the legacy system-resolver fallback (`dns.fallback`) and does not change strict mode.

### FakeIP { #fake-ip }

FakeIP lets KeenProxy recover the domain from a synthetic IPv4 address even when the application connection has no readable hostname. Enable it [in the group editor](user-guide.md#group-fake-ip), not in DNS settings. In YAML, `groups[].fake_ip` is optional and defaults to `false`.

Only enabled, ordinary manual domain groups can select names for FakeIP. Managed presets, Native SRS groups, UDP port groups, country/category-only groups, and **Block** groups do not support it. FakeIP matches each active plain DNS name exactly: `example.com` does not select `www.example.com`, even though the routing rule matches both. Active wildcard and leading-dot entries are rejected in groups with FakeIP enabled. IP and CIDR entries can stay in the group but do not select any names for FakeIP.

FakeIP requires ordinary TPROXY interception on one LAN interface and the IPv4 wildcard DNS listen address `0.0.0.0` with a port. KeenProxy rejects FakeIP with REDIRECT, `lan.additional_interfaces`, `openwrt_scope`, or the [native nftables interception backend](getting-started.md#openwrt-firewall-backend).

- Only IPv4 clients that actually participate in interception and use KeenProxy DNS receive synthetic addresses. Clients excluded by policy or from DNS interception do not receive them. FakeIP does not cover applications using independent DNS (including private or encrypted DNS that bypasses KeenProxy) or hard-coded IP addresses.
- Only selected exact names get FakeIP DNS changes. Existing DNS filtering, negative replies, and upstream errors are preserved. Only eligible positive answers for public IPv4 addresses (`A`) are synthesized. Existing `AAAA` suppression is unchanged. For eligible clients querying a selected name, KeenProxy answers successful `HTTPS`/`SVCB` queries without service bindings, so applications do not use their address hints or alternate targets instead of resolving an `A` record. Queries with DNSSEC's DO bit, authenticated answers requested with AD, and TSIG messages are excluded from FakeIP rewriting.
- TPROXY intercepts ordinary UDP from participating clients. Forwarded UDP/443 is rejected under the existing policy: applications using QUIC must be able to fall back to TCP. The existing [IPv4 port-forward exception](network-flow.md) still applies. TCP and UDP port 53 remain DNS traffic.
- FakeIP reserves the fixed `198.18.0.0/15` range while enabled. Do not use it for another network. KeenProxy maps synthetic destinations back to their domains and resolves those domains through the configured DNS policy. CIDR and country rules use the real IPv4 answers when evaluating a recovered destination. Neither direct nor tunneled connections dial the synthetic address.

If the primary LAN is missing or excluded, **Apply** can succeed while FakeIP is inactive. KeenProxy closes the client DNS listener and keeps forwarding to the synthetic pool blocked. When the primary becomes eligible again, KeenProxy reopens DNS and provisions the pending names.

With an eligible LAN, **Apply** assigns addresses to newly selected names in a batch. All FakeIP groups share one pool and one mapping database (`config.yaml.fake-ip.db`, next to the configuration file). Mappings survive **Apply** and restarts, and KeenProxy never reassigns an address to a different name. A fresh installation keeps up to 4,096 mappings over its lifetime, including removed names. KeenProxy rejects an **Apply** that would exceed this limit rather than serving real answers for the extra names. KeenProxy does not provide a mapping reset.

When a name is no longer selected by any enabled FakeIP group, KeenProxy stops synthesizing its DNS answers. The old mapping remains usable for clients with cached synthetic addresses as long as FakeIP is still active. If a [local DNS record](#dns-records) now covers the name, the old mapping works only for a public target address; for a private or protected target, connections fail until the client DNS cache expires. Turning off or removing the last group that selects names turns FakeIP off. Clear the affected clients' DNS caches when doing so, or expect possible interruptions until those answers expire.

### AdGuard Home per-device filters

To keep DNS interception and apply AdGuard Home rules by client IP, configure a trusted AdGuard Home HTTPS DNS endpoint on the router or on a separate server. In **Settings → DNS**, select **Direct** and use that DoH URL as the only resolver. If the URL uses a hostname, pin it to the server's IP under **Advanced settings**. The certificate must match the URL and have a chain trusted by KeenProxy. In AdGuard Home, add only the source IP that KeenProxy's requests arrive from to `trusted_proxies` (often `127.0.0.1` on the same router). Do not trust an entire LAN or an address shared by unrelated clients.

Enable **Forward client IP to trusted DoH** and choose **Apply**. If the resolver is outside your LAN, it will receive the original IP addresses of your devices. Enable this only for a resolver you trust. In YAML, `dns.client_ip_upstream` must exactly match the sole `dns.upstreams` URL. KeenProxy sends `X-Real-IP` for client DNS queries and for lookups made when a client connects to a FakeIP address. Diagnostics and background lookups have no client identity. KeenProxy keeps inspecting the answers for routing as before. If this resolver is unavailable, client DNS fails rather than falling back to another resolver. Do not configure AdGuard Home to use KeenProxy as its own upstream.

Enabling forwarding or changing its recipient, including the DoH URL or its bootstrap address, requires the panel token or a session already signed in with it. You can keep the same recipient or turn forwarding off without a token on a network configured for tokenless sign-in. **Check** does not send client IP addresses and still follows the DNS destination rules above.

To verify, query the same domain from two devices with different AdGuard Home rules. Check each answer and both source addresses in the AdGuard Home query log. To disable forwarding, turn off the setting and apply, or remove `dns.client_ip_upstream` from YAML before restoring it to an older version.

## Experimental OpenWrt scoped inlet

Use `openwrt_scope` when clients on one OpenWrt LAN need corporate DNS and access to selected internal HTTP or HTTPS services through a tunnel. This experimental option reserves one routing group for one IPv4 ingress.

In **Settings → Network and interception → OpenWrt dedicated ingress**, configure the scope and use the panel's shared **Apply** action. The card reports applied status separately from draft changes. Active status does not prove that the tunnel or resolver is reachable. Before applying a removal, use **Undo removal** to restore the previous ingress settings without discarding other draft edits.

If you still need a tunnel profile or routing group, add them in the same draft before applying. KeenProxy checks the complete scope when you apply the configuration.

### Prepare OpenWrt

1. Use OpenWrt with firewall4 (`nftables`), TPROXY, and KeenProxy's default `iptables` interception backend. The scope uses its own nftables rules but cannot be combined with `firewall.backend: nftables`. Use the [two-Apply transition](getting-started.md#openwrt-firewall-backend) if switching to or from native nftables. An Entware-only router without fw4 is not supported. On OpenWrt 24.10, install `kmod-nft-tproxy` and `kmod-ipt-conntrack` in addition to the ordinary KeenProxy firewall packages.
2. Bring up the client interface and the separate tunnel (for example, OpenConnect). Use their Linux device names, not OpenWrt logical network names if they differ. Assign an IPv4 address to the client interface. Verify that the router can reach the corporate resolver and service subnet through the tunnel and route replies back to the clients.
3. Keep the fw4 input policy for the client zone compatible with intercepted DNS and TCP. KeenProxy owns the scoped DNAT, TPROXY, conntrack and guard rules, but does not manage fw4 zones or client return routes. Remove equivalent hand-written interception rules before enabling the scope; do not expose the internal listeners to WAN.

### Configure and apply

In the panel, select the group before adding its corporate names to avoid an ordinary DNS preview. The group can be selected before its rules are complete if it already targets the bound tunnel. Finish adding its domain suffixes and private IPv4 prefixes before choosing **Apply**.

To configure in YAML instead, download the full portable YAML from **Settings → YAML configuration** and keep an unmodified backup. Do not edit the on-disk configuration files directly; the daemon manages `config.yaml` and the rules file it references. Merge the following example into a copy: reuse your existing `lan` and `intercept` sections and append to the existing `connections` and `groups` lists. This is a fragment, not a replacement for the full configuration.

```yaml
lan:
  interface: br-lan
  additional_interfaces: [br-work]
intercept:
  mode: tproxy
connections:
  - id: work-tunnel
    type: singbox
    outbound: {type: direct, bind_interface: tun-work}
groups:
  - name: Work
    target: work-tunnel
    entries: [corp.example, "10.77.0.0/24"]
openwrt_scope:
  ingress: br-work
  group: Work
  dns_listen: "192.168.50.1:15354"
  dns_upstream: udp://10.77.0.53
  tcp_port: 18082
  reply_mark: 12
```

| Setting | What to use |
| --- | --- |
| `ingress` | A device configured as `lan.interface` or in `lan.additional_interfaces`, never WAN or loopback. |
| `group` | The unique name of an enabled group with at least one active domain suffix and one explicit RFC 1918 IPv4 prefix. Use remote prefixes that do not overlap locally protected networks. Its target must be an enabled standalone raw sing-box profile with exactly `type: direct` and `bind_interface` in `outbound`, no subscription or fallback. Bind it to the tunnel, not to an intercept interface, WAN or loopback. |
| `dns_listen` | The router's IPv4 address on `ingress` and a free port other than 53. Clients continue to use DNS on port 53; do not point them at this listener. |
| `dns_upstream` | A private IPv4 resolver reachable through the tunnel, as `udp://address` or `udp://address:port` (default 53). This does not belong in the ordinary DNS upstream list. |
| `tcp_port` | A free local port other than 53, distinct from the scoped DNS listener and the ordinary DNS, UDP interception and API ports. Choose it outside the ordinary [TCP REDIRECT range](network-flow.md#tcp-redirect-ports). |
| `reply_mark` | An unused packet mark. Reserve the conntrack zone given by its low 16 bits, which must be nonzero. The mark must not match the TPROXY mask in `intercept.fwmark`: `reply_mark & fwmark` must differ from `fwmark`. |

Use **Import file** or paste the full edited YAML and choose **Validate import → Load into draft → Apply**. See [the YAML backup and restore workflow](user-guide.md#yaml-backups). Start fresh test connections after changes; existing conntrack mappings can survive Apply.

### Check from a client

| Test | Expected result |
| --- | --- |
| On `br-work`, query a known `corp.example` name on the router's IPv4 address over UDP and TCP port 53: `dig -4 @192.168.50.1 host.corp.example A` and `dig -4 +tcp @192.168.50.1 host.corp.example A`. | KeenProxy does not intercept or filter queries from source addresses listed in the [DNS interception exceptions](#dns). For other clients, KeenProxy applies DNS block policies to intercepted queries. If the name is not blocked, both queries reach the private resolver through the tunnel. Other allowed names use ordinary DNS. |
| From a client in split mode on `br-work`, open a known HTTPS service by its corporate name over IPv4 TCP, for example `curl -4 --http1.1 https://host.corp.example/`. | The original destination IP must be in `10.77.0.0/24` **and** sing-box must extract a matching name from the TCP stream, such as TLS SNI or an HTTP `Host` header. Global block rules still take precedence. |
| From the same client, try plain SSH to that name, for example `ssh -4 host.corp.example`. | DNS can succeed, but the captured TCP connection is rejected: resolving the name does not authorize the IP for later flows. RDP, SMB, database protocols and direct-IP requests are also rejected if they do not expose a matching name. There is no IP-only mode. |
| Repeat the lookups on another ingress using that LAN's router IPv4 address, or use an Off or Full tunnel client for the application test. | The scoped group is not used on other inlets or in the ordinary DNS route cache. Off and Full tunnel clients keep ordinary application routing; those modes do not by themselves exempt a client on `br-work` from scoped DNS. |
| During an authorized maintenance window, disconnect the tunnel and retry with fresh queries and connections. | Corporate lookups fail without using ordinary DNS as a backup. Matching application flows fail without switching to direct routing. Ordinary DNS for other names is still available if its own upstreams are healthy. |

### Diagnose or disable

- **Corporate DNS fails:** check the actual ingress device and its assigned listener address, the client's DNS bypass setting, fw4 input policy and reachability of `dns_upstream` through the bound tunnel.
- **DNS works but HTTPS fails:** check the service's original IPv4 address against the configured private prefixes, confirm that the connection exposes the corporate name, and check global blocks. An HTTP success does not prove HTTPS or general DNS-leak protection.
- **The scoped interface or its listener IPv4 address is missing, or a scoped DNS or TCP port is in use at startup:** KeenProxy keeps the panel available in management-only mode, without interception on any LAN. Once the interface, address, and ports are ready, retry the saved configuration under **Settings → Network and interception**, or correct the scope and choose **Apply**. The address or port becoming available does not itself activate interception.
- **Retry is refused after a failed Apply that may have changed the file on disk:** review the draft and use the regular **Apply** to activate and save the intended settings.
- **Only the `dns_listen` IPv4 address disappears at runtime:** if the interface still qualifies as a regular LAN ingress, ordinary application TCP and UDP policy stays in place. The scope guard blocks DNS captured by the scope and matching application TCP traffic rather than falling back to ordinary routing. Ordinary DNS continues on other eligible LANs.
- **The whole client interface disappears or becomes ineligible at runtime:** KeenProxy guards the scope and removes ordinary interception rules for that interface, while keeping them on other eligible LANs. A replacement interface can require a brief shared-core restart. Tunnel loss alone affects only traffic that needs that tunnel.
- **A separate Apply fails:** interception can still pause while rollback is pending if the previous configuration cannot be restored without the unavailable ingress.
- **To disable the scope:** remove it in the card or YAML and Apply, or restore a compatible saved YAML. Also remove the dedicated group and connection if you do not want them to participate in ordinary routing after removing the scope. Reconnect and verify ordinary DNS and routing. To return to 0.x, follow the [manual offline downgrade](getting-started.md#offline-downgrade-to-0x).

This is not a LAN ACL or a general kill switch. It does not cover IPv6, non-DNS UDP or an external flush of all firewall rules.

## DNS filters { #dns-filters }

1. Open **Rules → Filters** and add a catalog list or a custom HTTPS source in domains, hosts, or DNS adblock format. Start with one HaGeZi level if using HaGeZi.
2. Check which sources are enabled. Use **Update daily** for sources that should refresh automatically. Choose **Apply**, then **Download / update lists** to fetch the enabled lists now. Check the download status and rule count on each source.
3. If a list breaks a site, add its domain to **List exceptions** and Apply. Exceptions cover the domain and its subdomains. Explicit block groups still take priority.

DNS filters can block lookups for ads, trackers, and other listed domains. They work when clients use the intercepted DNS path. Ads served from the same hostname as the content and requests that use an independent resolver can still get through.

See the [user guide](user-guide.md) for screenshots and [Troubleshooting](troubleshooting.md) for interpreting evidence.
