# Routing and DNS

For diagrams of interception, DNS, and route selection, see [How traffic flows](network-flow.md).

## Policy building blocks

| Item | Purpose |
| --- | --- |
| Connection | A named tunnel, proxy, or router-interface profile that can be selected as a target |
| Group | A domain/address list or country selector with a target |
| Direct | Connect without a configured tunnel |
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

Global block groups are evaluated first. For a routed device/network policy, explicit domain and address groups precede country groups. The [group priority editor](user-guide.md#group-priority) changes order within a phase, not which phase runs first. Device overrides take precedence over network defaults. **Full tunnel** uses its selected default connection and is a different policy from this split-routing recipe.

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

Country selectors use MMDB country databases, managed in **Rules → Country databases**. The list order is priority: the first enabled database that knows an address decides its country, and country rules follow the same precedence. Built-in sources can be enabled, disabled, and reordered. You can also add a custom database: an HTTPS link to `.mmdb`, `.mmdb.gz`, or `.tar.gz` (`{month}` expands to `YYYY-MM` and falls back to the previous month), or an absolute file path on the router.

The router checks enabled databases daily. Files are downloaded over HTTPS only, checked against a published SHA-256 digest when the source has one, validated as a country MMDB, and then swapped in atomically. A failed download keeps the previous file and is retried after 10 minutes, with the delay doubling up to 6 hours. Changing the database list triggers a check right after **Apply**.

Category databases are a second kind of IP database. Instead of countries, they label networks, for example `RU-BLOCKED`, `RE-FILTER`, or `TELEGRAM`. They never take part in country lookups. Groups select labels under **Categories**, alone or together with countries and **All except these**. Enabled category databases are combined, so a label matches if any of them reports it. The built-in runetfreedom sources publish each network under a single label, so a network that appears in several upstream lists matches only one of them. Category groups require at least one enabled category database.

Use **Check an address** to see which country each database reports. A disabled database can be downloaded and checked on its own without affecting routing. A check covers database contents only; it does not show which routing rule won for a real connection.

## Fallback chains { #fallback-chains }

A connection can point to another connection or Direct as its immediate fallback. The interface displays the resulting chain. Edit the selected profile's immediate fallback; downstream inherited edges belong to their own profiles. Avoid cycles. Choosing Direct as a fallback intentionally allows a direct path when the primary connection fails.

Disabling a connection keeps its incoming group, client, network, and DNS references. Disabled chain members are skipped in favor of enabled configured backups, but the referring rule itself is not skipped. If none remain, traffic is blocked. There is no implicit Direct fallback. A disabled profile is not started or health-probed. Re-enable it and Apply to restore its saved settings. DNS remains subject to its separate strict/direct failure policy.

Periodic health checks measure HTTP requests, not ICMP ping. They are separate from the manual HTTPS and transfer checks in Diagnostics.

## DNS

DNS settings choose upstream resolvers and whether requests travel directly or through a connection. Bootstrap addresses help resolve encrypted resolver hostnames. Failure policy controls whether a failed selected path may use direct DNS. Filter lists and exceptions change DNS answers, not every possible form of application traffic.

Routing DNS through a connection requires DoH or DoT upstreams. For a provider feed, select the [subscription](user-guide.md#subscriptions) rather than an individual server; the selected tunnel can change as the subscription switches servers.

KeenProxy accepts raw sing-box profiles for DNS only when their type is supported as a tunnel. For example, a named `direct` outbound (including a router-interface profile), `selector`, or `shadowtls` is not eligible, and neither is a tunnel with one of these profiles anywhere in its fallback chain. If an edit makes the selected DNS tunnel ineligible, change the DNS route or remove the incompatible fallback before applying. The built-in **Direct** fallback is separate: validation rejects it in strict mode and allows it only when the failure policy permits direct DNS.

Switching to DNS through a connection starts in strict mode and selects a compatible tunnel if one is available. If the selection stays empty, remove a **Direct** fallback from a tunnel or explicitly allow direct DNS before selecting a tunnel that needs it.

If KeenProxy uses a resolver on the LAN and that resolver forwards requests through this router on port 53, the router can send them back to the same resolver. In **Settings → DNS → Advanced settings**, add the resolver's source IPv4 address to the DNS interception exceptions and choose **Apply**. This is `dns.bypass_sources` in YAML, for example `bypass_sources: ["192.168.1.100"]` under `dns`. Use a fixed address or DHCP reservation for the resolver. An empty list preserves the default interception behavior.

The exception bypasses KeenProxy for all UDP/TCP port 53 queries from those addresses on the configured ingress interfaces, including DNS filtering for those queries. It does not affect other clients, application routing on other ports, or encrypted DNS rules. Only add trusted resolvers that need this exception; the router's own forwarding rules still apply.

The KeenProxy DNS listener may return `SERVFAIL` while **Apply** switches the running configuration or while KeenProxy restores a failed change. Normal replies resume when the configuration and its interception rules are ready.

Use your router's actual network test procedure to evaluate UDP/TCP interception and encrypted-DNS handling. Applications can use their own resolvers. The UI and demo do not establish universal DNS-leak protection.

### AdGuard Home per-device filters

To keep DNS interception and apply AdGuard Home rules by client IP, configure a trusted AdGuard Home HTTPS DNS endpoint on the router or on a separate server. In **Settings → DNS**, select **Direct** and use that DoH URL as the only resolver. If the URL uses a hostname, pin it to the server's IP under **Advanced settings**. The certificate must match the URL and have a chain trusted by KeenProxy. In AdGuard Home, add only the source IP that KeenProxy's requests arrive from to `trusted_proxies` (often `127.0.0.1` on the same router). Do not trust an entire LAN or an address shared by unrelated clients.

Enable **Forward client IP to trusted DoH** and choose **Apply**. If the resolver is outside your LAN, it will receive the original IP addresses of your devices. Enable this only for a resolver you trust. In YAML, `dns.client_ip_upstream` must exactly match the sole `dns.upstreams` URL. KeenProxy sends `X-Real-IP` only for incoming client DNS queries. Diagnostics and background lookups have no client identity. KeenProxy keeps inspecting the answers for routing as before. If this resolver is unavailable, client DNS fails rather than falling back to another resolver. Do not configure AdGuard Home to use KeenProxy as its own upstream.

To verify, query the same domain from two devices with different AdGuard Home rules. Check each answer and both source addresses in the AdGuard Home query log. To disable forwarding, turn off the setting and apply, or remove `dns.client_ip_upstream` from YAML before restoring it to an older version.

## Experimental OpenWrt scoped inlet

`openwrt_scope` reserves one enabled group for one IPv4 ingress. This YAML-only option requires OpenWrt with firewall4 (`nftables`) and TPROXY support; it is not supported on an Entware-only router. Use `intercept.mode: tproxy`, a configured LAN ingress, a group with domain suffixes and explicit RFC 1918 destination prefixes, and a raw sing-box `direct` target bound to a separate tunnel interface such as an OpenConnect device. Do not configure a fallback on the target.

On OpenWrt 24.10, the scoped rules also require `kmod-nft-tproxy` and `kmod-ipt-conntrack` in addition to the ordinary KeenProxy firewall packages.

```yaml
openwrt_scope:
  ingress: work-in
  group: Work
  dns_listen: 192.0.2.5:15354
  dns_upstream: udp://10.77.0.53
  tcp_port: 18082
  reply_mark: 12
```

Set `dns_listen` to an IPv4 address assigned to the scope ingress and a free port other than 53. Reserve `reply_mark` and the conntrack zone given by its nonzero low 16 bits; the mark must not match `intercept.fwmark`. Keep IPv4 return routes through the relevant client interfaces and allow intercepted traffic in the fw4 input policy for those LANs. KeenProxy owns the scoped DNAT, TPROXY, conntrack and guard rules; it does not change your fw4 zones or client return routes. Remove any manually installed equivalent rules before enabling this option.

On the scoped ingress, intercepted UDP/TCP DNS uses `dns_upstream` through the bound tunnel for group suffixes, without ordinary DNS fallback. Other names use the existing resolver. Explicit DNS bypass sources keep their existing behavior. The scoped group is not used by other inlets or the ordinary DNS route cache. For private TCP, OFF and FULL sources follow their ordinary policy; other scoped sources must match both the sniffed domain and a configured private destination. Unmatched traffic on the scoped listener is rejected. Reconnect after changing the scope, since existing conntrack mappings can survive Apply. This is not a LAN ACL or a general kill switch; it does not cover IPv6, non-DNS UDP or an external flush of all firewall rules.

If the scoped ingress becomes ineligible at runtime, KeenProxy keeps the scope guarded and pauses the ordinary interception plan until the topology recovers. This differs from a tunnel outage, which affects only traffic that needs the bound tunnel.

## DNS filters { #dns-filters }

1. Open **Rules → Filters** and add a catalog list or a custom HTTPS source in domains, hosts, or DNS adblock format. Start with one HaGeZi level if using HaGeZi.
2. Check which sources are enabled. Use **Update daily** for sources that should refresh automatically. Choose **Apply**, then **Download / update lists** to fetch the enabled lists now. Check the download status and rule count on each source.
3. If a list breaks a site, add its domain to **List exceptions** and Apply. Exceptions cover the domain and its subdomains. Explicit block groups still take priority.

DNS filters can block lookups for ads, trackers, and other listed domains. They work when clients use the intercepted DNS path. Ads served from the same hostname as the content and requests that use an independent resolver can still get through.

See the [user guide](user-guide.md) for screenshots and [Troubleshooting](troubleshooting.md) for interpreting evidence.
