# User guide

This guide covers the KeenProxy 1.0 series. The screenshots are from the [browser demo](browser-demo.md), which runs the same Vue screens with synthetic profiles, addresses, counters, and results. Use the router panel to test real traffic.

## Access the panel

After a successful installation or command-line update, the installer prints the panel URL if it can determine it. Open it from your LAN. If the panel asks you to sign in, display the current token in the router shell:

```sh
keenproxy --key
```

Paste the token into the sign-in form. Treat it as a password: do not include it in screenshots, support reports or shared terminal output. The installer does not print the token automatically.

Use [HTTPS](#panel-https) for token sign-in, or connect through an SSH tunnel to a panel bound to loopback. Plain HTTP does not protect the token or session cookie in transit. Keep it on a trusted management network if you use it directly.

After signing in, the browser stores a random session ID in a cookie, not the panel token. The session expires 30 days after sign-in, ends when you sign out or KeenProxy restarts, and can end earlier if too many sessions are opened. An HTTPS session is not valid over HTTP, or vice versa. After upgrading from a version that stored the token in the cookie, sign in again with your existing token if prompted. Trusted networks still allow token-free access, and API clients can still use the panel token as a bearer token.

You can display the URL again with `keenproxy --url`. Both commands read the existing configuration without starting the daemon or changing its settings. `--key` reads the configured `api.token_file`; it does not create or rotate a missing token. The commands default to the Entware configuration path. On native OpenWrt, pass `--config /etc/keenproxy/config.yaml`. For any other configuration, pass its path:

```sh
keenproxy --key --config /path/to/config.yaml
keenproxy --url --config /path/to/config.yaml
```

The URL follows `api.listen`; wildcard listeners use an address from the primary LAN interface. If that interface has no usable address, no address is guessed. A loopback listener remains accessible only from the router or through a suitable SSH tunnel. See [Entware installation and updates](getting-started.md#install-or-update-from-github), [native OpenWrt installation](getting-started.md#native-openwrt-installation), and [panel access settings](#panel-access-settings).

## Review pending changes

Choose **Review changes** next to **Apply**, including at the bottom of **Settings**. Expand a section to see what was added, changed or removed across all screens. The arrow points from the saved value to the draft. Rule priorities are positions within each tier. Networks and GeoIP databases show their positions in the corresponding list. Long lists show counts, and protected values such as keys, subscription URLs and raw profiles stay hidden.

The review uses the browser's last saved snapshot and makes no router request. Closing it leaves the draft intact. **Apply** still works without a review and may require a token. If the router configuration has changed, reviewing does not resolve the conflict. **Discard** returns to the last saved snapshot.

## 1. Read the overview

Open **Overview** to see connection health, recent traffic, and CPU and memory usage. The first resource row covers the whole router. The **KeenProxy** row shows its share of total router CPU time and its resident memory (RSS), including embedded sing-box and native TrustTunnel. Health indicators come from periodic HTTP checks, not ICMP ping. When a new release is available, follow its notice to **Settings**. Traffic graphs show observed activity; they cannot establish whether traffic leaks.

On Keenetic, the Overview warns when a module needed for the saved TPROXY mode or managed updates is present in the firmware but not registered. Choose **Open diagnostics** to see the module status and [recovery steps](troubleshooting.md#keenetic-tproxy-apply).

![Overview with synthetic traffic and connection cards](../assets/screenshots/en-overview.png)

## 2. Configure a connection

Open **Connections**. Select a profile to inspect its settings and status. Choose **Add** to open the wizard, select a method, validate the parameters, then review the detected protocol and endpoint before saving. Use **Other protocols · JSON** for a raw sing-box outbound or endpoint. On a network configured for sign-in without a token, adding, changing, or re-enabling a disabled raw endpoint, or an outbound with options that subscriptions cannot use (such as local file paths), requires the panel token: the wizard and editor prompt for a one-shot token in place to validate the draft without leaving the form or applying settings, and **Apply** asks for it when activating the draft. Manual-form and router-interface profiles do not need it. To edit an existing profile, select it and use the pencil button. Before deleting a profile, move any routing, DNS, backup, or **Connect through** references to another target.

Choose **VPN on the router** to use a tunnel already configured on the router. The picker offers recognized VPN candidates, not LAN bridges, uplinks, known VPN servers, or interfaces selected for ingress. Some firmware does not report the tunnel's role, so a listed interface is not proof of a working VPN client. KeenProxy uses its kernel name and shows the firmware description when it can match it unambiguously. It does not configure or start the tunnel; apply the profile and test it in **Diagnostics**. When editing, you can keep an existing binding even if the interface is no longer listed.

If your interface is missing, enable **Advanced mode** in the wizard to show all interfaces found on the router, including LAN and WAN. Choose only the interface you intend to send traffic through; appearing in the list does not mean it is a usable exit.

**Version:** The router-interface wizard is available since `v0.11.0`.

Profiles created with **VPN on the router** can route client traffic. Verified outbound WireGuard profiles can also carry encrypted DNS. See [DNS routing](routing.md#dns) for eligibility and failure behavior.

The file picker accepts `.conf`, `.txt`, `.json`, and `.vpn` up to 2 MiB. For a sing-box file with multiple profiles, choose the outbound or endpoint to import. Router DNS and routes stay under KeenProxy control. In **Failover**, choose the immediate backup and review the inherited chain. Connection parameters stay hidden until you reveal them. See [how failover works](routing.md#fallback-chains).

When importing a single-peer WireGuard `.conf` from a file or pasted text, a bare IPv4 address in `Address` gets `/32`, and a bare IPv6 address gets `/128`. Explicit prefixes and multiple interface addresses are preserved. The manual WireGuard form accepts the same bare addresses. KeenProxy checks `ListenPort` and `DNS` but does not apply them: the engine chooses the local port, and KeenProxy keeps its configured DNS. The peer's `Endpoint` port is unchanged.

Saving or applying an enabled WireGuard connection fails if the peer endpoint has no host or its port is not a number from 1 to 65535. It also fails if `PrivateKey`, `PublicKey`, or `PresharedKey` is not a 32-byte key in standard base64, or if an `AllowedIPs` entry is not a CIDR prefix. The panel names the field. If such a peer was saved by an earlier release, see [Troubleshooting](troubleshooting.md#invalid-wireguard-peer).

Changes enter the shared draft. Real credentials belong only in your local management session. In the browser demo, use synthetic values.

Use the connection's **On**/**Off** switch to pause it without deleting its profile, credentials, or routing references. The switch changes the draft only; the running connection changes after **Apply**, and **Discard** restores the saved state. A disabled connection stays visible and editable, but its tunnel and availability checks do not run.

Groups, devices, networks, and DNS settings keep their references to a disabled connection. Traffic follows its configured enabled fallback chain; with no enabled fallback it is blocked, not silently routed directly or passed to the next rule. An explicitly configured **Direct** fallback remains intentional. DNS keeps its separate strict/direct failure policy: disabling a connection must not create a direct DNS path in strict mode.

Raw sing-box profiles keep their `detour` and selector references to the configured connection ID. When that connection is disabled, its runtime relay uses the same enabled fallback chain, or blocks if none is available; the saved raw profile is not rewritten.

**Traffic by host** ranks the selected connection's destinations by received traffic since KeenProxy started. It shows the 10 busiest hosts first; when more match, choose **Show all** to load the full list. Search filters the ranking and keeps the chosen view; selecting another connection returns to the top 10. The table refreshes every 5 seconds.

![Connection profiles and routing targets](../assets/screenshots/en-connections.png)

![Connection creation wizard](../assets/screenshots/en-wizard.png)

### Connect through a WireGuard or AmneziaWG tunnel { #vless-over-amneziawg }

In **Connections**, edit a standalone WireGuard, AmneziaWG, or VLESS profile. Under **Connect through**, choose an existing standalone WireGuard or AmneziaWG tunnel, then choose **Save** and **Apply**. The selected tunnel must not itself use **Connect through**. Point the routing rule at the profile you edited, not at the tunnel carrying it.

Use literal IP addresses for the server or peer of both connections. The carrying tunnel's `AllowedIPs` must cover the inner server or peer IP. The VLESS TLS server name can still be a hostname. VLESS links and raw VLESS outbounds are supported, but not raw outbounds with their own `detour`, separate socket or resolver settings, or enabled ECH. An inner AmneziaWG profile cannot have a fixed listen port.

If the carrying tunnel is disabled or fails, KeenProxy does not dial the inner server or peer directly and does not use the carrying tunnel's fallback. The inner profile's own explicit fallback still applies.

For a downgrade within the same storage format to a version that does not support your pair, clear **Connect through** and apply, or restore a compatible YAML backup made before the incompatible upgrade. Check the resulting routes before opting into a direct connection.

### Connect through a router interface

First add the interface using **VPN on the router**. Then edit the client connection, select that router interface profile under **Connect through**, and **Save** and **Apply**. The rule still points to the client connection. KeenProxy opens the connection to its server through the selected system interface; it does not configure the interface or start a router VPN.

The interface can carry standalone WireGuard, AmneziaWG, VLESS, VMess, Trojan, Shadowsocks without a plugin, Hysteria2 without Realm, TUIC, AnyTLS, and TrustTunnel. The protocol must be available in your build. SOCKS4/4a is supported; SOCKS5 must use UDP over TCP rather than a separate UDP relay. Subscription-managed profiles and raw outbounds with their own detour or socket binding cannot use this setting.

Enter the server or peer as an IP address, not a hostname, to avoid resolving it over a different path. A TLS server name can still be a hostname. If the interface is disabled or unavailable, the client connection does not retry through the normal WAN. An explicit fallback on the client connection still applies. Use **Diagnostics** after applying to test the connection.

### AmneziaWG profiles (experimental) { #amneziawg-profiles }

Import a single-peer AmneziaWG `.conf` file or paste its contents in the connection wizard. AWG fields select **AmneziaWG** automatically; you can also select the AmneziaWG protocol explicitly. The original profile stays in the shared draft and can be edited before **Apply**. Keep it private: it contains the tunnel's private key and may contain a preshared key.

`RandomTrailers` and `DisableCookies` accept `on`/`off`, `true`/`false`, or `1`/`0`. You do not need to rewrite boolean values in an exported profile. `Address` entries must keep an explicit prefix, such as `10.1.0.2/32`; unlike ordinary WireGuard import, KeenProxy does not add `/32` or `/128` to an AmneziaWG profile.

Full and lite builds in `v0.13.0` embed [sing-box-lx 1.14.4-lx.37](https://github.com/Leadaxe/sing-box-lx/releases/tag/v1.14.4-lx.37). Both support AWG 2/3 client parameters and application TCP/UDP through a userspace WireGuard endpoint; the outer tunnel uses UDP. No kernel AWG module or additional daemon is required. Unsupported fields, executable hooks, and multiple peers are rejected rather than silently ignored.

For a standalone Amnezia `vpn://` client export, choose **AmneziaWG → Paste .conf / vpn://**, paste the complete link, enter a name and ID, and validate. You can also upload a text or `.vpn` file containing the link. Decoding happens locally in KeenProxy's backend, without contacting Amnezia or registering a device. If the export contains several AWG profiles, select one explicitly and validate again before saving it to the draft. Only the selected AWG client configuration is retained; SSH credentials, source-envelope metadata, DNS policy and other protocols are not imported. The static browser-only demo cannot decode these exports.

Compressed and uncompressed standalone exports with supported format versions (missing, 0 or 1) are accepted. The encoded URI is limited to 2 MiB and decoded JSON to 1 MiB. An export may contain at most 32 AWG candidates, with at most 1 MiB of native profile text in total; an over-limit export is rejected as a whole, without partial import. Damaged exports, unsupported protocol options, service/subscription keys and administrator-only exports without client keys are rejected. A `vpn://` link is not necessarily a ready-to-use tunnel: obtain a **client connection export**, not a subscription activation key.

To bound router memory use, junk bursts are limited to 256 packets and 1 MiB of worst-case payload per handshake. The same budget applies to native AWG profiles and raw WireGuard endpoints checked by the engine.

The profile's `DNS` setting does not replace KeenProxy DNS settings. Existing routing rules and failover still select the connection; `AllowedIPs` does not install system routes. Application UDP requires **TPROXY** interception. Importing AWG does not change the [UDP/443 policy](network-flow.md): forwarded UDP/443 from participating devices is rejected except for IPv4 port forwards handled by the router. Amnezia subscription activation, server provisioning and service API integration are not supported.

For YAML configuration, store the profile as a block scalar:

```yaml
connections:
  - id: awg
    name: AmneziaWG
    type: amneziawg
    amneziawg: |
      [Interface]
      PrivateKey = <client-private-key-base64>
      Address = 10.77.0.2/32
      Jc = 3
      Jmin = 40
      Jmax = 80
      S1 = 20
      S2 = 30
      H1 = 1001
      H2 = 1002
      H3 = 1003
      H4 = 1004
      [Peer]
      PublicKey = <server-public-key-base64>
      Endpoint = vpn.example.com:51820
      AllowedIPs = 0.0.0.0/0
```

Replace the placeholders and obfuscation values with those exported by your server. Before rolling back within the same storage format to an official-sing-box build, remove or replace AmneziaWG connections in the draft and Apply: the older engine cannot use this profile type. To return from `v1.0.0` to 0.x, use the [manual offline downgrade](getting-started.md#offline-downgrade-to-0x) instead.

### sing-box-lx compatibility

Both builds support XHTTP and native TrustTunnel alongside existing VLESS, REALITY and AWG. Import server-exported links through the connection wizard or paste a raw sing-box outbound in **sing-box JSON**. Saving a connection only updates the shared draft; use the global **Apply** action to validate and activate it.

In a single-line connection link, the display name after `#` may contain spaces and Unicode characters. Spaces in the URL before `#` must still be encoded.

VLESS links retain their `encryption` setting. REALITY's hybrid key exchange and VLESS encryption are separate mechanisms; use settings that match your server.

KeenProxy ignores `spx` in VLESS and Trojan links that use REALITY, whether imported manually or through a subscription. This does not implement Xray's SpiderX behavior. Xray's `pqv` signatures remain unsupported.

For other links that use the same TLS query validation, such as VLESS TLS and Trojan TLS, an empty `spx` or `/` (including `%2F`) is not by itself a reason to reject the link; any other value is rejected. Repeated `spx` parameters with different decoded values cause the link to be rejected even for VLESS or Trojan with REALITY. Link-list subscriptions skip rejected entries and keep other valid links. If no supported links remain, the subscription import fails.

Supported link parameters include:

| Feature | Parameters |
| --- | --- |
| XHTTP | `type=xhttp` or `splithttp`, `host`, `path`, `mode=auto/packet-up/stream-up/stream-one`, URL-encoded `extra` JSON and `xmux` |
| VLESS encryption | `encryption=mlkem768x25519plus.…`; `none` leaves this layer disabled |
| REALITY | `key_share=hybrid` or `classical` (alias `keyShare`), alongside `pbk`, `sid`, `sni` and `fp` |
| TLS fragmentation | Explicit boolean `fragment`, `record_fragment` (alias `recordFragment`), and duration `fragment_fallback_delay` (alias `fragmentFallbackDelay`) |

Malformed flags, unsupported XHTTP options, and non-empty `pqv` or `fm` values fail import. Raw sing-box JSON remains available for engine-supported options without a share-link mapping; Apply performs engine validation.

XHTTP (`type=xhttp` or `splithttp`) with `flow=xtls-rprx-vision` requires an enabled VLESS `encryption` layer. Links with this combination and missing or `none` encryption are rejected at import; TLS/REALITY alone does not make it compatible. Encrypted XHTTP/Vision profiles remain supported.

The full build includes QUIC/HTTP/3. Lite keeps TCP/TLS transports, including XHTTP over HTTP/1.1 or HTTP/2 and TrustTunnel over HTTP/2; HTTP/3-only profiles require the full build. This engine-side transport choice does not change participant UDP/443 interception policy.

### Import a TrustTunnel endpoint { #trusttunnel }

TrustTunnel runs inside KeenProxy since `v0.9.0`. Paste the full static endpoint link beginning with `tt://?` using the wizard's **Link** method, available under **VLESS**. The wizard detects TrustTunnel from the link rather than the tile. You can also put the link in a `.txt` file and choose **Other protocols · JSON → File**. Validate the profile, save it to the draft, and choose **Apply**. Use the link representation (`type: link`) if the connection will also carry DNS; a raw `trusttunnel` outbound is not offered as a DNS target.

Legacy `type: trusttunnel` sections are normalized on load and saved as links on Apply. The old `binary` and `socks_port` fields no longer control a process. Previously installed external clients are left untouched but are not used. Keep an old configuration backup before migration if you may return to an external-client build.

Upgrades and `--uninstall` leave legacy `bin/trusttunnel_client` and `share/keenproxy/trusttunnel/` files under the installation prefix (normally `/opt`). After confirming that the native connection works, remove these files manually only if no other service uses them and you no longer need an external-client rollback. Back up the old configuration first; generated client files may contain credentials.

The status API no longer returns the `trusttunnel` external-process field. External consumers must stop requiring that field; the native outbound does not have a separately supervised client process.

```yaml
connections:
  - id: tt
    name: TrustTunnel
    type: link
    link: "tt://?REPLACE_WITH_EXPORTED_LINK"
```

The placeholder is not a usable credential. TLS certificate verification stays enabled unless the imported profile explicitly disables it. If an exported option cannot be represented by the embedded implementation, import reports an error rather than silently weakening the profile.

Native TrustTunnel import rejects client-random authentication fields, subscription URLs, endpoint lists with different ports, and unsupported transports. For a same-port list, it picks the first IPv4 address in exported order, otherwise the first IP address. The client does not race or retry the other addresses; configure a separate KeenProxy backup if you need one. HTTP/2 anti-DPI maps to TLS fragmentation with different timing from the external client. HTTP/3 with anti-DPI is rejected. DNS settings from the link do not replace KeenProxy DNS.

When certificate verification is enabled, `custom_sni` must match the exported `hostname` (case and a trailing dot are ignored). The native TLS schema cannot transmit one SNI while verifying a different hostname; such profiles are rejected rather than authenticating the wrong identity. This does not automatically disable verification.

### Subscriptions { #subscriptions }

Open **Connections → Subscriptions → Add subscription** to add a provider feed. Paste its HTTP(S) URL and optionally choose **Preview** to fetch and validate it without changing the configuration. Choose **Save**, then **Apply**. The first server list appears after the router downloads and activates it. The browser demo shows a preloaded example and cannot fetch or preview real feeds.

If your provider specifies a User-Agent, enter it in the optional **User-Agent** field before choosing **Preview**. After **Save** and **Apply**, KeenProxy uses it for this feed's first download and for manual and scheduled refreshes. To restore the default `KeenProxy` value, clear the field, then choose **Save** and **Apply**. Do not enter tokens or passwords here: the value is sent as an HTTP header.

In JSON or YAML configuration, use the optional `user_agent` string. Leading and trailing ASCII spaces are trimmed. The resulting value must be at most 512 bytes, not 512 characters. ASCII control characters, including tabs and line breaks, are rejected.

Supported feeds include plain or base64-encoded link lists, sing-box JSON outbounds, and plain or base64-encoded Clash/Mihomo YAML. YAML imports supported standalone servers from the root `proxies:` list only, not rules, groups or proxy providers. Profiles that require another proxy, local settings or unsupported options are skipped. A Clash/Mihomo YAML document may be up to 1 MiB after decoding; very dense documents can hit the complexity limit earlier. Profiles cannot use YAML aliases or merge keys.

The full build can use VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC v5, AnyTLS, SOCKS5, HTTP and TrustTunnel profiles. For lite, use a feed with only VLESS, Trojan, Shadowsocks, SOCKS5 or TrustTunnel over HTTP/2: an unsupported engine protocol can prevent the entire update from activating. Clash-specific extensions are not guaranteed to have a sing-box equivalent; examples of unsupported options include Shadowsocks plugins, TLS-wrapped SOCKS5, and custom VLESS encryption padding.

If your provider requires `x-hwid`, turn on **Send installation ID (HWID)** before previewing or saving the subscription. This is off by default. KeenProxy derives a stable ID from a local installation secret and the feed's origin (scheme, hostname and port). Two subscriptions on the same origin get the same ID, even if they use different URLs or tokens. Changing the origin changes the ID. The header is sent on opted-in, token-authenticated previews and on refreshes for saved subscriptions that enable it, never on a redirect to another origin. KeenProxy does not send the secret, MAC address or serial number. Prefer an HTTPS feed URL.

When using **Sign-in without token**, you can preview public feeds only and cannot send HWID in a preview. To preview a local feed or send HWID, sign in with the panel token (for example, open the panel from outside the exempt ranges), or authenticate the preview API request with a bearer token. You can skip the optional preview. **Apply** still asks for the token when you add or change a local feed address, enable HWID, or change the address of a feed that sends HWID. Refreshes of approved feeds keep using their configured URL and HWID setting.

The secret is generated on first use and survives restarts and upgrades. A YAML export includes the `send_hwid` setting, not the secret. When transferring an installation, separately back up and restore its `config.yaml.installation-secret` file (named after the active configuration), with mode `0600` and owned by the daemon user. Do not copy it when cloning a setup to another router. If the file is damaged, restore it from a backup; as a last resort, remove it and restart KeenProxy to generate a new secret on the next opted-in download. Providers may count the new IDs as another device.

Use the subscription itself as the target for routing groups, full-tunnel networks or devices, the DNS route, or the IP database download route. Manage individual members on the subscription card; their switches and server selection change the draft and need **Apply**. Members cannot have their own backup. Disabling the subscription preserves its configuration but stops downloads and members. A disabled or empty feed blocks routed application traffic; DNS follows its separate failure policy. To delete a feed, first change any references to it.

To use one server for an installed preset, open **Presets → Open rule**, choose the subscription, then choose a server instead of **Whole subscription** and **Apply**. The rule stores the feed ID in `target` and the member ID in `subscription_member`. Reordering or renaming a server keeps the pin if its ID stays the same. If the ID disappears (including after a profile change), leaves that feed, or the server or feed is disabled, the rule shows a warning and blocks only matching traffic. It never switches to another server or direct access. Choose a new server or **Whole subscription** and apply. If the feed is disabled, enable it or choose another target. Changing the rule target clears the pin.

Server selection has two modes:

- **Automatic · best ping** uses HTTP probe latency, not ICMP. The selector keeps a responding server unless the alternative is more than twice as fast and improves latency by more than 50 ms. When the active server fails beyond the configured `down_after`, new connections use the best responsive member if there is one.
- **Manual** starts with one primary (the first server for a new feed). Select it with the radio button. For optional failover, choose **Add backup** on each preferred server, use ↑ and ↓ to set the order or × to remove a backup, then choose **Apply**. Changing only the selection or order does not restart the core or interrupt existing flows.

Each subscription has its own `manual_backups` list of member IDs after `selected`. Without backups the primary stays pinned. After `down_after` of failed HTTP checks, new connections use the first responding server in priority order, regardless of latency. If none respond, the current server stays selected. A healthy backup yields to a higher priority after `up_after` of successful checks. Disabled backups are skipped.

Refresh drops unmatched backups and never adds new ones automatically. Disabling the primary blocks the route but retains the list. Losing the primary without a clear replacement blocks the route **and clears all backups**. Choose a new primary and rebuild the list or switch to automatic mode, which also clears the order. Before downgrading to a version without `manual_backups`, remove all backups and apply.

**Auto-update** fetches the feed periodically (10 minutes by default, minimum one minute) and when all enabled members of an in-use feed stay down. The first fetch for an enabled feed works even with auto-update off. To fetch on demand, apply or discard any pending changes, then choose **Refresh**. Changing the URL drops the old server list and invalidates pending downloads and updates from it; the subscription blocks until a usable list from the new source is applied.

If activating a new list would restart the core, the update waits until there are no active connections to interrupt. A failed probe does not make an active flow idle. **Refresh** downloads a list but does not force a restart. With no pending draft, use **Apply now** on a downloaded update only if an interruption is acceptable. It applies the pending list without downloading it again and requires the list and active configuration to still match what you confirmed. An invalid update (including one exceeding the 8 MiB configuration limit) leaves the last working list in place. An unchanged feed or a provider-side rename does not restart the core.

The first successful refresh after upgrading from older builds can replace legacy server IDs. KeenProxy carries over the manual selection and disabled switches for matching profiles. This one-time update follows the normal idle and **Apply now** rules; subsequent unchanged refreshes keep the new IDs.

Back up the configuration before upgrading. If you roll back to an older build after the ID migration, restore that backup before starting it. Refreshing against the migrated configuration on an older build can clear a manual selection or lose disabled switches on profiles it cannot match. Restoring the backup also reverts configuration changes made since the backup. See [how to roll back from 1.1.0 to 1.0.0](releases/1.1.0.md#upgrade-and-rollback).

Feed downloads follow at most five redirects, never forward the feed URL as a Referer, refuse redirects from HTTPS to HTTP, and report failures without echoing URLs or tokens. An applied server list stays live if saving is pending or the disk write cannot be confirmed. KeenProxy retries without restarting the core. A pending write can leave the old list on disk; a visible but unconfirmed write can leave either complete revision after a reboot. See [configuration save warnings](#configuration-save-warnings).

Feed hostnames must resolve to public addresses. To use a LAN feed, configure its literal IP address. A redirect to a private address is allowed only on the feed's original scheme, IP address, and port. JSON feed entries that use Shadowsocks plugins are not imported. Imports retain up to 256 supported servers per feed and scan up to 4096 JSON outbound entries. XHTTP profiles with padding above 4096 bytes, session IDs above 256 characters, or a POST buffer above 1 MiB are skipped.

Hysteria and Hysteria2 profiles may specify up to 256 hopping ports each, counting overlaps. TUIC profiles from feeds use the engine's default heartbeat interval.

Proxy servers imported from subscriptions must also use public addresses, including when the feed itself is served on the LAN. This restriction does not apply to standalone connections configured by the operator.

If a previously saved subscription profile no longer passes these checks at startup, the panel remains available but interception is off. Disable the affected subscription and apply the configuration to restore interception without that feed.

```yaml
subscriptions:
  - id: provider
    name: My VPN provider
    url: "https://provider.example/sub/REPLACE_WITH_TOKEN"
    mode: auto
    auto_update: true
    refresh_interval: 600
```

See [`examples/subscriptions.yaml`](https://github.com/ordo-systems/keen-proxy/blob/main/examples/subscriptions.yaml) for a manual-mode example with a primary and a backup. The subscription URL is visible on the card and may contain a provider token. Use synthetic URLs in screenshots and keep full backups private.

![Saved demo subscription showing automatic mode, refresh status, and two servers](../assets/screenshots/en-subscriptions.png)

## 3. Add a routing group

Open **Rules → Whitelist**. In **Domain and IP groups**, choose **Add group**, select a connection or subscription (or **Direct**/**Block**), and add domains or addresses. For example, route `work.example.com` through the Netherlands profile. To rename the group, click its name on desktop or expand it and choose **Edit** on mobile. Delete removes the group from the draft; turn it off instead if you want to retain its entries.

For destination IP rules backed by a database, choose **Add country rule** or **Add category rule** in **Countries and categories**. Select the countries or category labels, choose an include or exclude rule, and set its target. Both sections are visible even when empty. Under **Rules → Country databases**, manage and prioritize the databases and check what they report for an address. See the [country routing tutorial and database setup](routing.md#country-rules).

Use `ru`, `.ru`, or `*.ru` to match the entire `.ru` domain suffix. All three match `ru` itself and names such as `example.ru`, but not `guru` or `example.ru.com`. This matches domain names, not the country of an IP address.
The entry editor shows which entire zones will match before you save the draft. A single label consisting only of digits (such as `10`) is not a valid suffix; enter a full IP address or CIDR prefix to match by address.

In **UDP destination ports**, choose **Add UDP group**, then select a connection that supports UDP, a subscription, or **Direct**. Enter one destination port or inclusive range per line, such as `3478` and `50000-50100`. Selectors must fit within `1–65535` and must not include `53` or `443`. Enabled groups require **TPROXY** in **Settings → Network**; turn the groups off before applying **REDIRECT**. When the engine selects a route for an intercepted IPv4 UDP session, it matches the destination port, not the application. See [how TPROXY groups UDP sessions](network-flow.md#tproxy-udp-sessions). This setting does not change TCP, IPv6, DNS, or QUIC handling.

![Enabled UDP group routing port 3478 and range 50000–50100 through Finland WG](../assets/screenshots/en-udp-groups.png)

In YAML backups, `udp_ports` is a list of strings, for example `udp_ports: ["3478", "50000-50100"]` on a group without domains, IPs, countries, categories, a `preset`, or `native_rule_sets`. If two enabled groups cover the same port, the first applicable group wins.

### Enable FakeIP for a group { #group-fake-ip }

Edit an enabled manual group in **Domain and IP groups**, turn on **FakeIP**, save the draft, and choose **Apply**. List each DNS name you want to use with FakeIP, such as `work.example.com`. Subdomains need separate entries. Do not use wildcard or leading-dot entries for active names in this group. Check the [TPROXY and DNS requirements and the cache warning](routing.md#fake-ip) before enabling it or turning it off for the last group.

A group cannot use **FakeIP** with [Native SRS](#native-srs) or GeoSite categories. Remove those selections before enabling FakeIP, or turn off FakeIP to use them.

### Group priority { #group-priority }

Open **Group priority** to see all groups, regardless of the current target filter or search. Use the up/down arrows or, on desktop, drag the handle. Within each section, the first matching active group wins. Domain, IP, and UDP port groups share the same split-routing section and can be reordered against each other. Changes stay in the draft until **Apply**; discarding the draft restores the saved order.

For intercepted application traffic after destination bypasses, KeenProxy checks global **Block** groups first: explicit domains and IPs, then countries and categories. It then uses the device override before the network default. **Full tunnel** uses its selected target. **Split** checks explicit domains, IPs, and UDP ports in group order, then cached DNS addresses for unnamed flows, then [Native SRS](#native-srs) in group order, then countries and categories. Unmatched split traffic goes **Direct**. A higher group position cannot make Native SRS override an explicit match. See [how the engine chooses the exit](network-flow.md#how-the-routing-engine-chooses-the-exit).

Drag and arrows cannot move groups between sections; changing a target to or from **Block** changes which section applies. **Direct** does not override a matching global block. To move several groups to a different target, select their checkboxes, choose a target in **Change route**, and review the preview, including hidden selections. Choose **Save to draft**, then **Apply**.

Expand a group to see its entries and, where available, DNS observations. **Block** groups do not use DNS-derived IP fallback, so they have neither address observations nor **Refresh group IPs**. In groups that support fallback, use **Refresh group IPs** to query enabled domains. Refreshes of edited manual groups are previews, not live rule changes; a newly added preset must be enabled and applied first. When no current address is available, the details distinguish an expired address from an answer with no cacheable IPv4 addresses. KeenProxy schedules background lookups before expiry without extending DNS TTLs. A resolved address does not prove that application traffic used the intended tunnel.

Use the on/off switches to pause an entire group or an individual domain/IP rule without removing its value. Country/category groups also have group and per-selector switches. Disabled items remain visible; the active/total counts distinguish saved rules from effective rules. Turning a group off preserves its children's individual states, so turning it on again does not re-enable rules you had paused separately.

An off group or rule is skipped, not blocked: the rest of the routing policy still applies. Disabling a block rule stops that rule from blocking. Off domain rules do not contribute active DNS rule sets or start background lookups. A country/category group with no active selectors is inactive even in **All except these** mode; it never becomes a match-all rule. Review the shared draft and **Apply** to change live behavior.

In YAML, connection and group switches use `disabled: true`. Per-rule states are retained in `disabled_entries`, `disabled_countries`, and `disabled_categories`; the original entries/selectors remain present. Missing fields preserve the previous enabled behavior. Older releases reject unknown activation fields: prepare and validate a compatible configuration before downgrading within the same storage format. Removing the fields re-enables the corresponding items, so review the resulting routes first. To return from `v1.0.0` to 0.x, use the [manual offline downgrade](getting-started.md#offline-downgrade-to-0x).

![Domain groups, targets, and address observations](../assets/screenshots/en-rules.png)

To block names without adding application routing groups, use [**Rules → Filters**](routing.md#dns-filters). These lists act on intercepted DNS queries; they are separate from presets and country/category routing.

## 4. Try a preset

Open **Rules → Presets**. Pick a category on the left (in the selector on phones), or search the current category by service, domain, or IP range. Click a preset name to inspect its entries. Personal lists are under **Local presets**.

Choose **Route for new rules**, click **Preview**, inspect the diff, then choose **Load into draft**. For an existing preset group, **Open rule** shows the current target, group enable and update switches, and **Preview update**. Use **Rules → Whitelist** for individual entry switches. Nothing changes on the router until **Apply**. The static demo includes one example, not the full catalog.

The catalog shows domains and IP ranges without making DNS queries. Since `v0.13.0`, both are included in previews and opted-in updates without a separate IP-range option. IP prefixes match destination addresses without DNS and still need TPROXY to match intercepted application UDP. KeenProxy resolves enabled preset domains after **Apply**. The [catalog sources and licenses](https://github.com/ordo-systems/keen-proxy/blob/v0.13.0/PRESET_SOURCES.md) are pinned for each release.

Preset updates keep manual entries, deletions of catalog-managed entries, and per-entry off switches, even when a catalog entry disappears and returns. A manual entry stays manual if it later appears in the catalog. To keep it excluded after that, switch it off rather than deleting it. Updates skip new domain suffixes and IP prefixes that overlap a disabled or removed entry of the same kind. The entire new prefix is skipped, even if only one address overlaps. Existing rules are not rewritten.

In **Open rule**, enable **Update with new app versions** to adopt changed bundled content when KeenProxy starts with a new catalog revision. Otherwise entries stay unchanged until you preview, load into the draft, and apply an update yourself. Upgrading from `v0.9.3` retains existing preset IDs; no YAML edit or catalog download on the router is needed.

### Exchange resource lists { #resource-lists }

In the whitelist, **Import resources** offers two paths: **Import as KeenProxy rules** converts supported conditions to editable entries; **Attach a sing-box rule set (.srs)** [keeps a binary set intact](#native-srs). A file already selected as SRS is carried over when you switch to the second path.

![Import dialog with choices for editable KeenProxy rules and an attached sing-box SRS set](../assets/screenshots/en-srs-import.png)

Use **Import resources** or **Export resources** on **Rules → Whitelist** or **Rules → Presets**. A file can be imported into a new or existing domain/IP group or local preset. Choose append to keep existing entries or replace to remove entries absent from the file. Review duplicates, additions, removals, and diagnostics before staging. Invalid or unsupported rules block the whole import. **Apply** saves the draft; **Discard** restores the applied configuration. File conversion requires the Go backend and is unavailable in the static demo.

**Save a local copy** copies a bundled preset's entries into **Local presets**. Local presets are independent of the bundled catalog and have no live effect until you choose **Copy to group** and apply that group.

| Format | Representation |
| --- | --- |
| TXT | One domain suffix, IP address, or CIDR per line; blank lines and `#` comments are allowed. |
| CSV | UTF-8 `type,value` columns. Use `domain_suffix,example.com` or `ip_cidr,192.0.2.0/24`. |
| KeenProxy JSON | `{"version":1,"name":"Example","entries":[{"type":"domain_suffix","value":"example.com","disabled":true}]}`. Only this format preserves resource activation and the optional list name. |
| sing-box JSON / binary SRS | Import versions 1–5 for supported rules. Export version 2 for compatibility with sing-box 1.10 and later. Example source: `{"version":2,"rules":[{"domain_suffix":["example.com"]},{"ip_cidr":["2001:db8::/32"]}]}`. |

Only equivalent sing-box rules can be imported. An exact domain by itself does not match subdomains, and a leading-dot suffix by itself does not match the apex. Both are rejected unless another imported rule covers the missing part without widening the result. Logical rules, inversion, regex, keywords, and source or port filters are unsupported. An existing SRS file may already have combined adjacent CIDRs; import recovers the encoded address set, not the original source text. KeenProxy's SRS export preserves separate editable prefixes. This is not a configuration backup: connection settings, routing targets, country/category selectors, and catalog provenance are not exported. Review conversion losses before downloading; a format without activation flags omits disabled resources.

Files are limited to 2 MiB and 20,000 input entries; binary validation also bounds decompression and expansion. An export outside these limits is rejected rather than producing a file that KeenProxy cannot reimport. A local preset can hold up to 20,000 entries. The router stores up to 64 local presets and at most 40,000 combined values or 1 MiB of resource text, including disabled markers. Suffixes that would be stored as IP addresses, such as `*.192.0.2.1`, are not representable.

### GeoSite domain categories

In **Rules → Whitelist**, open **GeoSite source**. Enter a public HTTPS URL to a V2Ray/Xray `geosite.dat` database, such as the [Loyalsoldier database](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat). Choose **Preview source**, then **Save to draft**. You register the URL once, even if no group uses it yet. In YAML, the source is the optional top-level field `geosite_url`.

Add or edit a domain/IP group and select tags on its **GeoSite** tab. Groups can pick different tags from the same catalog; there is no per-group URL. The group's route applies to any selected category. Save each group to the draft, then click **Apply** to activate the source and selections together. Loading the catalog or saving a group does not change live routing.

To change or remove the source URL, first clear the GeoSite selections in every group that uses it. Existing selections do not switch to a new URL automatically. Groups with identical tag sets share one [Native SRS](#native-srs) slot. When no group uses a tag set anymore, applying the draft frees that slot. Clearing all selections leaves the catalog registered for future use unless you also remove the URL.

The download is limited to 32 MiB. Each group can select up to 32 tags, subject to Native SRS validation and size limits. Large categories or combinations may exceed those limits. Selecting a whole tag includes its domains regardless of GeoSite attributes. Unsupported tag names and names that occur more than once, ignoring case, are omitted.

KeenProxy normally checks applied selections daily, and you can retry the check manually from the Native SRS panel. If a fresh catalog is confirmed to be missing a selected tag, the last working set stays active and the panel warns which applied groups are affected. A restart can use the saved SRS without reaching the catalog. For offline restoration, [back up the derived SRS files separately from the YAML](#yaml-backups).

### Use a binary rule set without converting it { #native-srs }

Choose **Import resources → Attach a sing-box rule set (.srs)**, or open **Native SRS rule sets** directly. Select a binary `.srs` file or enter a public HTTPS URL that returns the file itself. KeenProxy validates the bytes before use. Attach the set to one or more ordinary Split groups. You can also choose an existing SRS set directly on the **Group** tab when creating or editing a group. Each group uses its existing route target. The set's individual rules are not editable in KeenProxy. Use **Replace rule set** to validate a new file or URL while keeping the existing group attachments. Adding, replacing, attaching, or detaching a set uses the shared draft and takes effect on **Apply**.

Native SRS keeps exact domains, suffixes, keywords, regular expressions, destination CIDRs, and bounded combinations with AND, OR, or inversion. An exact domain does not include its subdomains. Domain conditions need a name visible at routing time; Native SRS does not generate DNS-derived IP fallback or feed DNS blocking. Empty, invalid, oversized, or unsupported sets are rejected, including sets with process, device, source, or port filters. Sets cannot be attached to Block, country/category, or scoped-only groups. Use [resource import](#resource-lists) instead if you need editable entries and the source can be converted without changing what it matches.
UDP port groups also cannot attach Native SRS sets.

The router can configure up to 16 sets. Each file is limited to 1 MiB compressed and 2 MiB after decompression, with at most 1,024 rules including nested rules. Separate limits apply to matcher size and complexity.

The Native SRS card counts sing-box rules in the active revision, including nested rules. One rule can match many domains or prefixes. In the whitelist, the **Entries** column counts only editable entries and shows a dash for groups that use only SRS. Expand a group to see its attached SRS set names and selected GeoSite tags.

![Native SRS card showing one sing-box rule in the active revision and its group attachment](../assets/screenshots/en-srs-card.png)

Use a raw file URL, not a GitHub file page or a URL that requires credentials. The router fetches it directly using its own network route, not a client's routing policy or a KeenProxy tunnel. Each hop must use HTTPS and a public IP; the selected route must not target the router itself, a directly attached network, or a configured LAN interface. KeenProxy does not send its panel credentials. Use only a publisher you trust: at the same URL, later versions can change which destinations match. A commit-pinned raw URL keeps the source on that revision.

The download socket is bound to the checked external interface before connecting. If the kernel cannot identify or use a suitable interface (for example, on older kernels with some gatewayless uplinks), upload the exact SRS file instead.

Applied URL sources are checked automatically about every 24 hours, with backoff after failures; you can also request a refresh manually. Check the active revision and activation time separately from the last check or a pending revision. If active connections delay activation, the previous revision stays in use. A failed download, validation, or activation does not replace the last working revision. Unchanged bytes do not trigger a restart. Start a new connection to test a replacement once it is active.

Apply or discard unsaved changes before requesting a manual URL check. A background refresh can advance the active configuration while you are editing; an older draft cannot overwrite that revision silently.

## 5. Choose devices and networks

Open **Connections → Clients**. Set the default policy for a subnet and override it for individual devices. **Split** follows rule groups; **Full tunnel** uses the selected connection or subscription; **Not included** turns off participation in application interception. Use the add buttons to configure a network or a device manually, or refresh discovery to see more candidates.

The panel first uses the name you set in KeenProxy, then the router label if available, then a DHCP or local DNS hostname, IP address or MAC address. Search matches all these fields. Router labels are optional, matched by MAC and refreshed in the background. OpenWrt skips the router label lookup. Discovered names never change routing or the saved configuration.

Click a column heading or use the sort menu to order devices within each network by name, IP, MAC, connection or online status. Missing IPs appear last. The browser remembers the order; **Default order** restores the original view. Sorting requires no Apply.

While focus is inside a device row, the row stays in place as long as its original section is still present. Network counts reflect current membership, not where the focused row is shown.

In the routes journal, connections and blocked DNS requests show the source IP and, when known, the name at the time of the event. You can search by either. The **Device** column filter lists each address with those names, if any. Choosing an entry shows every row for that address, including rows without a name; an address that changed owners lists all its names. Only applied names and discovered metadata for a unique, recently observed address owner are used. Ambiguous entries and history restored from disk show only the address. Names are not added to journal files, exports or support bundles.

For a manually configured network, use an IPv4 CIDR such as `192.168.7.0/24` (`networks[].cidr` in YAML). A static device IP set in YAML (`clients[].ip`) must be a single IPv4 address, such as `192.168.7.10`, without a prefix. Omit it to use discovery. These source fields do not accept IPv6, including addresses with interface zones or IPv4-mapped IPv6 addresses. This does not change the formats accepted for destination rules or DNS upstreams.

Expand a subnet to see its devices and how many inherit its settings. Change participation, routing mode, or connection in a device row to override the subnet policy. **Reset to network settings** removes the override and uses the subnet's current settings; with NDMS sync configured it becomes **Reset to NDMS or network**. Changing only a device's connection leaves its routing mode inherited. Changing the mode or connection of a device that is not participating does not turn participation on. Scanning does not create or enable device policies. Unlisted devices and devices without a participation override can still match an active subnet, even if they are undiscovered or also match an Off subnet.

An explicit **Not included** override takes effect after you successfully **Apply** the change. It excludes matching traffic from application interception; it does not block internet access or turn off DNS interception. With a static IP, the override applies only to that IPv4 address and does not depend on ARP. When you apply a new **Not included** override for a device without a static IP, KeenProxy checks for completed ARP entries on eligible ingress interfaces. If the ARP table cannot be read, **Apply** is rejected; try again once it is readable. If the read succeeds but finds no match for the MAC, you can still apply the change, but there is no MAC-based exclusion until an address is learned. In a single-LAN setup, the override skips an additional learned address if another MAC also claims it or another client uses it as a static IP with an active **Split** or **Full tunnel** policy. To verify the change, start a new connection.

Without a static IP, a single-LAN **Full tunnel** or **Split** override still uses the last completed ARP entry for the MAC. In multi-LAN mode, the panel marks a learned **Full tunnel** or **Split** override inactive if the IPv4 address is shared by different MACs or the MAC has several learned IPv4 addresses. In the latter case the panel lists the device without an IP, and each address can still follow its own network policy. A multi-LAN **Not included** override without a static IP applies to each IPv4 address learned for that MAC on the eligible ingress interface where it was observed, even if the panel shows no IP.

![Networks and individual client policies](../assets/screenshots/en-clients.png)

### Choose the source address for Direct traffic { #direct-source-address }

This setting selects the router-side source address for connections KeenProxy sends **Direct**. It does not select a route or change the client's own IP.

If two devices have the same static LAN IPv4 address, their effective Direct source settings must match after inheritance. Otherwise, Apply rejects the configuration because the router cannot distinguish the devices by IP.

Address discovery can also reveal a conflict after Apply. For example, DHCP may give another device an IP still pinned to a client. If the two active client policies require different Direct sources, KeenProxy rejects traffic that reaches client routing for that IP, including proxy destinations. Check the DHCP leases and remove the stale pin. Routing resumes when the updated rules no longer contain the conflict.

1. Open **Connections → Clients**. Select **Direct source addresses** in the configured network's header to set its defaults. For a device override, expand its group and select **Direct source addresses** in the device row.
2. Set **IPv4 source** and **IPv6 source** independently. The panel lists eligible router addresses with their interface names. Select **Refresh addresses** to check the list again.
3. On a network, choose an address or **System default**. On a device, **Inherit from network** uses the matching network's setting, or the system default if there is no matching network. Choose **System default** on the device to override a network binding for that family. Review the draft and select **Apply**.

In YAML, the equivalent optional string fields are `direct_source_ipv4` and `direct_source_ipv6` on individual `networks` and `clients` entries:

| Value | Network | Client |
| --- | --- | --- |
| Omitted or empty | Let the system select the source address. | Inherit from the matching network; if none matches, let the system select. |
| `system` | Let the system select the source address. | Explicitly use system selection instead of inheriting the network's address. |
| An IP address | Bind to that address. | Bind to that address instead of inheriting. |

Use a locally assigned unicast IP of the corresponding family, without a prefix length or an interface zone. Loopback, link-local, and IPv4-mapped IPv6 addresses are not accepted. For example, `direct_source_ipv4: system` on a client resets only IPv4 and leaves any inherited IPv6 setting in place. Import YAML into the draft and choose **Apply**. Apply rejects an address that is not assigned to the router.

The installer and updater use `-dry-run` to check the saved configuration. This check validates the address format but keeps the binding even if the WAN address is temporarily absent, just as the daemon does at startup.

The binding applies to intercepted application traffic routed **Direct** by a group, the Split default, or an explicitly allowed Direct fallback. With **Full tunnel → Direct** and a source binding, eligible traffic is intercepted so KeenProxy can open the bound connection. **Not included**, destination bypasses, and the engine's private-destination handling are unchanged. The binding does not affect tunnel or proxy exits or DNS resolver policy. The IPv6 field controls outbound binding; it does not add IPv6 LAN interception.

A bound Direct exit changes [UDP session grouping for the shared TPROXY listener](network-flow.md#tproxy-udp-sessions), including for traffic that does not use the bound exit.

With an explicit Direct source binding configured, changes to client address membership in routing rule sets through **Apply**, ARP discovery, or NDMS sync can restart the embedded routing engine. This updates client source policies together instead of reloading separate watched files. Configurations without explicit bindings still use watched-file reloads for these membership updates.

If the router loses the address used for a binding, affected Direct connections fail rather than falling back to system source selection. When the same address is assigned to the router again, new flows can use the binding without another **Apply**. A bind does not configure the router's NAT or guarantee what address a remote site sees: router or upstream SNAT can still rewrite it.

#### Recovering after a client address or NDMS change { #bound-client-membership-recovery }

Before replacing the engine, KeenProxy quarantines LAN IPv4 addresses that no longer belong to their previous bound client policy or explicit **System default** override of a network binding. For example, an IP reassigned from a device set to **System default** to a device that inherits the same network's binding can be quarantined even though the previous device used no bound exit.

The engine closes tracked TCP connections from quarantined addresses, refuses new TCP connections, and drops TPROXY UDP datagrams and replies at its admission checks, including for existing UDP sessions. Traffic already past the checks can still be in flight. Unrelated addresses are not quarantined.

- If replacement fails **before** the old engine closes, the old engine can still serve unaffected traffic under the last applied interception rules, where those rules remain usable. The quarantined addresses cannot use the old policy through that engine.
- If replacement fails **after** the old engine closes, there is no old engine to serve traffic. Existing interception rules may still be present, but redirected traffic can fail until the engine and rules recover.

KeenProxy lifts the quarantine once recovery has put the current policy and interception rules in effect. This is a restriction at the engine listeners, not a network-wide firewall block or a DNS rule. Traffic from a newly learned IP outside the existing interception rules can still bypass KeenProxy until the update succeeds. When the device must keep a specific Direct source, reserve its LAN IP in DHCP and set `clients[].ip` to that address in YAML.

### Sync devices with NDMS policies

On Keenetic routers with NDMS, open **Clients → NDMS profile sync**. Add a profile and choose **All rule groups** or **Selected rule groups** from **Whitelist**. Each group keeps its own connection and follows the order in Whitelist. Global block rules are configured separately and cannot be assigned to an individual profile. The mappings are part of the shared draft and take effect with **Apply**. KeenProxy reads NDMS but never changes router policies or device assignments.

For example, add **With VPN**, select the groups you want, and leave **Without VPN** unmapped. A device in **With VPN** uses **Split**: matching traffic follows those groups and other traffic goes directly. When you move the device to **Without VPN**, KeenProxy turns off its participation, even if its subnet participates. A mapped policy with no selected groups also turns off participation. A previously configured single policy continues to use all groups. Removing every mapping turns off NDMS sync.

Removing the last mapping in the panel also clears the subnet inheritance option in the draft. Adding a mapping again does not turn the option back on.

Devices unknown to NDMS keep their network or device settings. An explicit device mode or connection overrides NDMS; a name or pinned address alone does not. Resetting the device override retains the name and pinned address and returns the device to its current NDMS or network settings.

If NDMS becomes temporarily unreadable, the panel shows the retained policy list. Normally the last accepted membership continues to apply to the existing mappings. Device addresses still come from local discovery or explicit pins. If no membership was accepted, including after a restart, devices keep their normal network and device settings until a successful NDMS read. The panel reports missing policies without deleting their mappings. NDMS participation does not turn off DNS interception and is not a kill switch.

If a usable NDMS read shows that a device has left its previous policy, KeenProxy can [quarantine the address](#bound-client-membership-recovery) even while retrying an earlier update. Once quarantine is in place, an unreadable poll does not reinstate the old client policy: KeenProxy retries with the last usable observation.

Availability depends on the platform and read access to NDMS, not on a specific firmware version. On other platforms, the section is hidden unless saved mappings need to remain visible and removable. A working NDMS without policies is reported separately from an unreachable NDMS endpoint.

Keep a YAML backup from before upgrading and before editing mappings if you may downgrade to a release that only supports a single NDMS policy. Such releases cannot read the new mappings.

#### Let Wi-Fi clients inherit their subnet while NDMS sync stays on { #ndms-subnet-inheritance }

Use this setup if joining a particular Wi-Fi network should be enough to pick up its KeenProxy routing, without configuring every phone, TV, or laptop. You can keep NDMS profile mappings for devices that need a policy regardless of which Wi-Fi network they join. If you only need routing by subnet, leave NDMS sync off or remove all its mappings; the option below is not needed.

**Why an included subnet can show a device as “Not included”.** In Keenetic, **Default segment policy** means the device has no policy assigned to it individually. It still uses the router's policy for that segment. NDMS profile sync reads individual assignments; it does not import the segment's router policy. By default, when sync is active, KeenProxy marks known devices with no matching profile as **NDMS policy / Not included**, even inside an included subnet.

**Example: a guest network in Split mode**

1. In Keenetic, attach the guest Wi-Fi network to its own segment. Leave the guest devices on **Default segment policy**. Keep a working internet uplink in the router's policy for that segment. You do not need to add the VPN connections configured inside KeenProxy to the router's policy.
2. In KeenProxy, open **Connections → Clients**, find the guest IPv4 subnet, turn on its participation, and choose **Split**. If you add the subnet manually, also check that the segment's LAN interface is selected for interception. In **Whitelist**, point the domains you want to tunnel to the desired connection. The subnet uses the regular Split rules, not the group selection for a mapped NDMS profile.
3. In **NDMS profile sync**, keep the mappings you need and enable **Use KeenProxy subnet settings for devices on the router’s default segment policy**. If a guest device has a **Device override**, choose **Reset to NDMS or network**. Click **Apply**.

The option applies to **all** devices without an individual router assignment that NDMS knows about, not just to the guest subnet. Each device uses the KeenProxy policy for its own subnet, which can still be **Not included**. The option is off by default so existing configurations do not change on upgrade. In YAML, set `ndms_inherit_unassigned: true`; omit the key or set it to `false` to restore the previous behavior.

| What the device has | What KeenProxy uses with the option enabled |
| --- | --- |
| A manual KeenProxy mode or connection | The device override, before NDMS or subnet settings |
| An explicit Keenetic policy mapped to rule groups | Split, using that profile's groups |
| An explicit Keenetic policy that is unmapped or has no groups | Not included, even on an included subnet |
| No individual Keenetic policy, or the device is unknown to NDMS | The KeenProxy subnet settings, unless the device has a manual override |

**Check the result.** Refresh the client list after applying. The joined device should be under the expected subnet and show **Uses network settings**. The subnet counter counts devices that inherit settings, not devices that use a VPN. In Split mode, test one domain from a rule that uses the tunnel and one domain that matches no rule; an arbitrary IP-check site can legitimately go direct.

If the device still shows **NDMS policy**, check for an individual policy in Keenetic and refresh NDMS in KeenProxy. If it shows **Device override**, reset that override and apply again. If it is missing from the subnet, check its current IPv4 address and the segment's selected ingress. The inheritance option does not change how KeenProxy discovers devices or assigns them to subnets.

### Discover local networks

**Clients** suggests IPv4 subnets on recognized LAN interfaces without changing settings. Turn on a safe suggestion to add its interface to ingress if needed and create a split-routing policy in the draft. You can change the routing mode before Apply. Turning the subnet off again does not remove its interface or disable DNS interception there. An interface disappearing does not delete its saved policy.

If the subnet overlaps another network, or adding ingress could also activate another network or device policy, the panel offers manual setup instead. Manual subnet edits do not add an ingress interface or change DNS; review all three settings before Apply.

VPN tunnels, WAN interfaces, and host-only IPv4 prefixes (`/32`) are not offered as LAN networks.

### Add a VPN client network

Open **VPN client networks** in **Clients** and select the interface that receives traffic from VPN clients. Review the interface's IPv4 prefixes, if available, or enter the subnet from the VPN server settings. A client address does not establish the subnet mask; KeenProxy does not assume one. Adding the subnet stages a policy with participation off and does not change ingress or DNS.

KeenProxy uses firmware-reported WireGuard server information when it can match the server to a local interface. It also lists recognized tunnels already selected as ingress without claiming they are VPN servers. A peer's public endpoint is not a VPN client address.

To route traffic from that subnet, explicitly [select the tunnel as ingress](#multiple-lan-interfaces) if needed, enable the subnet policy, and Apply. If no hint is available, you can still configure the interface and subnet manually. The subnet policy matches source addresses on selected ingress interfaces; it is not tied to a single interface.

### Choose LAN and WAN interfaces { #multiple-lan-interfaces }

In **Settings → Network and interception**, keep the primary LAN interface and mark any other client-facing interfaces as **LAN**. In the expert settings, mark each provider interface as **WAN**, including standby links. **Auto** clears a manual assignment; it does not add the interface to LAN. Changes stay in the shared draft until you choose **Apply**. For example:

```yaml
lan:
  interface: br0
  additional_interfaces: [br1, br2, nwg0]
  wan: eth3
  additional_wans: [eth2, usb0]
dns:
  listen: 0.0.0.0:5354
```

Use separate literal names, not a comma-separated field value. In **Settings → DNS → Advanced settings → DNS front-end address**, use an IPv4 wildcard listener such as `0.0.0.0:5354`, the default when no address is set. KeenProxy does not change the binding automatically. The interface list restricts interception, not direct access to the listener. Restrict that port in the router's firewall to trusted clients.

`lan.wan` remains a single name. The optional `lan.additional_wans` list adds exclusions without changing the outgoing interface or provider priority. For WAN exclusions you can use Linux alternative names (up to 127 bytes); for LAN use kernel interface names (up to 15 bytes). Display labels are not identities.

Keenetic policy routes classify only interfaces with a default route as WAN. If a specialized uplink carries only static routes and has no `global`, `defaultgw`, or `backup` flags, remove it from the LAN interface list and add it to `lan.additional_wans`. KeenProxy checks kernel default routes, including policy tables. Optional Keenetic NDMS information can identify additional uplinks but cannot cancel a kernel or manual exclusion. Assign standby links explicitly: after a restart without firmware data, an idle link may have no route identifying it as a provider.

KeenProxy retains NDMS exclusions by Linux name until the daemon restarts. A timeout or incomplete response cannot remove them. If you repurpose a provider port as LAN, first verify its role, routes and bridge membership, then restart KeenProxy to refresh the firmware exclusions. Applying a LAN request alone does not clear them.

Only requested, eligible interfaces receive DNS and application interception rules. Uplinks, their bridges and ports, missing interfaces, and interfaces without IPv4 are excluded. Saved assignments survive disappearance, but KeenProxy checks eligibility again when the interface returns.

Compare your draft with the last applied state shown in the panel or `GET /api/interfaces` (`ingress` and `ingress_reason`). An unknown state does not confirm interception. A separate `discovery_warning` describes current uplink evidence, not an installed rule.

If the discovered client addresses expand the interface-scoped rules beyond the firewall budget, KeenProxy rejects the new plan rather than dropping individual exclusions.

The list selects where IPv4 traffic can be intercepted; it does not assign a routing policy. Add each participating IPv4 subnet under **Connections → Clients** and apply once. For clients of a WireGuard server on the router, select its ingress interface and add the tunnel subnet. Those clients can route by subnet without appearing in the MAC-based device list. Use distinct subnets if you need different policies.

A MAC-based rule adds interception only on interfaces where the client address was learned. Subnet rules and static client IPs still match the source address on every configured ingress. If one of those rules independently intercepts the same IPv4 on another ingress, the routing engine cannot distinguish the two connections by ingress and may apply the same client policy. Use non-overlapping IPv4 address ranges across segments when their routing policies must differ.

Keep inter-segment access rules on the router. For ordinary IPv4 TCP and UDP, including QUIC, KeenProxy skips interception for router-local addresses and directly attached destinations on configured ingress or detected non-uplink LAN bridges. It uses a snapshot of the kernel's local and main route tables, not a per-flow policy routing lookup. Route changes take effect after the next runtime check and do not undo interception of existing connections. Adding ingress does not change panel access. DNS interception and the encrypted-DNS guard are separate settings; they can apply even without a network policy.

Before upgrading, keep a compatible YAML backup if you may return to a release without `additional_interfaces` or `additional_wans`. For a downgrade within the same storage format, restore that backup and check which uplinks the older version excludes. It cannot enforce additional manual WAN exclusions.

#### Confirm an ambiguous LAN { #confirm-ambiguous-lan }

An unchanged legacy `iptables` setup with one standalone LAN bridge that has an IPv4 address (such as `br0`) and no `additional_wans` keeps interception with a direct IPv4 on-link default in a custom routing table. The exception also allows a direct IPv6 default in a custom table or a second direct IPv4 default in another custom table, on the same bridge. There must be no competing default forwarding path for the same address family in any of those tables. Non-forwarding `unreachable`, `blackhole`, and `prohibit` defaults do not count.

Applying a second LAN, a backup link in `lan.additional_wans`, or a change to the firewall backend in use ends this exception. Removing the last standby WAN or the added LAN after **Apply** does not restore it. Discarding the draft before **Apply** leaves it in place, and setting only `lan.wan` to an unrelated interface does not end it.

**Before Apply**, check whether the bridge can be confirmed. A bridge can be active under the legacy exception without a confirmation candidate. Expert confirmation requires a single direct IPv4 forwarding default in a custom table; an additional forwarding default or an IPv6 forwarding default on the bridge makes confirmation unavailable. If the exception ends and `br0` is still ambiguous with no candidate, interception on it stops. Other eligible interfaces, such as `br2`, can still intercept. Selecting **LAN** alone is not confirmation.

In **Settings → Network and interception → Expert interface settings**, choose **Review expert confirmation** for each affected interface. An unrecognized provider link can have the same on-link route, so the route alone does not establish that the bridge is a LAN. Check on the router that it serves local clients and does not carry provider traffic before accepting the warning and choosing **Confirm in draft**. A wrong confirmation can intercept provider DNS and eligible TCP or UDP traffic and cut off internet or router access. You can confirm and **Apply** before adding `br2`, or return and confirm the skipped bridge after adding it. Adding or changing a confirmation requires the panel token. If you entered without a token, supply it at the **Apply** prompt. Check the applied ingress state and test with new connections from the affected segment.

Confirmation applies only to the current interface identity and topology. Neither the exception nor confirmation overrides known primary or standby WANs, manual WAN exclusions, identified policy or firmware uplinks, defaults through a gateway or with multiple next hops, or conflicting bridge ports. Confirmation does not create or change a route or assign a subnet policy. If the interface is repurposed or its identity or topology changes, choose **Remove confirmation** and **Apply**. Recheck the router and confirm again only if the interface is still a LAN and the panel offers confirmation. The saved confirmation survives a normal KeenProxy restart if the interface is unchanged; a router reboot can change its kernel interface index (`ifindex`), so check again after reboot.

For API clients, `GET /api/interfaces` exposes `lan_confirmation_candidate` when a present, configured ingress interface can be confirmed. `lan_confirmation_unavailable: true` means the topology could not be checked, not that the interface is eligible. In the shared configuration, `lan.confirmed_lans` maps the canonical kernel name to the opaque candidate digest. Do not construct or reuse digests for other interfaces. KeenProxy manages `lan.strict_ingress` after changes to ingress or `lan.additional_wans`, or after confirmation, so that revoking a confirmation does not restore the legacy exception. Do not clear the flag to bypass the ingress check.

## 6. Review and Apply

The change bar appears when the draft differs from the applied configuration. Review changes across screens, then choose **Apply**. If Apply is rejected, read the error and correct the draft. If the configuration changed in the background, note your edits before reloading and re-entering them. A save warning is different from a rejected Apply: the configuration is already live, but the write is still pending or its persistence after reboot is uncertain. [Check the save warning](#configuration-save-warnings) before restarting. **Discard** restores the applied snapshot; signing out or reloading the page loses unapplied edits.

![A pending change with shared Apply and Discard controls](../assets/screenshots/en-apply.png)

## 7. Verify the result

Open **Diagnostics** to check core uptime, configuration and interception status, DNS, GeoIP, and the firewall restoration counter. Select an applied, enabled profile and choose **Run checks** for separate HTTP, certificate-verified HTTPS, and 64 KiB transfer results. Apply any changes to that profile first. The probes test the chosen profile itself rather than its backup and do not change failover selection. You can also run **Check DNS** here against the applied DNS policy (apply draft DNS changes first); a successful reply can come through a configured fallback path and confirms only that the resolver answered, not that DNS traffic cannot leak. The DNS row describes the configured path; [test from the affected device](network-flow.md#how-to-trace-one-request) to confirm actual traffic. Results in the browser demo are simulated.

![Separate HTTP, HTTPS, and transfer diagnostics](../assets/screenshots/en-diagnostics.png)

### Export journals and diagnostics { #export-journals }

Choose **Download report** for the status summary and any connection or DNS checks you ran. On the router, use **Diagnostics → Diagnostics archive → Download ZIP** for applied settings and retained journals. For a single journal, open its tab in **Logs**, choose **Download log**, and select a time range. Read [what each download contains and what to review before sharing](troubleshooting.md#download-the-diagnostic-zip).

The Audit tab records firewall recovery attempts and their verification results. The ZIP keeps sanitized structured evidence; see [watchdog diagnostics](troubleshooting.md#why-does-the-watchdog-restore-interception-rules). On supported Keenetic firmware, **Diagnostics → Kernel modules** also reports module readiness and offers [temporary loading and optional startup loading](troubleshooting.md#keenetic-tproxy-apply).

### Inspect one routing decision

Open **Logs**: **Routing** shows decisions, **Audit** shows actions such as Apply and watchdog recovery, and **System** shows daemon and engine messages. Use search and column filters to narrow the view. **Pause** stops live updates in the view without stopping logging; **Show more** loads older records. In **Routing**, **Group repeats** combines matching loaded records in 30-second windows. Expand a group or clear the checkbox for individual entries. The outbound and rule explain the selection, not whether the transfer succeeded. The client column shows the source address KeenProxy received: the IP is the device's, but the port can differ from the device's socket. TCP interception sends every connection to one local port, so when a device reuses the source port of another intercepted connection that the kernel still tracks, the kernel assigns the redirected connection a new source port. For a DNS block from a filter list, **Allow domain** adds a list exception to the draft; it does not override manual block groups.

After refreshing the router status, the panel displays log timestamps in the router’s time zone. Named zones and explicit recurring daylight saving rules apply at the time of each event. For unnamed binary time zone files, the panel uses the router’s transition offsets where available for the previous, current, and next UTC calendar years. Outside that window or without a usable interval, it uses the router’s current offset, which may not match the offset at the event time. If only a numeric UTC offset is available, it stays fixed. Without usable time zone information from the router, the panel uses the browser’s local time. The recorded event times do not change.

If a device marked **Not included** appears in **Routing**, expand the entry and check **Protocol** and **Connection**:

- If **Protocol** shows `DNS` and **Connection** shows **Block**, KeenProxy blocked a DNS query. DNS interception is separate from device participation. This entry does not mean the device used a tunnel. For source IPv4 addresses listed under [DNS interception exceptions](routing.md#dns) in **Settings → DNS → Advanced settings** (`dns.bypass_sources`), queries to TCP or UDP port 53 bypass KeenProxy’s DNS blocklists.
- **TCP** or **UDP** with a tunnel or block decision means KeenProxy intercepted application traffic. If the source matches a device exclusion, traffic bypasses interception before KeenProxy checks [group priority](#group-priority). For an unexpected entry, compare the source IP and timestamp with the device and network settings in effect at the time. After **Apply**, test with a new connection.

TCP destination port 22 alone does not establish that the connection used SSH or identify where it originated. An address or port in an engine error can refer to the router's outbound socket or its peer. If the source is unknown, don't infer the client from the error text or a nearby routing entry.

For a recent dial failure on intercepted TCP, **Logs → System** can show a separate panel-only row with the client IP, destination, and error. KeenProxy uses the client IP only when it is known from the flow itself. If KeenProxy cannot reliably determine the router's own addresses, it omits the extra row rather than guessing. If there is not enough room in memory alongside ordinary journal records, the extra row may be skipped or removed to make room for those records. The original engine error can also appear: the two rows describe the same attempt, not two attempts. The extra row is not written to disk or included in text log downloads or the diagnostic ZIP. Copying that row to the clipboard can include the client IP.

In **Logs → System**, **Hide remote QUIC stream cancellations with code 0** is checked by default. It hides only those specific sing-box records from history and live updates. Clear it to see the original `ERROR` entries. Other errors remain visible, and exports and diagnostic archives still include the hidden records. A code of zero does not prove that a transfer succeeded.

The panel allows up to eight live journal connections, including paused views. If you see **Live updates unavailable**, close unused log views or wait for the router to detect that a device went offline, then choose **Retry live updates**. Healthy connections do not expire on a timer, and the limit does not affect journal history or downloads.

If the first page fails to load or a burst interrupts pagination, use **Reload latest entries** to restart from the newest records.
After a rollback, if an open Journal tab reports an older protocol, wait for any in-progress Apply to finish and apply or discard any remaining draft. Then choose **Reload panel** to load the panel that matches the daemon.

![Routing journal with synthetic records](../assets/screenshots/en-journal.png)

## 8. Find settings and manage backups

Open **Settings** with the gear icon. On narrow screens, choose a section from the dropdown. **DNS** opens by default. **Network and interception** sets [ingress](#multiple-lan-interfaces) and the interception mode: both use [TCP REDIRECT](network-flow.md#tcp-redirect-ports), and TPROXY mode also intercepts eligible UDP. Check [TPROXY readiness and recovery](troubleshooting.md#keenetic-tproxy-apply) before relying on it.

**Country databases** summarizes GeoIP and links to [database management and address checks](routing.md#country-databases). **Language and theme** uses browser-local preferences, not Apply. **Updates** has its [own controls](#9-install-or-roll-back-a-release) and **System** contains the [soft memory setting](#soft-memory-limit).

The interception mode is separate from the firewall backend. On OpenWrt, use the [YAML workflow for native nftables](getting-started.md#openwrt-firewall-backend) to change the backend.

### Leave selected connections to the router { #interception-bypass }

Use **Settings → Network and interception → Native routing exceptions → Add exception** when one client needs native access to a server but should keep Split routing elsewhere. Enter a name, source and destination IPv4 addresses or networks, choose TCP, UDP or both, and select **Apply**. Use a fixed client address or DHCP reservation. Test with a new connection: existing connections can retain their NAT state.

Unlike **Direct**, matching traffic skips the proxy, including its application routing and block rules. The router still controls forwarding, firewall, DNAT, hairpin NAT and SNAT. UDP exceptions affect only TPROXY. Port 53 still follows DNS settings (`dns.bypass_sources`); QUIC rejection, encrypted DNS protection and the separate OpenWrt scope remain in force. With FakeIP active, an enabled exception cannot overlap the synthetic destination pool `198.18.0.0/15`.

The same optional top-level list is available in YAML and the full `/api/config` document. Each enabled rule matches every combination of its sources, destinations and protocols. Omit `interface` for all configured LAN interfaces. Use network addresses for CIDRs (`/1`–`/32`). The total limit is 1,024 combinations including disabled rules.

```yaml
interception_bypass:
  - name: Directory
    enabled: true
    interface: br0
    sources: [192.168.7.10]
    destinations: [203.0.113.8]
    protocols: [tcp, udp]
```

### Configure DNS { #configure-dns }

![DNS settings with upstream resolvers, DNS route, and the settings navigation](../assets/screenshots/en-settings.png)

In **Settings → DNS**, choose **Primary DNS** and, optionally, a different **Secondary DNS**. Select a provider and protocol, or choose **Custom DNS server** and enter an IP address or a DoH (`https://`), DoT (`tls://`), or UDP (`udp://`) URL. An explicit port must be from 1 to 65535. The list identifies each provider option's filtering policy. KeenProxy tries the configured servers in priority order when a server does not respond. **Advanced settings** contains additional servers, bootstrap mappings, and the listening address. YAML can also use a single `dns.upstreams` entry.

If you clear **Secondary DNS** while additional servers are configured, the first additional server moves into that slot. The other servers keep their priority order. To keep only the primary, remove all additional servers before clearing the secondary, then choose **Apply**.

**DNS route** applies to intercepted DNS independently of device routing. **Via connection** takes an eligible connection or subscription and requires DoH or DoT. It starts in strict mode: DNS fails if the selected path is unavailable unless you explicitly allow encrypted direct fallback. **Direct** uses the configured resolvers without a tunnel. **Legacy (system fallback)** can use the router's resolver after the configured upstreams fail. In either explicit mode, set a **Bootstrap IP** for each upstream expressed as a hostname; the provider picker fills in known addresses. See [DNS routing](routing.md#dns).

If you allow encrypted direct fallback, you can separately enable [unencrypted UDP fallback](routing.md#dns-udp-fallback). In **UDP fallback server**, choose a provider or select **Custom DNS server** and enter its IP address and port. Then **Apply** the draft to make the fallback available to client queries that pass DNS filtering. This is off by default and is used only if both encrypted paths fail at the transport level. On the UDP leg, your ISP can read the names you look up.

**Check DNS** in **Settings → DNS** tests the draft DNS path from the router without applying it (the **Check DNS** button in **Diagnostics** tests only the applied DNS policy). In **Via connection**, the test uses the applied profile or subscription; apply edits to it first. If the draft enables UDP fallback and both encrypted paths fail, this check can send its fixed `example.com` query in plaintext to the draft UDP resolver even before **Apply**. This is one resolver probe, not a scan for client DNS leaks. **Advanced settings** can block IPv4 DoT/DoQ on port 853 and ask Firefox to use system DNS. These controls do not catch all application DoH or IPv6 traffic.

If a LAN DNS forwarder's own queries are being redirected back to it, open **Advanced settings → Bypass DNS interception for source IPs**, add the forwarder's own IPv4 address (not its upstream's address), and choose **Apply**. To restore interception, remove the address and Apply again. See [DNS interception exceptions](routing.md#dns) for the YAML key and scope.

To give a NAS, printer, or home server a name, add it under **Local DNS records** with its IPv4 address and choose **Apply**. Use `*.apps.home.arpa` to point every name below `apps.home.arpa` to one address. Avoid names under `.local`, which some devices resolve only through mDNS.

On Keenetic, turn on import in **Local DNS records** and choose **Apply** to reuse the router's static `ip host` records. A manual entry takes priority over an imported entry with the same exact name. See [local DNS records](routing.md#dns-records) for matching, precedence, and limits.

### Restrict panel access { #panel-access-settings }

Use **Settings → Panel access** to edit the listener, token path, or **Sign-in without token** networks. Every client from a trusted subnet can use the panel without a token: do not include guest or untrusted subnets. Remove these networks to require a token. Token-free access applies only when the panel is opened by IP address, `localhost`, or a name ending in `.localhost`, `.lan`, `.local`, `.home.arpa`, or `.internal`. Other names, including names without dots, ask for the token; this stops a web page from reaching the panel through DNS rebinding. Changing these settings requires the token, even from a trusted subnet: **Apply** asks for it, uses it for that change only without signing you in, and keeps your edits if you cancel or the attempt fails. Apply your changes; a new listener or token path also needs a service restart. Restrict access in the router firewall and keep an existing LAN or SSH recovery path while changing these settings.

#### Use HTTPS for the panel { #panel-https }

The panel uses plaintext HTTP by default. For HTTPS, set both PEM paths under `api` in [YAML configuration](#yaml-backups): `tls_cert_file` for the server certificate (include required intermediate certificates) and `tls_key_file` for its matching unencrypted private key. Apply with the panel token and restart the service. Changes to the paths or renewed certificate files take effect only after a restart. Omit or clear both settings to use HTTP again.

HTTPS serves the same `api.listen` address and port; it does not add a separate HTTP listener, redirect, or fallback. KeenProxy does not infer HTTPS from proxy headers. Use a certificate your browser trusts, with a subject alternative name (SAN) matching the DNS name or IP you open. The installer and `keenproxy --url` report the configured scheme; if the reported address is an IP not covered by the certificate, open the certified DNS name instead.

HTTP and HTTPS use separate sign-in cookies. After switching protocols and restarting, sign in again if the panel requires a token.

Keep the key private and back it up separately. A YAML export includes the paths, not the certificate or key files. If the certificate or key is invalid or unreadable, the panel cannot start. Existing routing does not depend on the panel listener; keep LAN or SSH recovery access so you can fix the files and restart.

### Back up and restore settings { #yaml-backups }

Starting with `v1.0.0`, `config.yaml` keeps the non-rule settings and references a managed rules file and an optional complete previous saved snapshot. Routing groups are no longer stored in `config.yaml`. Do not copy just that file as a backup, and do not edit the split files in KeenProxy's configuration directory directly; the daemon manages them. The supported manual workflow is still a full portable export, edit, preview, **Load into draft**, and **Apply**.

Open **Settings → YAML configuration**. **Download full YAML** exports the applied configuration, including `interception_bypass` rules, not the draft. Groups are embedded and the file does not refer to KeenProxy's internal file paths. Native SRS bytes are not embedded. Keep the export private. The **Redacted support YAML** omits connection secrets, the GeoSite URL, and the entire `interception_bypass` list. It is not a restorable backup.

To restore, use **Import file** or paste YAML and choose **Validate import**, then **Load into draft**, review, and **Apply**. The same flow accepts a `v1.0.0` portable export and a full YAML backup from a 0.x release without reading other configuration files from the router. **Restore previous YAML** previews the previous successfully saved snapshot, not a live configuration that has not been saved. **Load into draft** replaces the entire shared draft. The static demo uses JSON-compatible export and does not import YAML.

A portable YAML backup preserves `lan.strict_ingress` but omits `lan.confirmed_lans`. Portable import rejects a populated `lan.confirmed_lans`. **Restore previous YAML** does not bring revoked or replaced confirmations back into the draft. After either kind of restore, [review and reconfirm](#confirm-ambiguous-lan) any affected LAN interfaces that need confirmation.

In the Native SRS panel, download the `.srs` file matching each digest listed in the YAML, including any sets imported from URLs or derived from GeoSite. Keep those files with the YAML export. A catalog URL is not a copy of the derived files, and a new download from an unpinned URL may contain different bytes.

For an offline restore, load the YAML into the draft and stage each missing binary by uploading it in Native SRS before **Apply**. The uploaded file must match the digest in the draft; staging it for restore does not require adding a new set or changing group references. With internet access, fetching a URL can supply the missing bytes if they still match. To adopt a different revision of a manually attached set instead, explicitly replace the set in the draft and review the change before applying. Missing or invalid bytes prevent Apply from replacing the current policy.

If a URL refresh changes the active digest after export, load the exported YAML into the draft without applying it. In Native SRS, choose **Download draft SRS backup** for the original digest while the router still retains that binary. Check the digest in the filename against the YAML and discard the draft when done.

A router with a valid active copy can restart without reaching the URL. If the required on-disk copy is missing or corrupt at startup, open Native SRS in the management panel, restore the exact bytes for each missing set, and apply the configuration again from the recovery prompt. Restoring bytes alone does not activate routing. KeenProxy does not substitute an empty set or provide a new kill-switch guarantee.

A full YAML export includes the `groups[].fake_ip` settings but not the [FakeIP mapping database](routing.md#fake-ip). To back up both, export the applied configuration after it is saved. Without making further configuration changes, stop KeenProxy and copy `config.yaml.fake-ip.db` from next to `config.yaml`. Keep this copy with the export in a private location. If you need to restore the matching database, put it back in the same location while KeenProxy is stopped, with the original owner and owner-only read/write permissions (`0600`), before starting KeenProxy and applying the YAML.

On the same installation, leave an intact current database in place when restoring YAML. Do not delete it or replace it with an older copy as a way to reset assignments. If the database is missing or the only backup predates assignments clients might still have cached, keep FakeIP disabled in the restored configuration. Before re-enabling it, ensure all affected clients have cleared their cached synthetic addresses or that those entries have expired. If the saved configuration already enables FakeIP, keep KeenProxy stopped until then. Otherwise, a cached synthetic address could point to a different name.

If KeenProxy reports a missing previous snapshot, there is no history to restore. A storage error while reading the previous snapshot is different: keep the current files and use a known-good full YAML backup rather than assuming there is no history.

#### Configuration save warnings { #configuration-save-warnings }

- **Applied but not yet saved:** the new configuration is live, but the new revision has not been written to the active file. A restart before the write succeeds loads the last saved configuration.
- **Could not confirm the write on disk:** the configuration is live and visible on disk now, but KeenProxy could not confirm that it will survive a power loss. Recovery can load either complete revision, never a mix.
- **Configuration storage migration is pending:** the configuration still uses the previous storage format. Wait for migration to finish before relying on split storage.

KeenProxy retries the save or confirmation without creating another previous snapshot for the same revision. Wait for the warning to clear before restarting. At startup, KeenProxy checks the visible revision again; a service restart alone does not prove that the write was durable. **Download full YAML** always exports the live configuration, even before a pending save finishes. After restarting, the export shows which configuration loaded.

Storage migration is one-way. Importing 0.x YAML into `v1.0.0` restores settings, not the 0.x file format. An export made after migration is for restoring into 1.x. For a return to 0.x, save a full YAML export with the old version and prepare the other files listed under [manual offline downgrade](getting-started.md#offline-downgrade-to-0x) before upgrading.

The panel accepts YAML backup files up to 3 MiB for preview and processes only one file conversion at a time. Applying the resulting draft still requires it to fit the 8 MiB configuration request limit. A larger full backup can exceed the panel's restore limit.

### Journal file writes { #journal-files }

In **Settings → System**, choose **Log level for journal files** and click **Apply**. Changing the level requires the panel token, even on a trusted network. The setting (`system.log_level` in a YAML backup) takes effect without a restart.

| Level | New records eligible for disk writes |
|---|---|
| `silent` | None, including errors and audit events |
| `error` | System errors and failed audit actions |
| `warning` | Errors and warnings, including audit warnings |
| `info` (default) | Also route decisions, routine audit events and system information |
| `debug` | Also KeenProxy debug messages. The embedded sing-box keeps its own warning threshold. |

Choose `warning`, `error` or `silent` to stop saving new route decisions to flash. Existing files stay in place, and records already queued for disk writes can still be flushed. The setting does not control standard error, the router's own logs or configuration saves.

The new level also applies to the audit event for the change itself. At `silent` that event stays in memory. If Apply succeeds but saving the configuration fails, the new level is already active. Until the save retry succeeds, a restart can restore the old level.

KeenProxy buffers eligible records in RAM and writes them in batches. For each batch, the timer starts with the first queued record. The batch flushes when the timer expires or the buffer reaches its approximate size threshold, whichever comes first:

| File | Timer | Buffer threshold | Rotation limit per file |
|---|---|---|---|
| `routes.jsonl` | 30 minutes | 256 KiB | 4 MiB |
| `audit.jsonl` | 10 seconds | 16 KiB | 1 MiB |
| `system.jsonl` | 30 minutes | 64 KiB | 2 MiB |

An eligible `ERROR` can flush the system journal immediately. This extra trigger has a 30-second cooldown; the timer and size triggers still apply. On graceful shutdown (`SIGTERM` or `SIGINT`), KeenProxy flushes pending batches without waiting for the timers. A sudden power loss or forced stop can lose recent unflushed records. Records not eligible for disk writes do not survive a restart.

Recent ordinary records are available in **Logs**, text downloads and the diagnostic ZIP without waiting for a flush. Extra TCP dial-failure rows with the client IP still appear only in the panel.

After a write failure, KeenProxy pauses writes to that journal for one minute and discards the unwritten batch from the disk queue rather than replaying it. Changing the level does not cancel the pause. The first eligible event after the pause starts a new batch, which retries the write at its next flush.

The default directory is `/opt/var/lib/keenproxy/journal/` on Entware and `/var/lib/keenproxy/journal/` on native OpenWrt. Each file keeps one rotated backup.

### Soft memory limit

In **Settings → System**, **Soft Go memory limit, MiB** is an optional recommendation for the Go runtime, covering KeenProxy and its embedded sing-box. Lowering it makes garbage collection more frequent, increases CPU usage, and may reduce connection speed. Leave it empty if the router has no memory problems.

This is not a hard cap on process RSS and does not include all memory used by the operating system. Go may exceed the recommendation; leave room for the router firmware, network buffers, and other services. See the [Go memory-limit guide](https://go.dev/doc/gc-guide#Memory_limit).

Use the shared **Apply** button to save and activate the value. A memory-only change does not require restarting the service or sing-box; the saved setting is also applied at startup. An empty field uses the Go limit set before daemon startup, including `GOMEMLIMIT`; if no limit was set, KeenProxy uses **768 MiB (805306368 bytes)**. An explicit value in the panel takes priority. Clearing the field and applying restores this default mode. An explicitly supplied `GOMEMLIMIT=off` is respected and keeps the inherited mode unlimited.

For example, an explicit recommendation of 400 MiB is stored as:

```yaml
system:
  memory_limit_mib: 400
```

Only positive whole MiB values are accepted. To remove the override, omit `memory_limit_mib`, rather than setting it to zero. The demo saves this setting in memory without imposing a real process limit.

## 9. Install or roll back a release

The panel footer shows the running release and build variant, architecture, and short commit hash. A local build may lack a release tag or commit hash. **Settings → Updates** also shows the available update and the previous version when known. **Diagnostics → Build details** lets you copy the running build identity. The diagnostics ZIP includes the same information in `status.json`.

For a supported raw or package installation, open **Settings → Updates** and choose **Check for updates** if needed. Apply or discard the routing draft before confirming, then wait for the service to reconnect. Save a time for automatic installation in the router's time zone, or leave it off to install manually. Updates, rollback and preference changes require token authorization, even on a trusted network. Package installations do not offer rollback.

On a raw installation, check the [migration preference](getting-started.md#migrate-to-packages) before the next update. Migration is enabled by default for historical raw installs and applies to an existing schedule without a panel visit. Clear the checkbox to stay raw or recheck it to re-enable; manual confirmation shows the saved choice. An explicit `--raw` install starts with the checkbox off. The `v1.1.1` panel cannot save this choice yet.

After the `v1.0.0` storage migration, the panel cannot roll back to 0.x. Prepare for the [manual offline downgrade](getting-started.md#offline-downgrade-to-0x) before upgrading. See [bootstrap updates and rollback](getting-started.md#update-from-the-panel) and [release history](releases/index.md) before changing versions.
