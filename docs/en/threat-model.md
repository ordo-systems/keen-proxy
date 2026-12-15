# Threat model

This document describes what KeenProxy protects, which adversaries it considers, the controls that exist today, and the risks that remain. Use it when reviewing changes to authentication, listeners, interception, updates, data sources, or the release pipeline.

The release review used `main` at `bc30bbf` as its baseline. This document also describes the resulting hardening changes. Report vulnerabilities privately as described in [SECURITY.md](https://github.com/ordo-systems/keen-proxy/blob/main/SECURITY.md).

!!! warning "Experimental software"
    KeenProxy runs as root and sits in the DNS and forwarding path of the whole LAN. This model records known limits; it is not a security certification.

## Scope

**In scope:** the daemon (`cmd/keenproxy`, `internal/`), the embedded sing-box engine as configured by KeenProxy, the DNS frontend, the management API and web panel, the NDM netfilter hook, the installer and panel updates (`tools/bootstrap.sh`, `tools/install.sh`, init scripts), runtime data sources (subscriptions, IP databases, DNS filter lists, bundled presets), and the build and release workflows.

**Out of scope:** router firmware (NDM, OpenWrt) and its firewall defaults, Entware and opkg feeds, the security of tunnel protocols and VPN providers, physical access, an attacker who already has root on the router, and the static browser demo, which uses synthetic data only.

## System overview

| Component | Runs as | Listens on or talks to | Role |
| --- | --- | --- | --- |
| Daemon `keenproxy` | root | — | Validates and compiles configuration, owns firewall chains, policy routes, kernel modules, and files. |
| Management API and panel | root, in the daemon | TCP `0.0.0.0:8086` (`api.listen`), HTTP by default, optional HTTPS | Serves the embedded Vue panel and `/api/*`. |
| DNS frontend | root, in the daemon | UDP and TCP `0.0.0.0:5354` (`dns.listen`) | Receives LAN port 53 redirected by the firewall; queries upstreams. |
| sing-box engine | root, in the daemon | [TCP REDIRECT range](network-flow.md#tcp-redirect-ports) on `0.0.0.0` (default TCP `7901–7932`); TPROXY `0.0.0.0:7902` (UDP, in `tproxy` mode) | Routes intercepted connections to tunnels, direct, or block. |
| TrustTunnel outbound | root, in the daemon | TrustTunnel servers | Optional connection type built into the sing-box engine in both the full and lite builds; no separate process or local listener. |
| NDM hook | firmware-run shell script | marker file under `/var/run/keenproxy/netfilter` | Wakes firewall repair after a firmware rebuild (Keenetic/Netcraze only). |
| Update worker | root | `api.github.com`, GitHub release assets | Checks releases; runs the embedded bootstrap to install or roll back. |
| Background fetchers | root | subscription URLs, IP database sources, filter lists | Refresh runtime data from the router; IP database downloads can use a selected connection. |

Main data flows:

1. **LAN traffic:** IPv4 packets entering the configured LAN interface pass KeenProxy chains in `nat`, `mangle`, and `filter`. Port 53 goes to the DNS frontend, except from sources listed in `dns.bypass_sources`; participant TCP (and UDP in TPROXY mode) goes to sing-box, which selects a tunnel, direct, or block. See [How traffic flows](network-flow.md).
2. **Administration:** a LAN browser calls the API; `PUT /api/config` validates, compiles, applies, and saves the whole configuration.
3. **Updates:** the update worker reads release metadata from GitHub; installation downloads assets, checks `SHA256SUMS`, dry-runs the candidate, and swaps files as root.
4. **Runtime data:** subscriptions, IP databases, and DNS filter lists are fetched by the router itself.

## Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | Root control of the router | The daemon, installer, and updates run as root. Compromise gives full control of the router and the ability to intercept LAN traffic. |
| A2 | Connection secrets | WireGuard and AmneziaWG private keys, proxy links, subscription URLs with access tokens, TrustTunnel credentials. Protect active configuration, previous revisions, and migration and portable backups. The optional subscription identity also has a separate installation secret. |
| A3 | Panel token | A secret that grants full API access, including updates; 128-bit when KeenProxy generates it, while an existing non-empty file is used as is, without length or entropy checks. Stored at `api.token_file`; a newly generated file is created with mode 0600 and a missing parent directory with mode 0700; an existing file or parent directory keeps its permissions. |
| A4 | Routing and blocking policy | Decides which traffic uses a tunnel, goes direct, or is blocked. A wrong decision exposes traffic to the ISP or blocks access. |
| A5 | LAN privacy | DNS queries, the per-device connection journal (host, destination, client, outbound), and the MAC/IP/name inventory. |
| A6 | LAN availability | KeenProxy is in the DNS and forwarding path for the whole LAN. |
| A7 | Release integrity | Tags, release assets, `SHA256SUMS`, and CI credentials (`RELEASE_APP_PRIVATE_KEY`, `PRESET_BOT_APP_PRIVATE_KEY`). |

## Adversaries

| ID | Adversary | Capabilities | Considered |
| --- | --- | --- | --- |
| T1 | Internet attacker | Reaches the router's WAN addresses; no LAN access. | Yes |
| T2 | On-path observer (ISP, upstream Wi-Fi, censor with DPI) | Observes and modifies unencrypted traffic that leaves the router; blocks protocols. | Yes |
| T3 | Malicious web page in a LAN browser | Runs script in a LAN user's browser: cross-site requests, DNS rebinding, framing. | Yes |
| T4 | Untrusted LAN or guest device | Sends arbitrary packets on the LAN, spoofs MAC and IPv4 addresses, sniffs unencrypted LAN traffic on shared media. | Yes |
| T5 | Malicious or compromised data provider | Subscription provider, IP database or filter list publisher, preset source, DNS resolver, tunnel server. | Yes |
| T6 | Supply-chain attacker | Compromised maintainer account or token, CI App key, forked dependency, npm/Go/Actions dependency. | Yes |
| T7 | Authenticated administrator | Full control of routing and configuration by design. Panel access is effectively root access. | Trusted |
| — | Physical access, malicious firmware, local root | — | Out of scope |

## Trust boundaries

| ID | Boundary | Entry points | Main controls |
| --- | --- | --- | --- |
| TB1 | WAN to router | Router listeners: `api.listen`, `dns.listen`, the TCP REDIRECT range starting at `intercept.tcp_port`, and `intercept.udp_port` in `tproxy` mode (defaults 8086, 5354, TCP 7901–7932, and UDP 7902) | The API rejects peers outside private, loopback, and link-local ranges. Other listeners rely on the firmware firewall (assumption S1). |
| TB2 | LAN device to data plane | Port 53 redirect, TCP REDIRECT, UDP TPROXY, UDP/443 reject | Matching by ingress interface and source IPv4; validated interface names; typed addresses. |
| TB3 | LAN browser to management API | `/api/*`, panel | Token, revocable browser session, or a configured token-exempt network; optional TLS, SameSite=Strict cookie, origin checks on sensitive routes, body size limits. |
| TB4 | Router to external data sources | Subscriptions, IP databases, filter lists, DoH/DoT upstreams | HTTPS for IP databases and filter lists, size and time limits, field allowlists, a public-address dial guard for subscription fetches (with the exceptions in U4; custom IP database and filter list URLs are not restricted), format checks. |
| TB5 | Router to release channel | Update check, install, rollback, bootstrap | Stable tags and version ordering, `SHA256SUMS`, root-only managed paths, dry run, rollback. |
| TB6 | Firmware to KeenProxy | Firewall rebuilds, NDM hook | Idempotent owned chains, hook marker file, watchdog repair. |
| TB7 | Contributors to release pipeline | Pull requests, workflows, Release Please | Pinned actions, read-only defaults, draft releases, tag checks, build provenance. |

## Assumptions

- **S1.** The firmware firewall drops unsolicited WAN connections to router services, including all KeenProxy listener ports listed in TB1, over IPv4 and IPv6. KeenProxy does not add INPUT rules for these ports.
- **S2.** Devices that can reach the router's private addresses are at least partially trusted. Guest networks are isolated from router services by the firmware.
- **S3.** The GitHub organization, branch rules, release environments, and App installations are protected. These settings live outside the repository.
- **S4.** The administrator keeps an SSH recovery path, as recommended in SECURITY.md.
- **S5.** The kernel, iptables, nftables, and firmware behave as documented.

If S1 or S2 does not hold, several of the risks below become more severe.

## Threats, controls, and residual risk

Each entry lists the STRIDE category (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). The rating combines likelihood and impact for a typical installation. Status values: **Open** (gap with a recommended fix), **Partial** (mitigated with residual risk), **Accepted** (by design and documented), **Mitigated**.

### Management plane

| ID | Threat | Existing controls | Residual risk | Rating, status |
| --- | --- | --- | --- | --- |
| M1 | DNS rebinding against token-exempt networks (S, I, T) | Token-exempt networks are opt-in. Token-exempt access applies only when the `Host` header is an IP literal, `localhost`, or a name under `.localhost`, `.local`, `.lan`, `.home.arpa`, or `.internal`; other names, which a web page could rebind to the router, require the token. Installing or rolling back updates, changing update preferences, and loading kernel modules or changing their autoload always require the token and a same-origin request; release checks and diagnostic reads follow the ordinary panel authorization. | The DNS frontend does not filter private answers for public names, so other LAN services without their own Host checks remain exposed to rebinding. Local names can be spoofed only by a device already on the LAN. | Low; Mitigated |
| M2 | Escalation through `api.*` settings (E) | The daemon refuses a tokenless Apply that changes the `api` section, checking under its commit lock against the configuration it replaces; the panel then asks for the token and keeps the draft. A tokenless Apply or draft validation is also refused when it adds, changes, or re-enables a previously disabled raw sing-box outbound or endpoint, because the engine reads local files named by such objects (for example `tls.certificate_path`) as root. Unchanged active profiles, unchanged disabled profiles kept disabled, router-interface bindings, and outbounds that the subscription field allowlist rebuilds unchanged remain available without the token. For tokenless Apply and TPROXY recovery requests, errors raised while the engine constructs sing-box objects return a neutral message rather than raw parser or file details. Draft validation and compile reasons, fixed recovery reasons, and structured status responses (`403 panel_token_required`, `409`) remain visible. When draft validation requires the token, the panel forms prompt for a one-shot token in place without closing the form, losing input, or applying settings. Changes are recorded in the audit journal; a new listener or token file takes effect after a restart. | A token holder can still configure an overly broad token-exempt range (`0.0.0.0/0` is accepted) or point `api.token_file` at any existing non-empty file, which is then accepted as the token. | Low; Mitigated |
| M3 | Token disclosure on the LAN (I, S) | Generated tokens use 128 bits from `crypto/rand`. The session cookie carries a separate opaque, expiring credential, not the token. Logout revokes that session. The cookie is HttpOnly, SameSite=Strict, and Secure over the optional local TLS listener. | HTTP remains the default for trusted LAN deployments. It does not protect the token at login or authenticate or encrypt later requests. Use HTTPS with a trusted certificate on networks where those guarantees matter. Rotate the panel token by replacing its file with a high-entropy secret and restarting. | Medium on HTTP; Partial |
| M4 | Token guessing (S) | Generated tokens are 128-bit; a 500 ms delay after each failed login, login audit. | A token supplied in an existing file is not checked for length or entropy. No global rate limit; failed logins can flood the audit journal. | Low; Partial |
| M5 | Cross-site request forgery (T) | SameSite=Strict cookie. `PUT /api/config` needs a CORS preflight that the API never grants. Go `CrossOriginProtection` guards update installation and preferences, kernel-module changes, subscription routes, draft DNS checks, draft configuration validation, domain resolution, IP database downloads, connection diagnostics, and the TPROXY retry. Subscription routes, draft DNS checks, draft configuration validation, domain resolution, IP database downloads, and connection diagnostics also require JSON. | For token-exempt peers, other cross-site POST requests can still trigger release checks, filter-list refreshes of the applied configuration, and previews and parsers that do not apply the configuration, though some perform local checks such as YAML import reading the router network topology; they cannot read the responses. | Low; Partial |
| M6 | Clickjacking and script injection (T, E) | No `v-html` or `innerHTML` sinks in the panel; Vue escapes interpolated data; links are bound only to built-in data. | No `Content-Security-Policy`, `frame-ancestors`, or `X-Frame-Options`. Token-exempt sessions can be framed by another site. | Low; Open |
| M7 | Exposure beyond the LAN (I, E) | Requests from addresses outside private, loopback, and link-local ranges are rejected using `RemoteAddr` only; forwarded headers are ignored. | The default listener `0.0.0.0:8086` accepts IPv4 and IPv6. The check uses the peer address, not the router's WAN address: if the upstream network uses RFC 1918 addresses, or a WAN peer uses an IPv6 link-local address, those peers pass the check and depend on S1 and the token. Peers in the carrier-grade NAT range `100.64.0.0/10` are rejected. | Low to medium; Partial |
| M8 | Secret disclosure through authenticated reads and exports (I) | `Cache-Control: no-store`. The diagnostic ZIP is built from an allowlist with per-archive HMAC aliases. Journal export masks the token and current secrets. A redacted YAML export exists. | Configuration GET, the previous configuration, and the YAML backup return secrets by design. Live journal views are not masked. The redacted YAML keeps client names, MAC and IP addresses, and group entries. | Low; Accepted |
| M9 | API resource exhaustion (D) | Global concurrent-connection cap of 64 on the panel listener before HTTP/TLS processing (`netutil.LimitListener`); header and per-route body size limits; request read and keep-alive idle timeouts; one file conversion at a time with its own deadlines. Across all journals, at most eight live streams are allowed; additional streams receive HTTP 503. Each write batch has five seconds to finish. On Linux, a 30-second TCP user timeout on each panel connection detects peers that stop acknowledging outgoing data. | Some non-streaming responses have no write deadline. Peers that keep acknowledging data can still occupy all eight stream slots or all 64 panel connection slots. Non-Linux builds and kernels that reject the option use the system TCP timeout. | Low; Partial |
| M10 | Unattributed actions (R) | The audit journal records logins, token-exempt visits, Apply actor and client address, and firewall repairs. | One shared token means actions cannot be attributed to a person. The journal is local, size-bounded, and has no integrity protection. | Low; Accepted |

### Data plane and routing

| ID | Threat | Existing controls | Residual risk | Rating, status |
| --- | --- | --- | --- | --- |
| D1 | IPv6 traffic bypasses policy (I) | The DNS frontend suppresses AAAA answers. The limit is documented in [How traffic flows](network-flow.md). | No ip6tables rules are installed. Devices with IPv6 connectivity or IPv6 resolvers reach the internet directly, including devices with a full-tunnel policy. | High when the LAN has IPv6; Open |
| D2 | UDP leaves directly in REDIRECT mode (I) | TPROXY mode intercepts UDP. Forwarded UDP/443 from participating devices is rejected in both modes except for [IPv4 port forwards handled by the router](network-flow.md). | REDIRECT is the default. WebRTC/STUN, VoIP, games, and other UDP from full-tunnel devices use the ISP address. | High for full-tunnel use; Partial |
| D3 | A crash leaves interception in place (D) | Startup re-declares owned chains; listeners open before rules are installed; shutdown removes interception first. | After a crash, `kill -9`, or a kernel OOM kill, DNS for every device on the interface except sources in `dns.bypass_sources`, and participant TCP, stay redirected to closed ports. Neither the Entware nor the OpenWrt service restarts the daemon. | High (availability); Open |
| D4 | Firmware firewall rebuild window (I) | The NDM hook triggers repair; the watchdog checks every 30 seconds; each repair is audited. | Traffic and DNS fail open until repair. Repair verifies entry jumps only, not chain contents, rule order, or the TPROXY routing rule. | Medium; Partial |
| D5 | Stop and startup failures fail open (I) | Intentional stop removes interception first; the behavior is documented. | An intentional stop, a management-only start, or a failed rule installation at startup returns LAN traffic to the router's normal path without a block guard. A rejected Apply, including a topology error, leaves the active plan in place; an Apply that fails while switching attempts to restore the previous plan, and only a successful rollback restores it. If the rollback also fails, the previous configuration can be shown while interception stays detached and the DNS frontend is closed until recovery; a configuration that fails to activate also leaves interception inactive. A managed update installs a best-effort forwarding guard during the file swap (it covers forwarded traffic only; LAN DNS still falls back to the firmware resolver while the DNS frontend is stopped, and the update proceeds with a warning if the guard cannot be inserted); if recovery fails, the guard can remain until the service is restored. | Medium; Accepted |
| D6 | Device identity spoofing (S, E) | In multi-LAN mode, a learned client IPv4 address claimed by several MAC addresses suppresses that client's Full or Split policy; a configured static client IP skips this check. During [client membership recovery](user-guide.md#bound-client-membership-recovery), the engine quarantines intercepted application traffic for addresses whose Direct binding or explicit system override of a network binding no longer applies. This is not a network-wide guard. DNS redirection applies to every device on the interface except sources listed in `dns.bypass_sources`. | Policies match the source IPv4 learned from the neighbor table. A LAN device can take another device's address to obtain its policy, or escape interception and global block groups. A static client IP matches by source address on every configured ingress interface, so with overlapping IPv4 ranges traffic from another segment can receive that client's policy; use non-overlapping ranges when segments need different policies. | Medium; Accepted |
| D7 | Client-controlled routing signals (T) | Routes use the sniffed TLS SNI or HTTP Host without rewriting the destination; DNS-derived IP rules apply only when no hostname is readable. | A client can present a name from a direct or tunneled group to choose the exit for an arbitrary destination. Routing is not access control. ECH can hide the inner hostname. DNS-derived IP rules apply only when no hostname is readable, so a readable outer hostname disables them even when it matches no domain rule. | Medium; Accepted |
| D8 | Clients bypass DNS policy (I) | Interface-wide port 53 redirect, except sources in `dns.bypass_sources`; optional DoT guard that rejects TCP and UDP port 853; Firefox canary domain. | DoH over port 443, application resolvers, IPv6, and sources in `dns.bypass_sources` bypass DNS filtering and DNS blocklists. ECH does not skip the queried-name blocklist when the lookup reaches the DNS frontend. | Medium; Accepted |
| D9 | DNS leak on tunnel failure (I) | DNS routed through a connection fails with SERVFAIL in strict mode; a chain that resolves to direct is refused for DNS. | `failure: direct` explicitly allows an encrypted retry over the ISP path. The separately enabled [`dns.udp_fallback`](routing.md#dns-udp-fallback) exposes queried names to on-path observers if both encrypted paths fail at the transport level. Legacy DNS routing falls back to `dns.fallback` after upstream failures, and leaving it unset selects `127.0.0.1:53`; whether that resolver forwards queries to the ISP depends on its own configuration. | Low; Accepted |
| D10 | Abuse of router listeners from outside (D, I) | Ordinary interception is restricted to eligible, configured LAN interfaces, even with one LAN, while direct access to the DNS listener is governed by the router firmware's `INPUT` policy. Scoped OpenWrt separately fences its scope DNS listener to the configured ingress interface. The engine listeners close TCP connections and drop UDP datagrams addressed to the listener itself (destinations delivered locally by the host on the listener port — local, broadcast, and anycast routes in the local routing table, loopback, unspecified, limited broadcast, and multicast addresses — failing closed on that port if local-delivery state is unavailable), so a direct connection cannot be routed back into the listener in a loop. | Ordinary single-LAN and multi-LAN DNS listeners do not add an `INPUT` source check or rate limit. Engine listeners accept unauthenticated connections. Keep firmware input filtering in place (S1). | Medium if S1 fails; Partial |
| D11 | Command or argument injection (T, E) | No shell for firewall rules; arguments are passed as argv; `iptables-restore` and native `nft` batches use constants, validated interface names, and typed addresses; policy routes use netlink; `ndmc` commands are fixed; kernel modules load from fixed names with `O_NOFOLLOW`. | None found. | Low; Mitigated |
| D12 | NDM hook abuse (T, D) | Enabled only for a root managed installation; fixed script content; 0700 state directory; 0600 marker created with `O_EXCL`; flock ownership; foreign hooks are never replaced; the marker carries no data. | A local root process can trigger extra repair checks, which are coalesced. | Low; Mitigated |
| D13 | Resource exhaustion through traffic (D) | Bounded DNS answer cache (4096 names, 32 addresses each); Block groups are excluded from DNS-derived IP fallback sets and background refreshes; observed host names in statistics and the routes journal are normalized (oversized or malformed names collapse to `[invalid-host]` without altering routing); in-memory journals enforce retained-byte budgets alongside entry caps; sing-box log collection drains oversized lines instead of stalling; firewall rule cap. | No per-client limit on concurrent flows or DNS queries. Random subdomains of configured routing suffixes churn the cache and rule-set files. | Low; Partial |

**Ambiguous ingress (D5, D10).** An unchanged legacy single-LAN `iptables` setup has a narrow exception for a numbered bridge with only a direct IPv4 on-link default in a secondary table. Applying a second LAN, a backup link in `lan.additional_wans`, or a change to the firewall backend in use ends the exception; an unrelated `lan.wan` alone does not. Removing an added LAN or the last standby WAN after Apply does not restore the exception. Outside the exception, the bridge is skipped unless the operator [explicitly confirms it](user-guide.md#confirm-ambiguous-lan). A new or changed confirmation requires the management token, is bound to the interface and topology, and cannot override known uplinks or identified policy egress. An unrecognized provider link can have the same on-link route. If the exception or a mistaken confirmation admits that link, DNS and eligible application traffic can be intercepted and access can break. Portable YAML does not carry confirmations.

### External data and updates

U1 describes bootstrap releases. See [package-feed trust](#package-feed-trust) for the separate trust model of package installations.

| ID | Threat | Existing controls | Residual risk | Rating, status |
| --- | --- | --- | --- | --- |
| U1 | A malicious release is installed as root (T, E) | Hard-coded repository; release asset builds disable GitHub Actions toolchain caches; stable tags only; strictly newer versions; rollback only to the recorded previous version; install and schedule require the token and a same-origin request; HTTPS-only downloads; `SHA256SUMS` check; candidate dry run; rollback on failure; managed updates pass `--no-pkg-install` and fail in preflight rather than invoking `opkg` or `apk`; update state writes sync temp files and their parent directory, and corrupt or empty `preferences.json` falls back to scheduled installation disabled without blocking repair or rollback; scheduled installation is off by default. | `SHA256SUMS` comes from the same release as the binaries, and the router verifies no signature or attestation. Anyone able to publish a release reaches every router that installs it, including scheduled installations. | High impact, low likelihood; Open |
| U2 | Tampered subscription over plain HTTP (S, T, I) | Size and time limits; allowlisted fields; feed members cannot change groups or detours; members dial public addresses only. | `http://` subscription URLs are accepted. An on-path observer can read the access token in the URL and replace servers with their own. | Medium; Open |
| U3 | Hostile subscription content (T, E) | JSON outbounds are rebuilt from per-type allowlists; file paths, detours, bind interfaces, and routing marks are dropped; Shadowsocks plugins are rejected; members dial only public addresses through a dedicated egress that enforces Linux route and `SO_BINDTODEVICE` admission (rejecting router-owned addresses, configured LAN interfaces, and on-link prefixes) on TCP, connected UDP, and unconnected UDP writes; feed servers are not added to the interception bypass; model and engine validation run on every refresh. | The provider is trusted to choose servers; per-server TLS settings, including `insecure`, are allowed. | Low; Mitigated |
| U4 | Unintended router-originated requests (I) | Draft DNS diagnostics require same-origin JSON; new destinations outside direct, explicitly public DNS require the token. Token-exempt subscription previews are public-only and do not send HWID; Apply requires the token to approve a new local feed URL, HWID disclosure, or a new or retargeted native SRS rule-set source (URL or GeoSite selection). Feed transports check resolved addresses at dial time, enforce Linux route and `SO_BINDTODEVICE` egress admission on every public hop, ignore environment proxies, and confine the local-literal exception strictly to the explicitly configured origin and endpoint. Native SRS uses token-gated public HTTPS without that exception and applies the same egress guard. | Operators may deliberately configure local DNS and subscription sources. Custom IP databases and filter lists require HTTPS but are not restricted to public destinations. These controls are not a general egress sandbox for trusted configuration editors and cannot validate forwarding beyond the router. | Low; Partial |
| U5 | Tampered third-party data (T) | HTTPS; SHA-256 digests when GitHub publishes them; MMDB format and country checks before an atomic replace; filter normalization and bounds; presets are embedded at build time and reviewed in pull requests. | No publisher signatures; digests come from the same origin as the files. A compromised publisher can change which destinations go direct or are blocked. | Medium; Partial |
| U6 | Resource exhaustion from data sources (D) | 200 MiB download and 512 MiB decompressed limits per IP database. A downloaded IP database is rejected, and prefix extraction fails, when its search tree exceeds a relative budget of 4 × (NodeCount + 1) path endings (including empty networks and IPv4 aliases in IPv6 databases), so a tree with shared nodes cannot multiply the work. Absolute limits also reject a database with more than 3,000,000 search-tree nodes or 8,000,000 path endings, and stop prefix extraction once one database yields, or one result holds, more than 2,000,000 prefixes. The largest supported country databases measure about 1.6 million nodes, 3.4 million path endings, and 1.4 million prefixes for all countries together. A stored database that fails these checks is not loaded and leaves interception inactive while active rules depend on it. Filter rule limits. | The limits are sized for supported country databases, not for the RAM of small routers: extracting up to 2,000,000 prefixes can still take hundreds of MiB, and each enabled database is counted separately. The download limits exceed the flash of small routers. City-level databases exceed the limits and are rejected. | Low to medium; Partial |
| U7 | Metadata disclosure by router-originated fetches (I) | IP databases can use an explicitly selected connection without a direct fallback. Forwarding a DNS client's IP to the exact trusted DoH resolver and sending a subscription HWID to its provider are separate opt-in features. | By default data fetches use the router's direct network path. Release checks, filter list downloads, and subscription fetches can expose identifiable User-Agent values; release checks cannot be disabled. | Medium in censored networks; Partial |
| U8 | Spoofed health probes (T) | Probes measure reachability only with a `HEAD` request; the default URL carries no credentials. | TLS verification is disabled for probes. A party beyond the tunnel exit can make a broken path look healthy. A custom `failover.url` is sent as written, including query parameters, so do not put credentials or signed parameters in it. | Low; Accepted |

#### Package-feed trust { #package-feed-trust }

For [manual feed setup on native OpenWrt](getting-started.md#package-feeds), obtain the public signing key through an independently trusted channel before adding the feed. The native package manager verifies signatures against its trust store.

On native OpenWrt, migration from the panel runs the same package installer as command-line migration. On success, the installer adds the selected release's `keenproxy.pub` (opkg) or `keenproxy.pem` (APK) to the native trust store and configures the moving `releases/latest/download` feed. Later updates from that feed rely on the trust store, including the imported key. The key and its `SHA256SUMS` entry come from the same release; the checksum checks consistency, not independent authenticity. This is trust on first use: a compromised migration release can supply an attacker's key and signed packages, establishing trust for later malicious updates too. A compromised private key corresponding to any trusted signing key can also authorize malicious packages. The panel never migrates on a schedule.

On Entware, the installer checks the RSA-signed index and the IPK hash before passing a local IPK to `opkg`. The key and its checksum likewise come from the selected release, but the installer does not add the feed or signing key to Entware's package manager.

### Router host and installation

| ID | Threat | Existing controls | Residual risk | Rating, status |
| --- | --- | --- | --- | --- |
| H1 | Every component runs as root (E) | Validated inputs; no shell; field allowlists for untrusted profiles. | The daemon, engine, API, and parsers share one root process without privilege separation. A parser bug becomes a root compromise. Raw sing-box profiles applied with the token are not allowlisted. | Medium; Accepted |
| H2 | Local file disclosure (I) | Configuration and backup 0600; a newly created token file 0600, and 0700 for a parent directory that KeenProxy creates; update state 0700/0600; journal file 0600; the Entware service sets `umask 077`; the installer refuses symlinked targets. | An existing token file or its parent directory is reused without checking or tightening its mode or ownership. The OpenWrt service sets no umask. Client-class rule sets (client addresses) and IP database sets are written with mode 0644. | Low; Partial |
| H3 | Tampered install script (T, E) | The bootstrap runs inside a subshell, so a truncated download does not execute; payload files are checked against `SHA256SUMS`; foreign init scripts are not replaced; locking and rollback. | The documented install command pipes `tools/bootstrap.sh` from the `main` branch into a root shell without pinning it to a release or verifying it. | Medium; Open |
| H4 | Journal privacy (I) | Journal file 0600; size-bounded rotation; masked export; allowlisted diagnostic ZIP. Changing the effective file log threshold through the panel requires the token. The `warning`, `error`, and `silent` levels stop new route decision writes to disk. | Existing journal files are not deleted when the threshold changes. Bounded per-device browsing history (host, destination, client, outbound) is still collected in memory. There is no configurable retention period or way to opt out of route history collection. | Low to medium; Open |

### Build and release pipeline

| ID | Threat | Existing controls | Residual risk | Rating, status |
| --- | --- | --- | --- | --- |
| B1 | Workflow takeover through pull requests (E) | No `pull_request_target`, `workflow_run`, or `issue_comment` triggers; `contents: read` by default; actions pinned to commit SHAs; `persist-credentials: false`; inputs passed through `env`. | None found in the repository; branch and environment rules depend on S3. | Low; Mitigated |
| B2 | Tampered release (T) | Draft-only Release Please; tag, commit, and ancestry checks; build from the exact revision; publishing tools from the workflow commit; fixed asset set with digest checks; Sigstore build provenance over `SHA256SUMS`. | Provenance is skipped for repairs and when the run commit differs from the tag. Routers do not verify provenance (U1). | Medium; Partial |
| B3 | Dependency compromise (T) | Go modules locked by `go.sum`; forks pinned through `replace`; daily govulncheck and npm audit; CodeQL for Go, JavaScript/TypeScript, and Actions; release SBOM. | The engine, TLS, and WireGuard implementations come from third-party forks updated by hand. `npm ci` runs install scripts in the release build. govulncheck analyzes the linux/amd64 build only. | Medium; Partial |
| B4 | Poisoned preset data (T) | Asset digest, `SHA256SUMS`, source lock, and license checks; archive members read without extraction; changes arrive as a reviewed pull request. | Human review of large routing diffs is the only semantic check. | Low to medium; Partial |
| B5 | Secrets committed to the repository (I) | gitleaks uses a pinned, checksum-verified binary. Exceptions are limited to specific historical synthetic fixtures. | The PR's own scanner is an accidental-leak check, not an independent security boundary: the PR can change its workflow, wrapper, and policy. | Low; Partial |

## Recommended mitigations

| Priority | Mitigation | Addresses |
| --- | --- | --- |
| P1 | Verify release authenticity on the router before installation, with a key pinned in the running binary or a pinned Sigstore workflow identity. Make provenance mandatory for new releases. | U1, B2 |
| P1 | Define crash behavior: supervise the daemon and remove or bypass the DNS redirect when the frontend stops answering. | D3 |
| P1 | Add an IPv6 policy that intercepts or blocks IPv6 for participating devices. | D1 |
| P2 | Reject plain-HTTP subscriptions or require explicit confirmation. | U2 |
| P2 | Make secure management transport the default when certificate provisioning can keep installation and recovery usable. | M3 |
| P2 | Send `Content-Security-Policy` with `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Require a JSON content type or a same-origin check on every state-changing route. | M5, M6 |
| P2 | Restrict the DNS frontend and engine listeners to LAN interfaces with INPUT rules or narrower bind addresses. | D10, M7 |
| P2 | Document an install command pinned to a release tag with a published checksum. | H3 |
| P2 | Use a neutral User-Agent, extend selected-connection downloads beyond IP databases, and allow turning off update checks. | U7 |
| P2 | Verify chain contents and the TPROXY routing rule during repair, not only entry jumps. | D4 |
| P3 | Run `npm ci --ignore-scripts` in release builds where dependencies allow it; extend govulncheck to router architectures. | B3 |
| P3 | Add configurable journal retention and an opt-out for route history collection, including in memory; write files with client data with mode 0600; set a umask in the OpenWrt service. | H2, H4 |
| P3 | Lower IP database size and prefix limits for small routers. | U6 |
| P3 | Bound the write time of panel responses that do not yet have a deadline. | M9 |
| P3 | Offer an optional strict mode that keeps a block guard while KeenProxy is stopped. | D5 |
| P3 | Reject overly broad token-exempt ranges, token files outside the configuration directory, and short token values. | M2 |

## Guidance for administrators

- Prefer the panel token. Configure token-exempt networks only when every device and browser on them is trusted, and open the panel by IP address or a local name.
- Set `api.token_file` to a file path. If its parent directory already exists, check the directory's ownership and permissions even when the file does not exist yet. When reusing an existing file, also check the file and use a high-entropy secret. KeenProxy does not tighten existing permissions or check the token's strength.
- Do not use `http://` subscription URLs.
- Confirm that the firmware firewall blocks WAN access over IPv4 and IPv6 to the effective listener ports listed in TB1, including the entire TCP REDIRECT range. Also confirm that guest networks cannot reach router services.
- Disable IPv6 on the LAN, or accept that IPv6 traffic bypasses KeenProxy.
- Use TPROXY mode when UDP must not leave directly. TPROXY intercepts eligible IPv4 UDP only; split rules or a Direct fallback can still select a direct exit, and a failed TPROXY startup leaves interception inactive. Verify that interception is active, that the relevant clients use a tunnel policy without Direct fallback, and that UDP leaves through the tunnel in an end-to-end check.
- Treat per-device policies as routing preferences, not access control.
- Keep scheduled updates off if you verify releases manually; see [Verify release provenance](getting-started.md#verify-release-provenance).
- Keep SSH access. If the daemon stops unexpectedly, restart the service to restore DNS.

## Maintaining this document

- Update this model when a change affects listeners, authentication, state-changing API routes, the update path, outbound fetches, interception, file locations or modes, or release workflows. Keep the English and Russian versions in sync.
- Review it at least once per minor release and update the reviewed commit at the top.
- Track open items without exploit details. Report vulnerabilities privately as described in [SECURITY.md](https://github.com/ordo-systems/keen-proxy/blob/main/SECURITY.md).
