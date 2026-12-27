<img src="docs/assets/logo.png" alt="KeenProxy logo" width="128" align="middle">&nbsp;&nbsp;<img src="docs/assets/ordo-systems-logo.png" alt="Ordo Systems" width="160" align="middle">

# KeenProxy

**[Join the KeenProxy chat on Telegram](https://t.me/keenproxy)**

<a href="https://boosty.to/ordosystems/donate"><img src="https://img.shields.io/badge/Boosty-Support%20KeenProxy-A63D14?style=for-the-badge&amp;logo=boosty&amp;logoColor=white&amp;labelColor=272B30" alt="Support KeenProxy on Boosty" width="320"></a>

[Russian](docs/ru/readme-ru.md)

[![CI](https://github.com/ordo-systems/keen-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ordo-systems/keen-proxy/actions/workflows/ci.yml)
[![Go coverage on main](https://codecov.io/gh/ordo-systems/keen-proxy/branch/main/graph/badge.svg)](https://app.codecov.io/gh/ordo-systems/keen-proxy)

Selective traffic routing and connection failover for Keenetic and Netcraze routers running Entware, and for OpenWrt. KeenProxy embeds [sing-box-lx](https://github.com/Leadaxe/sing-box-lx) and provides a Vue web panel.

KeenProxy lets you choose which devices, domains, IP ranges, and countries use a tunnel, connect directly, or are blocked. The web panel shows router load and can install or schedule updates on supported Entware and native OpenWrt installations. Rollback is available only for raw installations. Router compatibility and protocol support depend on the firmware, kernel modules, and build tags. The project is experimental.

KeenProxy requires **at least 256 MiB of total router RAM** on Keenetic/Netcraze and OpenWrt. Leave memory headroom for firmware and other services; this is not a guarantee that every workload fits. OpenWrt builds target x86-64, 32-bit x86 with SSE2, ARM32, ARM64, little-endian MIPS, and big-endian MIPS. [Router requirements](https://ordo-systems.github.io/keen-proxy/getting-started/#experimental-openwrt-support)

[![KeenProxy web panel overview with tunnel traffic, router load, and connection status (synthetic demo data)](docs/assets/screenshots/readme-overview.png)](https://ordo-systems.github.io/keen-proxy/demo/)

## Documentation and live demo

- [English documentation](https://ordo-systems.github.io/keen-proxy/) · [Russian documentation](https://ordo-systems.github.io/keen-proxy/ru/)
- [Interactive browser demo](https://ordo-systems.github.io/keen-proxy/demo/) with simulated traffic, CPU and memory, and a simulated update and rollback flow. Changes reset on reload. The demo follows `main` and may show features not yet in the latest published router release.

## What works today

- Device and network policies across multiple IPv4 ingress interfaces: split routing, full tunneling, direct access, and per-device overrides identified by MAC address. WAN assignments exclude uplinks from interception without changing provider priority.
- Domain, IP/CIDR, UDP destination port (TPROXY), and IP database groups with configurable priority within each routing phase. Global block groups run first. Split routing also supports [binary sing-box rule sets](https://ordo-systems.github.io/keen-proxy/user-guide/#native-srs) from files or public HTTPS URLs.
- Domain detection from TLS SNI or HTTP Host, with a bounded IPv4 DNS-answer cache as a fallback when the connection has no readable hostname.
- WireGuard, AmneziaWG 2/3 single-peer `.conf` profiles, supported sing-box connection links, raw sing-box outbounds/endpoints, and embedded TrustTunnel.
- Connections through a configured router interface, [provider subscriptions](https://ordo-systems.github.io/keen-proxy/user-guide/#subscriptions) (including Clash/Mihomo proxy lists), and standalone VLESS profiles that connect through AmneziaWG.
- Connection failover with recovery hysteresis and explicit direct fallback where configured.
- Optional [source address binding for Direct traffic](https://ordo-systems.github.io/keen-proxy/user-guide/#direct-source-address) per network or device.
- A UDP/TCP DNS frontend, public resolver presets, DoH/DoT, selectable DNS routing, DNS-only blocklists, and [local DNS records](docs/en/routing.md#dns-records) with wildcards.
- Community domain and IP presets with preview and managed updates that preserve manual additions and exclusions.
- YAML configuration, a shared draft/Apply workflow, import/export, and a previous-configuration backup.
- Dark/light themes, responsive navigation, connection wizards, file import, and bulk group route changes.
- Routing, audit, and system journals; connection statistics; and separate HTTP, verified HTTPS, and bounded transfer diagnostics. The panel can export a [diagnostic ZIP](docs/en/troubleshooting.md#download-the-diagnostic-zip).
- [Panel updates](docs/en/getting-started.md#update-from-the-panel) with optional scheduling for raw and package installations. See [migration settings](docs/en/getting-started.md#migrate-to-packages) before updating a raw installation.

## How routing works

The compiler combines configuration and discovered LAN addresses into sing-box rule sets and a firewall plan. The daemon starts the required services before enabling interception and removes interception first during shutdown.

TCP uses REDIRECT. The `tproxy` mode also enables UDP TPROXY. Client-specific policies take precedence over network policies. In split mode, explicit domain, address, and UDP port rules run in group order, followed by DNS-derived IP fallback, Native SRS, and then country and category rules. Global blocking rules, including country blocks, are evaluated before those policies.

If KeenProxy creates a Direct exit with a bound source address, the shared TPROXY listener [separates UDP sessions by destination IP and port](docs/en/network-flow.md#tproxy-udp-sessions). Otherwise it keeps the existing session mapping.

Readable hostnames are the primary routing signal unless [FakeIP](docs/en/routing.md#fake-ip) has already recovered the name. FakeIP is opt-in per routing group and synthesizes DNS answers only for explicitly selected hostnames. DNS-derived IP rules are used only when no hostname is available. This fallback depends on observed/resolved answers and TTLs; it cannot reliably recover hidden names from ECH or a device's independent encrypted DNS cache.

## Build and try the interface

Requirements:

- Go **1.27.5**, declared by the `go` directive in `go.mod`; Makefile commands select this compiler through `GOTOOLCHAIN`.
- Node.js **22.12+** (or another Vite-compatible version) and npm.
- Docker with privileged-container support and at least 2 engine CPUs, Python 3.12+, and repository history for the mandatory build-time memory gates and the network-namespace integration suite.
- For a router: Entware or native OpenWrt/procd, supported Linux kernel facilities, and compatible iptables tools. On native OpenWrt the bootstrap installs missing userspace packages from the configured feeds.

From the repository root:

Download the pinned Go modules; no Git submodules are required:

```sh
go mod download
```

The root `go.mod` preserves upstream import paths and pins sing-box-lx `v1.14.4-lx.37` plus its matching WireGuard/AWG, sing-tun, gVisor and uTLS forks through five versioned `replace` directives. Update these pins as a reviewed release snapshot, not with `@latest`.

```sh
make ui-demo
```

Open `http://127.0.0.1:8086/`. Demo mode uses synthetic traffic and keeps configuration changes in memory; it does not configure host routing or a firewall. The initial token is printed to the terminal and stored at the path specified in `examples/demo.yaml`.

For frontend development, keep the demo API running and use a second terminal:

```sh
cd web
npm ci
npm run dev
```

The development server proxies `/api` to `http://127.0.0.1:8086`. Set `KEENPROXY_URL` to use a different local backend.

```sh
make build               # Host binary with the embedded UI
make build-router        # Linux x86-64, x86/SSE2, ARMv5, ARM64, and both MIPS byte orders
make build-router-lite   # Smaller protocol set for constrained routers
```

The full build enables QUIC, uTLS, WireGuard/AmneziaWG, gVisor, XHTTP and native TrustTunnel. The lite registry retains XHTTP and TrustTunnel over TCP/TLS but excludes QUIC/HTTP/3 and several other protocols; see `internal/runtime/engine/registry_lite.go`. See the [connection guide](docs/en/user-guide.md#sing-box-lx-compatibility) for supported link parameters and migration limits.

These three public local build targets run both the [memory regression gate](docs/en/development.md#memory-regression-gate) and the continuous AWG stress gate before producing binaries. Run `make memory-regression` or `make memory-stress` to inspect one report, or `make memory-regression-unit` for the contract tests. Docker absence, invalid evidence, a regression, or a stress failure blocks binary production; neither gate is silently skipped.

CI exposes independent **Memory regression**, **AWG stress (320 MiB)**, and **Router builds** checks. The router job uses compilation-only `build-router-ci` and `build-router-lite-ci`; it does not certify memory. Tagged release assets run both gates in separate steps before acknowledging those same-job successes with `make -o memory-stress -o memory-regression` and the public router targets. Neither the CI-only targets nor `-o` are local shortcuts around failed checks.

## Configuration and router installation

The bilingual documentation source is in [docs/en/](docs/en/) and [docs/ru/](docs/ru/), including an illustrated user guide. A separate browser demo is built from the same Vue interface with an in-memory API adapter; see [documentation build instructions](docs/en/development.md).

Start with [examples/config.yaml](examples/config.yaml) and [examples/connections.yaml](examples/connections.yaml). Example keys, addresses, and credentials are placeholders and must be replaced. Keep real configuration files and support exports out of Git.

The managed installation paths are:

| Item | Entware | Native OpenWrt |
| --- | --- | --- |
| Binary | `/opt/bin/keenproxy` | `/usr/bin/keenproxy` |
| Configuration | `/opt/etc/keenproxy/config.yaml` | `/etc/keenproxy/config.yaml` |
| API token on a clean install | `/opt/etc/keenproxy/token` | `/etc/keenproxy/token` |
| Journals, other rule sets and derived state | `/opt/var/lib/keenproxy/` | `/var/lib/keenproxy/` |
| Volatile DNS fallback rule sets | `/var/run/keenproxy/dns-rule-sets` | `/var/run/keenproxy/dns-rule-sets` |
| Service | `/opt/etc/init.d/S99keenproxy` | `/etc/init.d/keenproxy` (procd) |
| Release record and updater settings | `/opt/share/keenproxy/` and `/opt/var/lib/keenproxy/updates/` | `/usr/share/keenproxy/` |

OpenWrt `/var` is normally volatile; configuration and update preferences use persistent paths. The native starter configuration selects `br-lan`; change it if your LAN bridge has another name. Existing configuration is never rewritten to select a different bridge.

On a [prepared Entware router](docs/en/getting-started.md#prepare-the-router), install `curl` and CA certificates from your trusted Entware feed if needed. Run these commands from the Entware root shell:

```sh
opkg update && opkg install curl ca-bundle ca-certificates
```

For the signed package path, install `openssl-util` and `flock` from the trusted Entware feed. If compatible `iptables` and `iptables-restore` are missing, install Entware's `iptables` package. Check [firewall prerequisites](docs/en/getting-started.md#package-feeds) before proceeding. The transitional raw default and explicit `--raw` do not require `openssl-util` for package verification.

```sh
opkg update && opkg install openssl-util flock
```

If the compatible firewall tools are missing, run `opkg install iptables`.

Then run the bootstrap:

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh
```

The bootstrap defaults to GitHub's latest published stable release. After the [signed-feed rollout](docs/en/getting-started.md#install-and-update-ownership), fresh installs default to signed packages. The transitional raw default does not save an opt-out, and `v1.1.1` has no signed packages. Pass `--raw` explicitly to stay outside package management and save the opt-out. The first start enables LAN DNS interception even with an empty routing policy. Stop any competing interceptor first.

Run `keenproxy --url` to look up the panel URL and `keenproxy --key` to print the current login token from the configured token file. These commands do not start the service or generate a token; use `--config /path/to/config.yaml` for a non-default configuration. Keep token output private. See [panel access](docs/en/user-guide.md#access-the-panel).

Select a published release with `--version` and choose the smaller build on a fresh install with `--lite`. For a known raw target, explicitly select `--raw`:

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --raw --version vX.Y.Z --lite
```

Replace `vX.Y.Z` with a real release tag. The release must contain the binary, `install.sh`, `S99keenproxy`, and `SHA256SUMS`. If assets are still publishing, retry when they are available. Check or stop the service with `/opt/etc/init.d/S99keenproxy status` or `/opt/etc/init.d/S99keenproxy stop`.

For **native OpenWrt without Entware**, see the [native installation guide](docs/en/getting-started.md#native-openwrt-installation) for prerequisites, then run the bootstrap with `/bin/sh`. Native installations use `/usr/bin/keenproxy` and `/etc/init.d/keenproxy` under procd.

On firewall4-based OpenWrt, [native nftables interception](docs/en/getting-started.md#openwrt-firewall-backend) is opt-in. Keep the iptables tools for protected updates even when using the native backend.

Raw native releases must contain the checksummed `keenproxy.openwrt` service asset. A release predating that asset cannot be installed or selected as a raw native rollback target.

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh
```

Use `keenproxy --key -config /etc/keenproxy/config.yaml` and `keenproxy --url -config /etc/keenproxy/config.yaml` for native configuration; the standalone CLI's default configuration path remains the Entware path. Service commands are `/etc/init.d/keenproxy status`, `start`, `stop`, and `restart`. For a raw installation only, uninstall by rerunning the native command with `/bin/sh -s -- --uninstall`.

Native OpenWrt bootstrap uninstall requires executable `/usr/sbin/nft` to check for a leftover table, even with the `iptables` backend.

**Already running a raw installation?** With the supporting updater, the next eligible update can migrate it to a package, including on an already-enabled schedule without anyone opening the panel. `v1.1.1` cannot save the opt-out; its ordinary update stays raw and the new policy applies from the following update. See [how to keep it raw or re-enable migration](docs/en/getting-started.md#migrate-to-packages). Remove package installations with the [targeted package-manager command](docs/en/getting-started.md#uninstall), not the raw uninstaller.

On Entware, [direct `opkg` updates](docs/en/getting-started.md#entware-native-updates) require a published compatible feed and verified downloader TLS. Upgrade only the installed KeenProxy package. [Bootstrap and panel updates](docs/en/getting-started.md#entware), including scheduled updates, verify the cached index with the pinned RSA key and check the candidate before invoking stock `opkg` by package name. This check does not pin selection atomically.

To remove an Entware installation managed by the bootstrap:

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --uninstall
```

This stops KeenProxy and removes its binary and Entware init script. It keeps the configuration, API token, logs, rule sets, and any previously installed external clients. Reinstall with the regular install command to reuse the saved settings.

For offline or manual setup, `tools/install.sh` copies a supplied executable. It preserves configuration and leaves service setup to the operator. After copying the binary and installer to the router, run:

```sh
/opt/bin/sh /opt/tmp/install.sh \
  --binary /opt/tmp/keenproxy-linux-arm64
```

Review the installer before using it. Existing external TrustTunnel executables are left untouched, but KeenProxy no longer uses them. `--without-trusttunnel` remains accepted at the installer boundary for existing updater binaries; new commands do not need it. The obsolete `--trusttunnel-only` mode has been removed.

Enabling interception changes live LAN traffic. Back up the router configuration, retain SSH access and a tested recovery path, and avoid running competing DNS/interception tools simultaneously. Even with no selected clients, the DNS frontend intercepts LAN port 53 when enabled. Inspect a candidate configuration before starting:

```sh
./bin/keenproxy -dry-run -config /path/to/config.yaml
```

By default, dry run prints the firewall plan, which can include local addresses. With the [native OpenWrt nftables backend](docs/en/getting-started.md#openwrt-firewall-backend), the `# nft -f -` section shows table and rule creation only; it is not a live replacement script. Add `-show-sensitive` to inspect the generated engine settings and rule sets. This expanded output can contain connection secrets; do not share it.

## Validation

```sh
CGO_ENABLED=0 make test
CGO_ENABLED=0 make vet
CGO_ENABLED=0 make lint
cd web && npm test && npm run build
```

Run `make integration` separately for real DNS/firewall/tunnel tests in disposable Docker network namespaces. It uses a privileged container to create those namespaces; it does not target your router. Auxiliary Go tools under `tools/bench` and `tools/nlprobe` are separate modules.

## Known limits

- IPv4 routing is the current focus. Filtering AAAA responses is not a complete IPv6 leak-prevention policy.
- A successful periodic HTTP probe proves only that request. It does not certify HTTPS downloads, all destinations, or the actual DNS route.
- DNS protection depends on the chosen route and failure policy; configuration alone does not prove the absence of DNS leaks.
- Country data is approximate, and DNS-based routing may be ambiguous on shared/CDN addresses.
- Watched rule-set files reload asynchronously; a write does not prove immediate packet-level application. With explicit Direct source bindings, client address membership updates can instead restart the routing engine.
- WireGuard file import accepts the supported single-peer subset. Unsupported options, commands, and multiple peers are rejected.
- AWG import accepts standalone Amnezia `vpn://` client exports, not subscription/service activation keys or server provisioning profiles. Profile DNS does not change KeenProxy DNS; application UDP needs TPROXY, and forwarded UDP/443 from participating devices is rejected except for IPv4 port forwards handled by the router.
- Firewall recovery uses a periodic watchdog, an NDM callback on compatible Keenetic/Netcraze installations, and read-only firewall4 notifications on managed native OpenWrt. It does not guarantee zero packet loss or hardware fast-path acceleration.
- Validate full tunneling, kernel features, memory use, and protocol compatibility on the specific router model.

## Contribute

Contributions to router compatibility, tests, documentation, localization, diagnostics, and accessibility are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and [SECURITY.md](SECURITY.md) before sharing code or diagnostic material. English is the working language for developer documentation and code comments; the interface supports English and Russian.

Maintainers should also read [RELEASING.md](RELEASING.md) before publishing a repository or binary.

Internal work reports and local agent memories are intentionally excluded from the public tree. Public documentation describes supported behavior rather than a private router deployment.

## License and acknowledgements

KeenProxy's original source code is licensed under the **GNU General Public License, version 3 only** (`GPL-3.0-only`). See [LICENSE](LICENSE) for the complete terms. You may use, study, modify, and redistribute it under those terms; distributions must preserve applicable notices and satisfy the license's corresponding-source requirements. The software comes without warranty.

Third-party software and data retain their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). In particular, sing-box is GPL-3.0-or-later, and the default DB-IP Lite country database requires attribution: [IP Geolocation by DB-IP](https://db-ip.com/). Other built-in country databases are listed with their terms in the notices.
