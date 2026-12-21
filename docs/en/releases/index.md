# Release history

User-facing changes, compatibility notes, and upgrade guidance by version. Some entries link to their notes and downloads on GitHub. Dates are GitHub publication dates (UTC).

| Version | Status | Notes |
| --- | --- | --- |
| [1.2.2](1.2.2.md) | Released on 2026-12-21 | Entware `flock` prerequisite check, migration gate, and inline installer log viewer in Settings → Updates. |
| [1.2.1](1.2.1.md) | Released on 2026-12-20 | Subscriptions in `geoip.download_via` and redacted `feed egress denied` diagnostics. |
| [1.2.0](1.2.0.md) | Released on 2026-12-19 | Signed Entware/OpenWrt packages, opt-in native OpenWrt nftables, multi-WAN protection, Direct source binding, native routing exceptions, and UDP DNS fallback. |
| [1.1.1](1.1.1.md) | Released on 2026-12-12 | Group-scoped FakeIP, GeoSite domain categories, and encrypted DNS through a verified router VPN. |
| [1.1.0](1.1.0.md) | Released on 2026-12-07 | Clash/Mihomo subscriptions, native SRS, UDP port routing, and IPv4 port forwarding fixes. |
| [1.0.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v1.0.0) | Released on 2026-12-04 | Split configuration storage, revocable panel sessions, optional HTTPS, and scoped OpenWrt ingress. |
| [0.14.4](0.14.4.md) | Released on 2026-12-02 | The installer retries the IPv4 NAT check when the `xtables` lock is busy. |
| [0.14.3](0.14.3.md) | Released on 2026-12-02 | More reliable firewall recovery when an interception chain disappears during repair. |
| [0.14.2](0.14.2.md) | Released on 2026-12-02 | More responsive live journal and one-hop connections through WireGuard or AmneziaWG. |
| [0.14.1](0.14.1.md) | Released on 2026-12-01 | Assign selected routing groups to each Keenetic NDMS profile. |
| [0.14.0](0.14.0.md) | Released on 2026-12-01 | Keenetic NDMS policy sync, stricter panel access, and native OpenWrt firewall setup fixes. |
| [0.13.0](0.13.0.md) | Released on 2026-11-30 | VLESS through AmneziaWG, bundled preset IP prefixes, cheaper DNS fallback rebuilds, and BusyBox installer compatibility. |
| [0.12.2](0.12.2.md) | Released on 2026-11-30 | More time to start on Entware, retry on automatically assigned DNS port collisions, and separate add buttons in the Whitelist. |
| [0.12.1](0.12.1.md) | Released on 2026-11-30 | Bundles preset catalog v0.3.0 with a new Meta preset. |
| [0.12.0](0.12.0.md) | Released on 2026-11-29 | VPN subscriptions, multiple LAN ingress interfaces, routing group priority, and WireGuard import fixes. |
| [0.11.0](0.11.0.md) | Released on 2026-11-27 | Use router VPN interfaces as connections, opt in to Keenetic module loading, and recover more safely from failed updates and Apply. |
| [0.10.2](0.10.2.md) | Released on 2026-11-26 | Verified bootstrap retry before installation changes and Keenetic firmware module diagnostics. |
| [0.10.1](0.10.1.md) | Released on 2026-11-25 | Fixes updates on routers that reject forwarding guards; includes SSH recovery for older panels. |
| [0.10.0](0.10.0.md) | Released on 2026-11-25 | Versioned preset catalog, top-level domain routing, and AWG boolean aliases. |
| [0.9.3](0.9.3.md) | Released on 2026-11-21 | Forwarding protection during updates and retry of failed client rule-set writes. |
| [0.9.2](0.9.2.md) | Released on 2026-11-19 | Firewall diagnostics, TPROXY readiness and recovery, and OpenWrt CI coverage. |
| [0.9.1](0.9.1.md) | Released on 2026-11-18 | Lower WireGuard/AWG receive memory under load, DNS options, rule-list import/export, and legacy Entware compatibility. |
| [0.9.0](0.9.0.md) | Released on 2026-11-17 | AWG, embedded TrustTunnel, connection/rule activation, native OpenWrt updates, x86 builds, and memory build gates. |
| [0.8.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.8.0) | Released on 2026-11-10 | Upgrade baseline. Added optional NDM callbacks for firewall recovery on compatible Keenetic/Netcraze firmware, alongside the periodic watchdog. |
| [0.7.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.7.0) | Released on 2026-11-08 | KeenProxy process CPU and memory usage in the Overview. |
| [0.6.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.6.0) | Released on 2026-11-08 | More OpenWrt build targets, reorganized settings, and DNS resolver selection. |
| [0.5.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.5.0) | Released on 2026-11-07 | Running release version and build identity in the panel. |
| [0.4.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.4.0) | Released on 2026-11-07 | Multiple updatable GeoIP databases, panel updates for managed Entware installations, and redacted diagnostic archives. |
| [0.3.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.3.0) | Released on 2026-11-07 | Release installer and discovery of local device hostnames. |
| [0.2.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.2.0) | Released on 2026-11-07 | English and Russian documentation and the standalone browser demo. |

!!! note "Release assets"
    Use the tagged GitHub release and its complete checksummed assets when installing or updating. A checkout of `main` is not a substitute for a release binary.

Before upgrading, review the target version's notes and the [installation and update guide](../getting-started.md#install-or-update-from-github). For native OpenWrt, follow its [separate installation instructions](../getting-started.md#native-openwrt-installation).
