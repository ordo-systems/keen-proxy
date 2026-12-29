# Third-party software and data

KeenProxy's GPL-3.0-only declaration applies to its original code. Dependencies, separately installed executables, and imported data retain their own terms. This file records important distinctions; it is not an exhaustive license-compatibility certification.

## Software dependencies

- **sing-box**: embedded engine from [SagerNet](https://github.com/SagerNet/sing-box), licensed under GPL-3.0-or-later by its upstream copyright holders. The pinned upstream file also contains an additional naming/association notice. Its complete notice is preserved in [LICENSES/sing-box.txt](LICENSES/sing-box.txt); retain it and account for the combined distribution when shipping binaries. This description does not certify all compatibility questions.
- **sing-box-lx and dependency forks**: this experimental build embeds [Leadaxe/sing-box-lx](https://github.com/Leadaxe/sing-box-lx) v1.14.4-lx.37 instead of the official engine. Root `go.mod` pins its corresponding WireGuard/AWG, sing-tun, gVisor and uTLS forks through versioned replacements; `go.sum` records their checksums. The gVisor pin uses [ordo-systems/gvisor-lx](https://github.com/ordo-systems/gvisor-lx), a copy of Leadaxe/gvisor-lx with one fix ported from upstream gVisor; it keeps gVisor's Apache-2.0 license. No Git submodules or local-path replacements are required. The sing-box notice above remains applicable; each dependency retains its own license. Source archives retain the module manifests for fetching the exact dependencies. The official [amneziawg-go/v3](https://github.com/amnezia-vpn/amneziawg-go) module is used by interoperability tests, not linked into the KeenProxy executable.
- **Other Go modules**: versions are recorded in `go.mod` and `go.sum`, including separate modules under `tools/`. Consult each upstream license and preserve required notices in source/binary distributions.
- **Frontend dependencies**: versions are recorded in `web/package.json` and `web/package-lock.json`. Their upstream licenses and notices still apply to the embedded compiled frontend.
- **TrustTunnel protocol**: provided by the embedded sing-box-lx implementation. KeenProxy no longer downloads or launches the separate TrustTunnelClient executable. Previously installed copies retain their own licenses and are not removed by this installer.

## Country databases

Country databases are downloaded separately on the router, are approximate, and are not relicensed as GPL by this project. The built-in sources and their terms:

- **DB-IP IP to Country Lite** (enabled by default): [download page](https://db-ip.com/db/download/ip-to-country-lite), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Attribution, shown in the web interface while the database is in use: [IP Geolocation by DB-IP](https://db-ip.com/).
- **IP2Location LITE DB1** (disabled by default): [IP2Location LITE](https://lite.ip2location.com), downloaded as `IP2LOCATION-LITE-DB1.MMDB.ZIP` from `download.ip2location.com` without an account, licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Attribution, shown in the web interface while the database is in use: [KeenProxy uses the IP2Location LITE database for IP geolocation](https://www.ip2location.com).
- **ip-location-db `user-country`** (disabled by default): [sapics/ip-location-db](https://github.com/sapics/ip-location-db) GitHub release, published under the [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/). Upstream notes that it aggregates inputs, some of which follow RIR terms.
- **Loyalsoldier GeoIP `Country-without-asn.mmdb`** (disabled by default): [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) latest GitHub release, built from MaxMind GeoLite2 data. MaxMind's GeoLite2 terms apply; the interface shows "Includes GeoLite2 data created by MaxMind" while it is in use. Review those terms before enabling it.

- **runetfreedom category databases** (disabled by default): `Country-ru-only.mmdb` (labels such as `RU-BLOCKED` and `RE-FILTER`) and `Country-asn.mmdb` (service networks such as `TELEGRAM`) from the latest [runetfreedom/russia-blocked-geoip](https://github.com/runetfreedom/russia-blocked-geoip) GitHub release. The repository is GPL-3.0. Its data comes from antifilter.download, community.antifilter.download and re:filter, whose own terms apply.

Custom databases added by URL or local file have their own terms.

## Fallback root certificates

`golang.org/x/crypto/x509roots/fallback` embeds Mozilla's root certificate set. It is used only when the router provides no system CA bundle. The module is BSD-licensed; the certificate data originates from the Mozilla NSS project.

## Domain presets and filter lists

The bundled catalog comes from [KeenProxy Presets](https://github.com/ordo-systems/keenproxy-presets/releases). See the [pinned version](internal/domain/catalog/presets.version), [source attribution](PRESET_SOURCES.md), and [license texts](LICENSES/presets/).

DNS blocklists are fetched from separately configured providers. Each provider's license and attribution requirements apply to its content. The ability to download a list is not a license grant.
