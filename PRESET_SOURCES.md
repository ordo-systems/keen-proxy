# Preset sources

## Generated preset sources

License texts for the sources listed below are under `LICENSES/` inside the notices archive.

| Source | URL | Revision | License |
|---|---|---|---|
| `chebur` | https://codeload.github.com/chebur-net/russia-mobile-whitelist/tar.gz/8df7ae7b8713a11980f76671dcb7d2a956e883d3 | `8df7ae7b8713a11980f76671dcb7d2a956e883d3` | MIT |
| `discord-servers` | https://github.com/Maks-gaming/discord-servers | `54ccc5b89a31b5e38514e4b6ac3414fa08a37024` | MIT |
| `hxehex` | https://codeload.github.com/hxehex/russia-mobile-internet-whitelist/tar.gz/fad3653ebd4b212643774a4d10af3eb33838e4ff | `fad3653ebd4b212643774a4d10af3eb33838e4ff` | MIT |
| `local` | project-owned seed | `working tree` | GPL-3.0-only |
| `v2fly` | https://codeload.github.com/v2fly/domain-list-community/tar.gz/98c43cad27fa8f02043858763709fe4a95432ffb | `98c43cad27fa8f02043858763709fe4a95432ffb` | MIT |

| Preset | Sources |
|---|---|
| `telegram` | [`telegram.cidr`](https://core.telegram.org/resources/cidr.txt), checked 2026-12-14, SHA-256 `3ecd072cedf72eceee6961b18a51e37f905d5ce4a656a5d24cf5fea63e6ec651` |
| `ru-banks` | `v2fly` (category-bank-ru); `local` (ru-banks-extra.txt) |
| `ru-finance` | `local` (ru-finance.txt) |
| `ru-sber` | `local` (ru-sber.txt) |
| `ru-state` | `v2fly` (category-gov-ru); `local` (ru-state-extra.txt) |
| `ru-social` | `v2fly` (vk, ok, dzen); `v2fly` (mailru-group); `local` (ru-social-extra.txt) |
| `ru-video` | `v2fly` (rutube, okko, wink, kinopoisk, category-entertainment-ru); `local` (ru-video-extra.txt) |
| `ru-essential` | `hxehex` (whitelist.txt); `chebur` (moscow-tele2/domains.txt, spb-tele2/domains.txt); `local` (ru-essential-extra.txt) |
| `miro` | `local` (miro.txt) |
| `docker` | `local` (docker-additions.txt) |
| `github` | `local` (github-additions.txt) |
| `openai` | `local` (openai-additions.txt) |
| `meta` | `v2fly` (meta) |
| `roblox` | `v2fly` (roblox); [`roblox.cidr`](https://rdap.arin.net/registry/ip/128.116.0.0), checked 2026-12-14, SHA-256 `0c8b3b8d3189daee14e01d7f14b33cbc255d1b5cb760692382bc9e3b59e44ce3` |

## Discord media IPv4

The `discord` preset includes one exact `/32` per distinct public IPv4 address in the committed snapshots. These cover only the listed hostnames, not all Discord media endpoints or regions. No aliases or provider subnets are included.

Addresses were observed via [Google Public DNS](https://dns.google/resolve). Finland retains the range reported in [KeenProxy #87](https://github.com/ordo-systems/keen-proxy/issues/87). The other snapshots use candidate names from [Maks-gaming/discord-servers](https://github.com/Maks-gaming/discord-servers/blob/54ccc5b89a31b5e38514e4b6ac3414fa08a37024/data/voice-domain-list.txt), not its IP lists. The MIT notice is in `LICENSES/discord-servers.txt`.

- `tools/presets/data/discord-media.snapshot.txt`: 148 hostnames, observed at `2026-11-30T08:26:50Z`.
- `tools/presets/data/discord-media/santiago.txt`: 27 hostnames, observed at `2026-11-30T09:00:43Z`.
- `tools/presets/data/discord-media/south-korea.txt`: 133 hostnames, observed at `2026-11-30T09:00:43Z`.
- `tools/presets/data/discord-media/stage-scale.txt`: 6 hostnames, observed at `2026-11-30T09:00:43Z`.
- `tools/presets/data/discord-media/tel-aviv.txt`: 15 hostnames, observed at `2026-11-30T09:00:43Z`.
- `tools/presets/data/discord-media/us-south.txt`: 36 hostnames, observed at `2026-11-30T09:00:43Z`.
