# Changelog

## Unreleased

### Upgrade notes

- **Loopback as the TPROXY LAN interface ([#315](https://github.com/ordo-systems/keen-proxy/issues/315), [#318](https://github.com/ordo-systems/keen-proxy/pull/318)):** `lan.interface: lo` is no longer allowed with `intercept.mode: tproxy`. A saved configuration with this combination still loads and the panel stays available, but `lo` is skipped, so nothing is intercepted. **Apply** rejects the combination with an error for `lan.interface` until you select a real LAN interface or switch to `redirect`. Using `lo` as the only LAN interface in `redirect` mode is unchanged. See UDP TPROXY policy routing in the [English](docs/en/getting-started.md) and [Russian](docs/ru/getting-started.md) guides.

### Features

* **dns:** add [local DNS records](docs/en/routing.md#dns-records) (`dns.records`) that answer exact names and `*.suffix` wildcards with an IPv4 address before blocklists and upstream servers ([#316](https://github.com/ordo-systems/keen-proxy/issues/316)). Earlier versions reject a configuration with this field; remove the records and apply before rolling back.

## [1.2.2](https://github.com/ordo-systems/keen-proxy/compare/v1.2.1...v1.2.2) (2026-12-21)


### Upgrade notes

- **Package migration warning (see [English](https://ordo-systems.github.io/keen-proxy/en/getting-started.html#migrate-to-packages) and [Russian](https://ordo-systems.github.io/keen-proxy/ru/getting-started.html#migrate-to-packages) migration guides):** On supported Entware (excluding `386`) and native OpenWrt 24.10/25.12 raw installations running `v1.2.0` or `v1.2.1` without a saved opt-out, updating to `1.2.2` can automatically migrate the installation to signed package management, including on an already-enabled automatic update schedule without anyone opening the panel (this does not enable automatic updates). To keep a raw installation, clear the migration checkbox under **Settings → Updates** before the update or change the saved choice in the manual confirmation, or pass `--raw`; the opt-out persists until explicitly re-enabled. Package-managed installations do not offer ordinary panel **Roll back**. Pre-supporting updaters such as `v1.1.1` cannot save this preference: their ordinary upgrade to a supporting release stays raw, and the migration default applies to the following eligible update (disable scheduled updates on older panels first if you want to decide beforehand).
- **Running-updater and Entware `flock` requirement ([#309](https://github.com/ordo-systems/keen-proxy/pull/309)):** Panel updates run the installer embedded in the currently running build, so `1.2.2`'s `flock` prerequisite check, migration gate, and **Settings → Updates** installer log viewer take effect only after the upgrade to `1.2.2` completes. On `v1.2.0` and `v1.2.1` Entware panels, an available `flock` binary or BusyBox applet is required before **any** panel update (raw or migrating): disabling automatic migration does not bypass this requirement, because the embedded raw updater runs with `--no-pkg-install` and fails before replacing the service when `flock` is absent. Install `flock` first (`opkg update && opkg install openssl-util flock`) or run an authorized CLI bootstrap (for example with `--raw`, which can provision missing `flock`) before updating from the panel.
- **Entware package verification paths (see [English](https://ordo-systems.github.io/keen-proxy/en/getting-started.html#entware-native-updates) and [Russian](https://ordo-systems.github.io/keen-proxy/ru/getting-started.html#entware-native-updates) Entware update notes):** Bootstrap and panel updates verify the cached index with the pinned RSA key, stage the tagged IPK verified against the signed index, and compare the installed binary and service script with the staged files (stock `opkg` still installs by package name, so package hooks may run before a mismatch is detected). Direct Entware `opkg` updates use the `releases/latest/download` feed via the router's `opkg`/`wget` downloader TLS configuration — they do not run the installer's pinned RSA cache check or staged-file comparison, installer `curl` checks do not certify direct `opkg` downloads, and no separate direct `opkg` downloader TLS check was run for `1.2.2`.
- **Release version note:** Shipped as patch release `1.2.2` under explicit maintainer approval (`@atrevido`), including the additive authenticated installer log endpoint (`GET /api/updates/log`) and **Settings → Updates** log viewer for panel-launched update and migration jobs introduced in [#309](https://github.com/ordo-systems/keen-proxy/pull/309).


### Bug Fixes

* **updates:** check `flock` prerequisite, expose authenticated installer log viewer (`GET /api/updates/log` and **Settings → Updates**), and gate Entware package migration ([#309](https://github.com/ordo-systems/keen-proxy/issues/309)) ([7b7cd59](https://github.com/ordo-systems/keen-proxy/commit/7b7cd594b58d98fa8d92ec0c45f06fa633b3284e))

## [1.2.1](https://github.com/ordo-systems/keen-proxy/compare/v1.2.0...v1.2.1) (2026-12-20)


### Upgrade notes

- **Package migration warning (see [English](https://github.com/ordo-systems/keen-proxy/blob/d72999fcc1d0f002b0ad8c37fc2611050e82ae42/docs/en/getting-started.md#migrate-to-packages) and [Russian](https://github.com/ordo-systems/keen-proxy/blob/d72999fcc1d0f002b0ad8c37fc2611050e82ae42/docs/ru/getting-started.md#migrate-to-packages) migration guides):** On supported Entware (excluding `386`) and native OpenWrt 24.10/25.12 raw installations running `v1.2.0` without a saved opt-out, updating to `1.2.1` can automatically migrate the installation to signed package management, including on an already-enabled automatic update schedule without anyone opening the panel (this does not enable automatic updates). To keep a raw installation, clear the migration checkbox under **Settings → Updates** before the update, or pass `--raw`. Package-managed installations do not offer ordinary panel **Roll back**. Pre-supporting updaters such as `v1.1.1` cannot save this preference: their ordinary upgrade to a supporting release stays raw, and the migration default applies to the following eligible update (disable scheduled updates on older panels first if you want to decide beforehand).
- **Rolling back `geoip.download_via` subscriptions to `v1.2.0` ([#297](https://github.com/ordo-systems/keen-proxy/pull/297); see [English](https://github.com/ordo-systems/keen-proxy/blob/d72999fcc1d0f002b0ad8c37fc2611050e82ae42/docs/en/routing.md#download-connection) and [Russian](https://github.com/ordo-systems/keen-proxy/blob/d72999fcc1d0f002b0ad8c37fc2611050e82ae42/docs/ru/routing.md#download-connection) guides):** `v1.2.0` rejects configurations whose `geoip.download_via` points to a subscription ID, so a raw rollback from `1.2.1` to `v1.2.0` fails candidate validation while a subscription is selected. Before rolling back from `1.2.1` to `v1.2.0`, switch **Rules → Country databases → Download through** back to **Direct** or a compatible standalone connection, choose **Apply** while still on `1.2.1`, and confirm the setting is saved (or restore a known-compatible backup). Do not hand-edit managed split-storage files.


### Features

* **diagnostics:** log redacted feed egress rejection stage ([#296](https://github.com/ordo-systems/keen-proxy/issues/296)) ([ae9c126](https://github.com/ordo-systems/keen-proxy/commit/ae9c126bd46560cd9dd345d968aa6ad3bf7b10d1))
* **geoip:** support subscriptions in geoip.download_via ([#297](https://github.com/ordo-systems/keen-proxy/issues/297)) ([eb6dce0](https://github.com/ordo-systems/keen-proxy/commit/eb6dce0371162a6f3ae5da8f4cdef48a0cf061ec))


### Miscellaneous Chores

* **release:** target 1.2.1 and document geoip.download_via rollback ([#302](https://github.com/ordo-systems/keen-proxy/issues/302)) ([d72999f](https://github.com/ordo-systems/keen-proxy/commit/d72999fcc1d0f002b0ad8c37fc2611050e82ae42))

## [1.2.0](https://github.com/ordo-systems/keen-proxy/compare/v1.1.1...v1.2.0) (2026-12-19)


### Upgrade notes

- **Back up before upgrading.** Download the [full applied YAML and matching Native SRS files](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L629-L641). For an offline return to 1.1.1, also stop KeenProxy and save the complete pre-upgrade configuration, including `config.yaml` and its `config.yaml.store` directory, with the matching 1.1.1 installation. Keep LAN and SSH recovery access. If `lan.strict_ingress` has not been persisted and applying the compatible draft will not enable it, restore the pre-upgrade YAML or prepare a compatible draft on 1.2.0. Apply and wait for save warnings to clear before changing binaries. Otherwise use the offline procedure below. Do not edit the managed split-storage files directly.
- **TCP interception ([#238](https://github.com/ordo-systems/keen-proxy/pull/238)):** Ordinary TCP REDIRECT now binds a [range of ports](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/network-flow.md#L50-L58) in both interception modes: TCP `7901–7932` by default, or `intercept.tcp_port` through that port plus 31 (capped at 65535). Before upgrading, check for other services in that range and exclude the ports used by IPv4 or dual-stack `dns.listen` and `api.listen`. Also exclude TCP 853 if `dns.block_encrypted` is enabled, and port 53 and the scoped TCP and DNS listener ports if `openwrt_scope` is enabled. Choose a nonconflicting base if needed. The ordinary UDP listener does not change.
- **LAN and WAN selection ([#271](https://github.com/ordo-systems/keen-proxy/pull/271)):** Even an existing single LAN can lose interception immediately after upgrade. KeenProxy can skip an interface identified as a WAN or as part of an uplink bridge, one with a gateway default route (including in a policy table), or one that is missing or has no IPv4 address. Apply can succeed without interception; with FakeIP enabled and no eligible ingress, KeenProxy keeps its DNS listeners closed. Mark standby uplinks as WAN, check the **applied** ingress state, and test from each affected LAN. Before adding a second LAN, an additional WAN, or switching the firewall backend, [check any ambiguous LAN](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L517-L529): the legacy single-LAN exception can end, and a bridge without a confirmation candidate may stop intercepting. Confirm only a verified LAN when the panel offers it.
- **Offline rollback after ingress changes:** KeenProxy 1.1.1 does not accept `lan.additional_wans`, `lan.confirmed_lans`, or `lan.strict_ingress`. Changes to LAN ingress, additional WANs, or the effective firewall backend, confirming a LAN, and removing the OpenWrt scope can set `lan.strict_ingress`. Once saved, 1.2.0 preserves it even if you apply the old YAML. Panel rollback is unsafe in that case. Stop KeenProxy, preserve the current 1.2.0 configuration and store as a separate snapshot, then restore the complete compatible pre-upgrade configuration and store with the matching 1.1.1 installation before starting the service again. Verify which uplinks 1.1.1 excludes and test interception from a client.
- **OpenWrt firewall backend ([#250](https://github.com/ordo-systems/keen-proxy/pull/250)):** `iptables` remains the default. Native `nftables` is opt-in and does not support FakeIP or the OpenWrt scoped inlet. Follow the [preflight and two-Apply scope transition](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/getting-started.md#L13-L28). The configuration for 1.1.1 must omit the entire `firewall` section; changing its backend to `iptables` is not enough. Make sure iptables is ready and use the offline rollback procedure if `lan.strict_ingress` is set or an Apply would set it.
- **Direct source binding and native routing ([#251](https://github.com/ordo-systems/keen-proxy/pull/251), [#258](https://github.com/ordo-systems/keen-proxy/pull/258)):** [Direct source binding](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L379-L409) selects a router-side address for intercepted Direct traffic; if that address disappears, affected Direct connections fail instead of using the system-selected source. [Native routing exceptions](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L581-L587) skip application routing and block rules for matching IPv4 flows, not the separate DNS and QUIC guards. For 1.1.1, omit `direct_source_ipv4` and `direct_source_ipv6` from networks and clients and remove `interception_bypass` entirely, including disabled rules.
- **Subscriptions and presets ([#262](https://github.com/ordo-systems/keen-proxy/pull/262), [#261](https://github.com/ordo-systems/keen-proxy/pull/261), [#284](https://github.com/ordo-systems/keen-proxy/pull/284)):** [Manual backups and preset pins](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L205-L218) are independent. If a pinned server disappears or is disabled, the preset blocks matching traffic instead of switching servers. For 1.1.1, remove `subscriptions[].manual_backups` and `subscriptions[].user_agent`, and remove `groups[].subscription_member` only after choosing whether that rule should use the whole subscription or a different target. A feed that needs a [custom User-Agent](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L187-L193) may not refresh with the older default.
- **DNS and journal files ([#270](https://github.com/ordo-systems/keen-proxy/pull/270), [#259](https://github.com/ordo-systems/keen-proxy/pull/259)):** [Unencrypted UDP fallback](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/routing.md#L113-L131) is off by default. It requires encrypted direct fallback and runs only after transport failures on both encrypted paths, not after a valid DNS error reply. **Check DNS** can send its fixed test query in plaintext before Apply. The [journal file threshold](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L665-L679) defaults to `info`; changing it does not delete existing files. For 1.1.1, omit `dns.udp_fallback` and `system.log_level`.
- **REALITY links ([#278](https://github.com/ordo-systems/keen-proxy/pull/278)):** [VLESS and Trojan REALITY imports](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/user-guide.md#L142-L146) ignore `spx`; this is not SpiderX support. 1.1.1 rejects configurations containing saved REALITY links with `spx` other than empty or `/`, even if the connections are disabled or came from an automatic feed refresh. Before rolling back, remove `spx` from affected standalone links. For an affected feed, remove the subscription and any retained offending entries, or have the provider fix the feed, refresh it, and verify that no offending entries remain. Apply the cleanup or restore a known-good pre-upgrade backup, following the ingress rollback caveat above.
- **Package migration and updates ([#249](https://github.com/ordo-systems/keen-proxy/pull/249), [#286](https://github.com/ordo-systems/keen-proxy/pull/286), [#287](https://github.com/ordo-systems/keen-proxy/pull/287)):** Fresh bootstrap installs still default to raw (`package_default=0`). On supported Entware (excluding `386`) and native OpenWrt 24.10/25.12 raw installations, [migration to signed packages](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/getting-started.md#L257-L273) is enabled by default in the 1.2.0 updater and applies to an existing automatic update schedule without a panel visit. The `v1.1.1` panel cannot save this preference: an ordinary update from `v1.1.1` to 1.2.0 stays raw, and the new default applies to the *following* eligible update. Clear the migration checkbox in **Settings → Updates** (or pass `--raw`) to stay raw, and disable automatic updates before upgrading if you want to decide first. Migration retains the build variant, settings, and token, adds the release signing key to the package manager's trust store on native OpenWrt (trust on first use), and requires platform prerequisites (on supported managed Entware installations with `/opt/bin/opkg`, **Diagnostics** can check and install missing [`openssl-util`, `wget-ssl`, `ca-bundle`, and `curl`](https://github.com/ordo-systems/keen-proxy/blob/91ed795d30bb32f01a8010e0d4e44ff1612fcb49/docs/en/getting-started.md#L197-L201) from configured Entware feeds after token confirmation). After migration, **Settings → Updates** supports manual and scheduled package updates, while panel **Roll back** is not offered for package installations.

### Bundled presets

* Update the bundled catalog to [v0.7.0](https://github.com/ordo-systems/keenproxy-presets/releases/tag/v0.7.0) ([#265](https://github.com/ordo-systems/keen-proxy/pull/265)). Telegram gains IPv4 and IPv6 destination prefixes, and the Games category gains a Roblox preset with domains and an IPv4 game-network prefix. Existing installed presets adopt bundled updates at startup only if **Update with new app versions** is enabled. Otherwise, preview the update, load it into the draft, and **Apply**.

### Features

* add Entware package prerequisites check and install action in Diagnostics ([#287](https://github.com/ordo-systems/keen-proxy/issues/287)) ([1488283](https://github.com/ordo-systems/keen-proxy/commit/1488283deda5eda207142be28fb319ff94bfb59e))
* add opt-in native nftables interception for OpenWrt firewall4 ([#250](https://github.com/ordo-systems/keen-proxy/issues/250)) ([506608d](https://github.com/ordo-systems/keen-proxy/commit/506608d4912deda11a799cf26fe0f37cf327dc06)), closes [#229](https://github.com/ordo-systems/keen-proxy/issues/229)
* add signed package installation, updates, and guarded migration ([#286](https://github.com/ordo-systems/keen-proxy/issues/286)) ([1a196d5](https://github.com/ordo-systems/keen-proxy/commit/1a196d5bdafa7c9e8efd4131196ca41a66637387))
* allow a custom User-Agent per subscription ([#284](https://github.com/ordo-systems/keen-proxy/issues/284)) ([f7b78b9](https://github.com/ordo-systems/keen-proxy/commit/f7b78b95f685762e68a5ce27399efbd7430cfe79))
* allow native routing for selected IPv4 source and destination pairs ([#258](https://github.com/ordo-systems/keen-proxy/issues/258)) ([a634fdb](https://github.com/ordo-systems/keen-proxy/commit/a634fdb4c94b818d29a951c869262b46f3ecc129)), closes [#239](https://github.com/ordo-systems/keen-proxy/issues/239)
* build signed Entware and OpenWrt packages and offer opt-in migration ([#249](https://github.com/ordo-systems/keen-proxy/issues/249)) ([bfa7f7d](https://github.com/ordo-systems/keen-proxy/commit/bfa7f7d7ac5d36c056ba366449c7d71a801e8aaf))
* control journal file writes by log level ([#259](https://github.com/ordo-systems/keen-proxy/issues/259)) ([1992a52](https://github.com/ordo-systems/keen-proxy/commit/1992a52f2b8a71ab7c0fb92e5f9e5f5b9a7a9673))
* **dns:** offer an optional UDP resolver after encrypted DNS fails ([#270](https://github.com/ordo-systems/keen-proxy/issues/270)) ([e5e4c52](https://github.com/ordo-systems/keen-proxy/commit/e5e4c523888455f7377c723b34a3c3811a1b62ce))
* **journal:** show the client IP for intercepted dial failures ([#263](https://github.com/ordo-systems/keen-proxy/issues/263)) ([32c8f25](https://github.com/ordo-systems/keen-proxy/commit/32c8f252b01a23f472a0d80b68196b5a6a3e6c1a)), closes [#260](https://github.com/ordo-systems/keen-proxy/issues/260)
* pin an installed preset to a specific subscription server ([#261](https://github.com/ordo-systems/keen-proxy/issues/261)) ([f0b8380](https://github.com/ordo-systems/keen-proxy/commit/f0b8380d638dfa04d82f8743cb29b72600d9ea3e))
* protect multiple WAN interfaces and report applied LAN interception ([#271](https://github.com/ordo-systems/keen-proxy/issues/271)) ([0d5cfba](https://github.com/ordo-systems/keen-proxy/commit/0d5cfba556ef66383dadee88ee6d32e96c7fa228)), closes [#264](https://github.com/ordo-systems/keen-proxy/issues/264)
* **routing:** bind Direct source addresses per network and client ([#251](https://github.com/ordo-systems/keen-proxy/issues/251)) ([ab16f0f](https://github.com/ordo-systems/keen-proxy/commit/ab16f0ff30a77e603afb8248da5c3e56865ab6ec))
* show client names in logs and sort devices within each network ([#256](https://github.com/ordo-systems/keen-proxy/issues/256)) ([7829590](https://github.com/ordo-systems/keen-proxy/commit/7829590205f35ef2791a2213f0d6804427ee820f))
* **subscriptions:** set an ordered backup list for manual server selection ([#262](https://github.com/ordo-systems/keen-proxy/issues/262)) ([dfa519e](https://github.com/ordo-systems/keen-proxy/commit/dfa519ec5a6630efd126e02967e1183919d8286d))
* **web:** review pending configuration changes before Apply ([#257](https://github.com/ordo-systems/keen-proxy/issues/257)) ([3bfa4e8](https://github.com/ordo-systems/keen-proxy/commit/3bfa4e87a5b64085ce409b3adb6f36f27477dba3))


### Bug Fixes

* display panel timestamps in the router time zone ([#281](https://github.com/ordo-systems/keen-proxy/issues/281)) ([b22aaa7](https://github.com/ordo-systems/keen-proxy/commit/b22aaa7f1ce56786c79861fb934a4ee13e289ba3)), closes [#277](https://github.com/ordo-systems/keen-proxy/issues/277)
* **dns:** retry DoH POST once on closed reused pooled connection ([#288](https://github.com/ordo-systems/keen-proxy/issues/288)) ([91ed795](https://github.com/ordo-systems/keen-proxy/commit/91ed795d30bb32f01a8010e0d4e44ff1612fcb49)), refs [#282](https://github.com/ordo-systems/keen-proxy/issues/282)
* **engine:** pin gVisor with the TCP receive-window acceptance fix ([#285](https://github.com/ordo-systems/keen-proxy/issues/285)) ([461f50f](https://github.com/ordo-systems/keen-proxy/commit/461f50fa91453cb21246c425d49f3cfb20390125)), refs [#240](https://github.com/ordo-systems/keen-proxy/issues/240)
* honor firmware module startup preferences in REDIRECT ([#280](https://github.com/ordo-systems/keen-proxy/issues/280)) ([17fd579](https://github.com/ordo-systems/keen-proxy/commit/17fd57968f6a8f78f178b684ea46492c11d86962)), closes [#274](https://github.com/ordo-systems/keen-proxy/issues/274)
* ignore SpiderX paths in VLESS and Trojan REALITY imports ([#278](https://github.com/ordo-systems/keen-proxy/issues/278)) ([1f9b10a](https://github.com/ordo-systems/keen-proxy/commit/1f9b10acaed0c81ea1eaceddd85e6d0d003b68df)), closes [#272](https://github.com/ordo-systems/keen-proxy/issues/272)
* keep connection cards responsive when country codes are invalid ([#236](https://github.com/ordo-systems/keen-proxy/issues/236)) ([eae5a44](https://github.com/ordo-systems/keen-proxy/commit/eae5a4410bae930b667b3641e0d8bfb1e25a33fd))
* **netfilter:** separate TCP redirects sharing a client source port ([#238](https://github.com/ordo-systems/keen-proxy/issues/238)) ([a8d680b](https://github.com/ordo-systems/keen-proxy/commit/a8d680b5cc05c19eaecdf1ed9ea853723faa67d6))
* **routing:** exclude learned device addresses immediately on Apply ([#269](https://github.com/ordo-systems/keen-proxy/issues/269)) ([5bb49cf](https://github.com/ordo-systems/keen-proxy/commit/5bb49cf91aab37c41a743948a92dec1f7e4e6c47))
* **web:** keep group dialogs within their intended widths ([#252](https://github.com/ordo-systems/keen-proxy/issues/252)) ([f358ce5](https://github.com/ordo-systems/keen-proxy/commit/f358ce5d426bcdb768500666f45a99ccaabd8ef6))
* **web:** show the Social preset category in English and Russian ([#253](https://github.com/ordo-systems/keen-proxy/issues/253)) ([a224f6a](https://github.com/ordo-systems/keen-proxy/commit/a224f6a8ef49e7a2b081a5fa33c32eb781c66cf7))

## [1.1.1](https://github.com/ordo-systems/keen-proxy/compare/v1.1.0...v1.1.1) (2026-12-12)


### Features

* **dns:** add group-scoped FakeIP routing ([#203](https://github.com/ordo-systems/keen-proxy/issues/203)) ([2d12b9d](https://github.com/ordo-systems/keen-proxy/commit/2d12b9d9753e0c36f5e38650b9d32c0fb5790b5a))
* **dns:** support encrypted DNS through verified router VPNs ([#209](https://github.com/ordo-systems/keen-proxy/issues/209)) ([1d1f6e8](https://github.com/ordo-systems/keen-proxy/commit/1d1f6e8abf1572d8c7c2b41babc7b62adc9d1095)), closes [#201](https://github.com/ordo-systems/keen-proxy/issues/201)
* **routing:** add GeoSite DAT categories for Split groups ([#202](https://github.com/ordo-systems/keen-proxy/issues/202)) ([0a67354](https://github.com/ordo-systems/keen-proxy/commit/0a6735463f2914c98ade3bad8659c8645721bdab))


### Bug Fixes

* **api:** return 503 from diagnostics check while starting ([#185](https://github.com/ordo-systems/keen-proxy/issues/185)) ([91a5f50](https://github.com/ordo-systems/keen-proxy/commit/91a5f5040b267f4a4b65aa239d20710f996d8bf7))
* **config:** validate IPv4 LAN sources before Apply ([#191](https://github.com/ordo-systems/keen-proxy/issues/191)) ([e80b6bf](https://github.com/ordo-systems/keen-proxy/commit/e80b6bf0a97a29e9a7ddbf4f1fe405dbb953bca3))
* **daemon:** avoid summed slice capacity on subscription refresh ([#205](https://github.com/ordo-systems/keen-proxy/issues/205)) ([6f0a4c2](https://github.com/ordo-systems/keen-proxy/commit/6f0a4c22294bcda9f76ecde2d753478cacf58e5b))
* **dns:** await loaded routes before releasing new IPv4 answers ([#194](https://github.com/ordo-systems/keen-proxy/issues/194)) ([35f817d](https://github.com/ordo-systems/keen-proxy/commit/35f817d0415a2ce7770c7534faef72651acd28dd))
* **dns:** keep the system resolver off the DoH client ([#204](https://github.com/ordo-systems/keen-proxy/issues/204)) ([8ab7ada](https://github.com/ordo-systems/keen-proxy/commit/8ab7adad1f3b1a27a2c01e166b5f40322bb25575))
* **installer:** recover locks after interrupted updates ([#196](https://github.com/ordo-systems/keen-proxy/issues/196)) ([4867249](https://github.com/ordo-systems/keen-proxy/commit/486724916288e9c934cb7138925970ed18a81481))
* **journal:** quote control characters in mirrored log records ([#208](https://github.com/ordo-systems/keen-proxy/issues/208)) ([2116705](https://github.com/ordo-systems/keen-proxy/commit/21167057d4ea40eb8649c8cf7c1a14a7310f72eb))
* **journal:** resume persistence after storage failures ([#193](https://github.com/ordo-systems/keen-proxy/issues/193)) ([c415f0a](https://github.com/ordo-systems/keen-proxy/commit/c415f0afe0a874aa07ea28069c44be167fae0a69))
* **links:** keep vmess gRPC service name and reject malformed queries ([#187](https://github.com/ordo-systems/keen-proxy/issues/187)) ([198263f](https://github.com/ordo-systems/keen-proxy/commit/198263f98248c2922316ce4a79d130a8895fb066))
* **model:** validate WireGuard peer and DNS upstream ports ([#190](https://github.com/ordo-systems/keen-proxy/issues/190)) ([1922d79](https://github.com/ordo-systems/keen-proxy/commit/1922d79c2f846fca0490d984d1599cd1f577ea3c))
* **panel:** bound HTTP reads and live journal streams ([#192](https://github.com/ordo-systems/keen-proxy/issues/192)) ([bcb06ef](https://github.com/ordo-systems/keen-proxy/commit/bcb06ef53b3d8bc102b43db69f28c3ee286f3a93))
* recover VPN failover after DNS expiry and address 1.1.1 review findings ([#226](https://github.com/ordo-systems/keen-proxy/issues/226)) ([e243c80](https://github.com/ordo-systems/keen-proxy/commit/e243c80914451be1b8e420aef735e60f9186b130))
* **security:** harden DNS, failover, egress, journals, updater, and release builds ([#212](https://github.com/ordo-systems/keen-proxy/issues/212)–[#223](https://github.com/ordo-systems/keen-proxy/issues/223)) ([#225](https://github.com/ordo-systems/keen-proxy/issues/225)) ([17e1d08](https://github.com/ordo-systems/keen-proxy/commit/17e1d0803d6f1f756d556cce7c32d0d9fa290c15))
* **service:** reclaim action locks after interrupted commands ([#198](https://github.com/ordo-systems/keen-proxy/issues/198)) ([d4d114a](https://github.com/ordo-systems/keen-proxy/commit/d4d114a1eca420e1ef3f6a5deb8e046588b3af31))
* **web:** scope chart gradient ids with useId ([#206](https://github.com/ordo-systems/keen-proxy/issues/206)) ([904f4d6](https://github.com/ordo-systems/keen-proxy/commit/904f4d61695238aad79fe4112b940ec9750f9abc))
* **web:** take journal tab from an allow-list ([#211](https://github.com/ordo-systems/keen-proxy/issues/211)) ([0625c02](https://github.com/ordo-systems/keen-proxy/commit/0625c02db007fb87ecfc93dccbe7d4b98f6c97bc))

## [1.1.0](https://github.com/ordo-systems/keen-proxy/compare/v1.0.0...v1.1.0) (2026-12-06)


### Upgrade notes

- **Rollback to 1.0.0:** Save a full YAML backup before upgrading. KeenProxy 1.0.0 cannot read `native_rule_sets`, `udp_ports` (even in disabled groups), or `ndms_inherit_unassigned`. If you used these options, restore and apply a 1.0.0-compatible configuration before rolling back. If a subscription refresh migrated member IDs, restore the pre-upgrade backup before starting 1.0.0, even without those fields. For unchanged feed URLs, turn off the affected subscriptions in the restored draft before Apply to prevent another migration. Wait for the save, roll back, then restore their original switches in 1.0.0. If a feed URL changed, Apply in 1.1.0 clears its members and manual selection even if the subscription is off.
- **Native SRS backups ([#167](https://github.com/ordo-systems/keen-proxy/pull/167)):** Keep the exact `.srs` binaries with your YAML backup, including sets imported from URLs. YAML records the SHA-256 digest, not the binary, and an unpinned URL can return different bytes later. When restoring on a clean router, stage the matching files before Apply. See the [backup and recovery instructions](https://github.com/ordo-systems/keen-proxy/blob/9166b8e6caa3933044f6d7320e83b8f535036b82/docs/en/user-guide.md#L472-L484).

### Features

* **routing:** route UDP by destination port ([#165](https://github.com/ordo-systems/keen-proxy/issues/165)) ([b853d45](https://github.com/ordo-systems/keen-proxy/commit/b853d45d542a0587a961459c4e729a07eb17cc5d))
* **routing:** show active SRS rule counts ([#172](https://github.com/ordo-systems/keen-proxy/issues/172)) ([d30b814](https://github.com/ordo-systems/keen-proxy/commit/d30b814803b2877e65b514a0a06e86a4f917fb6c))
* **subscription:** import Clash and Mihomo proxy feeds ([#166](https://github.com/ordo-systems/keen-proxy/issues/166)) ([e4cd4e6](https://github.com/ordo-systems/keen-proxy/commit/e4cd4e66edab36ecaf3aad66fe5f7ce17c34b93a))
* **web:** offer native SRS in resource import ([#170](https://github.com/ordo-systems/keen-proxy/issues/170)) ([b7ff990](https://github.com/ordo-systems/keen-proxy/commit/b7ff990b613d417ac796b0505acfe0491b530328)), closes [#155](https://github.com/ordo-systems/keen-proxy/issues/155)


### Bug Fixes

* **ndms:** allow subnet inheritance without an explicit policy ([#171](https://github.com/ordo-systems/keen-proxy/issues/171)) ([e5f932a](https://github.com/ordo-systems/keen-proxy/commit/e5f932ab706a5706669742b60768d26e6e67fdea))
* **netfilter:** preserve IPv4 port forwards and hairpin NAT ([#164](https://github.com/ordo-systems/keen-proxy/issues/164)) ([c148e78](https://github.com/ordo-systems/keen-proxy/commit/c148e78510353bc7a221885ebdfa08978b904cd3))
* **routing:** honor LAN rules for SOCKS server addresses ([#162](https://github.com/ordo-systems/keen-proxy/issues/162)) ([2532b0f](https://github.com/ordo-systems/keen-proxy/commit/2532b0fdebde693c0a8bcf75c5a97df195b55f41))
* **subscription:** preserve unambiguous JSON member choices and disabled states from 1.0.0, and initially select the first server in a new manual feed
* **web:** download the exact SRS revision referenced by a backup loaded into the draft; report missing SRS even if another check already blocked startup
* **web:** accept spaces in connection link names ([#160](https://github.com/ordo-systems/keen-proxy/issues/160)) ([9e66f02](https://github.com/ordo-systems/keen-proxy/commit/9e66f02f6a4ed18d977196d037520ebd19172d1c))

## [1.0.0](https://github.com/ordo-systems/keen-proxy/compare/v0.14.4...v1.0.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* Panel token cookies from 0.x must be replaced by a new login. After split storage migration, downgrade to 0.x requires the documented offline restore.
* **config:** KeenProxy 1.0 uses split configuration storage. There is no reverse migration; downgrading to 0.x requires the pre-upgrade backup. Release-As: 1.0.0

### Upgrade notes

- The panel uses revocable sessions and supports optional HTTPS. After upgrading, sign in again with the existing panel token if prompted.
- Scoped OpenWrt recovery preserves ordinary LAN interception when only the scoped DNS address is lost. Configuration recovery distinguishes a failed save from an unconfirmed durable write.
- DNS diagnostics and subscription previews enforce destination and token policy before accessing the network. Text journal exports keep each event on one line.
- Enabling client IP forwarding to a DNS-over-HTTPS resolver or changing its recipient requires the panel token or a session established with it.
- `--dry-run` prints the firewall plan. Add `--show-sensitive` to include generated engine settings and rule sets.

For upgrade instructions and known limits, see the [English documentation](docs/en/getting-started.md) or the [Russian documentation](docs/ru/getting-started.md).

### Features

* carry tunnel connections through router interfaces ([#132](https://github.com/ordo-systems/keen-proxy/issues/132)) ([dba1b40](https://github.com/ordo-systems/keen-proxy/commit/dba1b40c21ea54352f17b1a737c606c09dc9c824))
* **config:** store routing groups separately ([#135](https://github.com/ordo-systems/keen-proxy/issues/135)) ([f08b3bb](https://github.com/ordo-systems/keen-proxy/commit/f08b3bb5221d0aee3ee2610a31df9411b3385780))
* **dns:** forward client IP to trusted DoH ([#129](https://github.com/ordo-systems/keen-proxy/issues/129)) ([2034f9b](https://github.com/ordo-systems/keen-proxy/commit/2034f9b2d34c83de30d07e571994ac2939817bc5))
* **openwrt:** manage scoped ingress and DNS ([#130](https://github.com/ordo-systems/keen-proxy/issues/130)) ([912597f](https://github.com/ordo-systems/keen-proxy/commit/912597f0b63d6de801458189c2a0ad163e4c9fdf))
* route IP database downloads through selected connections ([#134](https://github.com/ordo-systems/keen-proxy/issues/134)) ([1dcdfbd](https://github.com/ordo-systems/keen-proxy/commit/1dcdfbd7bea2a3ab329b37223c2a6a367f59034f))
* **subscriptions:** support an opt-in installation HWID ([#137](https://github.com/ordo-systems/keen-proxy/issues/137)) ([52f7156](https://github.com/ordo-systems/keen-proxy/commit/52f71565b311ac7859e06f042f6fec7a81acf6b2))


### Bug Fixes

* address post-146 DNS and AWG regressions ([#150](https://github.com/ordo-systems/keen-proxy/issues/150)) ([c4ce712](https://github.com/ordo-systems/keen-proxy/commit/c4ce71243c91a6f7cf818706abb91e2f7dc4cc65))
* **deps:** bump insomniacslk/dhcp to the patched revision ([#140](https://github.com/ordo-systems/keen-proxy/issues/140)) ([ee0a183](https://github.com/ordo-systems/keen-proxy/commit/ee0a18350c2ef93c2db1caddd9949c6702b673ce))
* **dns:** keep domain routing for aliases behind a shared ECH CDN ([#148](https://github.com/ordo-systems/keen-proxy/issues/148)) ([24d2916](https://github.com/ordo-systems/keen-proxy/commit/24d2916e63f3111038b869a841bf61ea690aff51))
* **dns:** preserve domain routing when clients use ECH ([#138](https://github.com/ordo-systems/keen-proxy/issues/138)) ([bc30bbf](https://github.com/ordo-systems/keen-proxy/commit/bc30bbff8aa5e74bbcf33d8602648f35843934f2))
* harden KeenProxy for the 1.0 release ([#146](https://github.com/ordo-systems/keen-proxy/issues/146)) ([50681b7](https://github.com/ordo-systems/keen-proxy/commit/50681b78a4869f5c134fadfd1c2179aefbbed4cf))
* **installer:** clean up forwarding guards independently ([#151](https://github.com/ordo-systems/keen-proxy/issues/151)) ([32cedb5](https://github.com/ordo-systems/keen-proxy/commit/32cedb564d333e9282bda0bd2beb113cae837f63))
* **ui:** restore advanced router interface selection ([#127](https://github.com/ordo-systems/keen-proxy/issues/127)) ([6ab61cb](https://github.com/ordo-systems/keen-proxy/commit/6ab61cb11580e81ea6d83cb2e345cfe1d7c07d59))


### Miscellaneous Chores

* **release:** target 1.0.0 ([#149](https://github.com/ordo-systems/keen-proxy/issues/149)) ([fa84bce](https://github.com/ordo-systems/keen-proxy/commit/fa84bce0b59fe3b894ef1d33c5717a7199ba02ba))

## [0.14.4](https://github.com/ordo-systems/keen-proxy/compare/v0.14.3...v0.14.4) (2026-12-02)


### Bug Fixes

* **installer:** retry the IPv4 NAT probe on xtables contention ([#124](https://github.com/ordo-systems/keen-proxy/issues/124)) ([d8da31a](https://github.com/ordo-systems/keen-proxy/commit/d8da31a5a3c72040da4074efe8ab250ffb3b44bf))

## [0.14.3](https://github.com/ordo-systems/keen-proxy/compare/v0.14.2...v0.14.3) (2026-12-02)


### Bug Fixes

* **firewall:** retry recovery when a jump target disappears ([#121](https://github.com/ordo-systems/keen-proxy/issues/121)) ([d748f16](https://github.com/ordo-systems/keen-proxy/commit/d748f16d1bc428e26d801a5994f686f77dd99579)), closes [#120](https://github.com/ordo-systems/keen-proxy/issues/120)

## [0.14.2](https://github.com/ordo-systems/keen-proxy/compare/v0.14.1...v0.14.2) (2026-12-01)


### Bug Fixes

* **connections:** support one-hop WireGuard and AmneziaWG detours ([#115](https://github.com/ordo-systems/keen-proxy/issues/115)) ([4823a87](https://github.com/ordo-systems/keen-proxy/commit/4823a87c0c23d9c9f893528faf19c8e0911740fb))
* **web:** batch live journal rendering ([#117](https://github.com/ordo-systems/keen-proxy/issues/117)) ([a3281bf](https://github.com/ordo-systems/keen-proxy/commit/a3281bf861c13545716d3e873cfbb8e80c404787)), closes [#116](https://github.com/ordo-systems/keen-proxy/issues/116)

## [0.14.1](https://github.com/ordo-systems/keen-proxy/compare/v0.14.0...v0.14.1) (2026-12-01)


### Bug Fixes

* **ndms:** scope participation to assigned rule groups ([#113](https://github.com/ordo-systems/keen-proxy/issues/113)) ([0782b9c](https://github.com/ordo-systems/keen-proxy/commit/0782b9c8e8a8524c4db174256f939cae65ff063d))

## [0.14.0](https://github.com/ordo-systems/keen-proxy/compare/v0.13.0...v0.14.0) (2026-12-01)


### Features

* **release:** attest build provenance for release payload ([#103](https://github.com/ordo-systems/keen-proxy/issues/103)) ([fcfea69](https://github.com/ordo-systems/keen-proxy/commit/fcfea69a3e60186dc2c279e9b7cb1d291f379de3))
* **security:** add vulnerability scans, CodeQL, and release SBOM ([#105](https://github.com/ordo-systems/keen-proxy/issues/105)) ([a3c42db](https://github.com/ordo-systems/keen-proxy/commit/a3c42db3ed438c33b7813ff24f4d3167e3fb63b5))
* sync client participation from Keenetic NDMS policies ([#112](https://github.com/ordo-systems/keen-proxy/issues/112)) ([c170027](https://github.com/ordo-systems/keen-proxy/commit/c17002756e06c42f00c8e0c563f18905bd2d68e7))


### Bug Fixes

* **api:** block DNS rebinding and panel access escalation ([#107](https://github.com/ordo-systems/keen-proxy/issues/107)) ([7a4c186](https://github.com/ordo-systems/keen-proxy/commit/7a4c186b009b2f26b9280530768a515bb8480e63))
* **openwrt:** install missing native firewall dependencies ([#111](https://github.com/ordo-systems/keen-proxy/issues/111)) ([aab1711](https://github.com/ordo-systems/keen-proxy/commit/aab171142ca7d991ed3c19093ce721820d266327))

## [0.13.0](https://github.com/ordo-systems/keen-proxy/compare/v0.12.2...v0.13.0) (2026-11-30)


### Features

* **ci:** publish Go coverage to Codecov ([#96](https://github.com/ordo-systems/keen-proxy/issues/96)) ([4270edc](https://github.com/ordo-systems/keen-proxy/commit/4270edca7087013f7cd782eeb089450383685f3c))
* connect VLESS through AmneziaWG and reduce DNS rebuild cost ([#99](https://github.com/ordo-systems/keen-proxy/issues/99)) ([65770d4](https://github.com/ordo-systems/keen-proxy/commit/65770d48ad29401489bcfd18ecdda17eacda7b66))


### Bug Fixes

* **installer:** detect effective UID with BusyBox fallback ([#95](https://github.com/ordo-systems/keen-proxy/issues/95)) ([e921c2f](https://github.com/ordo-systems/keen-proxy/commit/e921c2f54f5e78c5e0eba250ae1d277705704acf))
* **presets:** apply bundled destination IP prefixes ([#98](https://github.com/ordo-systems/keen-proxy/issues/98)) ([43308c4](https://github.com/ordo-systems/keen-proxy/commit/43308c495b43864055090e7a060d490f84daa700))
* **presets:** bundle catalog v0.5.1 and verify the embedded catalog before publishing ([#100](https://github.com/ordo-systems/keen-proxy/pull/100)).

## [0.12.2](https://github.com/ordo-systems/keen-proxy/compare/v0.12.1...v0.12.2) (2026-11-30)


### Bug Fixes

* **dns:** retry collisions on ephemeral listener ports ([#92](https://github.com/ordo-systems/keen-proxy/issues/92)) ([54759a4](https://github.com/ordo-systems/keen-proxy/commit/54759a41065a388d0f81b9b3a47c61745fea882b))
* **entware:** allow slow startup and log phase timings ([#93](https://github.com/ordo-systems/keen-proxy/issues/93)) ([cf58750](https://github.com/ordo-systems/keen-proxy/commit/cf58750506df686a76754c194a7da56dce8a86dc))
* **rules:** place add buttons in their sections ([#91](https://github.com/ordo-systems/keen-proxy/issues/91)) ([6d9dec8](https://github.com/ordo-systems/keen-proxy/commit/6d9dec803bfbc48d78af7907de2a84311af2c712)), closes [#78](https://github.com/ordo-systems/keen-proxy/issues/78)

## [0.12.1](https://github.com/ordo-systems/keen-proxy/compare/v0.12.0...v0.12.1) (2026-11-30)


### Bug Fixes

* **presets:** bundle catalog v0.3.0 ([#89](https://github.com/ordo-systems/keen-proxy/issues/89)) ([acdf9f8](https://github.com/ordo-systems/keen-proxy/commit/acdf9f84b55a39c4b7a326005ad205d2e4a0dea0))

## [0.12.0](https://github.com/ordo-systems/keen-proxy/compare/v0.11.0...v0.12.0) (2026-11-29)


### Features

* add VPN subscription support with best-ping selection and idle-safe refresh ([#80](https://github.com/ordo-systems/keen-proxy/issues/80)) ([1539218](https://github.com/ordo-systems/keen-proxy/commit/1539218a396ff01609382dda31d42354cf11cc45))
* filter remote QUIC cancellations in the system journal ([#77](https://github.com/ordo-systems/keen-proxy/issues/77)) ([2e39c2b](https://github.com/ordo-systems/keen-proxy/commit/2e39c2b91cbfa33520f3ab4ed15fc4819179811e))
* **rules:** show and reorder routing group priorities ([#88](https://github.com/ordo-systems/keen-proxy/issues/88)) ([68f17b8](https://github.com/ordo-systems/keen-proxy/commit/68f17b843507a4a69c1045486e3427a95bb56835))
* support multiple LAN ingress interfaces ([#74](https://github.com/ordo-systems/keen-proxy/issues/74)) ([2da9ccd](https://github.com/ordo-systems/keen-proxy/commit/2da9ccd2b0a69ce2f93df054dad5d60d26a68d46))


### Bug Fixes

* accept common WireGuard .conf exports ([#72](https://github.com/ordo-systems/keen-proxy/issues/72)) ([21f2085](https://github.com/ordo-systems/keen-proxy/commit/21f20851625142143f60a7ad5e2e6297c4331f01))
* **dns:** refresh short-lived DNS fallback addresses before expiry without extending their TTL ([#79](https://github.com/ordo-systems/keen-proxy/pull/79)).

## [0.11.0](https://github.com/ordo-systems/keen-proxy/compare/v0.10.2...v0.11.0) (2026-11-27)


### Features

* add router-interface connections ([#67](https://github.com/ordo-systems/keen-proxy/issues/67)) ([f7dd325](https://github.com/ordo-systems/keen-proxy/commit/f7dd32593e31c925a5702718255f2e803cf8105e))
* opt in to Keenetic firmware module autoload ([#68](https://github.com/ordo-systems/keen-proxy/issues/68)) ([357b915](https://github.com/ordo-systems/keen-proxy/commit/357b9155c766c7087109b89fb184087919dc2f66))


### Bug Fixes

* harden routing, panel state, and update recovery ([#70](https://github.com/ordo-systems/keen-proxy/issues/70)) ([e595300](https://github.com/ordo-systems/keen-proxy/commit/e59530048ec6b7d3713bf21e0bea90017e3b7874))

## [0.10.2](https://github.com/ordo-systems/keen-proxy/compare/v0.10.1...v0.10.2) (2026-11-26)


### Bug Fixes

* **installer:** retry with the verified release bootstrap ([#63](https://github.com/ordo-systems/keen-proxy/issues/63)) ([dd9b605](https://github.com/ordo-systems/keen-proxy/commit/dd9b6054ccffbbd72f305c9b4697afd83a5d422a))
* **installer:** use the latest published stable release by default and verify the complete payload from a single tagged build before publishing ([#60](https://github.com/ordo-systems/keen-proxy/pull/60)).
* **diagnostics:** check Keenetic firmware module availability and allow a token-confirmed temporary load ([#62](https://github.com/ordo-systems/keen-proxy/pull/62)).

## [0.10.1](https://github.com/ordo-systems/keen-proxy/compare/v0.10.0...v0.10.1) (2026-11-25)


### Bug Fixes

* **updater:** continue when forwarding guards cannot be installed ([#58](https://github.com/ordo-systems/keen-proxy/issues/58)) ([bd2506a](https://github.com/ordo-systems/keen-proxy/commit/bd2506afce7a9f2689747345a0b9032fe6e2bd4d))

## [0.10.0](https://github.com/ordo-systems/keen-proxy/compare/v0.9.3...v0.10.0) (2026-11-25)


### Features

* **presets:** embed the versioned catalog and automate updates ([#55](https://github.com/ordo-systems/keen-proxy/issues/55)) ([b3cdbc3](https://github.com/ordo-systems/keen-proxy/commit/b3cdbc3c87552455f5d91e85879080876ff4f31e))
* support top-level domain routing suffixes ([#53](https://github.com/ordo-systems/keen-proxy/issues/53)) ([cb7a410](https://github.com/ordo-systems/keen-proxy/commit/cb7a4105c462afa3520a2c34a4b349e813050d0b))


### Bug Fixes

* **awg:** accept on and off in imported profiles ([#57](https://github.com/ordo-systems/keen-proxy/issues/57)) ([780c577](https://github.com/ordo-systems/keen-proxy/commit/780c5770fbb50135dec68dc1cc3094f32b274fcd))

## [0.9.3](https://github.com/ordo-systems/keen-proxy/compare/v0.9.2...v0.9.3) (2026-11-20)


### Bug Fixes

* block forwarding during updates and limit the host preview ([#49](https://github.com/ordo-systems/keen-proxy/issues/49)) ([57b11c4](https://github.com/ordo-systems/keen-proxy/commit/57b11c494f40cc2d69d46062741d593084d58c70))
* retry failed client rule-set writes ([#51](https://github.com/ordo-systems/keen-proxy/issues/51)) ([8215977](https://github.com/ordo-systems/keen-proxy/commit/8215977a993f68cf9d93024ce521fc47b688d9f3))

## [0.9.2](https://github.com/ordo-systems/keen-proxy/compare/v0.9.1...v0.9.2) (2026-11-19)


### Bug Fixes

* **diagnostics:** retain firewall restore failure context ([#46](https://github.com/ordo-systems/keen-proxy/issues/46)) ([06ac458](https://github.com/ordo-systems/keen-proxy/commit/06ac4586dac7581416c51203b12a27e30249a60c))

## [0.9.1](https://github.com/ordo-systems/keen-proxy/compare/v0.9.0...v0.9.1) (2026-11-18)


### Bug Fixes

* **ci:** scan pull requests and main history for committed credentials ([#34](https://github.com/ordo-systems/keen-proxy/pull/34)).
* **dns:** allow a single upstream in Settings and YAML imports ([#42](https://github.com/ordo-systems/keen-proxy/issues/42)) ([e003c02](https://github.com/ordo-systems/keen-proxy/commit/e003c022ee8c6d680a689187abf6321d93641002))
* **dns:** allow LAN resolvers to bypass DNS interception ([#43](https://github.com/ordo-systems/keen-proxy/issues/43)) ([43ae56e](https://github.com/ordo-systems/keen-proxy/commit/43ae56e3338d6a26bee35fc33d4e8ec55cddcadd))
* **netfilter:** support legacy iptables-restore ([#44](https://github.com/ordo-systems/keen-proxy/issues/44)) ([b045b7c](https://github.com/ordo-systems/keen-proxy/commit/b045b7c4505546bfb80e45685ef4b58016e613f5))
* **rules:** import and export resource lists ([#45](https://github.com/ordo-systems/keen-proxy/issues/45)) ([24a100b](https://github.com/ordo-systems/keen-proxy/commit/24a100b49f93d7747d3eb86dd81177d9eeb06b04))
* **wireguard:** pin packet-sized receive buffers ([e63e7cc](https://github.com/ordo-systems/keen-proxy/commit/e63e7cccca0bd160a9d659f2b8b3821581e7d633))
* **wireguard:** reduce queued receive buffer memory ([#40](https://github.com/ordo-systems/keen-proxy/issues/40)) ([e63e7cc](https://github.com/ordo-systems/keen-proxy/commit/e63e7cccca0bd160a9d659f2b8b3821581e7d633))

## [0.9.0](https://github.com/ordo-systems/keen-proxy/compare/v0.8.0...v0.9.0) (2026-11-17)


### Features

* **activation:** disable connections without deleting profiles, credentials or routing references through shared Apply/Discard ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **amneziawg:** import and edit complete native single-peer AWG 2/3 profiles through the shared draft/Apply workflow ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **amneziawg:** reject junk bursts exceeding 256 packets or 1 MiB of worst-case payload before engine activation ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **api:** remove the obsolete trusttunnel external-process status field; external status consumers must adapt ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **build:** add full and lite Linux x86-64 and x86/SSE2 release binaries ([e6a1a1d](https://github.com/ordo-systems/keen-proxy/commit/e6a1a1df2730418cf9edc2a71df4cec3e99be255))
* **build:** require memory regression and 320 MiB AWG stress gates ([ad88975](https://github.com/ordo-systems/keen-proxy/commit/ad889758c933daac06aa085e6dba1af35e5ac8ee))
* **build:** split memory regression, AWG stress, and router-build checks; use a 12 MiB absolute regression allowance ([#35](https://github.com/ordo-systems/keen-proxy/pull/35)).
* **demo:** align static and local Go demo identities with the planned release without changing published installer metadata ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **engine:** keep lite XHTTP and native TrustTunnel on TCP/TLS and reject HTTP/3-only profiles; QUIC requires the full build ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **engine:** pin sing-box-lx v1.14.4-lx.35 and matching Go-module forks for native AWG in full and lite builds ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **failover:** route disabled connection references through enabled reserves or block; only use Direct when explicitly configured ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **import:** bound decompression and profile sizes, reject executable hooks and unsupported exports, and preserve edits during asynchronous validation ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **import:** decode standalone Amnezia vpn:// exports offline without subscription activation, service calls or device registration ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **import:** require explicit selection for multi-profile exports and persist only the selected client configuration ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **installer:** print the panel URL after installation and updates and add read-only --url and --key access commands ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **openwrt:** add native installation and managed updates across six architectures with a 256 MiB router RAM minimum ([e6a1a1d](https://github.com/ordo-systems/keen-proxy/commit/e6a1a1df2730418cf9edc2a71df4cec3e99be255))
* **presets:** preserve child activation choices across parent toggles and preset updates ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **routing:** preserve raw detour references and keep all-disabled geo conditions inactive, including Except mode ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **routing:** toggle groups and individual domain, IP, country and category conditions while retaining their configured values ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **security:** keep native AWG credentials out of redacted support exports and mask header-protection keys in journal output ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))
* **system:** add a process-wide soft Go memory recommendation in Settings &gt; System with a 768 MiB fallback and CPU/throughput warnings ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **system:** honor configuration and startup GOMEMLIMIT including off, apply memory-only changes without restart and restore limits on failure or shutdown ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **trusttunnel:** replace the external client with an embedded outbound and migrate legacy profiles to canonical tt:// links ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **trusttunnel:** select one exported endpoint without automatic address fallback and retain legacy client files for safe manual cleanup ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **ui:** show saved and pending activation state, active rule counts and selected fallbacks in responsive panels and demos ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **vless:** preserve VLESS encryption and REALITY key-share and TLS-fragmentation link parameters ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **xhttp:** support XHTTP and splithttp links with mode, extra JSON and xmux options in full and lite builds ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))


### Bug Fixes

* **build:** select Go 1.27.3 consistently from go.mod for local, CI and release builds ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **installer:** preserve historical update and rollback compatibility without downloading the obsolete TrustTunnel client ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **links:** reject conflicting or unsupported options and XHTTP/Vision without VLESS encryption while retaining encrypted profiles ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **trusttunnel:** reject unrepresentable authentication, transport and TLS-identity options instead of weakening the imported profile ([a58c9e7](https://github.com/ordo-systems/keen-proxy/commit/a58c9e7b91fe41b5e1fa8947fcef1e414c3666e5))
* **ui:** return an empty hosts array instead of null so Connections remains usable after disabling a profile ([2d14086](https://github.com/ordo-systems/keen-proxy/commit/2d14086848310effe38b7388cb72eb06517fff5e))
* **wireguard:** accept validated DNS metadata in ordinary WireGuard imports without changing KeenProxy DNS policy ([c5c7a86](https://github.com/ordo-systems/keen-proxy/commit/c5c7a868b95cba5ad354b6b35959382f77b380bc))

## [0.8.0](https://github.com/ordo-systems/keen-proxy/compare/v0.7.0...v0.8.0) (2026-11-10)


### Features

* recover firewall rules from optional NDM hooks ([#23](https://github.com/ordo-systems/keen-proxy/issues/23)) ([08a9a43](https://github.com/ordo-systems/keen-proxy/commit/08a9a43f6af89447fc7394f31b18b0618824ee2a))

## [0.7.0](https://github.com/ordo-systems/keen-proxy/compare/v0.6.0...v0.7.0) (2026-11-08)


### Features

* show KeenProxy process resource usage ([#18](https://github.com/ordo-systems/keen-proxy/issues/18)) ([1f9f46f](https://github.com/ordo-systems/keen-proxy/commit/1f9f46fea1c90b1f8a32f182d6f12aafe84f2018))

## [0.6.0](https://github.com/ordo-systems/keen-proxy/compare/v0.5.0...v0.6.0) (2026-11-08)


### Features

* expand router release builds for OpenWrt ([#15](https://github.com/ordo-systems/keen-proxy/issues/15)) ([afcb249](https://github.com/ordo-systems/keen-proxy/commit/afcb24932126ee4a60e862dcce6e53978f740f92))
* organize settings and DNS resolver selection ([#16](https://github.com/ordo-systems/keen-proxy/issues/16)) ([e1ff11a](https://github.com/ordo-systems/keen-proxy/commit/e1ff11ab3eb9c703d58fbf8b9ce29e6c462fd05c))

## [0.5.0](https://github.com/ordo-systems/keen-proxy/compare/v0.4.0...v0.5.0) (2026-11-07)


### Features

* show the running release and build identity ([#13](https://github.com/ordo-systems/keen-proxy/issues/13)) ([236a078](https://github.com/ordo-systems/keen-proxy/commit/236a078106f266026b2d85e01cda31aeac624628))

## [0.4.0](https://github.com/ordo-systems/keen-proxy/compare/v0.3.0...v0.4.0) (2026-11-07)


### Features

* **geoip:** multiple country and category databases with auto-updates ([#6](https://github.com/ordo-systems/keen-proxy/issues/6)) ([868ddaf](https://github.com/ordo-systems/keen-proxy/commit/868ddafb2be21b2e89e44694497d019e998c9f78))
* **updater:** add managed Entware updates and rollback from the panel, plus redacted diagnostic archives ([#7](https://github.com/ordo-systems/keen-proxy/pull/7)).


### Bug Fixes

* authenticate Release Please with a scoped GitHub App ([#8](https://github.com/ordo-systems/keen-proxy/issues/8)) ([fd3e50d](https://github.com/ordo-systems/keen-proxy/commit/fd3e50d6799d7964e0434443ce58034fbc8bb547))

## [0.3.0](https://github.com/ordo-systems/keen-proxy/compare/v0.2.0...v0.3.0) (2026-11-07)


### Features

* add release installer and LAN hostname discovery ([#2](https://github.com/ordo-systems/keen-proxy/issues/2)) ([860d756](https://github.com/ordo-systems/keen-proxy/commit/860d756c8eb1094168dff5d7464696124dd241f4))

## [0.2.0](https://github.com/ordo-systems/keen-proxy/releases/tag/v0.2.0) (2026-11-07)


### Features

* add bilingual documentation and standalone browser demo ([5d0c8e6](https://github.com/ordo-systems/keen-proxy/commit/5d0c8e665903ac1a756a4e5bfd4856c209609975))
