# Getting started

Follow the bootstrap instructions for your platform and check the [installation mode and rollout status](#install-and-update-ownership) before running them.

## OpenWrt support { #experimental-openwrt-support }

KeenProxy requires **at least 256 MiB of total RAM** on OpenWrt and Keenetic/Netcraze routers, plus enough storage for the binary and its data. Releases provide full and lite Linux binaries for x86-64 (`amd64`, baseline v1), 32-bit x86 (`386`, requires SSE2), ARM32 (ARMv5 or later, soft float, suffix `armv5`), ARM64 (`arm64`), little-endian MIPS (`mipsle`, soft float), and big-endian MIPS (`mipsbe`, soft float).

Native OpenWrt installation and panel updates use the system shell and procd, without Entware. Both native OpenWrt and Entware support the six release architectures listed above. The native bootstrap can install missing [firewall dependencies](#native-openwrt-installation) for the default `iptables` backend. [Native nftables interception](#openwrt-firewall-backend) is opt-in. Interception requires kernel Netfilter support. Verify interception with a test client on your firmware. [OpenWrt netfilter documentation](https://openwrt.org/docs/guide-user/firewall/netfilter_iptables/netfilter_management)

On a managed native OpenWrt installation, firewall4 notifications can trigger an early [firewall recovery check](network-flow.md#how-firewall-rules-recover-after-a-firmware-change). The notification mechanism is independent of the selected interception backend.

### OpenWrt firewall backend

`firewall.backend` is optional and defaults to `iptables`, including on systems where the installer provides `iptables-nft`. To opt into native IPv4 nftables interception on OpenWrt, keep an unmodified backup of the full YAML export. Edit a copy and apply it through [YAML configuration](user-guide.md#yaml-backups). Set `firewall: {backend: nftables}` at the top level, or update `backend` if you already have a `firewall` section. KeenProxy does not automatically switch backends or fall back to `iptables` if native interception fails.

The native backend requires the firewall4 table `inet fw4` and an `nft` executable with JSON support. OpenWrt's `nftables-json` variant supplies it; `nftables-nojson` does not. Before migrating, run `nft -j -a list tables` from the OpenWrt root shell. This only lists tables. Confirm that the output is JSON and contains the `fw4` table in the `inet` family.

- **Kernel support:** Check nftables core, IPv4 connection tracking, NAT/REDIRECT, and IPv4 FIB lookups (`nft_fib_ipv4`) for the local-address bypass. On OpenWrt, check `kmod-nft-core`, `kmod-nf-conntrack`, `kmod-nft-nat`, and `kmod-nft-fib` where the firmware supplies these as packages. UDP TPROXY also needs `kmod-nft-tproxy` and IPv4 policy routing; `iptables-mod-tproxy` alone does not provide the native nftables expression. A table listing does not validate these features. If native preflight fails, keep the current backend until firmware support is available.
- **DNS listener:** Use a fixed, nonzero `dns.listen` port. The default is `0.0.0.0:5354`; the native backend rejects a dynamic port such as `0.0.0.0:0`.
- **UDP TPROXY policy routing:** Reserve the default mark bits `0x2000` (`intercept.fwmark`, decimal `8192`), IPv4 routing table `120` (`intercept.route_table`), and rule priority `10100` for KeenProxy. The policy rule uses the mark as its mask, so a mark that includes these bits can also match. If another package already uses the mark bits or table, choose nonconflicting values before enabling TPROXY. The rule priority is fixed. KeenProxy adds one rule per LAN interface that is eligible for interception (`iif`), so connections opened by the router itself are not affected, even if the firmware sets a mark that includes these bits. The loopback interface (`lo`) cannot be a TPROXY ingress: **Apply** rejects it, and a configuration saved by an older release starts without intercepting it. Using `lo` as the only LAN interface in `redirect` mode is unchanged.
  Check earlier IPv4 policy rules too. A matching rule with a lower priority number can send marked packets through another table before they reach KeenProxy. Check the route for representative destinations, especially if your rules select specific networks or interfaces.

KeenProxy manages its own `ip keenproxy` table without changing firewall4 configuration. [FakeIP](routing.md#fake-ip) and [the OpenWrt scoped inlet](routing.md#experimental-openwrt-scoped-inlet) are not supported with `firewall.backend: nftables`. Keep compatible iptables tools for protected updates, even when using the native backend. See [native firewall diagnostics](troubleshooting.md#openwrt-firewall-status) for preflight and verification after Apply.

**Switch between the scoped inlet and native nftables in two Applies.** From `openwrt_scope`, remove the scope and Apply with `firewall.backend: iptables`; verify ordinary interception before setting `nftables` and applying again. In the other direction, select `iptables` without `openwrt_scope` and Apply first. Verify ordinary interception, then configure the scope and Apply again. A leftover `ip keenproxy_scope` table blocks native activation until the owner resolves it. Do not delete an unfamiliar table or flush router rules.

**Return to iptables or downgrade.** On the same release, make sure the iptables tools and kernel support are ready, set `firewall.backend: iptables` in the YAML draft (or remove `firewall`), and Apply over a trusted LAN with SSH recovery access. Verify that Apply saved the configuration and test interception from a client. Before rolling back to a release that predates `firewall.backend`, remove the entire top-level `firewall` section through the YAML draft and Apply while still on the newer release; `firewall: {backend: iptables}` is not backward-compatible because the older release rejects the unknown YAML field. Keep the unmodified pre-change export and matching backup files. Check the target release's other configuration and rollback requirements before changing binaries.

### Native OpenWrt installation

Keep SSH/LAN recovery access, back up the configuration, and stop competing DNS/traffic interceptors. The service starts LAN DNS interception on its first start. Ensure enough persistent overlay storage for the binary, a staged replacement, and a rollback copy; `/tmp` free space alone is not sufficient.

Install `curl` and CA certificates yourself if they are missing. The bootstrap needs them for its first HTTPS request and does not install them. Keep the native `opkg` or `apk` and its standard feeds configured and reachable. The [package prerequisites](#package-feeds) and raw installation checks differ; installing a dependency does not prove compatibility with your firmware.

For raw command-line installs or updates, the bootstrap can install missing `flock` and compatible firewall dependencies from the configured feeds. [Panel updates](#update-from-the-panel) require prerequisites to be available already.

Check the native environment before installation:

```sh
uname -m
df -h /overlay /usr
free
test -x /sbin/procd && test -f /etc/openwrt_release
command -v curl
command -v opkg || command -v apk
```

This checks the architecture, free space, available memory, procd, the HTTPS client, and the package manager.

Then run as root:

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh
```

The [installation mode](#install-and-update-ownership) determines how KeenProxy is installed and updated. Both modes use `/usr/bin/keenproxy` and `/etc/init.d/keenproxy` (procd). The raw installer checks the configured firewall plan before replacing files; for an `iptables` plan it can provision missing compatible tools, IPv4 REDIRECT and TPROXY support. It does not replace an incomplete legacy backend with another provider.

A first install with no existing service does not need a temporary forwarding guard. Without a saved configuration, the default plan is `iptables`. When replacing a running service, the forwarding guard uses `iptables` and, with IPv6 forwarding enabled, `ip6tables` even for native nftables interception. On the raw path, `--require-guard` makes the guard mandatory.

System dependencies installed on the raw path remain installed even if the previous KeenProxy files and service are restored. Full and lite builds both embed TrustTunnel; no external helper is needed.

The clean configuration is `/etc/keenproxy/config.yaml`, with `api.token_file: /etc/keenproxy/token` and `lan.interface: br-lan`. Change the bridge name if your firmware differs. Existing configurations and tokens are preserved. The CLI retains Entware defaults, so pass the native configuration explicitly:

```sh
keenproxy --url -config /etc/keenproxy/config.yaml
keenproxy --key -config /etc/keenproxy/config.yaml
/etc/init.d/keenproxy status
```

Append `-s -- --version vX.Y.Z` to `/bin/sh` to specify a release, and add `--lite` to select lite on a fresh install. On the [OpenWrt 24.10 native package path](#openwrt-2410-package-path), the tag is an expectation for signed Latest, not a way to select another version. See [panel updates](#update-from-the-panel) and [removal by installation mode](#uninstall). For a raw installation only, append `-s -- --uninstall` to stop and disable the native service and remove its binary and init script while retaining settings and dependencies.

With a local copy of the script, `KEENPROXY_PLATFORM=openwrt /bin/sh ./bootstrap.sh --uninstall` needs no network and installs no packages. The native OpenWrt uninstaller [requires executable `/usr/sbin/nft`](troubleshooting.md#openwrt-uninstall-nft) to check for a leftover table, even when the configured backend is `iptables`.

Raw native release transactions require the checksummed `keenproxy.openwrt` asset. Older releases without it are not valid raw native installation or rollback targets; rejection leaves the running version unchanged. Release records and update preferences live persistently under `/usr/share/keenproxy/`; rule sets, logs, and derived state under `/var/lib/keenproxy/` are normally volatile on OpenWrt.

Original [Native SRS files](user-guide.md#native-srs) are kept next to the persistent configuration, not under `/var`. They survive an ordinary reboot. Keep a separate copy of the exact binaries with your YAML backup.

Automatic detection preserves an existing managed Entware installation rather than migrating it on an OpenWrt host. `KEENPROXY_PLATFORM=openwrt` explicitly selects native installation; do not run native and Entware instances simultaneously. The remaining router-preparation and Entware shell commands below describe the Entware path only.

## Prepare the router

### Hardware and firmware

- **CPU.** The installer supports the six release architectures listed above. Use a matching Linux userspace; 32-bit x86 requires SSE2. For MIPS, confirm the byte order with the package architecture or the model guide.
- **Firmware.** Use a Keenetic or Netcraze model with Open Package support (OPKG), an Entware shell, and compatible `iptables` tools. TCP interception uses REDIRECT. UDP interception in `tproxy` mode also requires kernel TPROXY support and policy routing.
- **Storage.** Use an external USB drive for Entware and KeenProxy. Compare the release binary size with the free space on `/opt` and leave room for Entware, the configuration, rule sets and filter data, and a rollback copy. The lite binary is smaller and supports fewer protocols.
- **RAM.** At least **256 MiB of total router RAM**, including for lite builds. This is the supported hardware floor, not a guarantee that every workload fits. Check available memory with your usual router services running; reserve headroom for firmware, the engine, connections, and enabled lists. Monitor memory during the first test with your own configuration. The default 768 MiB Go memory recommendation is not a physical-memory requirement or a hard RSS limit.

**Recommended firmware component.** Enable **Kernel modules for Netfilter** alongside OPKG if your model offers it. It supplies kernel support for packet filtering used by `iptables`; the Entware commands are a separate prerequisite. Check the component list for your exact model. [KeeneticOS component reference](https://support.keenetic.com/hopper/kn-3810/en/16327-os-component-description.html)

If Apply fails with UDP interception enabled, see [TPROXY troubleshooting on Keenetic](troubleshooting.md#keenetic-tproxy-apply).

### Choose where to install Entware

| Method | How it works |
| --- | --- |
| **USB drive (recommended)** | A standard USB flash drive that your router recognizes is sufficient if it has enough space. Prepare an ext4 partition as described below, enable OPKG, then place the installer archive for your model in the partition's `install` folder. Select that partition in OPKG Package Manager. [Keenetic USB guide](https://support.keenetic.com/hopper-se/kn-3812/en/20980-installing-the-entware-repository-on-a-usb-drive.html) |
| **Internal storage (not recommended)** | Available on selected models and firmware versions. The built-in partition can leave little room for updates, filter lists, and a rollback copy. If you use it, check free space on `/opt` before installing KeenProxy. The vendor guide covers setup from OPKG Package Manager, the CLI, and an installer archive. [Keenetic internal storage guide](https://support.keenetic.com/titan/kn-1811/en/18482-installing-opkg-entware-in-the-router-s-internal-memory.html) |

**Prepare the USB drive on the router.** On supported models running KeeneticOS or NetcrazeOS 5.1 or later, enable the **Ext filesystem** component and the **EXT4 filesystem utilities** in the firmware component settings. Connect the drive and open **Management → Storage & Devices**. Choose **Format** for the partition you want to use, then select **EXT4**. Formatting erases the selected partition, so back up its files first. If the router does not offer this feature, format the drive as ext4 on a computer. [Keenetic formatting guide](https://support.keenetic.com/hero/kn-1013/en/100924-formatting-and-checking-a-file-system-on-a-usb-drive.html)

The linked manuals use specific models as examples. Use the components and installer archive listed for your own model.

### Verify the environment

After Entware setup, connect to the Entware shell from the LAN and change its initial password. Back up the router settings and keep local access for recovery. Run these read-only checks before copying KeenProxy:

```sh
uname -m
opkg print-architecture
df -h /opt
free
command -v iptables
command -v iptables-restore
iptables -t nat -S
```

Confirm the architecture, free disk space, available memory, and firewall tools. Start with an example configuration and replace its placeholder connection details privately.

The last command lists IPv4 NAT rules without editing them. For `tproxy` mode, also check that `iptables -t mangle -S` succeeds. Table access is a preliminary check. Verify REDIRECT or TPROXY with traffic from a test client before relying on interception.

## Install or update from GitHub

Install `curl` and the CA certificates from your trusted Entware feed in the Entware root shell if needed.

```sh
opkg update && opkg install curl ca-bundle ca-certificates
```

For the [signed package path](#entware), also run `opkg update && opkg install openssl-util flock` from the trusted feed. If compatible `iptables` and `iptables-restore` are missing, run `opkg install iptables` and check [kernel firewall requirements](#package-feeds). Neither the transitional raw default nor explicit `--raw` uses `openssl-util` to verify packages. On the raw path the bootstrap can install missing `flock` and `iptables` tools from the configured Entware feed.

Stop competing traffic or DNS interception services before installation. KeenProxy begins intercepting LAN DNS when the daemon starts, including with the starter configuration. Run the bootstrap from `main`:

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh
```

The bootstrap selects GitHub's latest published stable release by default, not a version still being prepared on `main`. In the current [rollout stage 1](#install-and-update-ownership), a fresh router defaults to a raw installation. Signed packages become the fresh-install default only in stage 2. The raw path can install missing Entware `iptables` tools. Both modes use `S99keenproxy`. Run `keenproxy --url` for the panel URL and `keenproxy --key` in the router's Entware shell to display the current token. Keep the token private. See [panel access](user-guide.md#access-the-panel).

On a clean install, the bootstrap creates `/opt/etc/keenproxy/config.yaml` with a starter configuration and KeenProxy fills in defaults when it loads the file. Starting with `v1.0.0`, the daemon manages the split configuration storage described in [back up and restore settings](user-guide.md#yaml-backups). The daemon generates the login token on first startup if the token file is missing. `keenproxy --key` reads the existing configured `api.token_file` without generating a replacement. The default path is `/opt/etc/keenproxy/token`. On older releases without the flag, read that file (or your custom token path) directly.

See [installation and update ownership](#install-and-update-ownership) before rerunning the command on an existing installation. Updates preserve your configuration and token.

Starting with `v1.0.0`, after an upgrade from 0.x the daemon converts the configuration only once routing is active and the installer has released its lock. Until then, the new daemon reads the legacy file without converting it. Migration archives the original file and, if present and distinct, the previous saved snapshot before replacing the root. See [updates and recovery](#updates-and-recovery).

For releases from `v0.10.2`, the raw installer can retry once with a compatible script from the selected release on certain preflight failures. It verifies the script against the same release's `SHA256SUMS` and keeps the selected version and options. It does not retry on a checksum failure or after a failed service start. This is not a fallback from package installation to raw.

A panel update verifies both the installed tag and build variant before replacement. An older release bootstrap that does not understand `--expect-variant` cannot run as its fallback. If that happens, retry from the LAN using the command-line installer.

To choose a release, replace `vX.Y.Z` with a published tag. The optional `--lite` flag selects the smaller build without QUIC/HTTP/3. `--without-trusttunnel` remains accepted for existing updaters and scripts, but no longer changes the payload: TrustTunnel is embedded. `--trusttunnel-only` is no longer accepted.

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --version vX.Y.Z
```

The tag must have installer assets and checksums attached. If publication is still in progress, wait for the assets and rerun the command. Service commands are `status`, `start`, `stop`, and `restart` on `/opt/etc/init.d/S99keenproxy`. See the root README for manual installation. [Installation reference](https://github.com/ordo-systems/keen-proxy#configuration-and-router-installation)

On Entware, the service tries to raise the daemon's open-file limit to at least 8192 at startup, keeping any higher limits. If the system does not allow the increase, the service warns and still starts. To confirm the effective limit, check `Max open files` in `/proc/<PID>/limits` for the KeenProxy process.

### Verify release provenance

Releases published from a new draft after build provenance was introduced carry a GitHub [artifact attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds) for each file listed in `SHA256SUMS`. Signing is keyless: GitHub Actions obtains a short-lived Sigstore certificate bound to the release workflow and the commit it ran on, and the signature is recorded in the public Rekor transparency log. The router installer does not check attestations; it relies on `SHA256SUMS`.

To verify a downloaded file on a workstation with the GitHub CLI, resolve the release tag to its commit and require that exact workflow, branch, and commit:

```sh
commit=$(gh api repos/ordo-systems/keen-proxy/commits/refs/tags/vX.Y.Z --jq .sha) &&
printf '%s\n' "$commit" | grep -Eqx '[0-9a-f]{40}' &&
gh attestation verify keenproxy-linux-arm64 --repo ordo-systems/keen-proxy \
  --cert-identity https://github.com/ordo-systems/keen-proxy/.github/workflows/release.yml@refs/heads/main \
  --source-ref refs/heads/main --source-digest "$commit"
```

Replace `vX.Y.Z` and the file name as needed. The chain stops if the tag lookup fails or returns anything other than a full commit SHA, because an empty `--source-digest` would skip the commit check. `--source-digest` rejects an attestation made from any commit other than the tagged one.

Resuming a draft from a later `main` commit creates no new attestations. Files that the original run signed before its upload failed still verify with those attestations; any other file in such a release has none. A matching `SHA256SUMS` entry then only shows that the file matches the release's checksum list, not that it was built by the release workflow.

Releases that include `keenproxy.spdx.json` also ship an SPDX software bill of materials for all binaries and the embedded panel. Verify it with the same command, then feed it to an SBOM-aware scanner, for example `grype sbom:keenproxy.spdx.json`. See [Software bill of materials](development.md#software-bill-of-materials).

## Installation and update ownership { #install-and-update-ownership }

On the package path the bootstrap downloads the installer from `main` and checks its SHA-256 against the pin in the trusted bootstrap before executing it. The package target is independent of the installer's own version; [Entware](#entware) and [OpenWrt 24.10](#openwrt-2410-package-path) require the requested tag to match signed Latest at preflight. The panel updater uses its embedded installer. Use `--raw` for a deliberate binary-and-service installation outside the package manager. In particular, `v1.1.1` does not include signed packages and is not a package install or migration target. Packaging support in source does not mean the signed feed is published.

In stage 1 (`package_default=0`), a fresh installation defaults to raw without saving an opt-out. In stage 2 (`package_default=1`), a fresh installation defaults to a signed package; maintainers switch to that stage only after verifying the first signed Latest release. Pass `--raw` explicitly if you want to stay raw after rollout.

An existing package installation stays package-managed. A raw installation can [migrate on update](#migrate-to-packages). A successful explicit `--raw` install or update, including `--raw --lite`, saves the opt-out before service startup. The updater does not guess when ownership is unclear or a transaction is pending. A failed download, dependency check, signature or checksum verification is not a reason to run raw instead. Fix the reported problem. If compatible signed assets or the package manager are unavailable on a **fresh** installation, use `--raw` only if the raw installer supports that router and release.

## Signed package feeds { #package-feeds }

Use this path only if the release includes signed package assets for your firmware and package architecture. For `opkg`, use `opkg print-architecture`. For OpenWrt 25.12, read `/etc/apk/arch`. If it is absent, use `DISTRIB_ARCH` in `/etc/openwrt_release`. Do not use the binary release suffix, `uname -m`, or `apk --print-arch`, which can report the compiled-in CPU architecture. Install either `keenproxy` (full) or `keenproxy-lite`, not both.

Keep the platform's standard feeds configured for dependencies. Do not install a package directly over raw files; use the [migration workflow](#migrate-to-packages). Routine package updates through KeenProxy expect prerequisites to be installed already.

IPv4 interception with `iptables` needs NAT with `REDIRECT`; UDP TPROXY also needs the mangle table and compatible TPROXY modules. [Native nftables interception](#openwrt-firewall-backend) uses a separate check, but protected migration and upgrades still use `iptables` and, with IPv6 forwarding enabled, `ip6tables` for the temporary forwarding guard. Repair an incomplete iptables toolchain rather than replacing it with a different provider.

### Entware

Before installing or migrating, install `openssl-util` from a trusted Entware repository for `Packages.rsa` verification, and make sure `curl`, CA certificates, `flock`, and compatible `iptables` and `iptables-restore` are available. Use the trusted bootstrap for a command-line package install or update. `--version vX.Y.Z` sets the expected tag at preflight; it does not select a different feed or pin the package. Use `--lite` to select lite on a fresh installation. Package updates keep the installed variant and leave newer installed versions in place.

On a managed Entware installation on a supported architecture with `/opt/bin/opkg`, you can also check and install missing prerequisites (`openssl-util`, `wget-ssl`, `ca-bundle`, `curl`, `flock`) from **Diagnostics** in the panel without SSH. The action requires the panel token, installs packages from the router's configured Entware `opkg` feeds (the same as running `opkg install` over SSH), and blocks installation if `/opt/etc/opkg.conf` or `/opt/etc/opkg/*.conf` cannot be inspected safely or contains unsupported options (`force_checksum`, `no_check_certificate`, `offline_root`) until fixed manually. If installation from the panel fails, run `opkg update` over SSH to check for failing feeds (or `opkg install <package>` over SSH to see full package output).

For install, upgrade or migration, the bootstrap and panel (including scheduled updates) check `keenproxy.pem` against `SHA256SUMS`, the built-in pin and any existing trusted copy. They verify the expected tag's `Packages.gz` with `Packages.rsa`, publish the key to `/opt/share/keenproxy/keenproxy.pem` and register the canonical feed shown below. After a normal `opkg update`, they verify the RSA signature of the actual cached KeenProxy index after decompression and require it to match the expected index. There must be one unambiguous candidate with the expected name and version and a registered architecture shipped for Entware, with no competing cached feed candidate. During migration, these checks run before stopping the raw service and again after moving the raw files. If either check fails, package installation does not start. Other feeds' configuration is unchanged, though their caches may be refreshed.

Before installation, the installer separately downloads the tagged IPK over HTTPS, verifies its SHA-256 against the signed index, and extracts and checks the candidate payload. During migration, it uses the staged binary to validate the retained configuration before stopping the raw service. It also checks the configuration with the staged binary before upgrading a running managed service.

The installer invokes stock `opkg` by package name with the normal global configuration. It does not pass the staged IPK to `opkg` and does not fall back to a raw install. After installation, it checks the installed version, package-owner marker and release record, and compares the installed binary and service script byte for byte with the staged payload. No `opkg` lock spans the final candidate check and installation: `opkg` resolves again under its own lock, so selection can change and package hooks may run before a mismatch is detected. On failed fresh install, the installer attempts package removal. If a managed upgrade changed the installation, it retains recovery evidence rather than overwriting package-owned files. Verify the installed and running versions and test interception from a client. See [updates and recovery](#updates-and-recovery) before retrying.

#### Update directly with Entware `opkg` { #entware-native-updates }

Install `wget-ssl` and `ca-certificates` from a trusted Entware source (see [Entware's HTTPS guide](https://github.com/Entware/Entware/wiki/Using-HTTPS-with-opkg)). Entware `opkg` invokes the first `wget` on the calling shell's `PATH`. In the same shell you will use for `opkg`, run `command -v wget` and confirm it returns `/opt/bin/wget`. Put `/opt/bin` ahead of any directory containing the firmware's `wget` in that shell's `PATH`.

Use this path only after the public Latest feed has been verified: the public indexes and all Entware IPKs for both variants must match the SHA-256 digests of the verified CI release payload, and the actual redirect chains must stay on HTTPS. Maintainers check the public URLs after publication; an HTTP hop, mismatch or incomplete check blocks the bootstrap-default switch, not publication itself. The check does not guarantee future responses. In lab tests, stock `opkg` with Entware `wget-ssl` followed a 302 from a controlled HTTPS server and downloaded the index over HTTP in all six supported Entware ABI userspaces. These tests did not use physical routers or observe a GitHub downgrade.

Do not disable certificate checks in `opkg` or `wget` settings or fall back to HTTP. For bootstrap and panel operations, the installer's `curl` requires HTTPS on every redirect for the metadata and indexes it fetches. Stock `opkg` refreshes its own cache and downloads the package with its configured downloader. The same redirect caveat applies to that downloader in both update paths; a successful `curl` download does not verify the `opkg` path.

The canonical feed entry in `/opt/etc/opkg/keenproxy.conf` is:

```text
src/gz keenproxy https://github.com/ordo-systems/keen-proxy/releases/latest/download
```

For an existing package installation with this feed registered, run `opkg update`. Check that the KeenProxy feed refreshed without download, certificate or verification errors; a zero exit status alone is not enough. Then run `opkg upgrade keenproxy` or `opkg upgrade keenproxy-lite`, matching the installed package. The panel or bootstrap is not needed to refresh this feed. Do not run a blanket `opkg upgrade`. Verify the installed and running versions and test interception from a client.

The direct CLI path relies on HTTPS to authenticate the server and protect the transfer. Stock Entware `opkg` checks the package against the checksum in the selected index but does not independently verify its RSA signature. Use the bootstrap or panel path for the pinned RSA cache check and comparison with staged files after installation. These checks do not replace verifying downloader TLS.

### Native OpenWrt

Native OpenWrt packages declare the tools and modules needed for file checks and IPv4 NAT with `REDIRECT`, as well as IPv6 firewall tools for the forwarding guard when IPv6 forwarding is enabled. `package-install.sh` installs missing prerequisites from the configured feeds, selects nft tools when no compatible provider is installed, and tells you to repair an incomplete legacy or mixed backend instead of switching it. TPROXY support is separate; if your configuration uses it, make sure your firmware and firewall backend supply it.

If dependency resolution or a firewall check fails, check the diagnostics and make sure the standard feeds match your running firmware and kernel. If a hook reports that it cannot check ownership or permissions, make sure `coreutils-stat` is available and inspect the reported path; do not loosen permissions to pass the check. If `REDIRECT` or the IPv6 guard is unavailable, check the matching kernel modules or firewall tools before retrying from the LAN. Do not ignore dependencies or force a backend switch.

#### OpenWrt 24.10 package install and managed upgrade { #openwrt-2410-package-path }

If the installed package is already newer than the requested release, the installer keeps it without downgrading or restarting the service.

For a clean package installation, managed upgrade or migration from raw, this path uses stock `opkg` by package name with the registered, signed HTTPS Latest feed. `--version vX.Y.Z` specifies the expected tag at preflight: it does not pin package selection. The installer refreshes the indexes and requires the expected signed KeenProxy index and one unambiguous candidate matching the package, version and architecture. If preflight finds that Latest has moved, that verification fails or that another feed offers the same package name, the installer refuses before stopping the service or replacing files. Other feeds' configuration is unchanged; a normal refresh can update their caches. There is no fallback to installing a local IPK.

No native `opkg` lock spans both the final candidate check and the install, so the check does not pin selection atomically. The candidate can change in that gap, and verification of the installed version or file bytes may fail after `opkg` has already changed the installation. On a clean install the installer attempts to remove the package; on a managed upgrade that changed the installation it retains recovery evidence rather than overwriting package-owned files with the old files. Check the actual installed and running versions and follow [updates and recovery](#updates-and-recovery) before retrying.

#### Manual feed setup and updates

For manual feed setup, obtain the signing public key through an independently trusted channel before adding the feed.

| Firmware | Add the trusted key | Add the signed feed and install |
| --- | --- | --- |
| 24.10 (`opkg`) | Save `keenproxy.pub` in `/etc/opkg/keys/` under the fingerprint printed by `usign -F -p keenproxy.pub`. | Add `src/gz keenproxy https://github.com/ordo-systems/keen-proxy/releases/latest/download` to `/etc/opkg/keenproxy.conf`. Keep signature checking enabled. Run `opkg update`, then `opkg install keenproxy` or `opkg install keenproxy-lite`. |
| 25.12 (`apk`) | Save `keenproxy.pem` as `/etc/apk/keys/keenproxy.pem`. | Add `https://github.com/ordo-systems/keen-proxy/releases/latest/download/packages-ARCH.adb` to `/etc/apk/repositories.d/keenproxy.list`, replacing `ARCH` with the configured package architecture above. For a fresh install without a local APK pin, run `apk -U add keenproxy` or `apk -U add keenproxy-lite`. |

For manual feed-based updates on native OpenWrt, target only the installed KeenProxy package; do not upgrade every package:

- **24.10 (`opkg`):** Read the diagnostics from `opkg update` before installing or upgrading. It can report `Signature check failed` for the KeenProxy feed and still exit successfully. If verification fails, stop and check the feed and its signing key against a trusted source; do not bypass signature checks. After a successful refresh, run `opkg upgrade keenproxy` or `opkg upgrade keenproxy-lite`, matching the installed variant. Do not use `opkg --force-reinstall`: it can remove the running package before the upgrade hook installs the forwarding guard.
- **25.12 (`apk`):** After a local APK install, including migration, the first feed upgrade must replace the local package identity pin. Make sure the target feed's independently trusted public key is installed, run `apk --cache-max-age 0 update`, and proceed only if the refresh succeeds without signature errors. Then run `apk add --upgrade keenproxy` or `apk add --upgrade keenproxy-lite`, matching the installed variant. This replaces the local pin and lets APK select a newer signed package from the feed. Plain `apk -U add` is for a fresh, unpinned install; it can exit successfully without upgrading an installed package.

After installing or upgrading, use `opkg status` or `apk list --installed` with the package name to verify the installed version. For a service that should be running, also check `/etc/init.d/keenproxy status`, confirm the running version in the panel, and test interception from a client. On 25.12, allow storage for both the staged APK contents and live files, plus temporary replacements. If live files conflict, `apk` can register the package without activating KeenProxy. Do not force an overwrite; see [updates and recovery](#updates-and-recovery).

### Migrate a raw installation { #migrate-to-packages }

On Entware, migration uses the [stock by-name package path](#entware). If `opkg` selects a newer compatible candidate from the same KeenProxy feed after preflight, the installer checks the actual cache and candidate against the newer tag's signed index and stages and verifies the newer tagged IPK. Before accepting the newer release, it runs the same installed-version, metadata and byte-for-byte checks against that release and validates the retained configuration with the newer staged binary. On failure, the installer attempts to restore the previous raw files, settings and service state. If migration activates the forwarding guard, it protects recovery as well.

On OpenWrt 24.10, migration uses the [native by-name package path](#openwrt-2410-package-path) with the standard official OpenWrt feeds and the signed KeenProxy feed. Third-party feeds offering the same package name are unsupported. Shared `opkg` does not bind selection to the checked source before running package hooks; a conflict introduced after preflight may only be detected afterward. Migration may briefly stop the service. If the KeenProxy feed advances after preflight, migration can accept a newer release only after checking its signed index, installed version and variant, payload and compatibility with the retained configuration. If migration fails, the installer attempts to restore the previous raw files, settings and service state.

**If automatic updates are already enabled, the next eligible update can migrate a raw installation without anyone opening the panel.** Migration is enabled by default in the updater that supports this policy; the policy does not enable automatic updates. The `v1.1.1` updater cannot save this preference. Its ordinary update to a supporting release stays raw; the new default applies to the *following* update. If you need to make the decision before any scheduled update, turn off automatic updates on the older panel first.

Signed packages are not published for Entware on `386` or for native OpenWrt releases other than 24.10 and 25.12. On those installations, manual and scheduled updates stay on the standalone binary path, the reported migration choice remains standalone, and the updater does not write a `raw-only` marker. An explicit request to migrate is rejected.

1. Keep SSH access from the LAN and [back up your settings](#updates-and-recovery). On both Entware and native OpenWrt, leave room for raw backups, temporary package downloads and the separately extracted candidate payload. Install the required tools first, including trusted `openssl-util` and `flock` on Entware.
2. In **Settings → Updates**, clear the migration checkbox to keep the installation raw. You can do this before an update is offered. After an explicit `--raw` install it is already unchecked, and both manual and scheduled updates stay raw. The choice survives a restart and later updates; check it again to re-enable migration. The manual update confirmation shows the saved choice and lets you change it before installing. When switching to package-managed installation from the web panel on Entware, missing Entware prerequisites block the migration confirmation and offer an inline **Install dependencies** button (using the panel token if needed); if `opkg` is unavailable or its configuration has errors, repair it manually or uncheck package migration to continue with a standalone update. The command-line bootstrap also respects the saved opt-out.
3. Migration retains the installed build variant, settings and token. It requires compatible signed assets and does not silently retry as raw if verification or installation fails. After the service reconnects, verify the installed and running versions and test interception from a client. See [package-feed trust](threat-model.md#package-feed-trust) before relying on a new signing key.

## Update from the panel { #update-from-the-panel }

On supported Entware and native OpenWrt installations, **Settings → Updates** shows the installed version and the latest stable release offered. Manual and scheduled installation work for either ownership mode. Update actions, schedule and migration preference changes require the panel token, including on trusted networks. Apply or discard any routing draft before confirming an update. Package-managed updates keep the installed variant and do not offer a previous release or rollback. Restoration after a failed package transaction is recovery, not a way to downgrade. After a panel update or migration, you can view the installer log directly in **Settings → Updates**.

The rest of this section describes raw updates. If the current build predates panel updates, use the command-line bootstrap with `--raw` to update without migrating. To record the older release as a raw rollback target, first run it with `--raw` and the exact installed tag and variant. Native OpenWrt also requires the target release's procd asset.

After `v1.0.0` has migrated the configuration, the panel may still show **Roll back** for the recorded 0.x release. The installer rejects the split configuration before replacing the running version. Use the [manual offline downgrade](#offline-downgrade-to-0x) instead.

Before updating or rolling back from the panel, including on a schedule, make sure `flock` is available as a command or BusyBox applet. Panel raw updates and rollback do not install missing system packages.

The `v1.0.0` panel does not accept old sessions that stored the panel token in a cookie. If asked to sign in after updating, use your existing token. [HTTPS is recommended for token sign-in](user-guide.md#panel-https).

Automatic installation is off by default. The panel still checks for releases. Enable automatic installation and save a time to install available releases during that minute in the router's local time, once per day while the service is running. Installation briefly restarts KeenProxy.

The published `v0.9.3` and `v0.10.0` panels still use the older installer. If an update fails because forwarding cannot be blocked, follow the [0.10.1 SSH recovery instructions](releases/0.10.1.md#entware-update-recovery) on Keenetic or Netcraze with Entware. On native OpenWrt, use the [separate OpenWrt bootstrap command](#native-openwrt-installation). The bootstrap from the `v0.10.0` tag does not include the fix.

The installer downloads and verifies the release files while the old service is still running. For an `iptables` plan, if the IPv4 NAT check encounters a busy `xtables` lock, it retries briefly before switching versions. If the lock stays busy, the update stops without replacing the running installation. Native `nftables` uses a separate preflight; its updater still uses xtables tools for the forwarding guard.

Before stopping the old service, the installer tries to block forwarded IPv4 traffic and, if IPv6 forwarding is enabled, IPv6 traffic. The router remains reachable from the LAN. If a rule cannot be installed (for example, `ip6tables` is missing or the kernel rejects the rule), the installer logs a warning and continues. It keeps any rule it did install. Traffic in an unprotected address family may bypass KeenProxy during the restart. The installer still requires working interception after the restart and rolls back if the new release cannot restore it.

For a strict raw command-line update, add `--raw --require-guard` to the `main` bootstrap command. This stops the update before stopping the service or replacing files if the IPv4 rule, or the IPv6 rule when forwarding is enabled, cannot be installed. It does not change panel or scheduled updates.

Installed guard rules are removed once interception is active in the new or restored release. If neither restores interception, those rules stay in place. To restore access on a raw installation, rerun the bootstrap with `--raw` from the LAN using a working release and configuration. On OpenWrt, disable software and hardware flow offloading and reload the firewall before updating. The guard covers traffic that passes through the router's Netfilter forwarding chains.

If `ip6tables` is unavailable, the installer cannot tell whether an earlier update left an IPv6 guard in place. If the guard remains, restore working `ip6tables` and rerun the bootstrap from the LAN.

Rerunning the bootstrap with the same release and build variant does not restart a running service if the installed files are unchanged. If interception is inactive, the command exits with `running service does not have active routing`. The panel may still be reachable in `management-only` mode, for example when TPROXY is unavailable. From the LAN, fix and apply the interception settings, then rerun the bootstrap with the working release. Applying settings alone does not remove a guard left by the installer.

**Roll back** reinstalls the previous published tag and build variant and switches off automatic installation. Older installation records that lack the previous variant use the current variant. Rollback needs access to GitHub and keeps the existing configuration and token when the target release can read them. The installer rejects an incompatible configuration before restarting the service. Rolling back to a version released before panel updates also restores that version's earlier panel. Use the command-line installer to upgrade again.

Before rolling back, check the notes for the version you are leaving. For example, when returning from [1.1.0 to 1.0.0](releases/1.1.0.md#upgrade-and-rollback), a configuration can pass validation but still lose subscription selections on the first refresh if you did not restore the pre-upgrade backup.

On OpenWrt, follow the [firewall backend downgrade steps](#openwrt-firewall-backend) before rolling back to a release that does not recognize `firewall.backend`. With native nftables and active TPROXY, a direct rollback to `v1.2.2` fails its `-check-nft` preflight on scoped `iif` TPROXY rules. Switch to `redirect` and choose **Apply** before rolling back.

On an existing raw installation, `--raw --lite` can switch Full to Lite. A switch within the same tag does not create a separate panel rollback target. Omitting `--lite` preserves the installed Lite build; it does not switch back to Full. Package-managed upgrades preserve the installed variant.

For a scripted raw update that must start from a particular installation, use `--raw`, `--version` for the destination tag, and `--expect-current` for the installed tag. Optionally add `--expect-variant full` or `--expect-variant lite` to check the installed build. This check does not select the target build. Use `--lite` to request Lite; without it the bootstrap keeps an existing Lite build. A missing or mismatched installation record aborts the update.

## First configuration

Follow the [user guide](user-guide.md): inspect a connection, add a domain group, choose a network/client policy, Apply, then verify using **Diagnostics** and **Logs**. Start with a small set of domains and one test device.

Before starting a manually configured installation, run `keenproxy --dry-run --config /path/to/config.yaml` to validate it and print the firewall plan without applying it. On native OpenWrt, run `keenproxy --dry-run --config /etc/keenproxy/config.yaml --rule-sets /var/lib/keenproxy/rule-sets` to use the service's configuration and main rule-set directory. The native nftables plan starts with the `# nft -f -` marker and shows creation of the table and rules, not replacement of a live table. Do not pipe this preview into `nft`. The plan can show local addresses. To also print the raw engine configuration and generated rule sets, explicitly add `--show-sensitive`. Do not share that output: it can contain connection secrets and private routing data. The managed installer uses the default dry-run output. See the [manual installation instructions](https://github.com/ordo-systems/keen-proxy#configuration-and-router-installation) to install from a local binary.

The Entware and native OpenWrt services generate DNS-to-IP fallback rule sets (`dns-*.json`) under `/var/run/keenproxy/dns-rule-sets`, normally backed by RAM. Generated `geoip-*.json`, `geocat-*.json` and `clients-*.json` still use `/opt/var/lib/keenproxy/rule-sets` on Entware or `/var/lib/keenproxy/rule-sets` on native OpenWrt. When running KeenProxy directly, a nonempty `-dns-rule-sets` value takes precedence over `KEENPROXY_DNS_RULE_SETS` (set by the service). If neither is set, DNS fallback files use the `-rule-sets` directory too.

## Updates and recovery { #updates-and-recovery }

Before updating, download a [full YAML backup](user-guide.md#yaml-backups) from **Settings → YAML configuration** and read the target release's compatibility notes. If you use Native SRS, keep the exact binary for each SHA-256 digest listed in the YAML with the backup, including sets imported from URLs.

When an update or migration guards a running service, a failure can leave forwarding blocked. If the panel reports that package recovery is required, the transaction is not resolved even if a package owner is recorded or the panel is reachable. Recover over SSH from the LAN. If `migration-in-progress` or `package-install-in-progress` remains, do not delete it to retry the install. Once no installer or package manager is running:

1. Read the marker in `/opt/share/keenproxy/` (Entware) or `/usr/share/keenproxy/` (native OpenWrt). It points to the transaction's work directory. A direct package-manager operation can also leave `package-install-in-progress`; it does not mean a migration was attempted. Keep the work directory, any backups, and the error output.
2. Check both package names with `opkg status` or `apk list --installed`. If you use `opkg`, also check `opkg info keenproxy` and `opkg info keenproxy-lite` as described below. Compare the package database with `package-owner`, `release`, the live binary and service script, and the saved copies. Check which version, if any, is actually running.
3. Use the platform's `iptables -w -t filter -S FORWARD` (and `ip6tables` where available) to check for `keenproxy-release-guard`, even when the interception backend is `nftables`. Check [native firewall status](troubleshooting.md#openwrt-firewall-status) separately for native nftables interception. If the installation state is still unclear or a migration is unfinished, stop and keep the marker, guard and backups in place. Do not force an overwrite or run the bootstrap over a package installation.

If you have identified a failed package operation (not an unfinished migration), fixed the original problem, and confirmed the affected variant, retry from the LAN:

- **IPK unpacked but not configured:** run `opkg configure keenproxy` or `opkg configure keenproxy-lite`, matching the unpacked package.
- **APK registered but activation or guard cleanup failed:** compare the active files with `release` before running `apk fix keenproxy` or `apk fix keenproxy-lite` for that package. You do not need to remove the guard first: the hook checks the active files and verifies interception before releasing a retained guard.

These are attempts to finish the failed transaction, not to install an older version. If verification or guard cleanup fails, keep the recovery files and do not remove the guard by hand. A successful command or reachable panel alone does not establish that routing is active. For a service that should be running, confirm the active release and test interception from a client before relying on routing.

A failed IPK install can leave an `install prefer,user not-installed` record that appears in `opkg info` but not in `opkg status` or `opkg list-installed`. It does not mean the package is installed, but can still block a later install. Keep a backup of your settings and fix the original error first. If neither variant is installed, no transaction is pending, and there are no live or unmanaged KeenProxy files in conflict, you can retry a normal install of the same version and variant from a verified source. If that package installs and activates successfully, normal removal can clear the record if you do not want to keep it. If the state is unclear or the retry would replace another installation, stop and keep your recovery files. Do not edit the package database, force package operations, or delete user files to clear the record.

Upgrading from 0.x to `v1.0.0` changes the on-disk format in one direction only. An automatic installer rollback before migration leaves the original configuration untouched; an intentional downgrade after migration requires restoring legacy files with the service stopped.

For raw installations, automatic rollback covers errors the installer can handle; it is not a crash-safe transaction. After power loss or a forced kill during replacement, do not assume the files all belong to the same release or that the forwarding guard survived. From the LAN, keep any staged recovery files and rerun the current bootstrap with `--raw` and a known-good tag and build variant before relying on client routing. This also keeps migration disabled until you re-enable it. The installer recovers its own interrupted locks once their processes exit and leaves previous staging files in place. If an [older lock directory](troubleshooting.md#configuration-migration-pending) blocks the retry, the bootstrap leaves it alone because it cannot identify its owner. Do not use this recovery procedure for a pending package transaction or to overwrite a package-managed installation.

If only a manual service action was interrupted, retry that action. With `flock`, the current Entware and OpenWrt controllers can recover their own service locks without a reboot. If an install, update, or rollback was interrupted during replacement, use the bootstrap recovery procedure above instead of just restarting the service.

### Manually downgrade to 0.x offline { #offline-downgrade-to-0x }

Use this procedure for a bootstrap-managed installation after a successful split-storage migration: the migration warning has cleared, and `config.yaml` is a schema 2 manifest with its `config.yaml.store` directory. Do not try to reverse the migration with panel rollback, bootstrap, or a 0.x backup import into 1.x. A return to 0.x also returns to HTTP and the old panel token cookie. Keep the 0.x panel on a trusted LAN only; never expose its HTTP port to untrusted clients.

**Before upgrading from 0.x**, save the full YAML export from its panel. Keep a private off-router backup of the matching binary and controller (same platform, architecture, and Full/Lite variant), release record if present, token at `api.token_file`, and separately configured files such as local databases. Verify downloaded assets against that release's `SHA256SUMS`. Keep `config.yaml.previous` separately if you want to restore the previous snapshot. For native OpenWrt, save the matching `keenproxy.openwrt` controller, not the Entware script. Do not start the downgrade without a verified set of files.

The following are the default paths for managed installations:

| File or directory | Entware | Native OpenWrt |
| --- | --- | --- |
| Binary | `/opt/bin/keenproxy` | `/usr/bin/keenproxy` |
| Service controller | `/opt/etc/init.d/S99keenproxy` | `/etc/init.d/keenproxy` |
| Configuration directory | `/opt/etc/keenproxy/` | `/etc/keenproxy/` |
| Managed release record | `/opt/share/keenproxy/release` | `/usr/share/keenproxy/release` |
| Automatic update preferences | `/opt/var/lib/keenproxy/updates/preferences.json` | `/usr/share/keenproxy/updates/preferences.json` |
| Rule-set directory | `/opt/var/lib/keenproxy/rule-sets` | `/var/lib/keenproxy/rule-sets` |

1. Work as root over SSH from the LAN in a maintenance window. Disable automatic installation and make sure no update or other service action is running. Stop KeenProxy with the current controller's `stop` action and confirm that the daemon exited. The manual procedure does not install the updater's forwarding guard: isolate client traffic or block forwarding separately if traffic must not bypass KeenProxy while it is stopped.
2. Before replacing anything, back up the stopped 1.x installation: its binary, controller, release record and update preferences, the entire configuration directory (including `config.yaml.store` and any `config.yaml.installation-secret`), and required files outside it, such as the token and panel TLS files. A separate 1.x full YAML export is useful for a later 1.x restore, not for 0.x.
3. Move the split `config.yaml`, its `config.yaml.store` directory, and any `config.yaml.previous` out of the active configuration directory without deleting them. Restore the full pre-upgrade 0.x YAML as `config.yaml`. Restore the matching 0.x `config.yaml.previous` only if you saved it separately. Restore the token and other required files at the paths the YAML expects. Preserve ownership and private permissions (`0600` for YAML and token).
4. Restore the saved 0.x binary and matching init script at the paths above, both executable. Use the 0.x release record only if its tag and Full/Lite variant match the binary; otherwise move the current record aside. Leave automatic updates off. Use the restored binary's `--dry-run --config` with the restored configuration and set `--rule-sets` to the corresponding directory above. Do not proceed if validation fails. A 0.x dry run can print secrets; do not share its output.
5. Start with the restored controller's `start` action. Check the running version and active interception in the panel, then verify DNS and routing from a test device before letting other clients use the router. A working panel or HTTP probe alone is not enough.

If validation, startup, or the traffic check fails, keep client traffic isolated. Stop 0.x if it started. Restore the saved 1.x binary, controller, release record, update preferences, configuration directory, and required external files together, then start with the 1.x controller and verify interception before reconnecting clients.

The downgrade restores the pre-upgrade settings. Changes made in 1.x are not carried over.

Migration leaves copies named `pre-upgrade-<sha256>.yaml` and, when there was a distinct previous snapshot, `pre-upgrade-previous-<sha256>.yaml` in `config.yaml.store`. They are recovery artifacts, not a substitute for keeping a known-good pre-upgrade backup. Do not pick a file by the order of its hash.

## Uninstall { #uninstall }

Back up settings and resolve any pending transaction first. Remove a package installation with the package manager, not raw cleanup: use `opkg remove keenproxy` on Entware or OpenWrt 24.10, or `apk del keenproxy` on OpenWrt 25.12. Substitute `keenproxy-lite` if that is the installed package. Package removal stops the service and leaves settings in place.

Run from the Entware root shell:

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --uninstall
```

With a local copy of the script, `/opt/bin/sh ./bootstrap.sh --uninstall` needs no network and installs no packages. If `flock` is absent, offline uninstall uses the older locking method and does not reclaim any existing installer or service lock.

The command stops the managed service and removes `/opt/bin/keenproxy` and `/opt/etc/init.d/S99keenproxy`. It preserves `/opt/etc/keenproxy/` (including the configuration files and token), `/opt/var/lib/keenproxy/` (logs and derived state), and any previously installed external TrustTunnel client. KeenProxy no longer uses that executable. Run the regular installer again to reuse your settings.

If a retained forwarding guard cannot be removed, uninstall returns an error and attempts to restore the previous installation, including its running and autostart state. If the firewall tools also fail to restore protection, forwarded traffic may bypass KeenProxy until interception starts. Fix the firewall-tool error before retrying from the LAN.
