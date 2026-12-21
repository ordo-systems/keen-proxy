# Check your router before installing

You need a supported router, room for KeenProxy, and a way to manage the router from your local network. You can check all of this before getting a VPN profile.

## Check the model and firmware

Firmware is the operating system installed on the router. Look up your exact model and firmware version in the router's own management panel or in the manufacturer's documentation. Use the instructions for that combination, not just for a similar-looking router.

- **Keenetic or Netcraze:** Entware is required; the firmware must offer Open Package support (**OPKG**). KeenProxy has been tested on KeeneticOS 5.x. Enable **Kernel modules for Netfilter** if offered. This component handles packet filtering and redirection and is separate from the Entware firewall tools.
- **OpenWrt (experimental):** use the [native OpenWrt guide](openwrt.html). It uses the router's system shell and `procd`, the system service manager, rather than Entware. The router needs working package sources and compatible firewall support in the kernel.

For Keenetic and Netcraze, check the Entware architecture for your exact model: `aarch64` matches the KeenProxy `arm64` build, `mipsel` matches `mipsle` (little-endian), and `mips` matches `mipsbe` (big-endian). For example, two routers share the Hopper DSL name but use different builds: [KN-3610](https://support.keenetic.com/hopper-dsl/kn-3610/en/20980-installing-the-entware-repository-on-a-usb-drive.html) uses `mips` → `mipsbe`; [KN-3611](https://support.keenetic.com/hopper-dsl/kn-3611/en/20980-installing-the-entware-repository-on-a-usb-drive.html) uses `aarch64` → `arm64`. This illustrates how to match builds, not which models were tested.

For OpenWrt, Full and Lite builds are available for ARM64, ARM32 (ARMv5 or later, soft float), x86-64 (baseline v1), 32-bit x86 (requires SSE2), and both little- and big-endian MIPS (soft float). See the [build list](https://ordo-systems.github.io/keen-proxy/getting-started/#experimental-openwrt-support). A compatible processor alone does not establish firmware support.

Signed packages are published for supported Entware architectures excluding `386`, and for native OpenWrt 24.10 (`opkg`) and 25.12 (`apk`). On Entware, the signed package path also needs `openssl-util` and `flock` from a trusted Entware feed and compatible `iptables` and `iptables-restore`. Other Entware `386` and native OpenWrt releases stay on the standalone raw binary path.

## Leave room for the software and its data

- **Memory:** at least **256 MiB of total RAM**, even for the smaller Lite build. RAM is working memory, not USB storage. Leave room for the firmware and other services; the minimum is not a promise that every combination of tunnels and rule lists will fit.
- **Storage:** leave room for the program, its settings and data, and an extra copy for updates and rollback. For Entware, use a USB drive if possible and check free space under `/opt`. On native OpenWrt, check persistent storage, not just the temporary space under `/tmp`.

The standard installer selects Full. Lite uses less storage but supports fewer protocols and omits QUIC/HTTP/3. Do not select Lite to get around the RAM requirement.

## Keep a way back in

Back up the router settings, and make sure you can reach the router over SSH from your local network. SSH opens a terminal on the router; it is separate from the KeenProxy web panel. Plan the installation for a time when a brief interruption is acceptable: KeenProxy starts handling LAN DNS on startup, even before you add a VPN rule.

If you cannot confirm support, have too little space, or cannot recover access locally, stop here and try the [demo](https://ordo-systems.github.io/keen-proxy/demo/) instead. Ready? [Prepare Keenetic or Netcraze](prepare.html), or go straight to the [OpenWrt guide](openwrt.html).
