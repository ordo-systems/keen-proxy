# Install KeenProxy on OpenWrt

This is the native OpenWrt installation: KeenProxy runs as a system service managed by `procd`, without Entware. If you already have KeenProxy installed through Entware on OpenWrt, this procedure is not a migration. Do not run both installations at the same time.

## Get the router ready

Read the [hardware requirements](requirements.html). Back up your router settings, keep SSH access from the LAN (your local network), and stop other services that intercept traffic or DNS. KeenProxy begins handling LAN DNS, the lookups that turn site names into addresses, when the service starts.

Connect as `root`, the router's administrator account, over SSH to the OpenWrt system shell. Run:

```sh
uname -m
df -h /overlay /usr
free
test -x /sbin/procd && test -f /etc/openwrt_release
command -v curl
command -v opkg || command -v apk
```

Check the CPU type, free storage and RAM. Reserve persistent space for the program, a staged replacement and a rollback copy; free space in `/tmp` is not enough. The `test` line is normally silent; it checks for the service manager and release file. If you are unsure whether your firmware is supported, consult the [OpenWrt installation reference](https://ordo-systems.github.io/keen-proxy/getting-started/#native-openwrt-installation) before proceeding.

Make sure `curl` and CA certificates are installed using your firmware's package manager. `curl` downloads files; CA certificates let it verify the HTTPS server. The first download needs both. Keep your firmware's package feeds reachable: the installer can add missing compatible firewall tools from those feeds, but does not replace an existing firewall backend or make an unsupported kernel compatible.

## Run the native installer

Check the [installation mode and rollout status](https://ordo-systems.github.io/keen-proxy/getting-started/#install-and-update-ownership), then paste this into the OpenWrt root shell. `KEENPROXY_PLATFORM=openwrt` selects native OpenWrt, not Entware. Signed native packages are available for OpenWrt 24.10 (`opkg`) and 25.12 (`apk`); other OpenWrt releases stay on the raw path. An explicit `--raw` install saves the opt-out from package migration. For manual signed feed setup on 24.10 (`opkg`) or 25.12 (`apk`), see [native OpenWrt package feeds](https://ordo-systems.github.io/keen-proxy/getting-started/#package-feeds).

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh
```

The script downloads and checks the published stable release, installs the program at `/usr/bin/keenproxy`, and registers and starts the service. On a clean install the settings are at `/etc/keenproxy/config.yaml`. They use `br-lan` as the initial LAN bridge, the interface that receives traffic from the local network. If your bridge has a different name, use that interface in [the interception settings](https://ordo-systems.github.io/keen-proxy/user-guide/#multiple-lan-interfaces) before testing.

## Optional native nftables interception

The default interception backend is `iptables`. Native IPv4 `nftables` interception (`firewall: {backend: nftables}` in YAML) is opt-in and manages its own `ip keenproxy` table without changing firewall4 configuration.

- **Requirements:** `inet fw4` table, `nft` with JSON support (`nftables-json`, not `nftables-nojson` — verify with `nft -j -a list tables`), kernel support (`kmod-nft-core`, `kmod-nf-conntrack`, `kmod-nft-nat`, `kmod-nft-fib`, plus `kmod-nft-tproxy` and IPv4 policy routing for UDP TPROXY), and a fixed non-zero `dns.listen` port. Keep compatible `iptables` tools for protected updates.
- **Limitations and transitions:** Native `nftables` does not support FakeIP or `openwrt_scope`. Switch between `openwrt_scope` and `nftables` in two Applies through plain `iptables` first.
- **Downgrading:** Before rolling back to a release that predates `firewall.backend`, remove the entire top-level `firewall` section in YAML and Apply while still on the newer release (`firewall: {backend: iptables}` is rejected by older releases). See the [OpenWrt firewall backend guide](https://ordo-systems.github.io/keen-proxy/getting-started/#openwrt-firewall-backend).

## Check startup and recover if needed

From the same shell you can check the service:

```sh
/etc/init.d/keenproxy status
```

If a download fails, check access to GitHub and your CA certificates. If a package or firewall check fails, check the firmware's package feeds and the error before changing firewall settings. Do not swap firewall backends to force the install. If the panel opens but traffic is not intercepted, check **Diagnostics** and the LAN bridge; the service status checks the process, not a laptop's route. If you need to stop or remove the service, see [Uninstall](uninstall.html). Stopping KeenProxy can let traffic bypass it.

Next: [Sign in to the panel](first-login.html). Use the OpenWrt commands there, not the Entware ones.
