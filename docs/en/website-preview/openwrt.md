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

Check the [installation mode and rollout status](https://ordo-systems.github.io/keen-proxy/getting-started/#install-and-update-ownership), then paste this into the OpenWrt root shell. `KEENPROXY_PLATFORM=openwrt` selects native OpenWrt, not Entware. An explicit `--raw` install saves the opt-out from package migration.

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh
```

The script downloads and checks the published stable release, installs the program at `/usr/bin/keenproxy`, and registers and starts the service. On a clean install the settings are at `/etc/keenproxy/config.yaml`. They use `br-lan` as the initial LAN bridge, the interface that receives traffic from the local network. If your bridge has a different name, use that interface in [the interception settings](https://ordo-systems.github.io/keen-proxy/user-guide/#multiple-lan-interfaces) before testing.

## Check startup and recover if needed

The default interception backend is iptables. If you opt into [native nftables interception](https://ordo-systems.github.io/keen-proxy/getting-started/#openwrt-firewall-backend), keep the iptables tools for protected updates.

From the same shell you can check the service:

```sh
/etc/init.d/keenproxy status
```

If a download fails, check access to GitHub and your CA certificates. If a package or firewall check fails, check the firmware's package feeds and the error before changing firewall settings. Do not swap firewall backends to force the install. If the panel opens but traffic is not intercepted, check **Diagnostics** and the LAN bridge; the service status checks the process, not a laptop's route. If you need to stop or remove the service, see [Uninstall](uninstall.html). Stopping KeenProxy can let traffic bypass it.

Next: [Sign in to the panel](first-login.html). Use the OpenWrt commands there, not the Entware ones.
