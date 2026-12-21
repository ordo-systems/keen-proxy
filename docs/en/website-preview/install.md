# Install KeenProxy on Keenetic or Netcraze

Use this guide if you have already set up Entware on your Keenetic or Netcraze router. You will install the published release and make sure the service starts. No VPN profile is needed yet.

## Before you run the installer

If you have not [prepared Entware](prepare.html), do that first. If you have OpenWrt, follow the [native installation guide](openwrt.html) instead. Back up the router settings and keep SSH access from the LAN, your local network.

Stop other services that intercept traffic or DNS. DNS is how devices look up IP addresses for site names. KeenProxy starts handling LAN DNS when the service starts, before you add a rule. Pick a time when you can troubleshoot without interrupting anyone's work.

## Install from the Entware shell

Connect over SSH and make sure you are in the router's Entware shell as `root`, the administrator account. If `curl` and CA certificates are missing, install them with Entware's package manager. `curl` downloads files; CA certificates let it verify the HTTPS server.

```sh
opkg update && opkg install curl ca-bundle ca-certificates
```

Check the [installation mode and rollout status](https://ordo-systems.github.io/keen-proxy/getting-started/#install-and-update-ownership). Signed Entware packages are published for supported architectures excluding `386`. A fresh install currently defaults to raw without saving an opt-out; an explicit `--raw` saves the opt-out, while an existing package installation stays package-managed. For signed packages, run `opkg update && opkg install openssl-util flock` from the trusted Entware feed. If compatible `iptables` and `iptables-restore` are missing, run `opkg install iptables` and check [firewall requirements](https://ordo-systems.github.io/keen-proxy/getting-started/#package-feeds). On a managed Entware installation with `/opt/bin/opkg`, **Diagnostics** in the panel can also check and install missing prerequisites (`openssl-util`, `flock`, `wget-ssl`, `ca-bundle`, `curl`) from your configured Entware feeds after token confirmation.

Run the bootstrap from `main`. It selects the latest published stable release by default.

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh
```

## Check that the service started

On a clean install the script creates starter settings at `/opt/etc/keenproxy/config.yaml` and starts KeenProxy. Run `keenproxy --url` to look up the panel address. To check the service from the same shell, run:

```sh
/opt/etc/init.d/S99keenproxy status
```

Next, [sign in to the panel](first-login.html) to check interception. A running service does not tell you which path a request takes.

## If it does not work

If installation stops, read the error in the terminal. For a download error, check that the router can reach GitHub and that `curl` and the CA certificates are installed. If the error mentions storage, check free space with `df -h /opt`. If the installer reports a firewall or startup error, see [Troubleshooting](https://ordo-systems.github.io/keen-proxy/troubleshooting/) before changing firmware settings.

If you need to stop KeenProxy while diagnosing a network problem, run the following from the Entware shell on the LAN. Traffic can bypass KeenProxy while it is stopped.

```sh
/opt/etc/init.d/S99keenproxy stop
```

To remove the software while retaining settings and the token, see [Uninstall](uninstall.html).
