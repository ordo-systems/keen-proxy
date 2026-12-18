# Remove KeenProxy safely

The managed uninstaller stops KeenProxy and removes its service and executable. It keeps your settings so you can reinstall later.

## Plan for traffic to change

Once interception stops, the router normally handles traffic with its own forwarding and DNS settings. KeenProxy blocks and tunnel routes no longer apply. If devices must not connect without those rules, isolate them before proceeding. Work from your LAN over SSH, not through a KeenProxy route you are about to remove.

[Download a private backup](backup.html), then wait for any active update, rollback, or service action to finish. Use the command for the installation you actually have: OpenWrt running KeenProxy through Entware uses the Entware command. These instructions are for managed installations, not manually started binaries.

## Uninstall from the router shell

For a package installation, use the [targeted package-manager command](https://ordo-systems.github.io/keen-proxy/getting-started/#uninstall). For a raw installation only, run one of these commands in the router's root shell:

**Entware**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --uninstall
```

**Native OpenWrt**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh -s -- --uninstall
```

If you already have a trusted local copy of `bootstrap.sh`, run the matching command from its directory. These uninstall commands need no network and install no packages.

| Installation | Offline command |
| --- | --- |
| Entware | `/opt/bin/sh ./bootstrap.sh --uninstall` |
| Native OpenWrt | `KEENPROXY_PLATFORM=openwrt /bin/sh ./bootstrap.sh --uninstall` |

## Check the result

Check that removal succeeded. The old panel should no longer respond. From one test device, confirm that DNS and web access match your router's intended settings before reconnecting other devices. Do not rely on the old KeenProxy rules to protect them.

The configuration and token remain under `/opt/etc/keenproxy/` on Entware or `/etc/keenproxy/` on native OpenWrt. Uninstall does not remove Entware or firewall packages; it also leaves any old external TrustTunnel executable in place. Do not delete shared directories or packages as part of this procedure. To reuse retained settings, run the matching [Entware](install.html) or [native OpenWrt](openwrt.html) installer again.

## If removal fails

On native OpenWrt, uninstall stops before shutting down KeenProxy if `/usr/sbin/nft` is missing or not executable. Even with the `iptables` backend, the uninstaller needs it to check whether a previous run left a KeenProxy nftables table. Restore the executable for your firmware and retry from the LAN. Normal startup with `iptables` does not need `nft`.

If the installer cannot remove a retained update guard, it reports an error and attempts to restore the previous installation and service state. If firewall tools also fail to restore protection, traffic can bypass interception. Keep sensitive clients isolated until you verify the result. Fix the reported problem from the LAN before retrying. Do not flush firewall rules or force-remove locks: keep the exact error and [ask for help](support.html) if the next step is unclear.
