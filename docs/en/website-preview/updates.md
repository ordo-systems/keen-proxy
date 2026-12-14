# Update KeenProxy or roll back

An update restarts KeenProxy. Work from your local network and choose a time when a short loss of Internet access is acceptable.

## Before changing versions

1. Keep local SSH access, check the installed release and Full/Lite variant in the panel footer, and read the [target release notes](https://github.com/ordo-systems/keen-proxy/releases). On native OpenWrt, the target needs the checksummed `keenproxy.openwrt` service asset.
2. [Back up the full YAML and any required files](backup.html). Apply or discard pending edits and wait for any configuration save warning to clear. If upgrading from 0.x, prepare the files for an [offline downgrade](https://ordo-systems.github.io/keen-proxy/getting-started/#offline-downgrade-to-0x) now, while you still have the old setup.
3. Warn people using the router. The installer tries to block forwarding while it switches versions; if it cannot set a guard for an address family, a normal update can continue and traffic in that family may bypass KeenProxy. If bypass is unacceptable, keep client traffic isolated. On native OpenWrt, disable software and hardware flow offloading and reload the firewall before updating, from a local recovery connection.

## Update from the panel

On managed Entware and native OpenWrt installations, go to **Settings → Updates**. Choose **Check for updates** if needed, review the stable version offered, then choose **Install update** and confirm. Keep your token handy: installation, rollback, and schedule changes require token authorization even on a trusted network.

Wait for KeenProxy to reconnect and reload the panel if prompted. Check the new version and active interception in **Diagnostics**, then test DNS and a real request from a device covered by your rules. A working panel alone does not verify routing.

Automatic installation is off by default; the panel still checks for releases. If you turn on **Install updates automatically**, set a time when interruption is acceptable and choose **Save schedule**. The schedule uses the router's local time and runs while the service is running.

## Update from SSH

Use the [Entware installer](install.html) or the [native OpenWrt installer](openwrt.html) for a managed installation, including if your installed panel does not support updates. The same bootstrap command updates an existing installation without replacing its settings or token. It selects the latest published stable release by default.

To select a release and variant explicitly, replace `vX.Y.Z` with a published tag and add `--lite` only for Lite. Run the matching command in the router's root shell:

**Entware**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --version vX.Y.Z
```

**Native OpenWrt**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh -s -- --version vX.Y.Z
```

For an existing managed installation, add `--require-guard` to the command if failure to install the forwarding guard must stop the update before it stops the service or replaces files. This option does not change panel or scheduled updates.

## Roll back or recover

- **The service is running but you need the previous release.** Read the rollback notes for the release you are leaving, then choose **Roll back** in **Settings → Updates** if offered. It needs GitHub access, reinstalls the recorded tag and variant, and turns off automatic installation. It is not a restore of your old settings. Restore a compatible backup before rolling back when the release notes require one, for example [when going from 1.1.0 to 1.0.0 after subscription IDs were migrated](https://ordo-systems.github.io/keen-proxy/releases/1.1.0/#upgrade-and-rollback).
- **You migrated from 0.x to split storage in 1.x.** A visible rollback button does not mean 0.x can read the settings. Follow the [offline downgrade procedure](https://ordo-systems.github.io/keen-proxy/getting-started/#offline-downgrade-to-0x) with a verified set of old files. It restores pre-upgrade settings, not changes made in 1.x. Do not attempt it without the backups.
- **The update failed, or power was lost.** The installer attempts to restore the previous release when it catches a startup failure. After interruption, wait for any running installer to finish and keep its staged files. From the LAN, rerun the current bootstrap with a known-good compatible tag and variant rather than just restarting. A forwarding block can remain until routing is restored by the bootstrap. If the bootstrap reports a lock or firewall error, preserve the files and use the [recovery reference](https://ordo-systems.github.io/keen-proxy/getting-started/#updates-and-recovery) rather than forcing removal.

After rollback or recovery, verify the running build, interception, DNS, and the original request before relying on the router again. If recovery stops with an error, [prepare a support report](support.html).
