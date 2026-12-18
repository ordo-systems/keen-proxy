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

On an existing raw installation, an already-enabled schedule can migrate to a package without a panel visit. Clear the migration checkbox to keep updates raw, or recheck it to re-enable migration. Manual confirmation shows the saved choice. The `v1.1.1` panel cannot save it; see [the migration guide](https://ordo-systems.github.io/keen-proxy/getting-started/#migrate-to-packages).

## Update from SSH

See [installation and update ownership](https://ordo-systems.github.io/keen-proxy/getting-started/#install-and-update-ownership) before using the bootstrap on an existing installation. For a signed native OpenWrt feed, follow the [targeted package update instructions](https://ordo-systems.github.io/keen-proxy/getting-started/#package-feeds).

To explicitly keep a raw installation raw, use `--raw`. It saves the opt-out. Replace `vX.Y.Z` with a compatible published tag and add `--lite` if using Lite. Do not run these commands on a package installation:

**Entware**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --raw --version vX.Y.Z
```

**Native OpenWrt**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh -s -- --raw --version vX.Y.Z
```

For an existing managed installation, add `--require-guard` to the command if failure to install the forwarding guard must stop the update before it stops the service or replaces files. This option does not change panel or scheduled updates.

## Roll back or recover

- **The service is running but you need the previous release.** Read the rollback notes for the release you are leaving, then choose **Roll back** in **Settings → Updates** if offered. It needs GitHub access, reinstalls the recorded tag and variant, and turns off automatic installation. It is not a restore of your old settings. Restore a compatible backup before rolling back when the release notes require one, for example [when going from 1.1.0 to 1.0.0 after subscription IDs were migrated](https://ordo-systems.github.io/keen-proxy/releases/1.1.0/#upgrade-and-rollback).
- **You migrated from 0.x to split storage in 1.x.** A visible rollback button does not mean 0.x can read the settings. Follow the [offline downgrade procedure](https://ordo-systems.github.io/keen-proxy/getting-started/#offline-downgrade-to-0x) with a verified set of old files. It restores pre-upgrade settings, not changes made in 1.x. Do not attempt it without the backups.
- **The update failed, or power was lost.** Wait for any running installer to finish and keep its staged files. Follow the [recovery reference](https://ordo-systems.github.io/keen-proxy/getting-started/#updates-and-recovery) from the LAN; recovering a raw install differs from recovering a pending package transaction. A forwarding block may still be in place. Restoring a failed package update is not a downgrade; package installations do not offer panel rollback.

After rollback or recovery, verify the running build, interception, DNS, and the original request before relying on the router again. If recovery stops with an error, [prepare a support report](support.html).
