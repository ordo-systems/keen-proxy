# Update KeenProxy or roll back

An update restarts KeenProxy. Work from your local network and choose a time when a short loss of Internet access is acceptable.

## Before changing versions

1. Keep local SSH access, check the installed release and Full/Lite variant in the panel footer, and read the [target release notes](https://github.com/ordo-systems/keen-proxy/releases). On raw native OpenWrt installs, the target release needs the checksummed `keenproxy.openwrt` service asset (not used for package-managed installs).
2. [Back up the full YAML and any required files](backup.html). Apply or discard pending edits and wait for any configuration save warning to clear. If upgrading from 0.x, prepare the files for an [offline downgrade](https://ordo-systems.github.io/keen-proxy/getting-started/#offline-downgrade-to-0x) now, while you still have the old setup.
3. Warn people using the router. The installer tries to block forwarding while it switches versions; if it cannot set a guard for an address family, a normal update can continue and traffic in that family may bypass KeenProxy. If bypass is unacceptable, keep client traffic isolated. On native OpenWrt, disable software and hardware flow offloading and reload the firewall before updating, from a local recovery connection.

## Update from the panel

On managed Entware and native OpenWrt installations, go to **Settings → Updates**. Choose **Check for updates** if needed, review the stable version offered, then choose **Install update** and confirm. Keep your token handy: installation, rollback, and schedule changes require token authorization even on a trusted network.

Wait for KeenProxy to reconnect and reload the panel if prompted. After an update or migration, you can view the recent installer log directly in **Settings → Updates**. Check the new version and active interception in **Diagnostics**, then test DNS and a real request from a device covered by your rules. A working panel alone does not verify routing.

Automatic installation is off by default; the panel still checks for releases. If you turn on **Install updates automatically**, set a time when interruption is acceptable and choose **Save schedule**. The schedule uses the router's local time and runs while the service is running.

On an existing raw installation, an already-enabled schedule can migrate to a package without a panel visit. Clear the migration checkbox to keep updates raw, or recheck it to re-enable migration. Manual confirmation shows the saved choice. The `v1.1.1` panel cannot save it; see [the migration guide](https://ordo-systems.github.io/keen-proxy/getting-started/#migrate-to-packages). On Entware, migrating to a package also checks the required Entware prerequisites (`openssl-util`, `flock`, `wget-ssl`, `ca-bundle`, `curl`) and lets you install missing ones with **Install dependencies** before proceeding.

## Update from SSH

See [installation and update ownership](https://ordo-systems.github.io/keen-proxy/getting-started/#install-and-update-ownership) before using the bootstrap on an existing installation.

For a **package-managed installation**, update through the panel or from SSH (targeting only the installed package, never a blanket upgrade):

- **Entware (`opkg`):** stock Entware `opkg` does not verify the RSA index signature on its own. Prefer updating through the panel or the verified bootstrap (`curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh`), which checks the pinned RSA signature and compares installed files against the staged payload. For direct `opkg` updates and their HTTPS/`wget-ssl` prerequisites, see [updating directly with Entware `opkg`](https://ordo-systems.github.io/keen-proxy/getting-started/#entware-native-updates).
- **OpenWrt 24.10 (`opkg`):** with signature checking enabled and the trusted `usign` key installed, run `opkg update` and confirm the KeenProxy feed refreshed without download or signature errors, then run `opkg upgrade keenproxy` or `opkg upgrade keenproxy-lite`.
- **OpenWrt 25.12 (`apk`):** with the trusted `keenproxy.pem` key installed, run `apk --cache-max-age 0 update` and confirm no signature errors, then run `apk add --upgrade keenproxy` or `apk add --upgrade keenproxy-lite` (this replaces any local APK pin). See [signed package feeds](https://ordo-systems.github.io/keen-proxy/getting-started/#package-feeds).

On the bootstrap package path, `--version vX.Y.Z` sets the expected tag at preflight and does not pin package selection.

To explicitly keep a **raw installation** raw, use `--raw` (it saves the opt-out). Replace `vX.Y.Z` with a compatible published tag. On an existing raw install, `--raw --lite` switches Full to Lite, while omitting `--lite` preserves an existing Lite build. For scripted raw updates that must start from a specific build, pass `--expect-current vA.B.C` and optionally `--expect-variant full` or `--expect-variant lite`. Do not run these commands on a package installation:

**Entware**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | /opt/bin/sh -s -- --raw --version vX.Y.Z
```

**Native OpenWrt**

```sh
curl -fsSL https://raw.githubusercontent.com/ordo-systems/keen-proxy/main/tools/bootstrap.sh | KEENPROXY_PLATFORM=openwrt /bin/sh -s -- --raw --version vX.Y.Z
```

For a strict raw command-line update, add `--raw --require-guard` if failure to install the forwarding guard must stop the update before it stops the service or replaces files. This option does not change panel or scheduled updates.

## Roll back or recover

- **The service is running but you need the previous release.** Read the rollback notes for the release you are leaving, then choose **Roll back** in **Settings → Updates** if offered (not available for package installations). It needs GitHub access, reinstalls the recorded tag and variant, and turns off automatic installation. It is not a restore of your old settings. Prepare compatible settings and **Apply** before rolling back when required:
  - **1.2.1 → 1.2.0 (`geoip.download_via`):** `v1.2.0` rejects a subscription ID in **Rules → Country databases → Download through**. Switch back to **Direct** or a standalone connection and **Apply** before rolling back.
  - **OpenWrt `firewall` backend:** before rolling back to a release predating `firewall.backend`, remove the entire top-level `firewall` section (`firewall: {backend: iptables}` is rejected by older releases).
  - **REALITY `spx` (1.2.x → 1.1.1):** `1.1.1` rejects saved REALITY links with `spx` other than empty or `/`, even if disabled or from a subscription. Clean affected links/feeds and **Apply**, or restore a pre-upgrade backup. Also see [1.2.0 rollback notes](https://ordo-systems.github.io/keen-proxy/releases/1.2.0/#upgrade-and-rollback) for `lan.strict_ingress` offline rollback and [1.1.0 rollback notes](https://ordo-systems.github.io/keen-proxy/releases/1.1.0/#upgrade-and-rollback).
- **You migrated from 0.x to split storage in 1.x.** A visible rollback button does not mean 0.x can read the settings. Follow the [offline downgrade procedure](https://ordo-systems.github.io/keen-proxy/getting-started/#offline-downgrade-to-0x) with a verified set of old files. It restores pre-upgrade settings, not changes made in 1.x. Do not attempt it without the backups.
- **The update failed, or power was lost.** Wait for any running installer to finish and keep its staged files. Follow the [recovery reference](https://ordo-systems.github.io/keen-proxy/getting-started/#updates-and-recovery) from the LAN; recovering a raw install differs from recovering a pending package transaction. A forwarding block may still be in place. If `migration-in-progress` or `package-install-in-progress` remains in `/opt/share/keenproxy/` or `/usr/share/keenproxy/`, do not delete it or run the bootstrap over a package installation. For a failed package operation (not an unfinished migration) once the cause is fixed, finish it with `opkg configure keenproxy` / `opkg configure keenproxy-lite` (unpacked IPK) or `apk fix keenproxy` / `apk fix keenproxy-lite` (registered APK). Restoring a failed package update is recovery, not a downgrade.

After rollback or recovery, verify the running build, interception, DNS, and the original request before relying on the router again. If recovery stops with an error, [prepare a support report](support.html).
