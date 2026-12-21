# Back up, restore, or move your settings

Save a full configuration before changing routes, updating KeenProxy, or moving to a new router. Keep it off the router so you can still reach it if the router fails.

## Make a private backup

1. On the router panel, review and **Apply** any edits you want to keep. Wait for any configuration save warning to clear before restarting or shutting down. An Apply error means you should fix the draft first; a save warning can mean the changes are already live but not yet safely on disk.
2. Open **Settings → YAML configuration** and choose **Download full YAML**. It exports the applied settings—including `interception_bypass` rules and `system.log_level`—not the draft. Label the file with the date, release and Full/Lite variant.
3. Store the file somewhere private. It can contain connection credentials and private URLs. **Redacted support YAML** omits connection secrets, the GeoSite URL, and the entire `interception_bypass` list; it is not a restorable backup. On 1.x, copying `config.yaml` alone is not enough: rules live in managed storage outside that file.

![Settings navigation with the DNS section open](../assets/screenshots/en-settings.png)

## Save the files that YAML does not contain

- **Native SRS:** In the Native SRS panel, download the exact `.srs` file for each SHA-256 digest in the export, including URL and GeoSite sets. Downloading again from a URL later may give you different bytes.
- **Local files:** Back up any local databases you rely on. If you use panel HTTPS, back up the certificate and private key separately. Back up the panel token separately if you need to preserve the same login during recovery.
- **Installation-specific state:** If a subscription sends a device ID, back up `config.yaml.installation-secret` for recovery of that same installation. Do not copy it when cloning a setup to another router. If you use FakeIP, the YAML does not include its address mappings. Follow the [FakeIP backup and recovery precautions](https://ordo-systems.github.io/keen-proxy/user-guide/#yaml-backups) before stopping the service or moving its database. Putting back a stale database while devices still cache synthetic addresses can send them to the wrong destination.

## Restore on the same router

1. Keep LAN or SSH recovery access. Applying a backup can change routes or DNS for other devices. Back up the current settings first and save any draft edits you need elsewhere: the import replaces the entire shared draft.
2. In **Settings → YAML configuration**, choose **Import file** (or paste the YAML), then **Validate import** and **Load into draft**. To preview the previous successfully saved snapshot instead, use **Restore previous YAML**. If it is missing or unreadable, use a known-good full export. A portable YAML backup keeps `lan.strict_ingress` but omits `lan.confirmed_lans`: portable import rejects a populated `lan.confirmed_lans`, and **Restore previous YAML** does not restore revoked or replaced confirmations. After either kind of restore, review and reconfirm any affected LAN interfaces that require confirmation.
3. If the draft refers to missing Native SRS files, upload the matching binaries in Native SRS before applying. Do not create new sets or change group references just to restore them. A missing or mismatched file prevents Apply from replacing the current policy.
4. Review the draft, then choose **Apply**. Check **Diagnostics** for active interception and test DNS and a known route from one affected device. If Apply fails, read the error and correct the draft. If a save warning remains, wait for it to clear before restarting.

The file preview accepts up to 3 MiB. A full export can be larger than the panel can import. If the panel rejects it for size, keep the original and [ask for help](support.html) without attaching the backup.

## Move to another router

1. Install a compatible release and build for the destination: [Entware](install.html) or [native OpenWrt](openwrt.html). Keep the old setup available until the new one passes a test. Do not run native and Entware instances side by side on one router.
2. Before applying the import, review the LAN interface and subnet, device overrides, VPN interfaces, panel listener and file paths for the new router. Restore any required local files at the paths the draft expects. Keep a working management path and confirm how you will sign in before applying and restarting for any panel listener or token-path changes.
3. Test on one device before moving the rest. A full 0.x backup can import into 1.x, but that does not make a 1.x export safe to restore into 0.x. If you need to return to 0.x, see [update and rollback](updates.html).
