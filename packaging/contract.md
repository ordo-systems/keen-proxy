# KeenProxy package feed contract

Run `packaging/build.sh vX.Y.Z RELEASE_DIR OUTPUT_DIR` on Linux. Use a
stable release payload with `SHA256SUMS`, `keenproxy-notices.tar.gz`,
`S99keenproxy`, `keenproxy.openwrt`, and both `keenproxy-linux-SUFFIX`
and `keenproxy-lite-linux-SUFFIX` for every suffix in the table. The
builder verifies the packaged assets against the manifest; callers must
verify the provenance of the release payload and supply its exact tag.
It does not download assets or rebuild KeenProxy. `OUTPUT_DIR` must not
exist; publish its contents only after the build succeeds.

## Signing and tools

Use a Linux host with Bash, POSIX shell, GNU coreutils and tar, gzip, awk, grep,
`fakeroot`, OpenWrt `usign`, OpenSSL, and OpenWrt-compatible `apk-tools` **3.0.5** with
`mkpkg`, `mkndx`, and `adbsign` (not the 2.x Alpine package manager).
Supply key **file paths**, not key text, in
`KEENPROXY_USIGN_SECRET_KEY` and `KEENPROXY_USIGN_PUBLIC_KEY` (usign keypair), and
`KEENPROXY_APK_PRIVATE_KEY` (unencrypted RSA PEM).
Generate disposable fixture keys with `usign -G -s SECRET -p PUBLIC`
and `openssl genrsa -out PRIVATE.pem 2048`. Private keys never go into the
output. The builder exports `keys/keenproxy.pub` (verified usign public key)
and `keys/keenproxy.pem` (derived APK PEM public key) relative to `OUTPUT_DIR`.
For native OpenWrt opkg, install the usign key at
`/etc/opkg/keys/$(usign -F -p keenproxy.pub)`; for APK, install the PEM key at
`/etc/apk/keys/keenproxy.pem`. Obtain trusted public keys out of band before
enabling a feed.

Before tagging the first supporting release, independently confirm the exact
public-key bytes (including newlines) and pin their SHA-256 digests as
`trusted_pub_sha256` and `trusted_pem_sha256` in `tools/package-install.sh`.
Both pins must match the SHA-256 digests of the exact `keenproxy.pub` and
`keenproxy.pem` files emitted by the signing job. Missing or empty pins or
output files, `UNCONFIRMED` pins, mismatches, and skipped signing block
publication of a package-bearing release. A key distributed beside a signed
index does not establish trust by itself. Do not rotate pins without
independent confirmation. See the [two-stage rollout](../RELEASING.md#signed-package-rollout).

The CLI bootstrap pins the exact bytes of `main/tools/package-install.sh`
with `package_installer_sha256`; update the pin when the installer changes.
The target tag specifies the expected package release, not installer code.
For OpenWrt 24.10 native opkg it must match the canonical signed Latest
feed; it cannot select a different tag. Panel and scheduled updates run
the embedded installer.

For native OpenWrt opkg, diagnostics matter: `opkg update` can return
success after rejecting a feed signature. Do not proceed with an install
or upgrade from that feed until verification succeeds. Check the actual
installed version and activation after the package operation.

For a clean package install, managed upgrade or raw migration on OpenWrt 24.10, the
native path refreshes the registered canonical HTTPS Latest feed and
requires the expected fresh signed KeenProxy index plus one unambiguous
candidate with the expected name, version and architecture. Native
`opkg` preflight and installation run by package name. A changed Latest,
unverified index, or ambiguous candidate detected before installation
blocks package replacement and service changes. There is no raw or local
IPK fallback. An ordinary refresh can update other feeds' caches but must
not change their configuration.

No native `opkg` lock spans both the final candidate check and the install.
Selection is not atomic across that gap and cannot establish provenance
before package hooks. Raw migration supports the standard official
OpenWrt feeds plus signed KeenProxy; a detected competing candidate is
refused before stopping raw, and third-party feeds offering the same name
are unsupported. The installer can accept a newer same-variant candidate
after verifying its tagged signed index against the canonical cache, the
installed version and payload, and the retained configuration. On failure,
the guarded recovery restores the previous raw files, settings and service
state if possible, otherwise retaining recovery evidence.

The post-install checks of the
installed version and file bytes can detect a mismatch after `opkg` has
already changed the installation. On a failed fresh install, the installer
attempts package removal. If a managed upgrade changed the installation,
it retains recovery evidence rather than overwriting package-owned files
with the old files. Verify the actual installed and running versions and
follow [updates and recovery](../docs/en/getting-started.md#updates-and-recovery)
before retrying.

On OpenWrt 25.12, a local APK install (including migration) pins the
package identity. With the target feed's independently trusted public
key installed, run `apk --cache-max-age 0 update` and check for a
successful, trusted refresh. Then run `apk add --upgrade keenproxy` or
`apk add --upgrade keenproxy-lite`, matching the installed variant. This
replaces the local pin and lets APK select a newer signed feed package. Plain
`apk -U add` is only a fresh, unpinned installation command; its success
does not prove an upgrade took place.

## Feed layout

`OUTPUT_DIR/feed/` is flat. Publish its files as GitHub Release assets
without changing their basenames. The feed root is
`https://github.com/ordo-systems/keen-proxy/releases/latest/download`
for a moving feed, or `https://github.com/ordo-systems/keen-proxy/releases/download/vX.Y.Z`
for a fixed release. Public keys are exported separately under `OUTPUT_DIR/keys/`.

| Platform | Repository URL relative to the feed root | Package version for `vX.Y.Z` |
| --- | --- | --- |
| Entware | tagged feed root for verified local IPKs; moving feed root for direct `opkg` with verified HTTPS | `X.Y.Z-1` |
| OpenWrt 24.10 | feed root (opkg `src/gz`) | `X.Y.Z-1` |
| OpenWrt 25.12 | `/packages-ARCH.adb` (APK repository) | `X.Y.Z-r1` |

The combined IPK index is `Packages.gz` with `Packages.sig` (usign
signature of the **uncompressed** `Packages` index). Every record has an
exact `Architecture` and a basename-only `Filename` for the adjacent
`keenproxy_X.Y.Z-1_ARCH.ipk` or `keenproxy-lite_X.Y.Z-1_ARCH.ipk`.
Each APK architecture has its own signed v3 `packages-ARCH.adb` with
package-name spec `${name}-${version}-${arch}.apk`, and adjacent signed
`keenproxy-X.Y.Z-r1-ARCH.apk` and `keenproxy-lite-X.Y.Z-r1-ARCH.apk`.

Default Entware opkg cannot be relied on to verify usign signatures.
In lab tests, some official Entware builds verified signatures with
signature checking enabled, OpenWrt host helpers, and keys in the host's
`/etc/opkg/keys`. `opkg update` could still exit with status 0 on verification
failure. The flat feed additionally publishes `Packages.rsa`, a detached RSA/SHA-256 signature
of the **uncompressed** index, signed with the same RSA key as APK.
Verify it with the independently trusted public key before using the index.
Verify the selected IPK against its record in the signed index, then pass the
local IPK to opkg:

```sh
gzip -dc Packages.gz > Packages
openssl dgst -sha256 -verify keenproxy.pem -signature Packages.rsa Packages
```

On Entware, `package-install.sh` uses an invocation-private opkg configuration
with no feeds and an empty private `lists_dir`, while preserving every valid
registered `opkg print-architecture` declaration and priority. This prevents
cached remote candidates from replacing the verified local IPK and keeps
unrelated installed packages of other registered ABIs in the package database
during serialization. The install still updates the live package database;
it does not rewrite the global opkg configuration.

Bootstrap and panel updates (manual and scheduled) pin the RSA key and
require both a valid signed index and the exact IPK SHA-256. A failure on
this path does not fall back to direct `opkg` downloads.

The direct Entware feed is `src/gz keenproxy https://github.com/ordo-systems/keen-proxy/releases/latest/download`
in `/opt/etc/opkg/keenproxy.conf`. Use it only with a published compatible
feed and verified HTTPS certificate validation in the downloader used by
`opkg`, including redirects for the index and payload. It uses no mirror,
wrapper, sync process, proxy, global policy changes, or HTTP fallback.
Use `opkg update` and then upgrade only `keenproxy` or `keenproxy-lite`,
matching ownership. Bootstrap and panel refresh are not required. The
stock CLI gets the package checksum from the same HTTPS feed; it does not
give the independent pinned RSA guarantee of the installer path.

For [router checks before release](../RELEASING.md#router-checks-before-starting-the-release-workflow),
use a separately prepared Linux candidate and isolated test trust. The
builder verifies an existing staged payload; it does not produce router
binaries or establish that a later CI build is byte-identical. Test keys
do not satisfy the production installer pins. Do not start the release
workflow to obtain router-test packages: it proceeds from signing to
publication without a router-test pause.

The [public Latest check](../RELEASING.md#check-public-latest-after-publication)
compares the public indexes and all 12 Entware IPKs with the verified CI
release payload over HTTPS after publication. A failure is reported and
blocks the bootstrap-default switch; it does not prevent or undo the
publication that already occurred.

Use the exact package architecture from `opkg print-architecture` or
OpenWrt's `/etc/apk/arch`, not the release suffix, `uname -m`, or
`apk --print-arch` (which can report the compiled-in CPU architecture).
The [architecture map](architectures.txt) is authoritative for the builder
and release publisher. Each line contains three space-separated fields:
`release_suffix architecture platforms`. The `platforms` value is `entware`
(IPK), `openwrt` (IPK and APK), `openwrt24` (IPK only), or `openwrt25`
(APK only). Blank lines and lines starting with `#` are ignored.

## Router dependencies

Native OpenWrt packages declare `coreutils-stat`, `kmod-ipt-nat-extra`,
and `kmod-nft-nat`. OpenWrt 24.10 IPKs also declare
`iptables-nft | iptables` and `ip6tables-nft | ip6tables`: opkg can use
the nft packages when no provider is installed and preserves an existing
compatible provider. OpenWrt 25.12 APKs declare the plain virtual
dependencies `iptables` and `ip6tables`.

On native OpenWrt, `package-install.sh` installs missing prerequisites
before attempting local package installation. It selects nft tools when
needed and rejects an incomplete legacy or mixed backend rather than
switching it. The dependencies support ownership and mode checks, IPv4
NAT with `REDIRECT`, and the IPv4 and conditional IPv6 forwarding guards.
TPROXY support is separate; these dependencies do not make an
incompatible kernel usable.
Keep the firmware's standard feeds available and matched to its kernel.
Entware IPK metadata does not declare these dependencies; provide
compatible firewall tools and kernel support separately on Entware.

## Installed files and lifecycle

The mutually conflicting packages `keenproxy` (full) and `keenproxy-lite`
install identical paths with variant-specific binary and release records.

| File | Entware | Native OpenWrt |
| --- | --- | --- |
| Binary | `/opt/bin/keenproxy` | `/usr/bin/keenproxy` |
| Controller | `/opt/etc/init.d/S99keenproxy` | `/etc/init.d/keenproxy` |
| Release record | `/opt/share/keenproxy/release` | `/usr/share/keenproxy/release` |
| Package owner | `/opt/share/keenproxy/package-owner` | `/usr/share/keenproxy/package-owner` |

`release` uses the bootstrap’s `current vX.Y.Z`, `previous` (empty) and
`variant full|lite` fields. `package-owner` contains the exact package
name followed by a newline. Neither package owns or overwrites the
configuration, token, or runtime data. Direct installation creates
starter configuration only when missing, and starts the service.

The authenticated `GET /api/updates` status includes
`package_transaction_pending: true` when a `migration-in-progress` or
`package-install-in-progress` marker exists or cannot be checked safely.
Otherwise the field is omitted. It is separate from `package_managed`
(ownership), `available` (panel updater availability), and `job` state.
A pending transaction blocks panel updates whether or not a package
owner is recorded.

Direct package-manager operations can also create
`package-install-in-progress`: IPK hooks and APK activation reserve the
marker before making changes and recheck the installer lock. It names a
protected `keenproxy-package.XXXXXX` directory next to `package-owner`;
hook-created directories contain a `hook` file with `package-hook`.
Hooks reject unsafe markers and do not clear a live installer's marker.
Successful package-manager recovery can clear a hook-owned or orphaned
installer marker; an orphaned installer's work directory stays available
for inspection.

`available` indicates panel updater support for either owner type. Manual and
scheduled package updates use the same target and preferences API as raw
updates, but do not expose a previous version or rollback; failed transaction
recovery is not downgrade. Routine managed upgrades require prerequisites
already installed. The embedded package installer receives the exact target
tag, expected current tag and expected variant for upgrade. A raw update
can select migration where supported; package installs and rollback never
migrate. The raw-only opt-out is a regular `raw-only` file beside `release`
containing `1` and a newline; absence enables migration. The updater
exposes the setting as `prefs.migrate_to_package`. Explicit `--raw` saves
the opt-out; internal raw updates and rollback preserve it.

A protected migration or upgrade of a running service places IPv4 and,
when IPv6 forwarding is enabled, IPv6 forwarding guards before stopping
the old controller. The guards use `iptables` and `ip6tables` even for
native nftables interception. OpenWrt requires flow offloading to be
disabled for protected replacement. The installer and hooks derive the
expected plan from the binary's successful dry-run with the active
configuration.
For iptables REDIRECT they check TCP and DNS jumps without depending on
the mangle table; iptables TPROXY also requires the UDP jump. For an
opt-in native nftables plan, they use `-check-nft` before starting the
candidate and use the installed binary's `-verify-nft` after startup
instead of checking iptables jumps. An installed guard is released only
after interception is verified in the new or restored release. If
recovery cannot verify interception, the guard remains. In package
hooks, a failed guard deletion is accepted only if iptables reports a
missing rule and a fresh listing confirms it is gone.
If the barrier remains, recover from the LAN. For an IPK that unpacked
but failed to configure, fix the service or
firewall prerequisites and retry `opkg configure keenproxy` (or
`opkg configure keenproxy-lite`). A failed install can instead leave
`install prefer,user not-installed`, visible in `opkg info` but not in
`opkg status` or `opkg list-installed`. This is not an unpacked package.
See [updates and recovery](../docs/en/getting-started.md#updates-and-recovery)
before retrying; do not edit the package database or remove user files.
Do not use `opkg --force-reinstall` for
an upgrade: opkg implements it as an uninstall followed by a fresh
install, not as a guarded upgrade. For APK, inspect the active `release`
record and fix the original error from the LAN before retrying
`apk fix keenproxy` (or `apk fix keenproxy-lite`). Both hooks record guarded
upgrade state in `.package-upgrade`. For a retained APK guard, the hook
checks the active files against the release record, starts the service if
needed, validates the configuration and verifies interception before
releasing the guard. If the staged files already match the active release,
no second activation is needed. If interception cannot be verified or the
guard cannot be released, do not consider recovery complete. Neither retry
is a downgrade. An upgrade of a stopped service leaves it stopped.
Uninstall stops the service and disables OpenWrt boot startup, leaving
settings in place.

The firewall checks require compatible `iptables` and `iptables-restore`
in the platform's normal location and test NAT and restore without
committing firewall changes. On a fresh native OpenWrt IPK install with
no matching package owner or pending upgrade state, `preinst` still
checks ownership and destinations, but `postinst` checks the firewall
tools before activating the service. This lets opkg configure the
firewall dependencies and their alternatives after `preinst`. For a
native IPK upgrade, `preinst` still checks the firewall tools before
guarding forwarding or stopping a running service. The hooks do not
change the router's firewall backend. If path validation fails, check
that the ownership and mode probe is available and inspect the reported
path; do not weaken package path permissions.

The pre-install guard rejects an existing binary, controller, or
release record without matching package ownership. For explicit
bootstrap-to-package migration, the installer stops the old service and
moves the old files away before invoking the package manager. It exports
`KEENPROXY_PACKAGE_MIGRATION=1` and creates a root-owned regular file
`migration-in-progress` next to `package-owner` for the whole transaction
(including rollback removal). Its only line is the absolute
`keenproxy-package.XXXXXX` work directory under the same package state
directory, matching `/var/run/keenproxy/action.lock/owner`. The work
directory's `installer.pid` contains the live installer's PID, which must
be an ancestor of the hook. Handshake files and directories must be
root-owned, not symlinks, and not writable by group or others.
An invalid or stale marker, or the environment flag alone, fails closed.
With a valid marker, hooks still enforce package ownership but skip
configuration, service actions, and enable/disable even if the package
manager clears the environment. The installer removes the marker on
completion and owns service recovery.

Installer-owned transactions hold the installer lock across package-manager
calls. For fresh install, upgrade, and migration, the installer writes its
PID to a protected `installer.pid` in the work directory before publishing
the transaction marker. While the installer lock is present, hooks reject
an installer-owned marker if the PID file is missing, invalid, or does not
identify a live ancestor. With no installer lock, a valid non-migration
marker left by a stopped installer, including a legacy marker without a PID
file, can be handled as orphaned state by package-manager recovery.

APK does not abort unpacking after a failed pre-install hook. APK files
therefore own only a staged copy under `/usr/share/keenproxy-package/NAME/`:
`usr/bin/keenproxy`, `etc/init.d/keenproxy`, `usr/share/keenproxy/release`,
`usr/share/keenproxy/package-owner`, and `keenproxy-notices.tar.gz` at its
root. Post-install and post-upgrade hooks check the live destinations
before activating independent regular files; the release record also
stores digests used by APK hooks to detect changes to active files.
Failed activation leaves any
previous live files intact and reports that the APK can be registered as
installed without activating the new files. On fresh activation failure,
`package-owner` is not created; on an upgrade, check `release` for the
active version. APK removal does not delete unmanaged live files. Allow
space for the staged APK contents, active files, and temporary replacements.
