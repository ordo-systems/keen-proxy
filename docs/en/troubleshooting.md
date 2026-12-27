# Troubleshooting

## The demo says a tunnel works. Is it real?

No. Every address, counter, DNS result, and connectivity check in the browser demo is simulated. It does not contact the listed VPN servers, resolve your domains, download lists, or configure a router. Reload the page to reset configuration changes.

The browser demo can preview features not present in the latest router release. Check the router's release notes rather than using the demo's version label to infer which features are installed.

## I edited a profile, but traffic did not change

Look for pending changes and choose **Apply**. All screens share a draft. Confirm that the selected network/client uses the intended routing mode, then inspect the route journal and test the applied connection.

## I cannot retrieve the panel token

`keenproxy --key` loads and validates the entire configuration before reading `api.token_file`. A configuration error after a manual edit therefore blocks the command even when the existing token file is intact. Fix or restore the configuration; do not delete or rotate the token to work around the error.

In the router's Entware root shell, you can read the existing token file directly:

```sh
cat /opt/etc/keenproxy/token
```

Use your configured `api.token_file` path if it differs from the default. Keep the output private: it is a login credential, not a diagnostic attachment.

## Configuration migration is still pending { #configuration-migration-pending }

The bootstrap recovery steps below apply only to bootstrap-managed installations. Do not use the bootstrap to repair a [package installation](getting-started.md#package-feeds).

If the system journal says `keenproxy-install.lock is already held`, let any running install, update, or rollback finish first. After an interrupted install, [rerun the current bootstrap from the LAN](getting-started.md#updates-and-recovery). Once it acquires `flock`, it clears its own abandoned service lock before trying to download the release, even if the download then fails. It keeps staged recovery files.

An older version or an offline uninstall without `flock` can leave an empty lock directory with no record of its owner. The current bootstrap leaves it alone. From the LAN, wait for any active installer or service action to finish, stop KeenProxy, and check again that no installer is still running. Only for a known stale, empty legacy directory, run `rmdir /opt/var/lock/keenproxy-install.lock` on Entware or `rmdir /var/lock/keenproxy-install.lock` on native OpenWrt. If the command fails, do not force removal. Then retry the bootstrap or start KeenProxy if no reinstall is needed. Leave other lock files, staging files, and configuration alone.

## Service action is still in progress { #service-action-lock }

Wait for any active installer, update, rollback, or service command to finish. If a manual service command was killed, retry it. With `flock`, the current controller and bootstrap share a service lock; a new action can recover a recognized abandoned lock after the last process holding it exits. No reboot is needed. An interrupted bootstrap update may leave mismatched release files: [rerun the current bootstrap](getting-started.md#updates-and-recovery) with the intended tag and variant instead of only restarting the service. Retrying preserves staged rollback files.

If `flock` is missing, a manual service command uses a legacy directory lock and does not fetch packages or recover abandoned locks. The command-line bootstrap can install `flock`; [managed updates](getting-started.md#update-from-the-panel) require it to be available already. A marker from an older bootstrap can require a bootstrap retry rather than a service command.

If service commands still report `service action already in progress`, inspect `/var/run/keenproxy/action.lock` with `ls -ld`. A legacy lock is a directory, not a symlink. An `owner` file, if present, names a staging directory; it is not proof that the installer has exited. Verify that no installer, including a detached panel update, or service action is still running. Only if you can identify the legacy lock as stale, keep the staged files, remove its `owner` file if that is the directory's sole entry and is a regular file, then run `rmdir /var/run/keenproxy/action.lock`. Leave unrecognized locks alone and do not force removal if `rmdir` fails.

## HTTP passes but the application fails

Run HTTPS and transfer checks separately. Inspect certificate/time errors, profile details, system logs, and fallback behavior. A process being alive or one HTTP response succeeding is weaker evidence than a successful application transfer.

## A domain has no current IPs

Check whether the group is enabled and applied. Review its DNS route, resolver availability, expiration and error details. Manual preview observations are separate from applying the configuration. Demo `.invalid` names intentionally return synthetic errors.

## Subscription or feed fails with `destination is not allowed` { #feed-egress-denied }

When a subscription, native SRS, or GeoSite download is rejected by the egress guard, the panel and audit journal show only a redacted message (`subscription destination is not allowed` or similar) so URLs, tokens, and IP addresses are never exposed.

Inspect the **System** journal (or `/opt/var/lib/keenproxy/journal/system.jsonl`) for `feed egress denied`. The warning records safe metadata—`source`, `stage`, and where applicable `family`, `device`, `route_type`, `routes`, `resolved`/`allowed`, and `cause`—to distinguish DNS filtering (`dns_filtered`), route admission (`route_get`, `lan_interface`, `outside_peers`, `fib_match`), and socket binding (`bind_device`). Share this warning line without feed URLs or tokens when reporting an issue.

## KeenProxy starts slowly or fails to start on Entware { #entware-startup }

The Entware service waits about 90 seconds for startup readiness. A web port that already responds does not mean interception is ready. If a new process misses the readiness window, the service sends SIGTERM and waits about 30 more seconds for it to exit. The two timeouts are reported separately.

Look for `startup phase started` and `startup phase finished` in the System journal. A completed phase records `elapsed_ms`; a start with no matching finish identifies where startup was interrupted. The `keenProxy started` message records `startup_elapsed_ms` for the daemon startup. If the panel is unavailable, inspect `/opt/var/lib/keenproxy/journal/system.jsonl` locally. Share only the relevant log excerpt and remove secrets before posting it.

## Journal entries disappear after a restart

Check the [journal file level](user-guide.md#journal-files) first. At `warning` or `error`, routine startup messages and route decisions stay in memory only. At `silent`, no new entries are queued for writing. Select `info` and apply before reproducing a startup issue.

Even at `info`, recent records may be visible in the panel but not yet in the files. If the panel is reachable, download the text logs or diagnostic ZIP before restarting to capture recent records still in RAM. A graceful stop flushes pending batches; a forced stop or power loss can lose unflushed records.

If KeenProxy cannot load or validate the configuration at startup, it cannot use the level in that file. The startup error may appear in `system.jsonl` even if the invalid file specifies `silent`.

Check available space and permissions for the journal directory. For each affected journal, KeenProxy reports `journal persistence paused` with the affected path once per outage in the live System journal. The panel warning does not survive a restart. It also goes to standard error, which the native OpenWrt service forwards to the system log.

After each failed attempt, KeenProxy waits at least one minute before accepting another eligible entry or repeat for disk writing. It retries the write when that new batch flushes. If rotation fails, it does not append beyond the file's size limit. Skipped entries are not replayed after recovery, but a new occurrence of a repeated message can save its current count. Entries above the size limit stay in memory only.

If only the rotated backup (`.1`) cannot be read, KeenProxy keeps writing to the active file and leaves the backup in place until normal rotation. Downloads can fail while the backup is unreadable. If it becomes readable before rotation, downloads include both files, but IDs can repeat or appear out of order. When loading history after a restart, the panel only loads backup records with IDs below the first ID in the active file.

If the active file cannot be read, KeenProxy pauses disk writes until it can check the existing records. The live panel loads older disk history only at startup. Downloads can include older records as soon as the storage is readable again, even if they share an ID with a memory-only entry created during the outage.

## A saved connection link has a malformed query { #malformed-link-query }

Earlier releases silently ignored query pairs that contain `;` or an invalid `%` escape, so a connection could run without its `sni`, `host`, `path`, or other settings. Current releases reject such links when you add them. A link that is already saved still loads, including one that uses a detour carrier, but KeenProxy never activates it:

- If the connection is enabled, KeenProxy starts in `management-only` mode without interception and reports `connection "<id>": link has a malformed query; correct the link and apply`.
- A disabled connection does not block startup, but it cannot be enabled until the link is corrected.
- A subscription member with such a link blocks activation like other unsupported subscription profiles, with `unsupported or unsafe subscription proxy profile`. Refresh or disable the subscription and choose **Apply**.

To correct the links in the panel:

1. Use the switch to turn off every affected connection. Do not choose **Apply** yet. Before saving a connection that uses a detour, the panel checks the whole draft, so another enabled malformed link would block the save.
2. Open each affected connection, replace the link with a correctly encoded copy from your provider (a `;` inside a value is written as `%3B`), and save it.
3. Turn the connections you switched off back on.
4. Choose **Apply** once. If KeenProxy started in `management-only` mode, interception stays inactive until this Apply succeeds.

If the panel still refuses to save a corrected connection, for example because another saved link contains a space, correct all affected links in a full YAML backup instead. Open **Settings → YAML configuration**, choose **Download full YAML**, and fix every affected link in a private copy of the file. Then use **Import file**, **Validate import**, **Load into draft**, review the draft, and choose **Apply** once. See [Back up and restore settings](user-guide.md#yaml-backups).

## A saved WireGuard peer or DNS server is rejected { #invalid-wireguard-peer }

Earlier releases accepted WireGuard peers that can never connect: an endpoint without a host or with a port outside 1–65535, keys that are not 32-byte standard base64, and `AllowedIPs` entries that are not CIDR prefixes. They also accepted DNS servers with port `0`. Current releases reject these values when you save or apply them. A configuration that already contains them still loads:

- A disabled WireGuard connection does not block startup or other routes, but it cannot be enabled until the peer is corrected.
- If the connection is enabled, KeenProxy starts in `management-only` mode without interception and reports, for example, `connection "<id>": wireguard peer.endpoint: port must be a number from 1 to 65535; correct the connection and apply`. The message names the field, never the key or address.
- A DNS server with port `0` stays in the list and is not replaced. Queries to it keep failing as before. **Apply** reports `dns.upstreams[<n>]: port must be a number from 1 to 65535` until you correct or remove it.

To correct the settings in the panel:

1. If several enabled WireGuard connections are affected, use the switch to turn them all off. Do not choose **Apply** yet. Saving a WireGuard connection checks the whole draft, so another enabled invalid peer would block the save.
2. Before saving any WireGuard edits, correct or remove any DNS server with port `0` under **Settings → DNS**. Leave the DNS change in the draft; an invalid DNS port also blocks a WireGuard save.
3. Open each affected connection, correct the field named in the message, and save it.
4. Turn the connections you switched off back on.
5. Choose **Apply** once. If KeenProxy started in `management-only` mode, interception stays inactive until this Apply succeeds.

## A stored IP database fails search-tree validation { #rejected-ip-database }

KeenProxy validates every enabled MMDB search tree before using it to build country or category rule sets. If an already stored database on disk fails validation (`IP database search tree holds more networks than its node count allows`, `IP database exceeds the supported network or prefix count`, or `IP database search tree is invalid`) and active routing rules depend on it:

- KeenProxy starts in `management-only` mode without activating interception with incomplete rules.
- The panel stays accessible, **Diagnostics** and **Rules → Country databases** show which database failed validation, and automatic IP database updates keep running whenever an enabled database failed validation at startup.
- For a downloadable database configured with **Download through** set to **Direct**, automatic updates replace the invalid file without waiting for the normal check interval as soon as the source serves a valid MMDB, then activate the saved configuration automatically once no other startup blocker remains. KeenProxy never silently falls back from a configured proxy download route to direct downloads.

To recover manually:

1. Open **Rules → Country databases** and identify the enabled database reporting the validation error.
2. For a remote database whose source already serves a valid MMDB over **Direct**, run **Update** (or wait for the automatic retry).
3. If you must change **Download through** (for example, because the configured proxy connection is stopped while interception is inactive) or change the database URL, **Apply** will reject the draft while the invalid enabled database is still on disk. Instead, temporarily disable the affected database, update **Download through** or the URL, and choose **Apply** (if you are disabling the last enabled category database, you must also disable active category selectors before that intermediate **Apply**; similarly disable dependent country selectors if you do not want interception active without a country database). Then run **Update** for that database, re-enable the database and any disabled selectors, and choose **Apply** again.
4. For a local MMDB file, replace the file on the router with a valid MMDB, then run **Update** for that database or choose **Apply** in the panel.
5. Alternatively, disable or remove the affected database (and disable active category selectors if removing or disabling the last enabled category database) and choose **Apply** to activate interception without it.

## Check native OpenWrt firewall status { #openwrt-firewall-status }

Process status is not proof of interception. The authenticated, read-only `GET /api/firewall/status` returns firewall evidence separately from daemon liveness. It does not repair rules or test client traffic.

On releases that support the native backend, the CLI provides two checks for configurations with `firewall.backend: nftables`. Run them from the OpenWrt root shell:

- Before applying a change, use `keenproxy -check-nft -config /path/to/candidate.yaml` to validate the transaction and, in TPROXY mode, check for policy routing conflicts. This command installs nothing. Missing rules and routes can be created at startup; a successful check does not mean they are already active.
- After startup or Apply, use `keenproxy -verify-nft -config /etc/keenproxy/config.yaml` to check the installed hooks and, in TPROXY mode, the policy route. This does not change firewall or routing state.

The installer uses `-verify-nft` to check table ownership, the expected chains, hooks and priorities. It does not rebuild client rules from the current ARP table: a device can reconnect between daemon startup and the installer check. To check individual rules, use `GET /api/firewall/status`. The daemon compares them with the plan it actually installed.

| Field | What it reports |
| --- | --- |
| `backend`, `state`, `process_running` | The runtime's backend selection (`iptables` or `nftables`), interception state (`active`, `incomplete`, `inactive`, or `unknown`), and whether the daemon lifecycle is running. |
| `table_present`, `hooks` | Whether the owned `ip keenproxy` table was found and, for the native backend, the check result for each expected [hook](network-flow.md#native-openwrt-hook-order). `table_present` is `null` for `iptables` or when the native table could not be checked. `hooks` may be empty when there is no hook evidence. |
| `tproxy_mark`, `tproxy_route` | For TPROXY, the configured mark as a hexadecimal string and whether the policy route was verified. Unknown or inapplicable observations are `null`. |
| `generation`, `last_reconcile`, `last_error` | An opaque generation that changes after a verified install, the most recent recorded reconciliation time, and its coarse error code if it failed. Unavailable values are `null`; raw command output is not included. |

If native preflight fails, check [firewall4 and JSON support](getting-started.md#openwrt-firewall-backend) and whether another service is already using `ip keenproxy`. KeenProxy checks ownership before replacing or removing its table. It does not take over a foreign table or silently fall back to `iptables`. After recovery, check DNS and application traffic from a test client. An `active` state does not establish end-to-end connectivity.

If Apply reports `rollback failed`, do not assume the previous configuration is active. Check the audit journal and firewall status before retrying. If the error also says `interception detach failed`, or the daemon reports `interception cleanup failed` on exit, check for leftover hooks and policy routes before restarting. Do not flush firewall4 or delete rules owned by other services.

If you are switching from the scoped inlet, [apply plain iptables first](getting-started.md#openwrt-firewall-backend). Resolve any leftover `ip keenproxy_scope` table with its owner before retrying native activation.

### OpenWrt uninstall cannot verify nftables cleanup { #openwrt-uninstall-nft }

The native OpenWrt uninstaller checks for an executable `/usr/sbin/nft` before stopping the service. Without it, the uninstaller exits without stopping KeenProxy or removing files. This applies even when the current backend is `iptables`: a previous native run may have left `ip keenproxy` behind. Normal startup with `iptables` does not require `nft`. Restore the executable for your firmware and retry uninstall from the LAN; do not flush firewall rules.

## Why does the watchdog restore interception rules?

Older Keenetic Entware builds (such as `iptables 1.4.21-6`) can accept `-w` in `iptables` but reject it in `iptables-restore`. KeenProxy retries once without `-w` only for the known glibc (`invalid option -- 'w'`) or musl (`unrecognized option: w`) diagnostic. It keeps `--noflush` to preserve unrelated firewall rules. Other restore errors are reported as-is. This does not bypass missing Netfilter or TPROXY support.

The watchdog checks interception every 30 seconds by default. With `iptables`, it checks the required entry jumps. A failed check triggers a repair attempt; the audit event can record the first failed table, built-in chain, target, exit code and command error. Exit code 1 is reported as a failed check, because the code alone cannot establish why the command failed. A value of -1 means no normal process exit code was available.

On a managed Linux installation, KeenProxy also enables an optional NDM callback when `/var/run/ndm.core.socket` and `/opt/etc/ndm` are present. This covers compatible Keenetic/Netcraze firmware without assuming every router supports NDM. The daemon owns `/opt/etc/ndm/netfilter.d/99-keenproxy.sh` and a private runtime event file. IPv4 `nat`, `filter` and `mangle` callbacks request a serialized check of the current rules without restarting the engine. Repeated notifications coalesce. The 30-second watchdog remains active on every platform, including when callback setup fails.

On a managed native OpenWrt installation without NDM, a read-only subscription to committed `inet fw4` table, chain, and rule changes requests the same serialized check. Those repair attempts record the trigger as `fw4_event`, separately from the NDM hook and the watchdog timer.

A clean exit removes the managed NDM hook. Uninstall also cleans up the managed hook after the service has stopped, including leftovers from an interrupted shutdown. Foreign hook files are preserved. A callback queued after shutdown or binary rollback exits harmlessly when the event file is absent. The system journal records `netfilter event hook enabled` at startup. Each repair attempt appears once in the audit journal with its check trigger: **Netfilter hook**, **Firewall4 event**, or **Watchdog timer**. The panel shows a short result and rule identity; expand the entry for exit codes and the original command errors. Historical entries without trigger metadata show **Not recorded**. Check-and-recovery time measures the work from the first check through verification, not outage duration. Successful recovery and routine event checks are not repeated in the system journal; hook setup/watcher errors and failed recovery remain there. Firmware callback queues and rule application still take time: event recovery does not guarantee zero packet loss. See the [NDM hook contract](https://support.keenetic.ua/titan/kn-1811/en/42407-opkg-component-description.html).

With `iptables`, the watchdog checks the entry jumps again after applying the rules. If an insertion fails because its target chain is missing, or if the final check fails, the watchdog waits briefly and retries the entire repair once. This allows for the firmware replacing several tables in succession. The counter increases only after verified recovery, including retries of failed rule updates; it does not count firmware rebuilds specifically. A failure records the initial check, the final attempt's outcome, and its verification result if verification ran. If both a configuration apply and its rollback fail while installing firewall rules, the watchdog can retry the pending plan once its engine, DNS listener, and policy routing are ready. Failed rule updates after device address changes are also retried, even when the old entry jumps still exist. If rollback fails earlier while preparing dependencies, firewall recovery cannot safely restore the configuration: resolve the reported engine, DNS, or routing error, then apply the configuration again or restart the service. A successful entry-jump check does not validate every rule, policy route, or application connection. For native nftables, see [firewall status](#openwrt-firewall-status).

For repeated recoveries, record the times of the triggering actions and export the diagnostics ZIP together with the router system log. The ZIP retains structured firewall evidence under the audit entry's `firewall` field, including the optional `trigger` (`netfilter_hook`, `fw4_event`, or `watchdog`) and nonnegative `duration_ms`, any failed `before` and `after` checks, and `outcome` (`restored`, `apply_failed`, or `verify_failed`). Raw command errors remain in the local journals. The ZIP keeps only known rule identities, exit codes, reasons and coarse error categories. Older entries have no `firewall` field.

During an [engine replacement after a client address or NDMS change affecting Direct source selection](user-guide.md#bound-client-membership-recovery), a failure before the old engine closes can leave the last applied interception plan in use. A candidate rejected for exceeding the firewall rule limit can also trigger quarantine without replacing the engine. For a membership-only restart failure with a compatible non-FakeIP plan, the watchdog can repair that plan while the affected source addresses remain quarantined. Repairing the old plan neither installs the new membership nor lifts the quarantine. If the old engine has already closed, a firewall repair alone cannot recover the engine.

## Apply fails in TPROXY mode on Keenetic { #keenetic-tproxy-apply }

The error `iptables-restore: line N failed` does not necessarily mean TPROXY is missing. Start with the exact Apply error and the [`firewall_apply.restore` entry in the diagnostic ZIP](#download-the-diagnostic-zip). If the reported operation is `commit`, it identifies the table whose commit failed, not a specific rule.

In **Settings → Network → Interception mode**, KeenProxy reports whether TPROXY passed the preliminary check, was found unavailable, or could not be verified. Select **Check again** after correcting the reported problem. An unknown result does not block Apply. On OpenWrt with `iptables-nft`, the absence of a target from the legacy iptables list does not prove that TPROXY is unavailable.

If the saved TPROXY mode is found unavailable at startup, the panel stays accessible without starting interception. KeenProxy never switches to compatible mode automatically. After correcting the problem, select **Check again**, then **Apply again**. This retry uses the saved settings without rewriting the configuration or its backup. To change modes instead, select **Compatible** and apply the draft. A successful preliminary check is not a traffic test.

If a failed **Apply** may have changed the configuration on disk, **Apply again** cannot retry the retained startup settings safely. Review the draft and use the panel's regular **Apply** to confirm which settings to activate and save.

In the KeeneticOS component list, check **Open Package support (OPKG)** and **Kernel modules for Netfilter**. Entware supplies the `iptables` commands separately. Even with Netfilter and Xtables-addons installed, the TPROXY module may be present on disk but not loaded.

On Keenetic with legacy iptables, **Diagnostics → Kernel modules** checks for the `comment` match (`xt_comment`) for the temporary forwarding block during updates, and for registration of the IPv4 `TPROXY` target (`xt_TPROXY`). It reports IPv4 and IPv6 separately for the forwarding block and checks IPv6 registration only when IPv6 forwarding is enabled. For TPROXY readiness, see **Settings → Network → Interception mode**.

**Version:** Manual module diagnostics first shipped in [v0.10.2](releases/0.10.2.md). The Overview warning and automatic module loading first shipped in [v0.11.0](releases/0.11.0.md).

The Overview shows a warning when KeenProxy confirms a firmware module is present but unregistered and the applied TPROXY mode or managed updates need it. For the forwarding guard, a confirmed missing match in either required IP family is enough, even if the other family could not be checked. **Open diagnostics** shows the module details.

**Load module** appears only for an eligible module found in the running firmware. If you are not signed in with a token, enter it for this load, even on a trusted network. This does not sign you in or save the token. Wait for any managed update to finish first. Loading does not download modules, change firewall rules, apply settings, or persist after reboot. If the kernel rejects the module or misses a dependency, check the firmware components and use the SSH checks below. After a successful TPROXY load, use **Apply** (or **Apply again** for saved settings), then test UDP from a client.

Once the module's capability is registered and its file is verified, you can opt in to automatic loading in the same panel. This is separate from **Load module**, requires the same token authorization, and does not need **Apply**. KeenProxy uses the module from the current firmware, without saving a copy. On Keenetic with legacy iptables, if startup reaches the module checks, KeenProxy attempts to load each module you opted in to, regardless of the saved interception mode. This includes `xt_TPROXY` in REDIRECT mode. The opt-in for `xt_comment` also applies before a managed update. Loading a module does not change the interception mode or enable UDP interception in REDIRECT mode. An autoload error for an optional module does not block interception startup; the readiness checks for saved TPROXY mode still apply. Turning autoload off does not unload a running module. The option is stored beside the router configuration and is not part of YAML backups.

For startup failures, check **Logs → System**. For a failure before an update, check the bootstrap output if you ran it over SSH. For panel and scheduled updates or migrations, you can view the installer log directly in **Settings → Updates** in the web panel, or read `/opt/var/lib/keenproxy/updates/installer.log` over SSH.

If you move the installation to another platform or switch from legacy iptables to nftables, existing opt-ins do not block startup.

**Kernel and iptables checks.** Save as `test1.sh` and run `sh test1.sh` in an Entware SSH session. This does not apply rules or explicitly load modules.

```sh
#!/bin/sh
export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
section() { printf '\n=== %s ===\n' "$1"; }
iptables=/opt/sbin/iptables
restore=/opt/sbin/iptables-restore

section 'Kernel and Entware'
uname -rm
if command -v opkg >/dev/null 2>&1; then
    opkg list-installed | grep -E '^(iptables|xtables)([[:space:]]|-)'
else
    echo 'opkg not found'
fi

section 'iptables and iptables-restore'
ls -l "$iptables" "$restore"
"$iptables" -w --version 2>&1
printf 'iptables version exit=%s\n' "$?"
"$restore" --help </dev/null 2>&1

section 'Kernel targets and modules (before iptables probes)'
if [ -r /proc/net/ip_tables_targets ]; then
    if grep -qx TPROXY /proc/net/ip_tables_targets; then
        echo 'TPROXY target: registered'
    else
        echo 'TPROXY target: not listed or unreadable'
    fi
else
    echo '/proc/net/ip_tables_targets unavailable'
fi
if [ -r /proc/modules ]; then
    awk '
        $1 ~ /^(xt_TPROXY|xt_socket|iptable_mangle)$/ {
            printf "%s: loaded (size=%s, refs=%s)\n", $1, $2, $3
            found = 1
        }
        END { if (!found) print "No matching loadable modules listed" }
    ' /proc/modules
else
    echo '/proc/modules unavailable'
fi

section 'TPROXY userspace extension'
help=$("$iptables" -t mangle -j TPROXY --help 2>&1)
if ! printf '%s\n' "$help" |
    grep -Ei 'TPROXY target options|--on-port|--on-ip|--tproxy-mark|error|failed|not found'; then
    printf '%s\n' "$help" | tail -10
fi

section 'IPv4 mangle and KeenProxy rules'
"$iptables" -w -t mangle -S >/dev/null
printf 'mangle read exit=%s\n' "$?"
if rules=$("$iptables" -w -t mangle -S KEENPROXY_UDP 2>&1); then
    printf '%s\n' "$rules" | awk '
        / -j TPROXY( |$)/ { count++ }
        END { printf "KEENPROXY_UDP: %d TPROXY rule(s)\n", count }
    '
else
    printf 'KEENPROXY_UDP unavailable: %s\n' "$rules"
fi

section 'Recent kernel messages'
if messages=$(dmesg 2>&1); then
    matches=$(printf '%s\n' "$messages" |
        grep -Ei 'tproxy|x_tables|ip_tables|unknown symbol|invalid module' |
        tail -30)
    printf '%s\n' "${matches:-No matching kernel messages}"
else
    printf 'dmesg unavailable: %s\n' "$messages"
fi
```

**Module files and tools.** Save as `test2.sh` and run `sh test2.sh` to check the running firmware without loading anything. An unavailable `/proc/config.gz` does not prevent the other checks.

```sh
#!/bin/sh
export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
section() { printf '\n=== %s ===\n' "$1"; }
release=$(uname -r)
module="/lib/modules/$release/xt_TPROXY.ko"

section 'Module for the running kernel'
printf 'Kernel release: %s\n' "$release"
if [ -f "$module" ]; then
    ls -l "$module"
else
    printf 'Not found at the expected path: %s\n' "$module"
fi

section 'Other TPROXY module files'
for dir in /lib/modules /opt/lib/modules; do
    printf '%s:\n' "$dir"
    if [ -d "$dir" ]; then
        matches=$(find "$dir" -type f -iname '*tproxy*.ko*' -print)
        printf '%s\n' "${matches:-  No matching files}"
    else
        echo '  Directory unavailable'
    fi
done

section 'Module tools (not executed)'
for tool in modprobe insmod modinfo; do
    if path=$(command -v "$tool"); then
        printf '%s: %s\n' "$tool" "$path"
    else
        printf '%s: not found\n' "$tool"
    fi
done

section 'Kernel build options'
if [ -r /proc/config.gz ] && command -v zcat >/dev/null 2>&1; then
    zcat /proc/config.gz |
        grep -E '^(# )?CONFIG_(NETFILTER_XT_TARGET_TPROXY|NF_TPROXY_IPV4)(=| is not set)' ||
        echo 'No matching options found or kernel config could not be read'
else
    echo '/proc/config.gz or zcat unavailable'
fi
```

If the help lists `--on-port`, `--on-ip`, and `--tproxy-mark`, the Entware command recognizes the extension. A successful `mangle` read only confirms that the table is accessible. Neither proves that the kernel will accept a TPROXY rule. `TPROXY` in `/proc/net/ip_tables_targets` confirms that the target is registered; absence from `/proc/modules` alone does not rule out built-in support.

**If the target is missing but the firmware module exists**, the router owner can try loading it temporarily. Keep local recovery access and do this when it is safe to retest Apply. Use only the module shipped with the running firmware; do not download a `.ko` from another router or distribution.

Save the optional loader as `load-tproxy.sh` and run it separately with `sh load-tproxy.sh`. It skips `insmod` if the target is already registered, the module is already loaded, or either kernel check fails.

```sh
#!/bin/sh
export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin

targets=/proc/net/ip_tables_targets
modules=/proc/modules
module="/lib/modules/$(uname -r)/xt_TPROXY.ko"

if grep -xq TPROXY "$targets"; then
    echo 'TPROXY target already registered; skipping insmod'
    exit 0
elif [ "$?" -ne 1 ]; then
    echo 'Cannot check kernel targets; skipping insmod' >&2
    exit 1
fi
if grep -q '^xt_TPROXY ' "$modules"; then
    echo 'xt_TPROXY already loaded but target not listed; skipping insmod' >&2
    exit 1
elif [ "$?" -ne 1 ]; then
    echo 'Cannot check loaded modules; skipping insmod' >&2
    exit 1
fi
if [ ! -f "$module" ]; then
    printf 'Firmware module not found: %s\n' "$module" >&2
    exit 1
fi
insmod "$module" || exit "$?"
grep -x TPROXY "$targets"
```

In [issue #39](https://github.com/ordo-systems/keen-proxy/issues/39), the target appeared after this step. If it appears on your router, retry **Apply** in TPROXY mode. After a successful Apply, check that `/opt/sbin/iptables -w -t mangle -S KEENPROXY_UDP` shows a `-j TPROXY` rule for participating clients, then test UDP traffic from one of those clients. Manual module loading does not persist across reboot. If loading fails, capture its error and relevant lines from `dmesg | tail -30`. If Apply still fails, include the full Apply error and the reviewed diagnostic ZIP in your report. If you do not need transparent UDP interception, use the compatible (`redirect`) mode while investigating. Redact private addresses and kernel pointers before sharing command output.

## Download the diagnostic ZIP

1. Reproduce the problem and note the approximate time and time zone. Open **Diagnostics** in the web panel on your router.
2. Find **Diagnostics archive** near the top of the page, below **Build details** when shown. Choose **Download ZIP**. Open the downloaded `keenproxy-diagnostics.zip` and review its contents before sharing.

| File | What it contains |
| --- | --- |
| `README.txt` | Archive format and a summary of the privacy rules |
| `config.json` | A sanitized summary of applied settings, including routing, connections, and DNS policies. A preset pinned to a subscription server has `pinned: true`. `pin_blocked` is true only when the rule is enabled and the server is missing from that feed or the server or feed is disabled. This flag does not measure connectivity. The member ID is omitted. |
| `status.json` | Runtime state at export time, including build identity, interception, connection health, and active fallbacks |
| `journals/routes.jsonl`, `journals/audit.jsonl`, `journals/system.jsonl` | All readable records still retained by KeenProxy except panel-only client diagnostics, with one event per line |

The ZIP draws from both memory and disk, regardless of the filters, grouping, or time range selected in **Logs**. Older records may have rotated out. Draft changes are outside the archive.

In `config.json`, `interception_bypass` contains the count (`rule_count`) and ordered list (`rules`) of applied [native routing exceptions](user-guide.md#interception-bypass), including disabled rules. Each entry contains an `enabled` flag, the selected `protocols` (`tcp`, `udp`, or both), and an `interface` with the same alias used in the archive's LAN settings. An empty `interface` means all configured LAN interfaces. Rule names, source and destination addresses, and raw interface names are not exported.

When `iptables-restore` fails during Apply, look for **Configuration apply failed** in `journals/audit.jsonl`. `firewall_apply.restore` describes the failed attempt; `rollback_restore` describes a separate restore failure during rollback, if any. The ZIP records the exit code, whether `-w` was used, and, when reported, the input line number and known table, operation, chain, and jump target. A `commit` failure identifies a table, not a particular rule. For automatic recovery, `firewall.restore` describes a failed `iptables-restore`, while `firewall.insert` identifies a failed jump insertion and its exit code. The earlier probe is recorded separately in `firewall.before`. Raw errors remain in the local journal; the ZIP does not include rule arguments or raw stderr.

The export omits credentials, raw connection profiles, and free-form log messages. Names and addresses are removed or replaced with aliases that are consistent within one ZIP. Event times, ports, protocols, policies, and counts can still identify activity. Review the files before attaching them to an issue or sharing them privately.

For one journal as plain text on the router, open **Logs**, select **Routing**, **Audit**, or **System**, then choose **Download log** and a time range. The text export masks known secrets but can include readable domains, addresses, and log details. Use the ZIP for a support report covering all three journals.

**Download report** on the Diagnostics screen saves `keenproxy-diagnostics.json` with a status summary and results from any checks you ran for the selected connection. In the browser demo this report contains synthetic data, and ZIP download is available only in the router panel. For a restorable configuration, [download the full portable YAML and any required Native SRS files](user-guide.md#yaml-backups) and store them privately.

## What should a bug report include?

Include the expected and actual behavior, the running release and build details, router model and firmware, steps to reproduce, and the approximate time of the incident. Use a minimal synthetic configuration or attach a reviewed [diagnostic ZIP](#download-the-diagnostic-zip). Read [CONTRIBUTING](https://github.com/ordo-systems/keen-proxy/blob/main/CONTRIBUTING.md) and [SECURITY](https://github.com/ordo-systems/keen-proxy/blob/main/SECURITY.md).
