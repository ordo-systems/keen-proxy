# Ask for help without exposing private data

A useful report shows what went wrong, when, and how to see it again. It does not need your panel token, connection links, or full configuration.

## Write down what happened

1. Note the running release, Full/Lite variant, architecture and commit if available. Copy the build information from **Diagnostics → Build details**. Give the router model and firmware version, and say whether you use Entware or native OpenWrt. Leave out serial numbers and device identifiers.
2. Record the expected result and the actual result. Include the approximate time and time zone, the last relevant change, and whether it affects one device, all devices, or only one app or site. Use names such as `test-client` and `site.example` where real names are not needed.
3. Give short steps to reproduce it and the checks you ran. Say separately whether DNS resolved, what exit the route selected, and whether HTTPS or a transfer succeeded. Quote only the relevant error, with secrets removed. If you cannot repeat the problem safely, describe the original event instead.

## Download and review diagnostics

1. In the actual router panel, open **Diagnostics → Diagnostics archive → Download ZIP**. If **Build details** appears, the archive section is below it.
2. Open `keenproxy-diagnostics.zip` locally. It draws from both memory and disk journals (regardless of panel filters or time range) and contains sanitized summaries of applied settings (`config.json`) and runtime state (`status.json`), plus readable retained Routing, Audit, and System entries. In `config.json`, presets pinned to a subscription server record `pinned` and `pin_blocked` (without the member ID), and `interception_bypass` records rule counts, `enabled`, `protocols`, and aliased interfaces (without rule names or addresses). `journals/audit.jsonl` also records sanitized firewall evidence (`firewall_apply.restore`, `rollback_restore`, `firewall.restore`, `firewall.insert`, `firewall.before`) without rule arguments or raw stderr. The ZIP does not include draft changes or panel-only TCP dial-failure rows with client IPs. The browser demo cannot export this archive.
3. The ZIP omits credentials, raw profiles, and free-form log messages, but timing, ports, protocols, policies and counts may still reveal activity. Review it before sharing, even privately. If it contains more than you can safely disclose, share only the relevant reviewed excerpts.

![Diagnostics in the English panel](../assets/screenshots/en-diagnostics.png)

**Download report** is a separate JSON export of status and any connection checks you ran. Plain-text journals can still show domains, addresses and log details even when known secrets are masked. Review either export before sharing. Neither is a replacement for a [private backup](backup.html).

## Remove private details before you post

- Never attach a full YAML backup, raw connection profile or subscription URL. Leave out panel tokens, passwords, private keys, session cookies, device IDs and screenshots showing credentials.
- Replace personal hostnames, addresses, MAC addresses and network names with consistent aliases. Review terminal output, filenames and screenshots as well as the report text. Use a minimal synthetic example instead of editing your live configuration for a report.
- If you cannot verify that an attachment is safe, leave it out. A short description is enough to start.

## Choose where to send it

For an ordinary bug, search [GitHub Issues](https://github.com/ordo-systems/keen-proxy/issues) for the symptom and release first. If you open an issue, attach only reviewed material you are comfortable making public. For a suspected vulnerability, follow the [security reporting policy](https://github.com/ordo-systems/keen-proxy/blob/main/SECURITY.md). Use private vulnerability reporting if available; otherwise ask for a private channel without disclosing the vulnerability or credentials in public.
