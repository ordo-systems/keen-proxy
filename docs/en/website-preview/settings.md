# Settings

Use the gear icon to open settings that affect the router, plus a few preferences that only affect your browser. On a narrow screen, choose the section from the dropdown.

## Find the right section

![Settings with the DNS section open and other sections in the navigation](../assets/screenshots/en-settings.png)

| Section | When to use it |
| --- | --- |
| [**DNS**](dns.html) | Choose resolvers and decide how intercepted DNS queries reach them. This section opens by default. |
| **Network and interception** | Choose client-facing **LAN** interfaces, **WAN** exclusions (`additional_wans`), interception mode, and **Native routing exceptions** (`interception_bypass`). Both **Compatible** (REDIRECT) and **Standard** (TPROXY) use the TCP REDIRECT port range; TPROXY adds eligible IPv4 UDP. The firewall backend (such as optional native nftables on OpenWrt) is separate from interception mode. A preliminary readiness check does not guarantee that Apply will succeed or that traffic will flow. |
| [**Panel access**](panel-access.html) | Change the panel address, token path or trusted networks. These settings require the token to apply; address and token path changes also need a service restart. Keep a working management path and don't trust guest networks. |
| **Country databases** | Check GeoIP status or open the database manager when a country rule needs an address check. |
| [**YAML configuration**](backup.html) | Export the applied configuration or preview a backup before loading it into the draft. **Download full YAML** includes `interception_bypass` rules and secrets — store it privately; **Redacted support YAML** omits secrets, the GeoSite URL, and the entire `interception_bypass` list and is not restorable. Portable exports preserve `lan.strict_ingress` but omit `lan.confirmed_lans`. |
| [**Updates**](updates.html) | Check, install or schedule releases on supported raw and package-managed installations (package installations do not offer panel rollback). Resolve any draft first. |
| **Language and theme** | Change the display in this browser without Apply. |
| **System** | Set **Log level for journal files** (`system.log_level`: `silent`, `error`, `warning`, `info`, `debug`, requires the panel token and takes effect without restart) to control what is written to disk, or adjust **Soft Go memory limit, MiB** only to address memory pressure (not a hard cap; lowering it can cost CPU and speed). |

## Native routing exceptions and LAN/WAN roles

Use **Settings → Network and interception → Native routing exceptions → Add exception** (`interception_bypass`) when a specific client needs native router access to a destination while keeping Split routing elsewhere. Unlike **Direct**, matching traffic skips the KeenProxy engine altogether, including its routing and block rules; the router handles forwarding, firewall, and NAT directly. UDP exceptions apply only in TPROXY mode, and port 53 still follows DNS settings.

In **Network and interception**, assign client-facing interfaces as **LAN** and mark standby or backup provider links as **WAN** (`lan.additional_wans`) under **Expert interface settings**. Compare your draft with the last applied ingress state shown in the panel (`ingress` and `ingress_reason`). If a legacy single-LAN bridge has an ambiguous on-link default route, adding a second LAN, an `additional_wans` entry, or changing the firewall backend ends the legacy exception (`lan.strict_ingress`). When offered, use **Review expert confirmation** → **Confirm in draft** (`lan.confirmed_lans`, requires the panel token) only after verifying on the router that the bridge serves local clients and not a provider uplink.

## Example: include a second LAN in Split routing

1. Make a [backup](backup.html). In **Network and interception**, keep the primary **LAN interface** and mark the second client-facing interface as **LAN**. Mark any standby provider links as **WAN** (`additional_wans`) and check whether the primary bridge needs expert confirmation before applying. Marking an interface as **LAN** tells KeenProxy where to intercept; it does not give the new network a policy.
2. Add or enable the separate IPv4 subnet in [Clients](clients.html) and choose **Split**. If using DNS interception across interfaces, check the [listener and firewall requirements](https://ordo-systems.github.io/keen-proxy/user-guide/#multiple-lan-interfaces) before applying. Do not select a WAN as an ingress interface.
3. Choose **Review changes** beside **Apply** to inspect added, changed, or removed settings across all screens (keys, subscription URLs, and raw profiles stay hidden), then choose **Apply**. From the second LAN, check a matching and an unmatched site using fresh connections. Compare the exits in [Logs](journal.html) and verify that the sites load.

## Handle a failed Apply or return to the previous setup

An Apply error leaves the draft available for correction. A warning that settings are live but not saved is different: wait for the warning to clear before restarting. If an update changed the configuration while you were editing, note your changes before reloading and re-entering them.

Before Apply, **Discard** resets the whole draft. After Apply, restore the previous interface, subnet and DNS settings as needed and apply again. Turning a subnet off alone does not remove its ingress interface or stop DNS interception there.
