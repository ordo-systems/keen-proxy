# Settings

Use the gear icon to open settings that affect the router, plus a few preferences that only affect your browser. On a narrow screen, choose the section from the dropdown.

## Find the right section

![Settings with the DNS section open and other sections in the navigation](../assets/screenshots/en-settings.png)

| Section | When to use it |
| --- | --- |
| [**DNS**](dns.html) | Choose resolvers and decide how intercepted DNS queries reach them. This section opens by default. |
| **Network and interception** | Choose the client-facing interfaces and interception mode. **Compatible** (REDIRECT) handles application TCP; **Standard** (TPROXY) adds eligible UDP. A preliminary readiness check does not guarantee that Apply will succeed or that traffic will flow. |
| [**Panel access**](panel-access.html) | Change the panel address, token path or trusted networks. These settings require the token to apply; address and token path changes also need a service restart. Keep a working management path and don't trust guest networks. |
| **Country databases** | Check GeoIP status or open the database manager when a country rule needs an address check. |
| [**YAML configuration**](backup.html) | Export the applied configuration or preview a backup before loading it into the draft. Store the full export privately; the redacted support export is not restorable. |
| [**Updates**](updates.html) | Check, install or roll back a release using the update controls. Resolve any draft first. |
| **Language and theme** | Change the display in this browser without Apply. |
| **System** | Adjust **Soft Go memory limit, MiB** only to address memory pressure. It is not a hard cap; lowering it can cost CPU and speed. |

## Example: include a second LAN in Split routing

1. Make a [backup](backup.html). In **Network and interception**, keep the primary **LAN interface** and add the second client-facing interface under **Additional ingress interfaces**. This tells KeenProxy where to intercept; it does not give the new network a policy.
2. Add or enable the separate IPv4 subnet in [Clients](clients.html) and choose **Split**. If using DNS interception across interfaces, check the [listener and firewall requirements](https://ordo-systems.github.io/keen-proxy/user-guide/#multiple-lan-interfaces) before applying. Do not select the WAN as an ingress interface.
3. Review the shared draft and **Apply**. From the second LAN, check a matching and an unmatched site using fresh connections. Compare the exits in [Logs](journal.html) and verify that the sites load.

## Handle a failed Apply or return to the previous setup

An Apply error leaves the draft available for correction. A warning that settings are live but not saved is different: wait for the warning to clear before restarting. If an update changed the configuration while you were editing, note your changes before reloading and re-entering them.

Before Apply, **Discard** resets the whole draft. After Apply, restore the previous interface, subnet and DNS settings as needed and apply again. Turning a subnet off alone does not remove its ingress interface or stop DNS interception there.
