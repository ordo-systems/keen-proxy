# Connections

A connection is an exit KeenProxy can send traffic through. Add or edit it here, then pick it in a rule or a client policy. Adding an exit alone does not route your devices through it.

## Choose how to add a connection

![Connections screen with a selected profile and its failover section](../assets/screenshots/en-connections.png)

In **Connections**, choose **Add**. Use **File** if you have a client export, **Link** for a supported single-server link, or **Manual** if you were given individual fields. Available methods depend on the protocol. When importing VLESS or Trojan links that use REALITY, KeenProxy ignores the `spx` (SpiderX) path parameter and does not implement SpiderX. **Other protocols · JSON** is for a sing-box outbound or endpoint, not for importing a whole router setup. For an existing router tunnel choose [**VPN on the router**](router-vpn.html); KeenProxy uses the selected interface but does not configure or start the tunnel. For a provider's list of servers use [Subscriptions](subscriptions.html) instead.

![New connection wizard with protocol and import method choices](../assets/screenshots/en-wizard.png)

## Example: add a WireGuard profile from a file

1. Choose **WireGuard → File → Continue** and upload your provider's single-peer client `.conf` in your own router panel. The file contains private keys; don't use it in the demo or in a support report.
2. Name the profile, for example `Work tunnel`. Choose **Validate parameters** and check the detected protocol and endpoint, then **Save to draft**. This checks the settings, not whether the server is reachable. The file’s DNS and routes do not replace KeenProxy’s settings.
3. Review the shared draft and choose **Apply**. Select the applied profile in [Diagnostics](diagnostics.html) and choose **Run checks**. Then follow [First rule](first-rule.html) to assign and verify traffic from one device.

## Edit, pause or replace an exit

Use the pencil button to edit the selected profile. **Failover** assigns the next backup and shows the inherited chain. **Connect through** on supported profiles instead carries the connection to its server over another tunnel or interface; it is not failover. See [Failover](failover.html) and the [supported connection combinations](https://ordo-systems.github.io/keen-proxy/user-guide/#vless-over-amneziawg) before using either.

The **On**/**Off** switch keeps the profile and all references. After Apply, an off profile stops running and traffic assigned to it uses its enabled fallback chain or is blocked if none is available. It does not go **Direct** unless that fallback was explicitly set; [DNS](dns.html) has its own failure policy. **Traffic by host** ranks destinations for the selected connection by received traffic since startup; it does not explain why a rule picked that exit.

Before Apply, **Discard** drops the whole draft. After Apply, restore the previous settings or switch the profile back on and apply again. Before deleting, move any references in rules, clients, DNS, **Failover**, and **Connect through** to another target.
