# Clients

Use Clients to decide which devices and networks take part in application traffic interception. A subnet policy is the default for its devices; set a device override when one of them needs different behavior.

## Read a network and its device rows

![Clients showing networks and individual device policies](../assets/screenshots/en-clients.png)

Open **Connections → Clients** and expand the subnet. The panel shows the first available name: your KeenProxy label, the router label (`router_label`, matched by MAC and skipped on OpenWrt), a DHCP or local DNS hostname, or the IP/MAC address. Click a column heading or use the sort menu to sort devices within each network; **Default order** restores the original view without Apply. Refreshing discovery does not create live policy. Enabling a subnet, by contrast, can affect devices that have not yet appeared in the list. Applied and uniquely discovered client names also appear alongside source IPs in [Logs → Routing](journal.html) (in the panel only, not in journal files or exports).

- **Split** uses [rule groups](rules.html). Unmatched intercepted traffic goes **Direct**.
- **Full tunnel** sends intercepted application traffic to a selected connection or subscription after global checks. See [Full tunnel](full-tunnel.html).
- **Not included** takes the device out of application interception after **Apply**; it is not an internet block and does not turn off DNS interception. Changing a mode or target while participation is off does not turn it on. For a **Not included** device without a static IP, Apply checks completed ARP entries on eligible ingress interfaces (Apply is rejected if ARP cannot be read; if no entry exists yet, the exclusion activates once an address is learned). In multi-LAN mode, a learned **Full tunnel** or **Split** override becomes inactive when an IP is shared across MACs or a MAC has multiple IPs, whereas a learned **Not included** override still applies to each learned IPv4 address for that MAC on its observed ingress interface.

## Direct source address binding

In a network header or a device row, choose **Direct source addresses** to select the router-side IPv4 or IPv6 source address (`direct_source_ipv4`, `direct_source_ipv6`) for intercepted traffic routed **Direct**. A device defaults to **Inherit from network** (or system selection if no network matches); choose **System default** (`system` in YAML) on a device to override a network binding for that address family.

If two active policies share the same LAN IPv4 address with conflicting Direct sources, **Apply** rejects static conflicts, and post-Apply discovery conflicts cause KeenProxy to reject traffic for that IP until resolved. When explicit Direct source bindings are configured, membership changes from **Apply**, ARP discovery, or NDMS sync can restart the embedded routing engine and briefly quarantine affected LAN IPv4 addresses (closing tracked TCP connections and dropping TPROXY UDP) until the updated policy and interception rules are in effect. If the bound router address disappears, affected Direct connections fail rather than falling back to system selection.

## Example: keep Split for the home network, but use one exit for a TV

1. On an already participating **Split** subnet, expand the list and find the TV by its current address. Leave the subnet row alone. In the TV row choose **Full tunnel** and select an applied connection. Check that the TV participates.
2. Review the shared draft and **Apply**. Start a fresh request on the TV. Compare its source and exit in [Logs → Routing](journal.html) with a fresh request from another device on the subnet; then check that the TV app still works.
3. Before Apply, **Discard** drops the edits. After Apply, choose **Reset to network settings** in the TV row, or **Reset to NDMS or network** if sync is configured, then **Apply**. Reset returns the device to its current inherited policy, not necessarily the policy it had when you first added it.

## If a device or subnet is missing

Refresh discovery before adding a device manually. If an override is marked inactive, check for conflicting learned IP or MAC addresses. Use **Add device** for a manual entry, or **New network** to enter a subnet from the router's settings. A manual subnet does not add its interface to ingress or change DNS. Check [Network and interception](settings.html) if the devices are on a separate LAN or a router VPN server.

On supported Keenetic setups, **NDMS profile sync** can choose Split groups according to the policy assigned to a device in the router. It reads assignments; it does not edit them. A manual device policy can override sync, and some NDMS devices may not participate even on an included subnet. When a usable NDMS read shows a device has left its previous bound policy, KeenProxy can quarantine its address while updating and will not reinstate the old policy if a later NDMS poll is unreadable. See [NDMS and subnet inheritance](https://ordo-systems.github.io/keen-proxy/user-guide/#ndms-subnet-inheritance) before combining them.
