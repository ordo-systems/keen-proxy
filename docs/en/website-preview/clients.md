# Clients

Use Clients to decide which devices and networks take part in application traffic interception. A subnet policy is the default for its devices; set a device override when one of them needs different behavior.

## Read a network and its device rows

![Clients showing networks and individual device policies](../assets/screenshots/en-clients.png)

Open **Connections → Clients** and expand the subnet. Use the current IPv4 or MAC address to identify a device if the discovered name is missing or unclear. Refreshing discovery does not create live policy. Enabling a subnet, by contrast, can affect devices that have not yet appeared in the list.

- **Split** uses [rule groups](rules.html). Unmatched intercepted traffic goes **Direct**.
- **Full tunnel** sends intercepted application traffic to a selected connection or subscription after global checks. See [Full tunnel](full-tunnel.html).
- **Not included** takes the device out of application interception; it is not an internet block and does not turn off DNS interception. Changing a mode or target while participation is off does not turn it on.

## Example: keep Split for the home network, but use one exit for a TV

1. On an already participating **Split** subnet, expand the list and find the TV by its current address. Leave the subnet row alone. In the TV row choose **Full tunnel** and select an applied connection. Check that the TV participates.
2. Review the shared draft and **Apply**. Start a fresh request on the TV. Compare its source and exit in [Logs → Routing](journal.html) with a fresh request from another device on the subnet; then check that the TV app still works.
3. Before Apply, **Discard** drops the edits. After Apply, choose **Reset to network settings** in the TV row, or **Reset to NDMS or network** if sync is configured, then **Apply**. Reset returns the device to its current inherited policy, not necessarily the policy it had when you first added it.

## If a device or subnet is missing

Refresh discovery before adding a device manually. If an override is marked inactive, check for conflicting learned IP or MAC addresses. Use **Add device** for a manual entry, or **New network** to enter a subnet from the router's settings. A manual subnet does not add its interface to ingress or change DNS. Check [Network and interception](settings.html) if the devices are on a separate LAN or a router VPN server.

On supported Keenetic setups, **NDMS profile sync** can choose Split groups according to the policy assigned to a device in the router. It reads assignments; it does not edit them. A manual device policy can override sync, and some NDMS devices may not participate even on an included subnet. See [NDMS and subnet inheritance](https://ordo-systems.github.io/keen-proxy/user-guide/#ndms-subnet-inheritance) before combining them.
