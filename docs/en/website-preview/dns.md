# DNS

DNS looks up IP addresses for names. In **Settings → DNS**, choose who answers intercepted DNS queries and how KeenProxy reaches that resolver. The DNS route is separate from the route your browser or app takes afterward.

## Choose resolvers and a route

![DNS settings with primary and secondary servers and DNS route options](../assets/screenshots/en-settings.png)

Choose **Primary DNS** and optionally a different **Secondary DNS**. The secondary is for when the primary is unavailable. Use the provider list to choose a protocol and filtering policy, or choose **Custom DNS server** if you have the resolver's address. Additional servers are tried in order when servers don't respond. To return to just one resolver, remove all additional servers before clearing the secondary.

- **Direct** uses the configured resolvers without a tunnel or system fallback.
- **Via connection** uses an eligible connection or subscription and requires encrypted DNS (DoH or DoT). With **Strict: fail if unavailable**, DNS fails if the selected path is unavailable. **Allow encrypted direct fallback** lets KeenProxy retry the same encrypted servers directly instead.
- **Legacy (system fallback)** can use the router's resolver if the configured ones don't respond.

With **Via connection** and **Allow encrypted direct fallback**, you can separately enable unencrypted UDP fallback. It is off by default. In **UDP fallback server**, choose a provider or select **Custom DNS server** and enter its IP address and port. Then **Apply** the draft to use it for client queries that pass DNS filtering. KeenProxy uses it only if both encrypted paths fail at the transport level, not when a resolver returns a DNS error reply. Your ISP can read the names sent over this UDP leg. **Check DNS** can send its fixed `example.com` query in plaintext to the draft UDP resolver under the same failure conditions, even before **Apply**.

In the two explicit modes (**Direct** and **Via connection**), a resolver specified by hostname needs a **Bootstrap IP** so KeenProxy can reach it without first asking DNS for its address. The provider picker fills known addresses.

## Example: send intercepted DNS via an existing tunnel

1. With an eligible tunnel already applied, choose a DoH or DoT provider under **Primary DNS**, choose **Via connection**, select the tunnel, and keep strict mode if queries must fail rather than fall back to a direct path.
2. Choose **Check DNS**. It probes the DNS draft from the router without applying it and uses the applied tunnel settings. If it fails, check the selected profile, resolver protocol and Bootstrap IP before changing the failure policy.
3. Review the whole draft and **Apply**. On the affected device, look up a name not already cached and open the site. Check [Diagnostics](diagnostics.html) for the configured path. Neither one probe nor a page load proves there are no leaks; see [how to trace DNS traffic](https://ordo-systems.github.io/keen-proxy/network-flow/#how-to-trace-one-request).

## Fix a local DNS loop or undo a change

If KeenProxy sends a LAN resolver's queries back to that resolver, open **Advanced settings → Bypass DNS interception for source IPs**, enter the resolver's own IPv4 address (not its upstream), and apply. Remove the entry and apply again to restore interception. The encrypted-DNS controls cannot stop every app's DoH or cover IPv6. See the [full DNS guide](https://ordo-systems.github.io/keen-proxy/routing/#dns) before relying on them.

Use **Discard** to undo a pending draft. If the DNS settings are already live, restore the previous resolvers, route and fallback settings, then **Apply** and retry from the device.
