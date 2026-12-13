# Get started with KeenProxy

KeenProxy runs on your router and lets you choose which traffic goes through a VPN or proxy and which goes out as usual. For your first test, send one site's traffic through a tunnel from one laptop and check that another site still goes directly.

## What goes through the tunnel?

A VPN tunnel is a connection to another server that carries traffic on your behalf. With WireGuard, the traffic carried inside the tunnel is encrypted between the router and the VPN server. The server then connects onward to the website. KeenProxy decides which traffic to send there; it does not give you a VPN account or a server. Get a working client profile, meaning the settings and credentials for connecting to an existing server, before trying the first rule.

Think of the setup as three choices: a **connection** says where to send traffic, a **rule** says what to match, and a **client policy** says which device takes part. **Split** routing uses the rules and sends unmatched traffic directly, without the KeenProxy tunnel. It is not a privacy guarantee: normal interception covers eligible IPv4 traffic, not IPv6, and [DNS](dns.html), the service that looks up addresses for site names, is configured separately.

## Pick the guide for your router

1. [Check the requirements](requirements.html). Check the model, memory and storage before installing anything.
2. On Keenetic or Netcraze, [prepare Entware](prepare.html), then [install KeenProxy](install.html). Entware adds software packages to the router. On OpenWrt, follow the [native installation guide](openwrt.html) instead; it does not use Entware.
3. [Sign in to the panel](first-login.html), then [route one site on one laptop](first-rule.html). Keep the test small before changing a whole network.

## Try it without changing your router

Follow the [demo walkthrough](demo.html): open **Connections → Clients**, expand **Main LAN**, and change only `nas.local` from **Split** to **Full tunnel** using **Finland WG**. Choose **Apply**, then look for the change in **Logs → Audit**. It affects only the demo and resets when you reload. The demo does not connect to your router or test real traffic. Use the sample data only; never enter real VPN settings or a panel token.

![KeenProxy Overview showing sample devices' traffic and connection status](../assets/screenshots/en-overview.png)
