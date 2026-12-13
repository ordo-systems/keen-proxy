# Try KeenProxy in your browser

Open the [public browser demo](https://ordo-systems.github.io/keen-proxy/demo/) to explore the panel before installing anything. It comes with sample devices, rules, and connections. You do not need a router, a VPN account, or a token.

## Find your way around

Start on **Overview**: the traffic and resource charts are simulated. Open **Connections** to see example profiles such as **Finland WG**, then visit **Rules → Whitelist** to see how groups associate domains or countries with a connection. Change the language from the toolbar if needed.

## Change the policy of one sample device

1. Open **Connections → Clients** and expand **Main LAN**. Find `nas.local`. It starts in **Split**, inherited from **Main LAN**. Split uses rules to choose which traffic goes through a tunnel.
2. In the `nas.local` row, change **Routing mode** to **Full tunnel** and select **Finland WG** under **Connection** if it is not already selected. Leave the other devices alone. This is a draft change.
3. Choose **Apply**. The setting is applied only to the demo. In **Logs → Audit**, look for a new entry for the configuration change. It confirms the demo accepted the draft, not that any traffic passed through a tunnel.

## Reset and decide what to do next

Reload the demo page to restore its sample configuration and clear your changes. To undo just the device override without reloading, choose **Reset to network settings** in the `nas.local` row, then choose **Apply** again.

Use only the supplied examples. Do not enter real panel tokens, proxy or subscription links, or VPN keys and configuration files. The demo does not contact your router or a VPN server, send DNS queries, or run real connectivity checks. Use it to learn the workflow, not to check whether a site or tunnel works on your network.

Ready to install? Check the [requirements](requirements.html) for your router first.
