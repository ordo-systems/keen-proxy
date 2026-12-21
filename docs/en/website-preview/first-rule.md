# Route one site through WireGuard on one laptop

You'll set up a connection to an existing WireGuard server and use it for one site on a test laptop. A second site should still go directly. You'll check both decisions on the router, not just whether the sites open.

## Start with a clean setup

[Sign in to the panel](first-login.html) on a fresh setup with no routing groups and no devices or subnets in **Split** mode. A subnet is a range of local addresses, such as the one used by your home Wi-Fi. Connect the laptop to your main LAN and check that both test sites open before making changes.

Get a working WireGuard client `.conf` file with one peer, the server the router will connect to. Use the file issued by your VPN provider or server administrator. A profile holds the settings and keys needed to set up a tunnel; KeenProxy does not create an account or provide a server. Keep that file private. If you have a provider feed instead of a `.conf`, see [Subscriptions](subscriptions.html). If your router already runs the VPN, see [VPN on the router](router-vpn.html).

## Import the WireGuard connection

1. In **Connections**, choose **Add → WireGuard → File**, then **Continue**.
2. Select your `.conf` file and give the profile a recognizable name, such as `Laptop test WG`. Choose **Validate parameters**.
3. Check that the review shows the server you expect, then choose **Save to draft**. This checks the settings, not the server's reachability. Use your own panel for real credentials, not the browser demo.

![Connection creation wizard in the browser demo](../assets/screenshots/en-wizard.png)

## Tell KeenProxy which site to route

A group contains the destinations to match and tells KeenProxy which connection to use for them.

1. Open **Rules → Whitelist**. Under **Domain and IP groups**, choose **Add group**.
2. Name it, select your WireGuard profile in **Connection**, and choose **Save to draft**.
3. Expand the new group and choose **Add entries**. Enter the site's domain name, such as `example.com`, without `https://` or a page path. Choose **Save**. A domain entry also matches its subdomains, but not unrelated domains the site might load.

![Domain and IP groups in the browser demo](../assets/screenshots/en-rules.png)

## Include only your test laptop

1. In **Connections → Clients**, expand the laptop's subnet. Use the laptop's current IPv4 address (its local network address) or MAC address (the identifier its network adapter is using on this network) to identify its row. If it is missing, reconnect it to the LAN and use **Refresh devices and LANs**.
2. In the **laptop's row**, choose **Split** and turn on participation. Do not turn on the subnet. **Split** uses the rule groups; **Full tunnel** uses the selected default connection instead.
3. Before applying, check whether any other devices already use **Split**, including through a subnet policy. A new group can affect them even if you leave their settings unchanged. For a one-laptop test, proceed only if no other device uses Split. Choose **Review changes** next to **Apply** to inspect pending additions, edits, and removals across all screens, then choose **Apply**: it activates the entire shared draft, including edits from other screens.

![Client policies and participation switches in the browser demo](../assets/screenshots/en-clients.png)

With just this rule, matching intercepted IPv4 traffic goes through WireGuard and unmatched Split traffic goes **Direct**, without the KeenProxy tunnel. IPv6 is outside this interception, and the laptop's participation switch does not turn [DNS interception](dns.html) on or off.

## Check the connection and the laptop's route

1. In **Diagnostics**, select the applied WireGuard profile and choose **Run checks**. Look at HTTPS and the transfer result to see if the profile works by itself.
2. From the laptop, open fresh connections to the site in the rule and to a second site outside that domain. Check that both pages load.
3. In **Logs → Routing**, look for the laptop's source IP, which identifies where the request came from. The first site should show your rule and WireGuard profile; the second should show **Direct**. The journal only shows the route selected, not whether the page loaded. An arbitrary IP-check site is not a useful substitute: if it is not in the group, it can legitimately go direct.

## If it does not work, or you want to undo it

If the profile check fails, check the WireGuard file with its provider or administrator. If the check passes but the route is wrong, confirm that **Apply** succeeded, the laptop participates in **Split**, and its journal entry matches the domain you added. If there is no entry, check that the laptop is on the expected LAN, interception is active in **Diagnostics**, and you are testing IPv4. See [Site problems](site-problems.html) for more checks.

Before applying, **Discard** drops the entire draft, not just this rule. After applying, turn off the new group. In the laptop's row, choose **Reset to network settings** if available; otherwise turn off participation for the laptop. Review the draft and choose **Apply** again. The WireGuard profile remains available; this stops the test routing, not the installation.

Once both paths work, try [Everything except Russia](except-ru.html) on the same laptop.
