# Route a streaming app on your TV

If you want to try a tunnel for one TV app while leaving the rest of the household alone, start with **Split** routing. You'll need a working [connection](connections.html), a TV connected to a LAN that KeenProxy intercepts, and at least one known service hostname or a relevant [preset](presets.html). Start from a setup with no other Split devices or active Split subnets.

## Add the app's rule and find the TV

1. In **Rules → Whitelist → Domain and IP groups**, choose **Add group**. Name it `TV test`, set **Connection** to your tunnel, and choose **Save to draft**. Expand the group, choose **Add entries**, enter the service hostname without a URL path, and choose **Save**. `video.example.com` is a placeholder, not a streaming endpoint. If you add a new preset group instead, confirm that it points to your tunnel; don't change an existing shared group for the test.
2. Go to **Connections → Clients**. Compare the TV's current IPv4 or MAC address from its network settings with the device row. If it is missing, wake it, reconnect it to the LAN, and use **Refresh devices and LANs**. If you moved it from Wi-Fi to Ethernet, look for the address of the connection it uses now.
3. In the **TV row**, note the previous settings, then enable participation and choose **Split**. Leave the subnet row alone and double-check that no other device uses Split, even by inheritance. A normal group is not restricted to the TV: anyone using Split can match it. Review the shared draft, then choose **Apply**.

![Demo Clients page showing the TV's own Split policy in its device row](../assets/screenshots/en-clients.png)

## Play something and check the route

Close and reopen the app, start playback, and look in **Logs → Routing** for the TV's source IP. Check that the service connection matched the group and used your tunnel. Try another app you want to leave alone: an intercepted connection that matches no group should go **Direct**. A route entry doesn't prove that a stream played.

## If the app opens but video won't play

1. Check that the TV is still participating in **Split** mode and that the group is enabled and points to your tunnel.
2. Compare the TV's entries in **Logs → Routing** when you open the app and when you press Play. Login, menus, and playback can use different hostnames. A content delivery network (CDN) is a set of servers that delivers videos and other files, often for many services. Adding a whole range of its IP addresses can send unrelated traffic through the tunnel too. Check which hostname playback uses before widening the rule.
3. If playback already shows the expected tunnel, check the connection in [Diagnostics](diagnostics.html). The service may reject connections from that tunnel. If you briefly try [Full tunnel](full-tunnel.html) for comparison, it changes the route for all eligible connections from the TV, not just this app.

## Optional: interception limits

KeenProxy doesn't intercept IPv6 application traffic. TPROXY adds interception for eligible IPv4 UDP. Both REDIRECT and TPROXY reject forwarded IPv4 UDP/443 from participating devices, except for router port forwards. See [what KeenProxy intercepts](traffic.html) for details.

## Put it back

Turn off the new group and restore the TV's previous settings. If it used to inherit its route, use **Reset to network settings** (or **Reset to NDMS or network** if shown). Choose **Apply**, then reopen the app and check playback. Turning participation off does not disable the separate [DNS interception](dns.html).
