# Reuse a VPN that's already on the router

If your router already has a working VPN client, KeenProxy can send selected traffic through its interface without importing the VPN keys again. You'll need to know which interface belongs to that VPN. Keep access to the router's own settings in case you need to bring the tunnel up there.

## Add and test the router connection

1. In **Connections**, choose **Add → VPN on the router → Continue**.
2. Choose the existing tunnel under **Router VPN interface** and give the profile a recognizable name, such as `Router VPN test`. If the VPN is missing, check that it is configured and running on the router. **Advanced mode** shows other interfaces, including LAN and WAN. Use it only if you know the exact interface to select.
3. Choose **Validate parameters**, check the interface name in the review, then choose **Save to draft**. Review the shared draft and choose **Apply**. This creates a routing target; it neither starts the VPN nor assigns any device to it.
4. In **Diagnostics**, select the new profile and choose **Run checks**. An interface shown as up, or a successful parameter check, doesn't prove it can carry the test traffic.

![Connection wizard with the VPN on the router option at the bottom](../assets/screenshots/en-wizard.png)

## Try it on one device

Follow [Use one tunnel for a device](full-tunnel.html), selecting the new router VPN as **Connection**. Don't turn on participation for the whole subnet. Try an actual site from the device and look for the router VPN in **Logs → Routing**. If the route is selected but the site doesn't load, check the VPN and its internet routes in the router's settings.

KeenProxy uses the selected interface for traffic assigned to this profile. Assigning it to a single device leaves other devices' settings and the router's own VPN policy alone. [DNS routing](dns.html) is separate; don't assume an interface that carries application traffic is eligible to carry KeenProxy DNS.

## Undo the test

Restore the device's previous policy and **Apply**. To delete the profile, first remove or replace any other references to it, then use the trash button on its card in **Connections** and **Apply**. This does not turn off or remove the VPN from the router.
