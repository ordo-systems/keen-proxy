# Overview

Start here when you want to know whether KeenProxy is running, which connections are answering, or what changed after you applied a rule.

## Read the dashboard

![Overview with resource usage, a traffic chart and sample connections](../assets/screenshots/en-overview.png)

- **Routing is running** means the interception firewall is reported active. It does not mean every device participates or every tunnel works. **Needs attention** opens [Diagnostics](diagnostics.html). On Keenetic, a separate module warning can point to missing kernel support for TPROXY or managed updates. On OpenWrt, native nftables interception is optional; the default is iptables.
- The CPU and RAM row covers the whole router. The **KeenProxy** row shows the process's share of router CPU time and its resident memory. If the router is busy but KeenProxy usage is low, look at the router as a whole before changing KeenProxy settings.
- **Traffic through configured connections** combines observed traffic for those connections, excluding **Direct** and **Block**. A quiet graph can mean no one is using the tunnels. It is not a view of all router traffic or a leak test.
- Select a connection to see its periodic checks and **Active connections** count. These checks use HTTP, not ICMP ping. A good result does not verify HTTPS, transfer, or the route taken by your device. A release notice takes you to [Updates](updates.html), where supported raw and package-managed installations handle upgrades (package installations do not offer panel rollback).

## Example: the tunnel looks idle after a rule change

1. Make sure the shared draft was applied. **Overview** uses applied settings; pending changes on other screens are not a live test.
2. From the device covered by the rule, open a fresh connection to a site that should use the tunnel. Look for activity, then check the device and site in [Logs](journal.html) to see which route was selected.
3. If the route is correct but the site fails, use [Diagnostics](diagnostics.html) to test the applied profile. If the route is wrong, check [Clients](clients.html) and [Rules](rules.html) before changing the profile.

Viewing the dashboard does not change settings. To undo the rule you were testing, **Discard** a pending draft, or restore the previous rule or device settings and **Apply** again if they are already live.
