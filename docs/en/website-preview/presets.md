# Route a service with a preset

If a service uses several domains and you don't want to collect them by hand, start with a preset. This example uses the bundled Steam list and a working [connection](connections.html). Start from the [one-device setup](first-rule.html) so you can test without changing routes for the rest of the household.

## Preview and add the list

1. Open **Rules → Presets**. Search for `Steam` in **All presets** and open its name to see the domains and any IP ranges. The static demo has a sample catalog, not the full list.
2. Set **Route for new rules** to your tunnel. On the Steam row choose **Preview**, review the changes, and choose **Load into draft**. If the preset is already installed, **Open rule** shows its current target and **Preview update**; don't change a shared rule just to try it out.
3. In **Rules → Whitelist**, find the new group and confirm that it is enabled and points to the right connection. In **Connections → Clients**, check that only your test device uses **Split**, including any devices that inherit it from a subnet. The group is not tied to the device you test with.
4. Review the shared draft and choose **Apply**.

![Demo whitelist showing where to inspect a group's entries and connection](../assets/screenshots/en-rules.png)

## Check the route and the service

On the test device, open a fresh connection to a domain in the list, such as `store.steampowered.com`. In **Logs → Routing**, look up the device's source IP and check the matching group and outbound connection. Then try the actual feature you care about. The store loading doesn't tell you whether a download or a multiplayer session works.

If another group won, check [rule priority](rules.html). If only part of the service works, check the failed request: the preset may not include its destination, and IP ranges can match traffic from other services too. The list doesn't change what KeenProxy can intercept: it does not cover IPv6, and eligible application UDP requires TPROXY.

## Pin a preset to one subscription server

If an installed preset targets a [subscription](subscriptions.html), open **Rules → Presets → Open rule**, choose the subscription, select a specific server instead of **Whole subscription**, and choose **Apply**. Reordering or renaming that server in the feed keeps the pin as long as its ID stays the same.

If the pinned server disappears from the feed or the server or subscription is disabled, the rule shows a warning (reported as `pin_blocked` in the diagnostic ZIP) and blocks only matching traffic rather than falling back to another server or **Direct**. To restore normal feed selection, choose **Whole subscription** (or pick another available server) in **Open rule** and **Apply**. Changing the rule's target clears the pin.

## Keep it as-is or undo

Leave **Update with new app versions** off if you want to review future catalog changes yourself. To undo the new rule before applying, use **Discard** (it clears the whole draft). After applying, switch off the new group under **Rules → Whitelist** and choose **Apply** again. Other rules still apply.
