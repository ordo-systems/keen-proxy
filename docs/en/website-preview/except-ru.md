# Send everything except Russia through a tunnel

If you normally want Russian destinations to go direct and other internet traffic to use a tunnel, try a country rule on one device first. Start from the [first-rule setup](first-rule.html): you need a working tunnel, only the test device in **Split** mode, and a loaded country database in **Diagnostics**.

## Add the country rule

1. In **Rules → Whitelist**, find **Countries and categories** and choose **Add country rule**.
2. Keep `RU` enabled in **Countries** and leave **All except these** selected. In **Connection**, explicitly choose your working tunnel. Make sure the group itself is on.
3. In **Connections → Clients**, confirm that your test device is participating in **Split** mode, not **Full tunnel**. For a one-device test, do not proceed if other devices already use **Split**, including through a subnet policy. The country group can affect them even if you leave their settings unchanged.
4. Review any other pending edits, then choose **Apply**. This activates the entire shared draft.

![Country rule with RU excluded and a demo tunnel selected](../assets/screenshots/en-countries.png)

## Know what the exception matches

The rule looks at the destination IP, not the site's language or domain suffix. **All except these** means “doesn't match `RU`,” so even an address the database doesn't recognize can match the rule. A `.ru` site hosted outside Russia can use the tunnel. A CDN can also give the same site different addresses over time.

Excluding `RU` from this rule does not force those destinations to go **Direct**. Global blocks and earlier [Split matches](rules.html), such as your first domain rule, still take priority. If no rule matches, Split goes **Direct**. This rule only applies to intercepted IPv4 application traffic; it doesn't cover IPv6 or change your [DNS route](dns.html).

## Verify both paths and undo if needed

1. If **Diagnostics** shows no country database loaded, check the enabled sources in **Rules → Country databases** and wait for an enabled source to load before relying on the rule.
2. From the test device, open fresh connections to two sites not covered by other rules. In **Logs → Routing**, check their destination IPs. Use **Check an address** in **Rules → Country databases** to find one classified as `RU` and one as a different country. If sources disagree, the first enabled database that knows the address takes priority.
3. Check that the non-`RU` connection matched your country rule and selected the tunnel, while the `RU` connection went **Direct**. Make sure both sites load. If a route differs, check which rule won and whether the site used another IP. Demo entries are synthetic and don't prove real routing.

Before applying, **Discard** clears the whole draft. After applying, switch off the country group in **Rules → Whitelist** and choose **Apply** again. The earlier rules and device policies stay in place.
