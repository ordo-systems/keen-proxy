# When a site fails, takes the wrong route, or runs slowly

Start with one affected device and one request. A working DNS lookup, a matching route, and a successful transfer are separate results.

## Trace a fresh request

1. Note the time and which device and network you are testing. Compare with another site on that device and, if possible, with the same site on a working device on the same network.
2. Verify active interception in **Diagnostics**. Close and reopen the affected app or browser tab and repeat the request so you have a new attempt to look for.
3. In **Logs → Routing**, look near that time for the test client and destination. Check the matched rule and outbound. If there is no entry, clear the view filters before concluding anything. The request might not have reached KeenProxy, or it may never have made a connection because name resolution failed.

![Routing journal in the English panel](../assets/screenshots/en-journal.png)

## The site shows a DNS error or no address

Check which [DNS upstream and route](dns.html) are applied, whether the selected connection is available, and whether a DNS filter blocked the domain. In **Logs → Audit**, look for direct DNS fallback or `udp-fallback` events (if optional unencrypted UDP fallback is enabled, KeenProxy logs when live DNS starts trying `udp-fallback` after transport failures on both encrypted paths and when an encrypted path recovers; the event alone does not prove the UDP resolver answered). A working application tunnel does not prove that the configured resolver works through it.

If only one browser or app is affected, check whether it uses its own encrypted resolver or a cached answer. Compare with a fresh request through the device's normal DNS path. Do not turn off DNS protection network-wide as a test. If a filter blocked a trusted site, inspect the matching entry and use a narrow exception only if you intend to allow it. A filter-list exception does not override a manual block group.

## The site goes direct, is blocked, or uses the wrong connection

1. In [Clients](clients.html), confirm that the device and its subnet use the intended policy. A device override takes precedence over its subnet policy. If a device's IPv4 address just changed or left a Direct source binding or NDMS policy, KeenProxy can temporarily quarantine that address at the engine listeners until recovery puts the new policy in effect.
2. In [Rules](rules.html), check that the group and matching entry are enabled and applied. In Split, unmatched traffic goes **Direct**, and the first matching active group in a routing phase wins. A **Direct** rule cannot override a global block. **Full tunnel** chooses the client policy's target after global checks, not a normal Split rule. If a subscription, Native SRS, or GeoSite download failed with `destination is not allowed`, check **Logs → System** for `feed egress denied`.
3. If the journal shows the expected rule but a different exit, check any [configured failover](failover.html). If the panel shows **Could not confirm which route traffic is using.** (and `selector did not switch` in **Logs → System**), a partial failover switch could not be undone; test from the client and inspect **Logs → Routing** until the warning clears. If it shows no expected match, check additional hostnames the site uses, scope and protocol, and whether KeenProxy could see the hostname. An explicit IP rule for a shared hosting address can affect other sites. IPv6 is outside KeenProxy's IPv4 interception, and Compatible mode does not intercept ordinary application UDP.
4. Change only the relevant setting, **Apply**, and repeat the request from the same device. Look for the intended rule and exit, then confirm the site actually works.

## The route matches, but the site is slow or fails halfway

In **Diagnostics**, select the applied, enabled connection and choose **Run checks**. Compare HTTP, certificate-verified HTTPS, and the 64 KiB transfer result. These probe the selected connection, not its backup. A green HTTP result with an HTTPS failure warrants checking the certificate or router time error; a working small transfer does not prove that a stream or large download will work.

Check the actual exit and whether failover ran around that time. A switch can drop existing connections. If a specific app fails but a browser works, note whether the app requires UDP or QUIC: participating clients' forwarded UDP/443 is normally rejected, and an app that cannot retry over TCP can fail. Do not switch interception modes on a shared router as a first test. If results vary across sites or clients, note the scope and router load before changing settings.

If the failure persists, [send a reviewed report](support.html) with the test time, scope, chosen rule and exit (using aliases if needed), and the results of the separate checks.
