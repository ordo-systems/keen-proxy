# Diagnostics

Open Diagnostics when the panel shows a warning or a device cannot reach a site. Check the router's status first, then test the connection itself separately from the rule that selects it.

## Read the status and test a connection

![Diagnostics with router status and separate HTTP, HTTPS and transfer results](../assets/screenshots/en-diagnostics.png)

In **Solution status**, check that interception is active and look for a pending draft or other configuration warning. The DNS row describes the configured path; GeoIP matters if you use country rules. The **Watchdog** row helps explain whether firewall rules have been restored. On supported Keenetic firmware, **Kernel modules** can help diagnose TPROXY readiness.

Select an applied, enabled profile and choose **Run checks**. If you have edited that profile, apply the change first or discard it to test the previous version. The tests use the chosen profile, not its backup, and do not change failover selection.

- **HTTP** checks whether the profile can reach the HTTP test endpoint.
- **HTTPS · certificate** checks an HTTPS endpoint with certificate verification.
- **64 KiB transfer** checks a small download, not the maximum speed or reliability of the connection.

## Example: HTTP passes but the TV app still fails

1. Select the profile the TV is supposed to use and run the checks. Note which ones pass; HTTP alone does not establish that HTTPS or downloads work.
2. Try a fresh request in the TV app. In [Logs → Routing](journal.html), check the TV's source, matched rule and exit. The app can use different destinations or protocols from the probes. If it has no matching route, check [Clients](clients.html) and [Rules](rules.html); if name lookups fail, check [DNS](dns.html) separately.
3. If you changed settings while investigating, **Discard** pending edits, or restore the previously working settings and **Apply** if they were already live. Then repeat the same request. Running checks alone leaves routing unchanged.

## Save evidence for support

Use **Download report** for a status summary and any checks for the selected profile. On the router, **Diagnostics archive → Download ZIP** includes a sanitized summary of applied settings and retained journals, not the draft. Review it before sharing: event times and some network details remain. Demo results are synthetic, and the archive is only available from the router panel. See [what the exports contain](https://ordo-systems.github.io/keen-proxy/troubleshooting/#download-the-diagnostic-zip) and [what to include in a support request](support.html).
