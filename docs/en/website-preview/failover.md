# Give a tunnel a backup

If you have two VPN servers, KeenProxy can try the second when the first stops responding. Start with two enabled standalone [connections](connections.html) that each work on their own. For a test, use a primary profile that only your test device depends on, not one shared by the rest of the household or used for DNS. Ordered manual backup servers inside a provider feed are configured on the subscription card itself (see [Subscriptions](subscriptions.html)), not on the Failover screen.

## Set the backup on the primary

1. In **Diagnostics**, select each applied profile in turn and choose **Run checks**. Make sure both work before joining them into a chain.
2. In **Connections**, select your primary profile and choose **Failover**. In **Backup**, choose the second profile and review the **Inherited chain**. If the second profile has its own backup, that backup is part of the chain too.
3. Choose **Save to draft**, review the shared draft, and choose **Apply**. Keep the primary profile as the target of your rule or device policy. Every rule or device using that profile shares its active exit.

![Demo connection card with the Failover button and a list of backups](../assets/screenshots/en-connections.png)

## Check that switching works

On the test device, open a fresh connection that uses the primary. If you control a dedicated test endpoint, make that endpoint temporarily unavailable without switching off the profile in KeenProxy. Give the periodic checks time to detect the outage and reach the failure threshold shown under **Global timing**. Then check **Active exit** in **Failover** and look for the switch in **Logs → Audit**. Try the same site again in a new connection. Restore the endpoint and check that KeenProxy returns to the primary after the configured period of sustained success.

Switching can close open connections. If the routing engine could not confirm a selector switch, KeenProxy shows a warning and logs `selector did not switch` in **Logs → System**; as subsequent probe results arrive, it retries aligning the chain's selectors with the recorded choice until they agree again (or the engine is replaced). Automatic checks use HTTP, so a healthy backup doesn't prove your particular site, UDP app, or DNS resolver works. Turning a profile off and applying skips it in the chain; that does not test automatic failure detection.

## Avoid an unintended direct route

**Direct** as a backup allows traffic to leave without the tunnel. Check for it anywhere in the inherited chain. If no alternative is available, KeenProxy keeps the current exit; traffic can fail instead of switching. [DNS](dns.html) has a separate failure policy.

To undo the setup, reopen **Failover**, clear **Backup** (or restore the previous backup), choose **Save to draft**, and choose **Apply**.
