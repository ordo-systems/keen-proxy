# Subscriptions

Use a subscription when your provider gives you a feed of servers and keeps that list up to date. In a rule, client policy, DNS route, or IP-database download route (**Download through**, `geoip.download_via`), select the subscription itself; KeenProxy picks a server from it according to your settings. Before rolling back a raw installation to `v1.2.0`, switch `geoip.download_via` back to **Direct** or a standalone connection and **Apply**, because `v1.2.0` rejects subscription IDs there.

For an installed preset, choose **Open rule**, select the subscription and pick a specific server. If it disappears or is disabled, matching traffic is blocked. Choose **Whole subscription** and apply to use the feed's selection again.

## Add a feed and choose a server mode

![Demo subscription card with refresh status, selection mode and member servers](../assets/screenshots/en-subscriptions.png)

Open **Connections → Subscriptions → Add subscription**. Paste your provider's feed URL and, if you want to check its format first, choose **Preview**. Choose **Save**, review the shared draft, then choose **Apply**. Wait for the first list to be downloaded and activated. The browser demo shows a sample list and cannot fetch your feed.

If your provider specifies a **User-Agent**, enter it before previewing. Once applied, it is used for manual and scheduled refreshes of this feed. To restore the default `KeenProxy` value, clear the field, save, and apply. Do not enter secrets in this field. In YAML/JSON (`user_agent`), leading and trailing ASCII spaces are trimmed, the result must be at most 512 bytes (not characters), and ASCII control characters (including tabs and line breaks) are rejected.

- **Automatic · best ping** compares periodic HTTP probe results and can switch new flows to a responding server. This is not ICMP ping, and it does not always switch to a server that's just slightly faster.
- **Manual** pins the primary you select on the card. Optionally choose **Add backup** for other servers, order them with ↑ and ↓ (`manual_backups` in YAML), then **Apply**. After sustained probe failures, the first responsive backup takes over. A refresh drops unmatched backups and never adds new ones automatically. Disabling the primary blocks the route while keeping the backup list; losing the primary without a clear replacement blocks the route and clears all backups (switching to automatic mode also clears the backup order). Before downgrading to a release without `manual_backups`, remove all backups and apply.
- **Auto-update** controls later downloads, not the first fetch. For a manual download, apply or discard pending edits, then choose **Refresh**. A downloaded list can wait until connections are idle. **Apply now** on a pending list can interrupt traffic; use it only if that is acceptable.

## Example: route one work site through a provider feed

Add the feed and wait for its servers to appear. Leave it in automatic mode, then point the work site's group in [Rules](rules.html) at the subscription itself, not at a member. Apply and open a fresh connection from a device in **Split**. Check [Logs → Routing](journal.html) for the site's rule and exit, and make sure the page loads. If you need a specific region, choose **Manual**, select the correct member, apply, and retest with a new connection.

## If a feed doesn't work, or you want to undo the change

Make sure the URL is a server feed rather than a single connection link or a sign-in page. Prefer HTTPS and keep the URL private: it may contain a token, and the card shows it. Enable **Send installation ID (HWID)** only if the provider asks for it. Token-free sign-in limits preview and may still require the panel token on Apply. See the [supported formats, build limits and HWID behavior](https://ordo-systems.github.io/keen-proxy/user-guide/#subscriptions).

A disabled or empty subscription blocks application traffic assigned to it; [DNS](dns.html) follows its own failure policy. Changing the feed URL drops the old list, so it is not a harmless test. Use **Discard** before applying to drop pending edits. After applying, move any rule, device, network or DNS references back to their previous targets, apply, then remove the unused feed if needed.
