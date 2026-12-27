# Logs

Use Logs to see which route KeenProxy chose, whether an Apply or firewall recovery happened, and what the daemon reported around the time of a problem.

## Pick a tab and narrow the view

![Routing log with sample decisions and column filters](../assets/screenshots/en-journal.png)

- **Routing** shows decisions. Use search and the column filters to find the client (by source IP or client name), destination, exit and rule. When known from applied settings or unique recent discovery, the client name appears beside the source IP in the panel; ambiguous entries and history restored from disk show only the IP, and client names are never written to journal files or exports. An entry records the decision, not a successful data transfer.
- **Audit** shows actions such as Apply and firewall recovery. Start here if a problem began right after a change.
- **System** shows daemon and engine messages. **Hide remote QUIC stream cancellations with code 0** defaults to on. Untick it to see those entries; they are still included in exports, and code 0 does not prove a transfer succeeded.

After refreshing router status, the panel displays timestamps in the router's time zone (falling back to the browser's local time if no usable zone is available; recorded event times do not change).

**Log level for journal files** (`system.log_level`) in [Settings → System](settings.html) controls which new records are queued for disk. At `info` (default), KeenProxy writes routing, audit and system records to rotated files (`routes.jsonl`, `audit.jsonl`, `system.jsonl`) in batches. Recent records are available in the panel and exports before the batch is written. A graceful stop flushes pending batches, but an abrupt stop can lose unflushed records. Records excluded by the log level stay in memory only.

If a device marked **Not included** appears in **Routing**, check **Protocol** and **Connection**: `DNS` with **Block** means KeenProxy blocked an intercepted DNS query (DNS interception is separate from device participation), whereas **TCP** or **UDP** with a tunnel or block decision means application traffic was intercepted (compare the IP and timestamp with the policy active at that time, then retest with a fresh connection).

TCP destination port 22 alone does not establish that the connection used SSH or identify where it originated. Don't infer the client from the error text or a nearby routing entry.

For a recent failed dial on an intercepted TCP connection, **System** can show a separate panel-only row with the client IP, destination, and error. The client IP comes from the flow itself, when known. The original engine error can also appear: both rows describe the same attempt. The extra row isn't written to disk or included in log downloads or the diagnostic ZIP. Copying it to the clipboard can include the client IP.

**Pause** freezes live updates in the view, not logging. **Show more** loads older records. On **Routing**, **Group repeats** combines matching loaded events in 30-second windows. Expand the row or turn grouping off to see individual entries. If live updates are unavailable, close unused log views and choose **Retry live updates**; history and downloads can still work.

## Example: one laptop seems to be using the wrong exit

1. Note the laptop's current IP and the time. Reopen the site with a fresh connection from that laptop, then find it in **Routing** by source and destination. The source port shown may differ from the port on the laptop.
2. Read the matched rule and exit. If the screen shows an unexpected direct route, check device participation in [Clients](clients.html) and the target and order in [Rules](rules.html). If the exit matches but the site still fails, use [Diagnostics](diagnostics.html).
3. For a DNS block caused by a filter list, **Allow domain** stages a list exception in the shared draft; it does not override a manual block group. Apply only if you intend to allow that name. **Discard** cancels the draft; after Apply, remove the exception in **Rules → Filters** and apply again to undo it. Viewing and filtering logs needs no Apply.

## Export only what you need

Use **Download log** and choose a time range for one tab. A text log can contain readable domains and addresses despite secret masking. For all retained journals, use the sanitized ZIP in [Diagnostics](diagnostics.html). Review either export before sharing and see [Support](support.html) for what to include.
