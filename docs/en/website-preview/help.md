# Troubleshooting: start with what stopped working

Pick the first symptom below that matches. Note the time and the last change you made so you can find the right journal entries later.

## Can you reach the router?

- **Neither the router's own page nor KeenProxy opens.** Check that your device is on the management LAN. If available, try a wired device on that network. Fix local access first; do not reset the router or restart it remotely just to test KeenProxy.
- **The router page opens, but not KeenProxy.** Follow [panel access and sign-in](panel-access.html) to check the URL, service and listener.
- **KeenProxy opens but asks for a token.** Use the token from your router shell, not the router password. See [how to find it and why a prompt can be expected](panel-access.html).

## The panel opens. Is interception active?

Open [Diagnostics](diagnostics.html). If interception is inactive or you see `management-only`, KeenProxy can serve its panel without routing client traffic. Read the reported reason and check **Logs → System** around startup. A rejected connection, missing rule file, or unsupported interception mode needs to be corrected before you rely on the router.

If you just edited something, look for a pending draft. **Apply** activates the shared draft; **Discard** loses all its edits. Read the error rather than repeatedly applying. A save warning is different: changes can be active without being safely saved. [Wait for the warning to clear before restarting](backup.html).

## Interception is active. How widespread is the problem?

| What you see | First check |
| --- | --- |
| Only one device fails | Compare the affected device and a working one on the same network. Check the [client override and subnet policy](clients.html). |
| One site, app, or set of names fails, goes direct unexpectedly, or runs slowly | Trace a new request using [site, DNS and speed troubleshooting](site-problems.html). |
| All clients lost access after an update or rollback | Keep local recovery access. Read [update recovery](updates.html): a forwarding block may still be in place. Do not remove firewall rules by hand. |
| All clients lost access after changing settings | Check **Logs → Audit** for the Apply result and **Logs → System** for its errors. Check whether names fail, or whether names resolve but connections fail. Review the [DNS policy](dns.html) and restore a [known-good backup](backup.html) only after confirming its scope and keeping local access. |

If you cannot tell which row fits, try the same request from a second device on the same KeenProxy network and an unrelated site from the original device. Change only one thing at a time.

## Quick answers

- **A connection is green. Why does the site still fail?** The health check tests its own target. A route entry shows an exit decision, not a successful transfer. Run the separate HTTPS and transfer checks, then test the affected app.
- **I excluded the device. Why does DNS still use KeenProxy?** Excluding a device from application interception does not remove interface-wide DNS interception. See [DNS settings](dns.html) before changing any DNS protection.
- **A result looks good in the browser demo. Is it using my router?** No. The demo is simulated and may show features your installed release does not have.

If you still cannot isolate the cause, keep the test time, what you tried, and the panel's exact error with private details removed. See [how to ask for help safely](support.html).
