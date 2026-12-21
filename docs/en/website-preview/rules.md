# Rules

Rules tell KeenProxy what to do with traffic it intercepts. Start with one group for one site, then add broader rules only when you need them.

## Pick the kind of rule

![Whitelist showing domain and IP groups, their targets and entries](../assets/screenshots/en-rules.png)

- In **Rules → Whitelist → Domain and IP groups**, use **Add group** for a domain, an IP address, or a range. A domain entry matches that name and its subdomains. Choose a [connection](connections.html) or [subscription](subscriptions.html) to carry matching traffic, **Direct** for a match that should use no tunnel, or **Block** to deny matching intercepted traffic.
- **Countries and categories** matches destination IPs using a database. See [Everything except Russia](except-ru.html) for a worked country rule. A domain ending in `.ru` is not the same as an IP assigned to Russia in the database. In **Rules → Country databases**, you can set **Download through** (`geoip.download_via`) to a standalone connection or a [subscription](subscriptions.html) instead of downloading directly (individual subscription member IDs are not accepted). Before rolling back a raw installation to `v1.2.0`, switch **Download through** back to **Direct** or a standalone connection and **Apply** first, because `v1.2.0` rejects subscription IDs in `geoip.download_via`.
- **UDP destination ports** matches by port, not by app. Use it only when you know the destination port and need to route eligible IPv4 UDP through **TPROXY**. The rule cannot include ports 53 or 443. See [how TPROXY groups UDP sessions](traffic.html) and the [full user guide](https://ordo-systems.github.io/keen-proxy/user-guide/) for UDP group requirements.
- **Presets** provides starting lists you can preview before loading into the draft; installed presets can also be pinned to a single server from a subscription (see [Presets](presets.html) and [Subscriptions](subscriptions.html)). **Filters** blocks names in intercepted DNS queries; it is not a list of application routes. See the [DNS filter guide](https://ordo-systems.github.io/keen-proxy/routing/#dns-filters).

## Example: keep a store direct while broader traffic uses a tunnel

1. In **Domain and IP groups**, choose **Add group**, name it `Store direct`, choose **Direct** and **Save to draft**. Expand the group, choose **Add entries**, enter `store.example.com` (no `https://` or path), and choose **Save**.
2. For a participating device in **Split**, the explicit domain rule can match before a broader country rule. If another explicit group also matches, use **Group priority** to put the narrower group first in its section. A global block still comes first; changing the group order does not let **Direct** override it.
3. Check the whole shared draft and **Apply**. On that device, open new connections to the store and to a site that should match the broader rule. In [Logs → Routing](journal.html), check the source, rule and exit, then confirm that both sites load. Use your own test destinations; the domain above illustrates the format.

## If a rule surprises you

A **Full tunnel** client uses its own target after global checks, not the regular Split groups. If the journal shows no usable hostname, a domain match may not work as expected. Check [how the engine chooses the exit](https://ordo-systems.github.io/keen-proxy/network-flow/#how-the-routing-engine-chooses-the-exit) before adding an address: a shared IP can match more sites than you intended.

To undo before Apply, choose **Discard**. After Apply, switch off the new group or restore its old target and order, then apply again. An off rule is skipped, not blocked; the rest of the policy still applies.
