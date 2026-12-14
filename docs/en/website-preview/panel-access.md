# Panel access and sign-in

Open the KeenProxy panel from a trusted local network. The panel token is separate from the router's own password.

## Find the panel URL

Use the URL the installer printed. If you no longer have it, run the matching command in your router shell. It reads the configuration without starting the service or changing settings.

**Entware**

```sh
keenproxy --url
```

**Native OpenWrt**

```sh
keenproxy --url --config /etc/keenproxy/config.yaml
```

If you use a custom configuration, pass its path with `--config`. Open the reported URL in your browser.

## Retrieve the token only if the panel asks you to sign in

The installer does not print the token automatically. Before displaying it in the router shell, stop screen sharing or recording. Do not run these commands in a shared terminal.

**Entware**

```sh
keenproxy --key
```

**Native OpenWrt**

```sh
keenproxy --key --config /etc/keenproxy/config.yaml
```

If you keep your configuration in another location, replace the `--config` path or add that flag to the Entware command. Paste the token only into the panel's sign-in form. Do not include it in screenshots or messages.

## If the page will not open

1. Make sure the device is on the router's management network, not mobile data or an isolated guest network. Try the router's own management page first. If that is also unreachable, solve local access before changing KeenProxy.
2. Use the exact scheme and port from `--url`. The URL follows `api.listen`; a loopback listener is reachable only from the router or via an appropriate SSH tunnel. If the primary LAN interface has no usable address, a wildcard listener may yield no URL. Do not open the panel to the Internet to work around this.
3. If router access works but the panel does not, check the managed service over local SSH: `/opt/etc/init.d/S99keenproxy status` on Entware or `/etc/init.d/keenproxy status` on native OpenWrt. A running service does not prove that the panel listener is ready. If the problem started after an update or a change to the listener or TLS files, check the reported error before restarting. See [help](help.html) for the next checks.

## If the page opens but asks you to sign in

- After a restart, sign-out, or session expiry, sign in again using the current token. HTTP and HTTPS sessions are separate. A first sign-in after updating an older panel can also be expected.
- `--key` validates the whole configuration and reads the configured `api.token_file`. It does not create or rotate a token. If a configuration error blocks it, fix or [restore the configuration](backup.html). If you still need the token to sign in, you can read the existing file privately in the router's root shell, with screen sharing and recording off. The stock paths are `/opt/etc/keenproxy/token` and `/etc/keenproxy/token` respectively. Use the configured path if it differs; never delete the file just to get past a sign-in error.
- A trusted subnet does not guarantee token-free access for every URL. It applies only when you open the panel by IP address, `localhost`, or a name ending in `.localhost`, `.lan`, `.local`, `.home.arpa`, or `.internal`. A token prompt on another name is expected. Some sensitive actions also ask for the token even from a trusted subnet.

## Change access without locking yourself out

Keep a working LAN or SSH recovery path. In **Settings → Panel access**, restrict the listener and use the router firewall to limit access. Under **Sign-in without token**, leave out guest or untrusted networks: every client on a listed subnet can use token-free access on eligible URLs. Remove the trusted ranges if everyone should sign in. **Apply** requires the token for the change; changing the listener or token path also requires restarting the service.

Plain HTTP does not protect the token or session on the network. For HTTPS, set `api.tls_cert_file` and `api.tls_key_file` in [YAML configuration](backup.html) using the matching PEM certificate chain and unencrypted private key, then apply with the token and restart from local access. Keep the key private. Use a URL covered by a certificate your browser trusts; do not ignore certificate warnings. HTTPS uses the same port with no HTTP fallback. If the files are invalid or unreadable, the panel cannot start. See the [HTTPS setup reference](https://ordo-systems.github.io/keen-proxy/user-guide/#panel-https) before making the change.
