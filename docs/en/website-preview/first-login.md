# Sign in to the KeenProxy panel

The panel is the web interface for your KeenProxy installation, separate from the router's own settings. Open it from a trusted local network. You do not need a VPN tunnel to sign in.

## Find the address and token

Use the panel URL, or web address, printed at the end of installation. If you no longer have it, run the matching command in the router's shell. Do not guess the host, scheme or port from a screenshot.

**Keenetic or Netcraze (Entware):**

```sh
keenproxy --url
```

**Native OpenWrt:**

```sh
keenproxy --url -config /etc/keenproxy/config.yaml
```

Open that address in your browser. If the panel asks you to sign in, display the current token in the router's shell. A token is the panel's password-like credential, not your router or VPN password. The installer does not print it automatically.

**Keenetic or Netcraze (Entware):**

```sh
keenproxy --key
```

**Native OpenWrt:**

```sh
keenproxy --key -config /etc/keenproxy/config.yaml
```

Paste the token into the form and choose **Sign in**. Do not include the token in screenshots, messages or shared terminal output. Use [HTTPS for the panel](https://ordo-systems.github.io/keen-proxy/user-guide/#panel-https) or an SSH tunnel to a panel bound to the router's loopback address, which is not reachable directly from other devices. Plain HTTP does not protect the token or session cookie in transit. If you use it directly, do so only on a trusted management network. Never forward the panel port to the internet.

## Check what is working

You should see **Overview** with the router's status. For a different interface language, open **Settings → Language and theme**. Open **Diagnostics** and check whether interception is active: this is the mechanism that hands eligible traffic from the firewall to KeenProxy. Opening the panel proves you can manage KeenProxy; it does not prove traffic is being routed through a tunnel.

![Diagnostics with sample status and connection checks from the demo](../assets/screenshots/en-diagnostics.png)

## If you cannot sign in

- **No URL or the page does not load:** make sure you are on the trusted LAN, then check the service using the command in the [Entware](install.html) or [OpenWrt](openwrt.html) guide. URL discovery can fail if the primary LAN interface has no usable address. A panel bound to loopback needs local or tunneled access. See [Panel access](panel-access.html) for these cases.
- **Token rejected or missing:** make sure you used the command for your platform and the correct running configuration. `--key` reads the existing token; it does not create or reset one. Do not delete the token file to work around an error. See the [panel troubleshooting guide](https://ordo-systems.github.io/keen-proxy/troubleshooting/) if the command reports a configuration error.

Once you can open the panel and inspect its status, [try your first rule](first-rule.html).
