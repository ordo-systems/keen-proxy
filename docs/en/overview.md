# Overview

![KeenProxy logo](../assets/logo.png){ width="128" style="vertical-align: middle" } &nbsp; ![Ordo Systems](../assets/ordo-systems-logo.png){ width="160" style="vertical-align: middle" }

KeenProxy is an experimental routing application for Keenetic and Netcraze routers with Entware and native OpenWrt routers using procd. It lets you send selected domains, addresses, countries, networks, or devices through a connection, connect directly, or block them. The web interface is the control panel; the router daemon applies the configuration and owns network effects. Verify firmware and firewall compatibility on the target router. On OpenWrt, [native nftables interception](getting-started.md#openwrt-firewall-backend) is optional; the default is iptables.

## Start here

- **Explore first:** open the [browser demo](browser-demo.md). No router or credentials are required.
- **Prepare a router:** read [Getting started](getting-started.md) before installing anything.
- **Learn the workflow:** follow the [illustrated user guide](user-guide.md).
- **Understand policy:** read [Routing and DNS](routing.md).
- **Collect evidence:** use [Diagnostics and journal export](troubleshooting.md#download-the-diagnostic-zip) when reporting a router issue.
- **Manage releases:** see [panel updates and scheduling](getting-started.md#update-from-the-panel), [raw-to-package migration](getting-started.md#migrate-to-packages), and [signed package feeds](getting-started.md#package-feeds).

## The core idea

A **connection** is a named tunnel, proxy, or router-interface profile. A [subscription](user-guide.md#subscriptions) is a routing target that selects one server from a provider feed. A **group** connects domains, addresses, countries, or categories to a routing target. **Networks and clients** determine which devices use those rules. **Overview**, **Logs**, and **Diagnostics** help you inspect the applied state.

Routing settings share one draft. Review changes to connections or rules and choose **Apply**. **Discard** returns to the last saved configuration. On bootstrap installations, release installation and scheduling use their own controls under **Settings**.

!!! warning "Experimental software"
    Compatibility depends on architecture, firmware, kernel capabilities, and build features. Synthetic demo results do not prove connectivity, DNS protection, or compatibility with your router.
