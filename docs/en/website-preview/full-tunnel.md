# Use one tunnel for a device

Try **Full tunnel** on a spare laptop if you want its intercepted internet connections to use one tunnel without keeping a list of sites. You need a working [connection](connections.html) and a device on a LAN that KeenProxy intercepts. Keep the panel open on a second device.

## Set the device's route

1. Open **Connections → Clients**, expand the subnet, and identify the laptop by its current IPv4 or MAC address. Note its current routing settings, including whether it inherits them. If you want a comparison, check a site from another device before changing anything.
2. In the **laptop's row**, turn on participation, choose **Full tunnel** under **Routing mode**, and explicitly select your tunnel under **Connection**. Leave the subnet row alone: a subnet setting can affect devices you haven't discovered yet.
3. Review the entire draft, then choose **Apply**.

![Demo client list with a per-device Full tunnel policy](../assets/screenshots/en-clients.png)

## Check what “full” means

Open two different sites in fresh connections from the laptop. In **Logs → Routing**, find the laptop by source IP and confirm that both intercepted connections use the selected tunnel. Check that the sites load, and compare a new request from another device with its previous route. No new setting should be needed on the other device for this test.

Full tunnel skips the ordinary Split groups. Local bypasses and global **Block** rules still apply. If you set **Full tunnel → Direct** together with a [Direct source address binding](clients.html), eligible traffic is still intercepted so KeenProxy can open the connection from the bound router address, and changing client membership with explicit bindings can briefly quarantine affected LAN addresses while the engine restarts. KeenProxy's application interception is IPv4 only: it covers TCP and, in TPROXY mode, eligible UDP. Forwarded UDP/443 from participating devices is normally rejected, except for router port forwards. The policy does not tunnel router-originated traffic or change the separate [DNS route](dns.html). It is not a kill switch for all device traffic; check whether the connection has an explicit **Direct** [backup](failover.html).

## If it doesn't work, or you want to undo it

Check that you enabled the device, not just its routing mode, and that **Connection** shows the tunnel you meant to use. If the journal shows the tunnel but the site fails, use [Diagnostics](diagnostics.html) to test the connection itself.

Before applying, **Discard** clears the whole draft. After applying, restore the previous settings in the device row and **Apply** again. If it previously inherited its route, use **Reset to network settings** (or **Reset to NDMS or network** if shown) instead of creating a new override.
