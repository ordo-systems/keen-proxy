# Prepare Keenetic or Netcraze for Entware

Entware adds a package library and a shell, a place to run commands on the router. Install Entware first and check that you can use its shell from home. If your router runs OpenWrt, go to the [native OpenWrt guide](openwrt.html) instead.

## Set up the drive and install Entware

1. Back up the router settings. Check the [requirements](requirements.html), enable the firmware's **OPKG** component and, if offered, **Kernel modules for Netfilter**.
2. Use a USB drive your router recognizes. Back up any files before formatting a partition: formatting erases the selected partition. Use **ext4**, a Linux file format for disks. On supported models with firmware 5.1 or later, enable **Ext filesystem** and **EXT4 filesystem utilities**, then use **Management → Storage & Devices → Format**. If the router cannot format ext4, prepare the drive on a computer.
3. Follow the manufacturer's guide for your exact model. The USB procedure puts the matching Entware installer archive in the partition's `install` folder and selects that partition in the router's OPKG Package Manager. The [router preparation reference](https://ordo-systems.github.io/keen-proxy/getting-started/#prepare-the-router) links official examples. Use internal storage only if the model supports it and there is enough room; USB is recommended.
4. Connect to the Entware shell over SSH from the local network and change its initial password. Use the connection details from the Entware installation guide. You want the Entware shell, not the router's separate firmware command interface or a terminal running commands on your computer.

## Check the shell before installing KeenProxy

Run these checks in the router's Entware shell. They only read information.

```sh
uname -m
opkg print-architecture
df -h /opt
free
```

The first two lines identify the processor and package architecture. `df` shows available storage at `/opt`, where Entware and KeenProxy live; `free` shows memory. If `opkg` is missing or the USB partition is not available at `/opt`, stop and recheck the selected partition and the shell you connected to. Do not run installation commands on your computer to work around that.

Once Entware answers and `/opt` has room for the program and its data, go to [Install KeenProxy](install.html).
