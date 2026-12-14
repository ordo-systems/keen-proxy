#!/bin/sh
# Mirror OpenWrt's usign key helper for the local native opkg fixtures.
set -eu
[ "$1" = verify ]
(gzip -dc "$3" 2>/dev/null || cat "$3") | usign -V -P /etc/opkg/keys -q -x "$2" -m -
