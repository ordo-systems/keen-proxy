package api

import (
	"context"
	"net/netip"
	"os/exec"

	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
)

const (
	ndmShowInterfaces      = ndms.CmdShowInterfaces
	ndmShowWireGuardServer = ndms.CmdShowWireGuardServer
)

func readNDM(ctx context.Context, command string, commandContext func(context.Context, string, ...string) *exec.Cmd) []byte {
	return ndms.RunCLI(ctx, command, commandContext)
}

func toNDMSInterface(entry ndmInterface) ndms.Interface {
	return ndms.Interface{
		Record:        entry.record,
		ID:            entry.id,
		SystemName:    entry.systemName,
		Label:         entry.label,
		WireGuard:     entry.wireguard,
		DefaultGW:     entry.defaultGW,
		VPNServer:     entry.vpnServer,
		AssignedAddrs: entry.assignedAddrs,
	}
}

func ndmInterfaces(raw []byte) map[netip.Addr]ndmInterface {
	return fromNDMSInterfaces(ndms.ParseInterfaces(raw))
}

func parseNDMInterfaces(raw []byte, single bool) map[netip.Addr]ndmInterface {
	if single {
		return fromNDMSInterfaces(ndms.ParseWireGuardServer(raw))
	}
	return fromNDMSInterfaces(ndms.ParseInterfaces(raw))
}

func markNDMWireGuardServer(ndm map[netip.Addr]ndmInterface, raw []byte) {
	if len(ndm) == 0 {
		return
	}
	converted := make(map[netip.Addr]ndms.Interface, len(ndm))
	for addr, entry := range ndm {
		converted[addr] = toNDMSInterface(entry)
	}
	ndms.MarkWireGuardServer(converted, raw)
	for addr, entry := range converted {
		ndm[addr] = fromNDMSInterface(entry)
	}
}
