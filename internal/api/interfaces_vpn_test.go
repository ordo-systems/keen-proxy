package api

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

const ndmWireGuardInterfacesFixture = `Interface, name = Wireguard6
               id: Wireguard6
             type: Wireguard
      description: Home tunnel
          address: 172.16.6.1
`

// KeeneticOS 5.0 CLI Guide KN-3610 §3.173.128, with test-safe endpoint values.
const ndmWireGuardServerFixture = `               id: Wireguard6
            index: 6
   interface-name: Wireguard6
             type: Wireguard
          address: 172.16.6.1
             mask: 255.255.255.0
        wireguard:
                       server-owned:
                               peer:
              remote-endpoint-address: 203.0.113.77
`

func TestRouterInterfaceVPNServerEvidence(t *testing.T) {
	const interfaces = ndmWireGuardInterfacesFixture
	const report = ndmWireGuardServerFixture
	const secondaryAddress = "          address: 172.16.6.9\n"
	const second = `Interface, name = Wireguard7
               id: Wireguard7
             type: Wireguard
          address: 172.16.6.1
`
	otherSecondary := strings.Replace(second, "172.16.6.1", "172.16.6.9", 1)
	for _, tc := range []struct {
		name, inventory, report, want string
		otherIP                       string
		additional, wan, pointToPoint bool
	}{
		{name: "reported server", inventory: interfaces, report: report, want: "vpn-server"},
		{name: "headed server record", inventory: interfaces, report: "Interface, name = Wireguard6\n" + report, want: "vpn-server"},
		{name: "server already enrolled", inventory: interfaces, report: report, want: "vpn-server", additional: true},
		{name: "server without direct prefix", inventory: interfaces, report: report, want: "vpn-server", pointToPoint: true},
		{name: "unsupported firmware", inventory: interfaces, report: "Command not found: wireguard-server", want: "vpn-candidate"},
		{name: "complete-looking reply followed by an error", inventory: interfaces, report: report + "Configurator error[852002]: argument parse error.\n", want: "vpn-candidate"},
		{name: "no server-owned marker", inventory: interfaces, report: strings.Replace(report, "                       server-owned:\n", "", 1), want: "vpn-candidate"},
		{name: "unavailable firmware", want: "vpn-candidate"},
		{name: "not in the interface snapshot", report: report, want: "vpn-candidate"},
		{name: "wrong id", inventory: interfaces, report: strings.ReplaceAll(report, "Wireguard6", "Wireguard7"), want: "vpn-candidate"},
		{name: "wrong type", inventory: interfaces, report: strings.Replace(report, "type: Wireguard", "type: Ethernet", 1), want: "vpn-candidate"},
		{name: "nested address is not the interface address", inventory: interfaces, report: strings.Replace(report, "          address: 172.16.6.1\n", "", 1) + "                              address: 172.16.6.1\n", want: "vpn-candidate"},
		{name: "shared address in NDM", inventory: interfaces + second, report: report, want: "vpn-candidate"},
		{name: "reused NDM id", inventory: interfaces + strings.NewReplacer("Wireguard7", "Wireguard6", "172.16.6.1", "172.16.6.9").Replace(second), report: report, want: "vpn-candidate"},
		{name: "reused NDM id hidden by shared address", inventory: interfaces + otherSecondary + strings.ReplaceAll(otherSecondary, "Wireguard7", "Wireguard6"), report: report, want: "vpn-candidate"},
		{name: "shared address in kernel", inventory: interfaces, report: report, otherIP: "172.16.6.1/27", want: "vpn-candidate"},
		{name: "one NDM record points at two links", inventory: interfaces + secondaryAddress, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address points at other link", inventory: interfaces + secondaryAddress + otherSecondary, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address in reversed order", inventory: otherSecondary + interfaces + secondaryAddress, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address absent from kernel", inventory: interfaces + secondaryAddress + otherSecondary, report: report, want: "vpn-server"},
		{name: "configured WAN takes precedence", inventory: interfaces, report: report, want: "wan", wan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "kernel-tunnel"
			links := []net.Interface{{Name: name, Index: 1, Flags: net.FlagUp}}
			topology := interfaceTopology{
				links:     map[int]kernelInterface{1: {name: name, kind: "wireguard"}},
				ipv4Addrs: map[int][]interfaceAddress{1: {{prefix: netip.MustParsePrefix("172.16.6.1/27"), usableSubnet: !tc.pointToPoint}}},
			}
			if tc.otherIP != "" {
				links = append(links, net.Interface{Name: "other", Index: 2})
				topology.links[2] = kernelInterface{name: "other", kind: "wireguard"}
				topology.ipv4Addrs[2] = []interfaceAddress{{prefix: netip.MustParsePrefix(tc.otherIP), usableSubnet: true}}
			}
			var lan model.LAN
			if tc.additional {
				lan.AdditionalInterfaces = []string{name}
			}
			if tc.wan {
				lan.WAN = name
			}
			ndm := ndmInterfaces([]byte(tc.inventory))
			markNDMWireGuardServer(ndm, []byte(tc.report))
			got := interfaceInventory(links, topology, ndm, lan, nil)
			wantPrefixes := []string{"172.16.6.0/27"}
			if tc.pointToPoint {
				wantPrefixes = nil
			}
			require.NotEmpty(t, got)
			require.Equal(t, name, got[0].Name, "inventory = %+v", got)
			require.Equal(t, tc.want, got[0].Role, "inventory = %+v", got)
			require.Equal(t, wantPrefixes, got[0].IPv4Subnets, "inventory = %+v, want only the kernel prefixes", got)
			if len(got) > 1 {
				require.NotEqual(t, "vpn-server", got[1].Role, "unexpected server on second link: %+v", got)
			}
		})
	}
}

func TestNDMInterfacesCLIStatus(t *testing.T) {
	for _, mode := range []string{"ok", "exit", "stderr", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			if mode == "deadline" {
				deadline, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				ctx = deadline
			}
			var commands []string
			var sharedDeadline time.Time
			ndm, _ := ndmInterfacesFromCLI(ctx, nil, func(ctx context.Context, program string, args ...string) *exec.Cmd {
				require.Equal(t, "/bin/ndmc", program, "unexpected command: %q %v", program, args)
				require.Len(t, args, 2, "unexpected command: %q %v", program, args)
				require.Equal(t, "-c", args[0], "unexpected command: %q %v", program, args)
				deadline, ok := ctx.Deadline()
				require.True(t, ok, "NDM commands do not share one deadline")
				if !sharedDeadline.IsZero() {
					require.True(t, sharedDeadline.Equal(deadline), "NDM commands do not share one deadline")
				}
				sharedDeadline = deadline
				commands = append(commands, args[1])
				return ndmFixtureCommand(ctx, args[1], mode)
			})
			require.Equal(t, []string{ndmShowInterfaces, ndmShowWireGuardServer}, commands, "commands")
			found := ndm[netip.MustParseAddr("172.16.6.1")]
			require.Equal(t, "Home tunnel", found.label, "metadata after %s server command = %+v", mode, found)
			require.Equal(t, mode == "ok", found.vpnServer, "metadata after %s server command = %+v", mode, found)
			if mode == "deadline" {
				require.True(t, ctx.Err() == context.DeadlineExceeded, "server command did not use the request deadline: %v", ctx.Err())
			}
		})
	}
}

// ndmFixtureCommand stands in for /bin/ndmc without querying a router. A
// small shell process keeps startup well inside the production NDM deadline,
// including under the race detector, where re-running the test binary is slow.
func ndmFixtureCommand(ctx context.Context, command, mode string) *exec.Cmd {
	script := `printf '%s' "$1"`
	output := ndmWireGuardInterfacesFixture
	switch command {
	case ndmShowInterfaces:
	case ndmShowWireGuardServer:
		output = ndmWireGuardServerFixture
		switch mode {
		case "exit":
			script += "; exit 1"
		case "stderr":
			script += "; echo 'Configurator error[852002]: argument parse error.' >&2"
		case "deadline":
			script += "; exec sleep 3"
		}
	default:
		script = "exit 1"
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", script, "ndm-fixture", output)
}
