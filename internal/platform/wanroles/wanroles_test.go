package wanroles

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInventoryRoles(t *testing.T) {
	const interfaces = `Interface, name = ISP:
             id: GigabitEthernet0/Vlan2
    system-name: eth2
    description: Broadband
         global: yes
      defaultgw: no
Interface, name = Standby:
             id: UsbLte0
        address: 198.51.100.4
         backup: yes
Interface, name = Policy:
             id: Bridge3
    system-name: br3
    description: Policy segment
        members:
          interface, link = no, inherited = yes:
               WifiMaster0/AccessPoint2
          interface, link = yes: edge
Interface, name = AP:
             id: WifiMaster0/AccessPoint2
    system-name: wlan2
Interface, name = Guest:
             id: Bridge1
    system-name: br1
    description: WAN-looking name
           peer:
               defaultgw: yes
Interface, name = Other:
             id: Bridge2
    system-name: br2
      defaultgw: yes
Interface, name = Tunnel:
             id: Pppoe0
    system-name: ppp0
 interface-name: OtherISP
`
	const policy = `policy, name = Policy0, description = ISP policy:
    table: 42
    route:
        destination: 10.1.30.0/24
            gateway: 0.0.0.0
          interface: Guest
    route:
        destination: 0.0.0.0/0
            gateway: 0.0.0.0
          interface: Policy
    route:
        destination: 203.0.113.0/24
            gateway: 198.51.100.1
          interface: OtherISP
`
	links := testLinks("eth2", "wwan0", "br3", "wlan2", "edge", "br1", "br2", "ISP", "ppp0")
	got := fixtureView(links, interfaces, policy, fixtureAddresses(2, "198.51.100.4"))
	checkProtected(t, got, "eth2", "wwan0", "br3", "wlan2", "edge", "br2", "ppp0")
	wantLabels := map[string]string{"eth2": "Broadband", "br3": "Policy segment", "br1": "WAN-looking name"}
	assert.Equal(t, wantLabels, got.Labels)
}

// #264: Linux has a marked, on-link default through br0 in table 4096.
// Firmware knows br0/br2 as local segments but its policy catalog omits that
// table. This view can add eth3 to the kernel exclusions, not remove br0 or
// decide whether any link is eligible; Linux route guards test that separately.
func TestIssue264FirmwarePolicyOmissionDoesNotGrantIngress(t *testing.T) {
	raw, err := os.ReadFile("testdata/264-interfaces.txt")
	require.NoError(t, err)
	policy, err := os.ReadFile("testdata/264-policy.txt")
	require.NoError(t, err)
	links := testLinks("br0", "br2", "eth3")
	addrs := map[int][]netip.Addr{
		1: {netip.MustParseAddr("192.0.2.1")},
		2: {netip.MustParseAddr("198.51.100.1")},
		3: {netip.MustParseAddr("203.0.113.2")},
	}
	got := fixtureView(links, string(raw), string(policy), addrs)
	checkProtected(t, got, "eth3")
	wantLabels := map[string]string{"br0": "Home segment", "br2": "Guest segment", "eth3": "Broadband"}
	assert.Equal(t, wantLabels, got.Labels)
	// If firmware acquires positive evidence for that same table, its view
	// additionally excludes br0, despite its unchanged label and role flags.
	got = fixtureView(links, string(raw), string(policy)+`policy, name = Policy1:
    table: 4096
    route:
        destination: 0.0.0.0/0
            gateway: 0.0.0.0
          interface: Home
`, addrs)
	checkProtected(t, got, "eth3", "br0")
	assert.Equal(t, wantLabels, got.Labels, "labels changed after new egress evidence")
}

func TestPolicyMemberProtectsBridgeWithoutUsingLabels(t *testing.T) {
	const interfaces = `Interface, name = Transit:
             id: Bridge3
    system-name: br3
         bridge:
             members:
               interface, link = no: Pppoe0
Interface, name = Pppoe0:
             id: Pppoe0
    system-name: ppp0
Interface, name = Local:
             id: Bridge1
    system-name: br1
    description: ppp0
    description: Changed label
`
	const policy = `policy, name = Policy0:
    table: 42
    route:
        destination: 0.0.0.0/0
            gateway: 0.0.0.0
          interface: Pppoe0
`
	got := fixtureView(testLinks("br3", "ppp0", "br1"), interfaces, policy, nil)
	checkProtected(t, got, "br3", "ppp0")
	assert.Empty(t, got.Labels, "conflicting descriptions leaked into labels")
}

func TestAmbiguousIdentityIsExcludedWithoutLabels(t *testing.T) {
	for _, tt := range []struct {
		name       string
		firstName  string
		secondName string
		secondID   string
		secondAddr string
		addresses  map[int][]netip.Addr
		want       []string
	}{
		{
			name: "one reported address on two Linux links", addresses: mergeAddresses("192.0.2.1", "192.0.2.1"),
			want: []string{"br0", "br1"},
		},
		{
			name: "system name and address disagree", firstName: "br0", addresses: fixtureAddresses(2, "192.0.2.1"),
			want: []string{"br0", "br1"},
		},
		{
			name: "two distinct records share an address", secondName: "br1", secondID: "Second",
			secondAddr: "192.0.2.1", addresses: fixtureAddresses(1, "192.0.2.1"), want: []string{"br0", "br1"},
		},
		{
			name: "duplicate logical id, no positive role", firstName: "br0", secondName: "br1", secondID: "First",
			addresses: map[int][]netip.Addr{}, want: []string{"br0", "br1"},
		},
		{
			name: "two records claim the same Linux link", firstName: "br0", secondName: "br0", secondID: "Second",
			addresses: map[int][]netip.Addr{}, want: []string{"br0"},
		},
		{
			name: "replaced system name cannot positively identify an address match", firstName: "gone",
			addresses: fixtureAddresses(1, "192.0.2.1"), want: []string{"br0"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := "Interface, name = First:\n             id: First\n    system-name: " + tt.firstName +
				"\n        address: 192.0.2.1\n    description: Label A\n"
			if tt.secondID != "" {
				raw += "Interface, name = Second:\n             id: " + tt.secondID + "\n    system-name: " + tt.secondName +
					"\n        address: " + tt.secondAddr + "\n    description: Label B\n"
			}
			got := fixtureView(testLinks("br0", "br1", "lo"), raw, "", tt.addresses)
			checkProtected(t, got, tt.want...)
			assert.Empty(t, got.Labels, "ambiguous labels")
		})
	}
}

func TestUnavailableNDMSDataDoesNotReplacePositiveEvidence(t *testing.T) {
	const interfaces = `Interface, name = ISP
             id: ISP
    system-name: eth2
         global: yes
`
	const cliError = "Core::Configurator error[123]: command failed\n"
	got := fixtureView(testLinks("eth2"), interfaces, cliError, nil)
	checkProtected(t, got, "eth2")
	got = fixtureView(testLinks("eth2"), interfaces+cliError, "", nil)
	checkProtected(t, got)
	got = fixtureView(testLinks("eth2"), "", "", nil)
	checkProtected(t, got)
	got = fixtureView(testLinks("eth2"), interfaces+strings.Repeat("x", maxOutput), "", nil)
	checkProtected(t, got)
}

func TestProxyInterfaceAddressDoesNotCollideWithLANBridge(t *testing.T) {
	const bridge = `Interface, name = Home:
             id: Bridge0
           type: Bridge
    system-name: br0
    description: Home network
        address: 192.168.1.1
`
	for _, tt := range []struct {
		name          string
		proxy         string
		wantProtected []string
	}{
		{
			name: "inactive proxy sharing LAN IP does not exclude br0",
			proxy: `Interface, name = Proxy0:
             id: Proxy0
           type: Proxy
          state: down
           link: down
        address: 192.168.1.1
`,
		},
		{
			name: "active global proxy sharing LAN IP does not exclude br0",
			proxy: `Interface, name = Proxy0:
             id: Proxy0
           type: Proxy
          state: up
           link: up
         global: yes
        address: 192.168.1.1
`,
		},
		{
			name: "address before type Proxy still avoids br0 collision",
			proxy: `Interface, name = Proxy0:
             id: Proxy0
        address: 192.168.1.1
           type: PROXY
         global: yes
`,
		},
		{
			name: "global proxy with own system-name protects only its own link",
			proxy: `Interface, name = Proxy0:
             id: Proxy0
           type: proxy
    system-name: proxy0
         global: yes
        address: 192.168.1.1
`,
			wantProtected: []string{"proxy0"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			links := testLinks("br0", "proxy0")
			got := fixtureView(links, bridge+tt.proxy, "", fixtureAddresses(1, "192.168.1.1"))
			checkProtected(t, got, tt.wantProtected...)
			assert.Equal(t, map[string]string{"br0": "Home network"}, got.Labels)
		})
	}
}

func TestConflictingIDRecordWithProxyTypeRetainsAddressProtection(t *testing.T) {
	const raw = `Interface, name = Pppoe0:
             id: Pppoe0
        address: 198.51.100.10
         global: yes
             id: Proxy0
           type: Proxy
`
	got := fixtureView(testLinks("ppp0"), raw, "", fixtureAddresses(1, "198.51.100.10"))
	checkProtected(t, got, "ppp0")
}

func TestDownedNonProxyWANInterfaceRemainsProtected(t *testing.T) {
	const raw = `Interface, name = ISP:
             id: Pppoe0
           type: PPPoE
          state: down
           link: down
      connected: no
         global: yes
        address: 198.51.100.20
`
	got := fixtureView(testLinks("ppp0"), raw, "", fixtureAddresses(1, "198.51.100.20"))
	checkProtected(t, got, "ppp0")
}

func TestCLIBounds(t *testing.T) {
	for _, mode := range []string{"success", "oversize", "timeout", "exit-error", "invalid-command"} {
		t.Run(mode, func(t *testing.T) {
			timeout := 5 * time.Second
			if mode == "timeout" {
				timeout = 50 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			command := "show interface"
			if mode == "invalid-command" {
				command = "unrecognized command"
			}
			raw := runCLI(ctx, command, func(ctx context.Context, exe string, args ...string) *exec.Cmd {
				require.NotEqual(t, "invalid-command", mode, "unrecognized command reached process boundary")
				require.Equal(t, "/bin/ndmc", exe, "unexpected CLI invocation: %q %q", exe, args)
				require.Equal(t, []string{"-c", "show interface"}, args, "unexpected CLI invocation: %q %q", exe, args)
				return exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIHelper$", "--", mode)
			})
			if mode == "success" {
				require.Equal(t, "fixture\n", string(raw), "CLI stdout")
			} else {
				require.Empty(t, raw, "CLI returned bytes for %s", mode)
			}
		})
	}
}

// TestCLIHelper runs only when a synthetic subprocess supplies its mode.
func TestCLIHelper(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || i+1 >= len(os.Args) {
		return
	}
	switch os.Args[i+1] {
	case "oversize":
		fmt.Print(strings.Repeat("x", maxOutput+1))
	case "timeout":
		time.Sleep(5 * time.Second)
		fmt.Print("should time out\n")
	case "exit-error":
		fmt.Print("partial data\n")
		os.Exit(1)
	case "success":
		fmt.Print("fixture\n")
		// Keep Go's exit-time coverage warning off the helper's merged output.
		_ = os.Stderr.Close()
	}
	os.Exit(0)
}

func testLinks(names ...string) []net.Interface {
	links := make([]net.Interface, len(names))
	for i, name := range names {
		links[i] = net.Interface{Index: i + 1, Name: name}
	}
	return links
}

func fixtureAddresses(index int, addr string) map[int][]netip.Addr {
	return map[int][]netip.Addr{index: {netip.MustParseAddr(addr)}}
}

func mergeAddresses(first, second string) map[int][]netip.Addr {
	return map[int][]netip.Addr{1: {netip.MustParseAddr(first)}, 2: {netip.MustParseAddr(second)}}
}

func fixtureView(links []net.Interface, interfaces, policy string, addrs map[int][]netip.Addr) View {
	return inventoryView(context.Background(), links, []byte(interfaces), func(_ context.Context, command string) []byte {
		if command != "show ip policy" {
			panic("unexpected CLI query: " + command)
		}
		return []byte(policy)
	}, func(context.Context) map[int][]netip.Addr { return addrs })
}

func checkProtected(t *testing.T, got View, want ...string) {
	t.Helper()
	assert.Len(t, got.Protected, len(want), "protected = %v, want names %v", got.Protected, want)
	for _, name := range want {
		assert.NotEmpty(t, got.Protected[name], "no protection reason for %q", name)
	}
}
