package wanroles

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const runtimeInterfaces = `Interface, name = Backup:
             id: UsbLte0
        address: 198.51.100.4
         backup: yes
Interface, name = Policy:
             id: Bridge3
    system-name: br3
    description: Policy segment
Interface, name = Left:
             id: Bridge4
    system-name: br4
        address: 192.0.2.4
Interface, name = Right:
             id: Bridge5
    system-name: br5
        address: 192.0.2.4
Interface, name = Home:
             id: Bridge0
    system-name: br0
    description: Home LAN
`

const runtimePolicy = `policy, name = Policy0:
    table: 42
    route:
        destination: 0.0.0.0/0
            gateway: 0.0.0.0
          interface: Policy
`

func TestRuntimeRetainsInventoryPolicyEgressWhenTopologyLosesFirmware(t *testing.T) {
	r := &runtimeReader{}
	ctx := context.Background()
	links := testLinks("br3", "br0")
	inventory := r.fromInventory(ctx, links, []byte(runtimeInterfaces), func() bool { return true },
		func(ctx context.Context, command string) []byte {
			require.Equal(t, showPolicy, command, "inventory re-queried %q; only the policy query is needed", command)
			deadline, ok := ctx.Deadline()
			require.True(t, ok, "inventory policy query has no bounded deadline")
			require.LessOrEqual(t, time.Until(deadline), readBudget, "inventory policy query has no bounded deadline")
			return []byte(runtimePolicy)
		}, func(context.Context) map[int][]netip.Addr { return map[int][]netip.Addr{} })
	checkProtected(t, inventory, "br3")
	require.Equal(t, "Home LAN", inventory.Labels["br0"], "expected fresh inventory label, got %v", inventory.Labels)

	got := runtimeFixture(r, ctx, links, false, "", "", nil)
	checkProtected(t, got, "br3")
	require.True(t, strings.HasPrefix(got.Protected["br3"], "retained "), "wanted retained policy egress, got %+v", got)
	require.Empty(t, got.Labels, "wanted no cached labels, got %+v", got)
}

func TestRuntimeRetainsOnlyNegativeEvidenceAcrossReadFailures(t *testing.T) {
	links := testLinks("wwan0", "br3", "br4", "br5", "br0")
	names := []string{"wwan0", "br3", "br4", "br5"}
	addrs := map[int][]netip.Addr{
		1: {netip.MustParseAddr("198.51.100.4")},
		3: {netip.MustParseAddr("192.0.2.4")},
		4: {netip.MustParseAddr("192.0.2.4")},
	}
	for _, mode := range []string{"missing socket", "missing link", "deadline", "command error", "oversize", "scanner failure", "partial policy", "address failure"} {
		t.Run(mode, func(t *testing.T) {
			reader := &runtimeReader{}
			ctx := context.Background()
			got := runtimeFixture(reader, ctx, links, true, runtimeInterfaces, runtimePolicy, addrs)
			checkProtected(t, got, names...)
			require.Equal(t, "Home LAN", got.Labels["br0"], "fresh labels = %v", got.Labels)
			available, currentLinks, currentAddrs := true, links, addrs
			interfaces, policy := runtimeInterfaces, runtimePolicy
			switch mode {
			case "missing socket":
				available = false
			case "missing link":
				currentLinks = links[1:]
			case "deadline":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "command error":
				interfaces, policy = "Error: unavailable\n", "Core::Configurator error[123]: command failed\n"
			case "oversize":
				interfaces, policy = strings.Repeat("x", maxOutput+1), ""
			case "scanner failure":
				interfaces, policy = runtimeInterfaces+strings.Repeat("x", 70<<10), ""
			case "partial policy":
				policy = "policy, name = Policy0:\n    table: 42\n    route:"
			case "address failure":
				currentAddrs = nil
			}
			lost := runtimeFixture(reader, ctx, currentLinks, available, interfaces, policy, currentAddrs)
			checkProtected(t, lost, names...)
			assert.Empty(t, lost.Protected["br0"], "unaffected LAN was protected: %v", lost.Protected)
			retained := false
			for _, name := range names {
				retained = retained || strings.HasPrefix(lost.Protected[name], "retained ")
			}
			assert.True(t, retained, "no degraded protection reason in %v", lost.Protected)
			if mode != "missing link" && mode != "partial policy" {
				assert.Empty(t, lost.Labels, "cached labels leaked")
			}
			returned := runtimeFixture(reader, context.Background(), links, true, runtimeInterfaces, runtimePolicy, addrs)
			checkProtected(t, returned, names...)
			for _, name := range names {
				assert.False(t, strings.HasPrefix(returned.Protected[name], "retained "), "fresh evidence for %q still reported as retained", name)
			}
		})
	}
}

func TestRuntimePolicyDeadlineRetainsPriorEgress(t *testing.T) {
	r := &runtimeReader{}
	links := testLinks("br3", "br0")
	checkProtected(t, runtimeFixture(r, context.Background(), links, true, runtimeInterfaces, runtimePolicy, nil), "br3")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	attempted := false
	got := r.read(ctx, links, func() bool { return true }, func(ctx context.Context, command string) []byte {
		if command == showInterfaces {
			return []byte(runtimeInterfaces)
		}
		attempted = true
		<-ctx.Done()
		return nil
	}, func(context.Context) map[int][]netip.Addr { return nil })
	checkProtected(t, got, "br3")
	assert.True(t, attempted, "missing retained reason after policy deadline: %v", got.Protected)
	assert.True(t, strings.HasPrefix(got.Protected["br3"], "retained "), "missing retained reason after policy deadline: %v", got.Protected)
	got = runtimeFixture(r, context.Background(), links, true, runtimeInterfaces, runtimePolicy, nil)
	checkProtected(t, got, "br3")
	assert.False(t, strings.HasPrefix(got.Protected["br3"], "retained "), "missing fresh egress reason after policy returned: %v", got.Protected)
}

const directWAN = `Interface, name = ISP:
             id: GigabitEthernet0/Vlan2
    system-name: eth3
         global: yes
`

const directLocal = `Interface, name = ISP:
             id: GigabitEthernet0/Vlan2
    system-name: eth3
         global: no
      defaultgw: no
         backup: no
`

const connectedPolicy = `policy, name = Policy0:
    table: 42
    route:
        destination: 192.0.2.0/24
            gateway: 0.0.0.0
          interface: Home
`

func TestRuntimeNeverRetiresPastEvidenceFromFirmware(t *testing.T) {
	links := testLinks("eth3", "br0")
	for _, attempt := range []struct {
		name, interfaces, policy string
	}{
		{"missing firmware record", "Interface, name = Home:\n             id: Bridge0\n    system-name: br0\n", connectedPolicy},
		{"missing role flag", strings.Replace(directLocal, "         backup: no\n", "", 1), connectedPolicy},
		{"incomplete inventory", directLocal + "Interface, name = Home:\n", connectedPolicy},
		{"truncated inventory", strings.TrimSuffix(directLocal, "\n"), connectedPolicy},
		{"malformed policy", directLocal, connectedPolicy + "    route:\n        destination: not-an-ip-prefix\n"},
		{"unknown policy", directLocal, ""},
		{"failed address lookup", directLocal + "        address: 192.0.2.1\n", connectedPolicy},
		{"malformed address", directLocal + "        address: malformed\n", connectedPolicy},
		{"conflicting duplicate declaration", directLocal + "         backup: yes\n", connectedPolicy},
		{"explicit negative flags and connected-only policy", directLocal, connectedPolicy},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			r := &runtimeReader{}
			ctx := context.Background()
			checkProtected(t, runtimeFixture(r, ctx, links, true, directWAN, connectedPolicy, nil), "eth3")
			checkProtected(t, runtimeFixture(r, ctx, links, true, attempt.interfaces, attempt.policy, nil), "eth3")
		})
	}
}

func TestRuntimeRoleFlagsDoNotClearPriorPolicyEgress(t *testing.T) {
	r := &runtimeReader{}
	ctx := context.Background()
	links := testLinks("eth3", "br0")
	policy := strings.Replace(runtimePolicy, "interface: Policy", "interface: ISP", 1)
	checkProtected(t, runtimeFixture(r, ctx, links, true, directLocal, policy, nil), "eth3")
	checkProtected(t, runtimeFixture(r, ctx, links, true, directLocal, connectedPolicy, nil), "eth3")
}

func TestRuntimeRemembersFirstReasonOnlyForKernelNames(t *testing.T) {
	r := &runtimeReader{}
	ctx := context.Background()
	links := testLinks("eth3", "br0", "0123456789abcdef")
	otherClaims := `Interface, name = Missing:
             id: Bridge3
    system-name: nonexistent
         backup: yes
Interface, name = TooLong:
             id: Bridge4
    system-name: 0123456789abcdef
         backup: yes
`
	first := runtimeFixture(r, ctx, links, true, directWAN+otherClaims, connectedPolicy, nil).Protected["eth3"]
	policy := strings.Replace(runtimePolicy, "interface: Policy", "interface: ISP", 1)
	checkProtected(t, runtimeFixture(r, ctx, links, true, directLocal, policy, nil), "eth3")
	got := runtimeFixture(r, ctx, links, false, "", "", nil)
	checkProtected(t, got, "eth3")
	assert.NotEmpty(t, first, "want retained first reason, got %v", got.Protected)
	assert.True(t, strings.HasSuffix(got.Protected["eth3"], first), "want retained first reason %q, got %v", first, got.Protected)
}

func TestRuntimeRetentionFollowsNameNotRenamedIfindex(t *testing.T) {
	r := &runtimeReader{}
	ctx := context.Background()
	checkProtected(t, runtimeFixture(r, ctx, testLinks("eth3"), true, directWAN, connectedPolicy, nil), "eth3")
	for _, link := range []net.Interface{{Name: "eth3", Index: 20}, {Name: "br0", Index: 20}, {Name: "br1", Index: 1}} {
		// Still retain the eth3 key, never the temporary or former ifindex.
		checkProtected(t, runtimeFixture(r, ctx, []net.Interface{link}, false, "", "", nil), "eth3")
	}
}

func TestRuntimeOverlappingSnapshotsCannotClearNewEvidence(t *testing.T) {
	r := &runtimeReader{}
	ctx := context.Background()
	links := testLinks("eth3")
	waiting, release := make(chan struct{}), make(chan struct{})
	done := make(chan View, 1)
	go func() {
		done <- r.fromInventory(ctx, links, []byte(directLocal), func() bool { return true },
			func(context.Context, string) []byte {
				close(waiting)
				<-release
				return []byte(connectedPolicy)
			}, nil)
	}()
	<-waiting
	checkProtected(t, runtimeFixture(r, ctx, links, true, directWAN, connectedPolicy, nil), "eth3")
	close(release)
	checkProtected(t, <-done, "eth3")
}

func TestRuntimeHistoryDoesNotDropNewDenialsAfter1024Links(t *testing.T) {
	const oldThreshold = 1024
	var raw strings.Builder
	var links []net.Interface
	for i := 0; i < oldThreshold; i++ {
		name := fmt.Sprintf("wan%d", i)
		fmt.Fprintf(&raw, "Interface, name = %s:\n             id: %s\n    system-name: %s\n         global: yes\n", name, name, name)
		links = append(links, net.Interface{Name: name, Index: i + 1})
	}
	r := &runtimeReader{}
	ctx := context.Background()
	got := runtimeFixture(r, ctx, links, true, raw.String(), connectedPolicy, nil)
	require.Len(t, got.Protected, oldThreshold, "initial history protection entries")
	newLinks := []net.Interface{{Name: "eth3", Index: oldThreshold + 1}, {Name: "br0", Index: oldThreshold + 2}}
	got = runtimeFixture(r, ctx, newLinks, true, directWAN, connectedPolicy, nil)
	require.NotEmpty(t, got.Protected["eth3"], "fresh protection dropped")
	require.Empty(t, got.Protected["br0"], "unrelated LAN blocked")
	runtimeFixture(r, ctx, newLinks, true, directWAN, connectedPolicy, nil)
	got = runtimeFixture(r, ctx, newLinks, false, "", "", nil)
	require.Len(t, got.Protected, oldThreshold+1, "refresh failure discarded new history")
	require.NotEmpty(t, got.Protected["eth3"], "refresh failure discarded new history")
	require.Empty(t, got.Protected["br0"], "refresh failure blocked unrelated LAN")
	for _, link := range links {
		assert.NotEmpty(t, got.Protected[link.Name], "existing protection was evicted for %q", link.Name)
	}
}

func runtimeFixture(r *runtimeReader, ctx context.Context, links []net.Interface, available bool, interfaces, policy string, addrs map[int][]netip.Addr) View {
	return r.read(ctx, links, func() bool { return available }, func(_ context.Context, command string) []byte {
		if command == showInterfaces {
			return []byte(interfaces)
		}
		return []byte(policy)
	}, func(context.Context) map[int][]netip.Addr { return addrs })
}
