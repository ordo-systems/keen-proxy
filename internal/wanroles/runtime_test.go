package wanroles

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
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
			if command != showPolicy {
				t.Fatalf("inventory re-queried %q; only the policy query is needed", command)
			}
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > readBudget {
				t.Fatal("inventory policy query has no bounded deadline")
			}
			return []byte(runtimePolicy)
		}, func(context.Context) map[int][]netip.Addr { return map[int][]netip.Addr{} })
	checkProtected(t, inventory, "br3")
	if inventory.Labels["br0"] != "Home LAN" {
		t.Fatalf("expected fresh inventory label, got %v", inventory.Labels)
	}

	got := runtimeFixture(r, ctx, links, false, "", "", nil)
	checkProtected(t, got, "br3")
	if !strings.HasPrefix(got.Protected["br3"], "retained ") || len(got.Labels) != 0 {
		t.Fatalf("wanted retained policy egress without cached labels, got %+v", got)
	}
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
			if got.Labels["br0"] != "Home LAN" {
				t.Fatalf("fresh labels = %v", got.Labels)
			}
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
			if lost.Protected["br0"] != "" {
				t.Errorf("unaffected LAN was protected: %v", lost.Protected)
			}
			retained := false
			for _, name := range names {
				retained = retained || strings.HasPrefix(lost.Protected[name], "retained ")
			}
			if !retained {
				t.Errorf("no degraded protection reason in %v", lost.Protected)
			}
			if mode != "missing link" && mode != "partial policy" && len(lost.Labels) != 0 {
				t.Errorf("cached labels leaked: %v", lost.Labels)
			}
			returned := runtimeFixture(reader, context.Background(), links, true, runtimeInterfaces, runtimePolicy, addrs)
			checkProtected(t, returned, names...)
			for _, name := range names {
				if strings.HasPrefix(returned.Protected[name], "retained ") {
					t.Errorf("fresh evidence for %q still reported as retained", name)
				}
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
	if !attempted || !strings.HasPrefix(got.Protected["br3"], "retained ") {
		t.Errorf("missing retained reason after policy deadline: %v", got.Protected)
	}
	got = runtimeFixture(r, context.Background(), links, true, runtimeInterfaces, runtimePolicy, nil)
	checkProtected(t, got, "br3")
	if strings.HasPrefix(got.Protected["br3"], "retained ") {
		t.Errorf("missing fresh egress reason after policy returned: %v", got.Protected)
	}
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
	if first == "" || !strings.HasSuffix(got.Protected["eth3"], first) {
		t.Errorf("want retained first reason %q, got %v", first, got.Protected)
	}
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
	if len(got.Protected) != oldThreshold {
		t.Fatalf("initial history has %d protection entries", len(got.Protected))
	}
	newLinks := []net.Interface{{Name: "eth3", Index: oldThreshold + 1}, {Name: "br0", Index: oldThreshold + 2}}
	got = runtimeFixture(r, ctx, newLinks, true, directWAN, connectedPolicy, nil)
	if got.Protected["eth3"] == "" || got.Protected["br0"] != "" {
		t.Fatal("fresh protection dropped or unrelated LAN blocked")
	}
	runtimeFixture(r, ctx, newLinks, true, directWAN, connectedPolicy, nil)
	got = runtimeFixture(r, ctx, newLinks, false, "", "", nil)
	if len(got.Protected) != oldThreshold+1 || got.Protected["eth3"] == "" || got.Protected["br0"] != "" {
		t.Fatalf("refresh failure discarded new history or blocked unrelated LAN: entries=%d", len(got.Protected))
	}
	for _, link := range links {
		if got.Protected[link.Name] == "" {
			t.Errorf("existing protection was evicted for %q", link.Name)
		}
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
