package compile

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestPolicySourceFinalization(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	binding := func(ip, iface string) devices.ARPBinding {
		return devices.ARPBinding{IP: addr(ip), Interface: iface}
	}
	check := func(t *testing.T, in Input, wantPlan netfilter.Plan, wantClients []policy) {
		t.Helper()
		// Editing one result must not affect later results from the same input.
		for i := range 2 {
			plan := netfilter.Plan{Interfaces: slices.Clone(wantPlan.Interfaces)}
			if wantPlan.OpenWrtScope != nil {
				plan.OpenWrtScope = &netfilter.OpenWrtScopePlan{Ingress: wantPlan.OpenWrtScope.Ingress}
			}
			clients, _ := policies(in, &plan, nil)
			if !reflect.DeepEqual(plan, wantPlan) {
				t.Errorf("pass %d: firewall sources and exclusions:\ngot  %v, %v, %v, %v, %+v\nwant %v, %v, %v, %v, %+v", i+1,
					plan.Sources, plan.SourcesIngress, plan.Excluded, plan.ExcludedIngress, plan.OpenWrtScope,
					wantPlan.Sources, wantPlan.SourcesIngress, wantPlan.Excluded, wantPlan.ExcludedIngress, wantPlan.OpenWrtScope)
			}
			if !reflect.DeepEqual(clients, wantClients) {
				t.Errorf("pass %d: engine clients = %+v, want %+v", i+1, clients, wantClients)
			}
			clear(plan.Sources)
			clear(plan.SourcesIngress)
			clear(plan.Excluded)
			clear(plan.ExcludedIngress)
			if plan.OpenWrtScope != nil {
				clear(plan.OpenWrtScope.ExcludedSources)
			}
			clear(clients)
		}
	}

	t.Run("ordered ordinary sources and exclusions", func(t *testing.T) {
		const learnedFirst, learnedMatch, learnedOff = "02:00:00:00:00:02", "02:00:00:00:00:05", "02:00:00:00:00:06"
		in := Input{
			Config: &model.Config{
				LAN: model.LAN{Interface: "br-lan", AdditionalInterfaces: []string{"br-guest"}},
				Networks: []model.Network{
					{CIDR: "203.0.113.44/32", Mode: model.ModeOff},
					{CIDR: "192.0.2.0/25", Mode: model.ModeFull, Target: "direct"},
					{CIDR: "203.0.113.0/24", Mode: model.ModeSplit},
				},
				Clients: []model.Client{
					{MAC: "02:00:00:00:00:01", IP: "198.51.100.77", Mode: model.ModeOff},
					{MAC: learnedFirst, Mode: model.ModeSplit},
					{MAC: "02:00:00:00:00:03", IP: "203.0.113.44", Mode: model.ModeOff},
					{MAC: "02:00:00:00:00:04", IP: "203.0.113.9", Mode: model.ModeSplit},
					{MAC: learnedMatch, Mode: model.ModeSplit},
					{MAC: learnedOff, Mode: model.ModeOff},
					{MAC: "02:00:00:00:00:07", IP: "198.51.100.99", Mode: model.ModeOff},
				},
			},
			Neighbors: devices.Neighbors{
				Unique: map[string]devices.ARPBinding{
					learnedFirst: binding("198.51.100.78", "br-lan"),
					learnedMatch: binding("198.51.100.77", "br-guest"),
				},
				Multiple: map[string][]devices.ARPBinding{
					learnedOff: {
						binding("203.0.113.70", "br-lan"),
						binding("198.51.100.79", "br-guest"),
						binding("203.0.113.60", "br-guest"),
					},
				},
			},
		}
		check(t, in, netfilter.Plan{
			Interfaces: []string{"br-lan", "br-guest"},
			Sources:    []netip.Prefix{prefix("203.0.113.9/32"), prefix("192.0.2.0/25"), prefix("203.0.113.0/24")},
			SourcesIngress: []netfilter.IngressSource{
				{IP: addr("198.51.100.78"), Interface: "br-lan"},
				{IP: addr("198.51.100.77"), Interface: "br-guest"},
			},
			Excluded: []netip.Addr{addr("198.51.100.77"), addr("203.0.113.44")},
			ExcludedIngress: []netfilter.IngressSource{
				{IP: addr("203.0.113.70"), Interface: "br-lan"},
				{IP: addr("203.0.113.60"), Interface: "br-guest"},
			},
		}, []policy{
			{source: prefix("198.51.100.78/32"), mode: model.ModeSplit},
			{source: prefix("203.0.113.9/32"), mode: model.ModeSplit},
			{source: prefix("198.51.100.77/32"), mode: model.ModeSplit},
			{source: prefix("198.51.100.77/32"), mode: model.ModeOff},
			{source: prefix("203.0.113.44/32"), mode: model.ModeOff},
		})
	})

	t.Run("scope retains unpinned alias filtered from ordinary plan", func(t *testing.T) {
		const learnedOff = "02:00:00:00:00:01"
		in := Input{
			Config: &model.Config{
				LAN: model.LAN{Interface: "br-lan"},
				Clients: []model.Client{
					{MAC: learnedOff, Mode: model.ModeOff},
					{MAC: "02:00:00:00:00:02", IP: "198.51.100.18", Mode: model.ModeSplit},
				},
			},
			Neighbors: devices.Neighbors{
				Unique: map[string]devices.ARPBinding{learnedOff: binding("198.51.100.10", "br-lan")},
				Aliases: map[string][]devices.ARPBinding{
					learnedOff: {binding("198.51.100.12", "br-lan"), binding("198.51.100.18", "br-lan")},
				},
			},
		}
		check(t, in, netfilter.Plan{
			Interfaces:      []string{"br-lan"},
			Sources:         []netip.Prefix{prefix("198.51.100.18/32")},
			ExcludedIngress: []netfilter.IngressSource{}, // populated, then filtered to empty
			OpenWrtScope: &netfilter.OpenWrtScopePlan{
				Ingress:         "br-lan",
				ExcludedSources: []netip.Prefix{prefix("198.51.100.10/32"), prefix("198.51.100.12/32")},
			},
		}, []policy{{source: prefix("198.51.100.18/32"), mode: model.ModeSplit}})
	})

	t.Run("unused outputs stay nil", func(t *testing.T) {
		check(t, Input{Config: &model.Config{}}, netfilter.Plan{Interfaces: []string{"br-lan"}}, nil)
	})
}
