package compile

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestPolicyCompilationUsesFirstNetworkForSystemOverride(t *testing.T) {
	cfg, err := model.Parse([]byte(`
networks:
  - {cidr: 192.0.2.39/25, mode: split}
  - {cidr: 192.0.2.0/24, mode: split, direct_source_ipv6: "2001:db8::90"}
  - {cidr: 203.0.113.0/24, mode: split, direct_source_ipv4: 198.51.100.90}
clients:
  - {mac: "02:00:00:00:00:01", ip: 192.0.2.12, direct_source_ipv6: system}
  - {mac: "02:00:00:00:00:02", ip: 192.0.2.200, direct_source_ipv6: system}
  - {mac: "02:00:00:00:00:03", ip: 198.51.100.10}
  - {mac: "02:00:00:00:00:04", ip: 203.0.113.20, direct_source_ipv4: system}
`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	wantMembers := map[string][]string{"clients-split": {"192.0.2.200/32", "203.0.113.20/32"}}
	if !reflect.DeepEqual(out.BoundClientMembers, wantMembers) {
		t.Errorf("bound client members = %v, want %v", out.BoundClientMembers, wantMembers)
	}
	wantSources := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.12/32"), netip.MustParsePrefix("192.0.2.200/32"), netip.MustParsePrefix("203.0.113.20/32"),
		netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	}
	if !reflect.DeepEqual(out.Plan.Sources, wantSources) {
		t.Errorf("ordinary sources = %v, want %v", out.Plan.Sources, wantSources)
	}
	if strings.Contains(string(out.SingBox), "198.51.100.10/32") {
		t.Error("client without a matching network must not acquire an inherited policy")
	}
}

func TestPolicyCompilationSeparatesScopedAndOrdinarySources(t *testing.T) {
	const splitMAC, offMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
	cfg := scopeCompileConfig(t)
	cfg.Networks = append(cfg.Networks, model.Network{CIDR: "192.168.8.12/32", Mode: model.ModeOff})
	cfg.Clients = []model.Client{{MAC: splitMAC, Mode: model.ModeSplit}, {MAC: offMAC, Mode: model.ModeOff}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	splitIP := netip.MustParseAddr("192.168.8.12")
	for _, tt := range []struct {
		name, splitIngress   string
		learnOff             bool
		wantScopedExclusion  []netip.Prefix
		wantIngressExclusion []netfilter.IngressSource
	}{
		{name: "unresolved", wantScopedExclusion: []netip.Prefix{netip.MustParsePrefix("192.168.8.12/32")}},
		{name: "split on scoped ingress", splitIngress: "br-work"},
		{
			name: "split on another ingress", splitIngress: "br0",
			wantScopedExclusion: []netip.Prefix{netip.MustParsePrefix("192.168.8.12/32")},
		},
		{
			name: "off on scope only", splitIngress: "br0", learnOff: true,
			wantScopedExclusion:  []netip.Prefix{netip.MustParsePrefix("192.168.8.12/32"), netip.MustParsePrefix("192.168.8.14/32")},
			wantIngressExclusion: []netfilter.IngressSource{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			unique := map[string]devices.ARPBinding{}
			var wantIngressSources []netfilter.IngressSource
			if tt.splitIngress != "" {
				unique[splitMAC] = devices.ARPBinding{IP: splitIP, Interface: tt.splitIngress}
				wantIngressSources = []netfilter.IngressSource{{IP: splitIP, Interface: tt.splitIngress}}
			}
			if tt.learnOff {
				unique[offMAC] = devices.ARPBinding{IP: netip.MustParseAddr("192.168.8.14"), Interface: "br-work"}
			}
			out, err := Compile(Input{Config: cfg, Neighbors: devices.Neighbors{Unique: unique}})
			if err != nil {
				t.Fatal(err)
			}
			if got := out.Plan.OpenWrtScope.ExcludedSources; !reflect.DeepEqual(got, tt.wantScopedExclusion) {
				t.Errorf("scoped exclusions = %#v, want %#v", got, tt.wantScopedExclusion)
			}
			if got := out.Plan.SourcesIngress; !reflect.DeepEqual(got, wantIngressSources) {
				t.Errorf("ordinary ingress sources = %#v, want %#v", got, wantIngressSources)
			}
			if got := out.Plan.ExcludedIngress; !reflect.DeepEqual(got, tt.wantIngressExclusion) {
				t.Errorf("ordinary ingress exclusions = %#v, want %#v", got, tt.wantIngressExclusion)
			}
			if out.Plan.Excluded != nil {
				t.Errorf("unexpected global exclusions: %v", out.Plan.Excluded)
			}
		})
	}
}
