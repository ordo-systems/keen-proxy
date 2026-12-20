package compile

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestCompileSingleLANOffAliases(t *testing.T) {
	const (
		mac     = "02:00:00:00:00:01"
		pinMAC  = "02:00:00:00:00:03"
		primary = "192.0.2.10"
		alias   = "192.0.2.11"
		pinned  = "192.0.2.12"
		subnet  = "192.0.2.0/24"
		arp     = `IP address HW type Flags HW address Mask Device
192.0.2.11 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.12 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.13 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.14 0x1 0x2 02:00:00:00:00:01 * wan0
192.0.2.15 0x1 0x0 02:00:00:00:00:01 * br0
198.51.100.11 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.11 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.13 0x1 0x2 02:00:00:00:00:02 * br0
192.0.2.33 0x1 0x2 02:00:00:00:00:02 * br0
`
	)
	for _, tt := range []struct {
		name         string
		mode         model.Mode
		ip           string
		ndms         bool
		inheritedOff bool
		pinnedFirst  bool
		wantOff      string
		wantAlias    bool
		wantPrimary  bool
	}{
		{name: "manual off", mode: model.ModeOff, wantOff: primary, wantAlias: true},
		{name: "manual off after pinned positive", mode: model.ModeOff, pinnedFirst: true, wantOff: primary, wantAlias: true},
		{name: "NDMS off", mode: model.ModeInherit, ndms: true, wantOff: primary, wantAlias: true},
		{name: "pinned off", mode: model.ModeOff, ip: "192.0.2.50", wantOff: "192.0.2.50"},
		{name: "split overrides NDMS off", mode: model.ModeSplit, ndms: true, wantPrimary: true},
		{name: "full", mode: model.ModeFull, wantPrimary: true},
		{name: "inherits network off", mode: model.ModeInherit, inheritedOff: true, wantOff: primary},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN:       model.LAN{Interface: "br0", WAN: "wan0"},
				Intercept: model.Intercept{Mode: model.InterceptTProxy},
				Networks:  []model.Network{{CIDR: subnet, Mode: model.ModeSplit}},
				Clients:   []model.Client{{MAC: mac, IP: tt.ip, Mode: tt.mode}, {MAC: pinMAC, IP: pinned, Mode: model.ModeInherit}},
			}
			if tt.pinnedFirst {
				slices.Reverse(cfg.Clients)
			}
			if tt.inheritedOff {
				cfg.Networks = append([]model.Network{{CIDR: primary + "/32", Mode: model.ModeOff}}, cfg.Networks...)
			}
			var members map[string]string
			if tt.ndms {
				members = map[string]string{mac: ""}
			}
			cfg.Defaults()
			neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), false)
			out, err := Compile(Input{Config: cfg, Neighbors: neighbors, NDMSMembers: members})
			if err != nil {
				t.Fatal(err)
			}
			var wantScoped []netfilter.IngressSource
			if tt.wantAlias {
				wantScoped = []netfilter.IngressSource{{IP: netip.MustParseAddr(alias), Interface: "br0"}}
			}
			if !slices.Equal(out.Plan.ExcludedIngress, wantScoped) {
				t.Errorf("scoped exclusions = %v, want %v", out.Plan.ExcludedIngress, wantScoped)
			}
			var wantGlobal []netip.Addr
			if tt.wantOff != "" {
				wantGlobal = []netip.Addr{netip.MustParseAddr(tt.wantOff)}
			}
			if !slices.Equal(out.Plan.Excluded, wantGlobal) {
				t.Errorf("global exclusions = %v, want %v", out.Plan.Excluded, wantGlobal)
			}
			wantSources := []netip.Prefix{netip.MustParsePrefix(pinned + "/32"), netip.MustParsePrefix(subnet)}
			if tt.wantPrimary {
				wantSources = append([]netip.Prefix{netip.MustParsePrefix(primary + "/32")}, wantSources...)
			}
			if !slices.Equal(out.Plan.Sources, wantSources) || len(out.Plan.SourcesIngress) != 0 {
				t.Errorf("sources = %v, %v; want %v, no scoped sources", out.Plan.Sources, out.Plan.SourcesIngress, wantSources)
			}
			offRules := string(out.RuleSets[classOff+".json"])
			if strings.Contains(offRules, alias+"/32") || (tt.wantOff != "" && !strings.Contains(offRules, tt.wantOff+"/32")) {
				t.Errorf("off rule-set has wrong membership: %s", offRules)
			}
			if !tt.wantAlias {
				return
			}
			rules := out.Plan.Render()
			for _, chain := range []string{netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC} {
				rule := "-A " + chain + " -i br0 -s " + alias + "/32 -j RETURN\n"
				participation := "-A " + chain + " -i br0 -s " + subnet + " -p "
				if bypass := strings.Index(rules, rule); bypass < 0 || bypass >= strings.Index(rules, participation) {
					t.Errorf("%s must bypass the alias before intercepting the subnet", chain)
				}
			}
			if strings.Contains(rules, "-A "+netfilter.ChainDNS+" -i br0 -s "+alias+"/32") {
				t.Error("application exclusion must not bypass ordinary DNS interception")
			}
		})
	}
}

func TestCompileSingleLANOffAliasesInOpenWrtScope(t *testing.T) {
	cfg := scopeCompileConfig(t)
	cfg.LAN.Interface = "br-work"
	cfg.LAN.AdditionalInterfaces = nil
	cfg.Clients = []model.Client{
		{MAC: "02:00:00:00:00:01", Mode: model.ModeOff},
		{MAC: "02:00:00:00:00:02", IP: "192.168.8.12", Mode: model.ModeSplit},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	const arp = `IP address HW type Flags HW address Mask Device
192.168.8.11 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.12 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.13 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.10 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.13 0x1 0x2 02:00:00:00:00:03 * br-work
`
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), false)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.168.8.10/31")}
	if !slices.Equal(out.Plan.OpenWrtScope.ExcludedSources, want) {
		t.Errorf("OpenWrt scope exclusions = %v, want %v", out.Plan.OpenWrtScope.ExcludedSources, want)
	}
	if len(out.Plan.ExcludedIngress) != 0 || len(out.Plan.Excluded) != 0 {
		t.Errorf("scope-only exclusions reached ordinary plan: %v, %v", out.Plan.ExcludedIngress, out.Plan.Excluded)
	}
}
