package compile

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, err)
			if tt.wantAlias {
				wantScoped := []netfilter.IngressSource{{IP: netip.MustParseAddr(alias), Interface: "br0"}}
				assert.Equal(t, wantScoped, out.Plan.ExcludedIngress, "scoped exclusions")
			} else {
				assert.Empty(t, out.Plan.ExcludedIngress, "scoped exclusions")
			}
			if tt.wantOff != "" {
				wantGlobal := []netip.Addr{netip.MustParseAddr(tt.wantOff)}
				assert.Equal(t, wantGlobal, out.Plan.Excluded, "global exclusions")
			} else {
				assert.Empty(t, out.Plan.Excluded, "global exclusions")
			}
			wantSources := []netip.Prefix{netip.MustParsePrefix(pinned + "/32"), netip.MustParsePrefix(subnet)}
			if tt.wantPrimary {
				wantSources = append([]netip.Prefix{netip.MustParsePrefix(primary + "/32")}, wantSources...)
			}
			assert.Equal(t, wantSources, out.Plan.Sources, "sources")
			assert.Empty(t, out.Plan.SourcesIngress, "want no scoped sources")
			offRules := string(out.RuleSets[classOff+".json"])
			assert.NotContains(t, offRules, alias+"/32", "off rule-set has wrong membership")
			if tt.wantOff != "" {
				assert.Contains(t, offRules, tt.wantOff+"/32", "off rule-set has wrong membership")
			}
			if !tt.wantAlias {
				return
			}
			rules := out.Plan.Render()
			for _, chain := range []string{netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC} {
				rule := "-A " + chain + " -i br0 -s " + alias + "/32 -j RETURN\n"
				participation := "-A " + chain + " -i br0 -s " + subnet + " -p "
				bypass := strings.Index(rules, rule)
				partIdx := strings.Index(rules, participation)
				assert.GreaterOrEqual(t, bypass, 0, "%s must bypass the alias before intercepting the subnet", chain)
				assert.Less(t, bypass, partIdx, "%s must bypass the alias before intercepting the subnet", chain)
			}
			assert.NotContains(t, rules, "-A "+netfilter.ChainDNS+" -i br0 -s "+alias+"/32",
				"application exclusion must not bypass ordinary DNS interception")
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
	require.NoError(t, cfg.Validate())
	const arp = `IP address HW type Flags HW address Mask Device
192.168.8.11 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.12 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.13 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.10 0x1 0x2 02:00:00:00:00:01 * br-work
192.168.8.13 0x1 0x2 02:00:00:00:00:03 * br-work
`
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), false)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	require.NoError(t, err)
	want := []netip.Prefix{netip.MustParsePrefix("192.168.8.10/31")}
	assert.Equal(t, want, out.Plan.OpenWrtScope.ExcludedSources, "OpenWrt scope exclusions")
	assert.Empty(t, out.Plan.ExcludedIngress, "scope-only exclusions reached ordinary plan")
	assert.Empty(t, out.Plan.Excluded, "scope-only exclusions reached ordinary plan")
}
