package compile

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestCompileClientPolicySources(t *testing.T) {
	binding := func(ip, iface string) devices.ARPBinding {
		return devices.ARPBinding{IP: netip.MustParseAddr(ip), Interface: iface}
	}
	compile := func(t *testing.T, in Input) Output {
		t.Helper()
		require.NoError(t, in.Config.Validate())
		out, err := Compile(in)
		require.NoError(t, err)
		return out
	}
	assertValues := func(t *testing.T, field string, got, want []string) {
		t.Helper()
		if len(want) == 0 {
			assert.Empty(t, got, field)
			return
		}
		assert.Equal(t, want, got, field)
	}
	prefixes := func(entries []netip.Prefix) []string {
		values := make([]string, 0, len(entries))
		for _, entry := range entries {
			values = append(values, entry.String())
		}
		return values
	}
	addresses := func(entries []netip.Addr) []string {
		values := make([]string, 0, len(entries))
		for _, entry := range entries {
			values = append(values, entry.String())
		}
		return values
	}
	ingress := func(entries []netfilter.IngressSource) []string {
		values := make([]string, 0, len(entries))
		for _, entry := range entries {
			values = append(values, entry.IP.String()+"@"+entry.Interface)
		}
		return values
	}
	assertMembers := func(t *testing.T, filename string, raw []byte, want ...string) {
		t.Helper()
		var set struct {
			Rules []struct {
				Sources []string `json:"source_ip_cidr"`
			} `json:"rules"`
		}
		require.NoError(t, json.Unmarshal(raw, &set), "%s: expected one source rule, got %s", filename, raw)
		require.Len(t, set.Rules, 1, "%s: expected one source rule, got %s", filename, raw)
		assertValues(t, filename, set.Rules[0].Sources, want)
	}

	t.Run("single LAN retains primary and filters aliases", func(t *testing.T) {
		const offMAC = "02:00:00:00:00:0a"
		cfg := &model.Config{
			LAN:      model.LAN{Interface: "br0"},
			Networks: []model.Network{{CIDR: "192.0.2.0/24", Mode: model.ModeSplit}},
			Clients: []model.Client{
				{MAC: "02-00-00-00-00-0A", Mode: model.ModeOff},
				{MAC: "02:00:00:00:00:01", IP: "192.0.2.19", Mode: model.ModeSplit},
				{MAC: "02:00:00:00:00:02", IP: "192.0.2.18", Mode: model.ModeSplit},
				{MAC: "02:00:00:00:00:03", Mode: model.ModeSplit},
			},
		}
		cfg.Defaults()
		out := compile(t, Input{Config: cfg, Neighbors: devices.Neighbors{
			Unique: map[string]devices.ARPBinding{
				offMAC:              binding("192.0.2.20", "br0"),
				"02:00:00:00:00:03": binding("192.0.2.30", "br0"),
				"02:00:00:00:00:04": binding("192.0.2.16", "br0"),
				"02:00:00:00:00:05": binding("192.0.2.30", "br0"),
			},
			Aliases: map[string][]devices.ARPBinding{
				offMAC: {
					binding("192.0.2.11", "br0"), binding("192.0.2.14", "br0"),
					binding("192.0.2.16", "br0"), binding("192.0.2.17", "br-guest"),
					binding("192.0.2.18", "br0"), binding("192.0.2.19", "br0"),
				},
			},
		}})
		assertValues(t, "global sources", prefixes(out.Plan.Sources), []string{
			"192.0.2.19/32", "192.0.2.18/32", "192.0.2.30/32", "192.0.2.0/24",
		})
		assertValues(t, "ingress sources", ingress(out.Plan.SourcesIngress), nil)
		assertValues(t, "global exclusions", addresses(out.Plan.Excluded), []string{"192.0.2.20"})
		assertValues(t, "ingress exclusions", ingress(out.Plan.ExcludedIngress), []string{"192.0.2.11@br0", "192.0.2.14@br0"})
		assertMembers(t, "clients-off.json", out.RuleSets["clients-off.json"], "192.0.2.20/32")
	})

	t.Run("multi LAN separates scope conflicts and ordered outputs", func(t *testing.T) {
		const multiMAC, offMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
		cfg := scopeCompileConfig(t)
		cfg.LAN.AdditionalInterfaces = append(cfg.LAN.AdditionalInterfaces, "br-guest")
		cfg.Networks = []model.Network{
			{CIDR: "198.51.100.90/32", Mode: model.ModeOff},
			{CIDR: "198.51.100.80/32", Mode: model.ModeOff},
			{CIDR: "198.51.100.0/24", Mode: model.ModeSplit},
		}
		cfg.Clients = []model.Client{
			{MAC: "02:00:00:00:00:03", IP: "198.51.100.50", Mode: model.ModeSplit},
			{MAC: multiMAC, Mode: model.ModeSplit},
			{MAC: "02:00:00:00:00:04", Mode: model.ModeSplit},
			{MAC: "02:00:00:00:00:05", Mode: model.ModeSplit},
			{MAC: offMAC, Mode: model.ModeOff},
			{MAC: "02:00:00:00:00:06", IP: "198.51.100.40", Mode: model.ModeOff},
			{MAC: "02:00:00:00:00:07", Mode: model.ModeFull, Target: "direct"},
			{MAC: "02:00:00:00:00:08", Mode: model.ModeSplit},
			{MAC: "02:00:00:00:00:09", Mode: model.ModeSplit},
		}
		in := Input{Config: cfg, IngressInterfaces: []string{"br0", "br-work"}, Neighbors: devices.Neighbors{
			Unique: map[string]devices.ARPBinding{
				multiMAC:            binding("198.51.100.90", "br0"),
				"02:00:00:00:00:03": binding("198.51.100.51", "br-work"),
				"02:00:00:00:00:04": binding("198.51.100.80", "br0"),
				"02:00:00:00:00:05": binding("198.51.100.70", "br-guest"),
				"02:00:00:00:00:06": binding("198.51.100.41", "br-work"),
				"02:00:00:00:00:07": binding("198.51.100.30", "br-work"),
				"02:00:00:00:00:08": binding("198.51.100.20", "br0"),
				"02:00:00:00:00:0a": binding("198.51.100.20", "br-work"),
			},
			Multiple: map[string][]devices.ARPBinding{
				multiMAC: {binding("198.51.100.90", "br0"), binding("198.51.100.90", "br-work")},
				offMAC: {
					binding("198.51.100.60", "br0"), binding("198.51.100.61", "br-work"),
					binding("198.51.100.62", "br-guest"),
				},
			},
		}}
		check := func(out Output) {
			require.NotNil(t, out.Plan.OpenWrtScope, "configured OpenWrt scope missing")
			assertValues(t, "global sources", prefixes(out.Plan.Sources), []string{"198.51.100.50/32", "198.51.100.0/24"})
			assertValues(t, "ingress sources", ingress(out.Plan.SourcesIngress), []string{
				"198.51.100.90@br0", "198.51.100.90@br-work", "198.51.100.80@br0", "198.51.100.30@br-work",
			})
			assertValues(t, "global exclusions", addresses(out.Plan.Excluded), []string{"198.51.100.40"})
			assertValues(t, "ingress exclusions", ingress(out.Plan.ExcludedIngress), []string{"198.51.100.60@br0", "198.51.100.61@br-work"})
			assertValues(t, "scope exclusions", prefixes(out.Plan.OpenWrtScope.ExcludedSources), []string{
				"198.51.100.30/32", "198.51.100.40/32", "198.51.100.61/32", "198.51.100.80/32",
			})
			assertMembers(t, "clients-split.json", out.RuleSets["clients-split.json"],
				"198.51.100.50/32", "198.51.100.70/32", "198.51.100.80/32", "198.51.100.90/32")
			// Full Direct shares the engine's system Direct class with Off, but still intercepts.
			assertMembers(t, "clients-off.json", out.RuleSets["clients-off.json"], "198.51.100.30/32", "198.51.100.40/32")
		}
		out := compile(t, in)
		check(out)
		clear(out.Plan.Sources)
		clear(out.Plan.SourcesIngress)
		clear(out.Plan.Excluded)
		clear(out.Plan.ExcludedIngress)
		clear(out.Plan.OpenWrtScope.ExcludedSources)
		check(compile(t, in))
	})
}
