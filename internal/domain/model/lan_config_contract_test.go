package model

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLANConfigContract(t *testing.T) {
	t.Run("default ingress and literal YAML names survive a round trip", func(t *testing.T) {
		digest := strings.Repeat("12ab", 16)
		cfg, err := Parse([]byte(`
lan:
  wan: " eth+ "
  confirmed_lans:
    &guest "007": ` + digest + `
  additional_interfaces: [*guest, Lab1]
  additional_wans: [wan9, wan1]
  strict_ingress: true
`))
		require.NoError(t, err)
		want := LAN{
			Interface:            "br0",
			WAN:                  " eth+ ",
			AdditionalInterfaces: []string{"007", "Lab1"},
			AdditionalWANs:       []string{"wan9", "wan1"},
			ConfirmedLANs:        map[string]string{"007": digest},
			StrictIngress:        true,
		}
		require.Equal(t, want, cfg.LAN, "parsed LAN")
		saved, err := cfg.Marshal()
		require.NoError(t, err)
		reloaded, err := Parse(saved)
		require.NoError(t, err)
		assert.Equal(t, want, reloaded.LAN, "reloaded LAN")
	})

	t.Run("numeric alias in a list is rejected before validation", func(t *testing.T) {
		_, err := Parse([]byte(`
schema_version: 2
lan:
  wan: &legacy 123
  additional_wans: [wan9, *legacy]
`))
		const want = "parse configuration: lan.additional_wans[1]: expected an interface name string"
		assert.EqualError(t, err, want)
	})

	t.Run("default ingress participates in ordered validation", func(t *testing.T) {
		_, err := Parse([]byte(`
schema_version: 2
lan:
  additional_wans: [br0, br0]
  additional_interfaces: [br0]
  confirmed_lans: {br0: invalid}
dns: {listen: "127.0.0.1:5354"}
`))
		assertGroupLANValidation(t, err, `
  schema_version: version 1 is supported, got 2
  lan.additional_wans[1]: duplicate interface "br0"
  lan.interface: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[0]: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[0]: duplicate interface "br0"
  lan.confirmed_lans["br0"]: cannot confirm a configured WAN interface
  lan.confirmed_lans["br0"]: expected a SHA-256 digest of 64 lowercase hex characters
  dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0)`)
	})
}

func TestGroupSelectorValidation(t *testing.T) {
	activeDB := GeoIPDatabase{ID: "test-labels", Kind: GeoIPKindCategory, Enabled: true, File: "/synthetic/categories.db"}
	inactiveDB := activeDB
	inactiveDB.Enabled = false
	countryDB := GeoIPDatabase{ID: "test-countries", Enabled: true, File: "/synthetic/countries.db"}
	for _, tt := range []struct {
		name string
		g    Group
		dbs  []GeoIPDatabase
		want string
	}{
		{
			name: "diagnostics keep selector family and original index order",
			g: Group{
				Except:            true,
				Entries:           []string{" *.Example.COM. # note", " GEOIP: RU # old notation", " # just a comment", "bad/name"},
				DisabledEntries:   []string{"bad/name"},
				Categories:        []string{"lower", "RU-BLOCKED", "-LABEL", "ANOTHER-LABEL"},
				Countries:         []string{"AZ", "", "AAZ", "@Z", "[Z", "A@", "A[", "zZ"},
				DisabledCountries: []string{"zZ"},
			},
			dbs: []GeoIPDatabase{countryDB, inactiveDB},
			want: `
  groups[0] "selectors": entries and countries or categories must be in separate groups
  groups[0] "selectors" categories[0]: "lower" requires a label of Latin letters, digits and hyphens, such as RU-BLOCKED
  groups[0] "selectors" categories[2]: "-LABEL" requires a label of Latin letters, digits and hyphens, such as RU-BLOCKED
  groups[0] "selectors": categories require an enabled category database in geoip.databases
  groups[0] "selectors" countries[1]: "" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" countries[2]: "AAZ" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" countries[3]: "@Z" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" countries[4]: "[Z" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" countries[5]: "A@" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" countries[6]: "A[" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" countries[7]: "zZ" requires an uppercase two-letter ISO code, such as RU
  groups[0] "selectors" entries[1]: "GEOIP: RU": countries must be set in a separate group (countries), not as an entry
  groups[0] "selectors" entries[2]: empty entry
  groups[0] "selectors" entries[3]: not a domain, IP, or subnet: "bad/name"`,
		},
		{
			name: "except still requires selectors for a disabled group",
			g:    Group{Except: true, Disabled: true, Entries: []string{"!geoip: AA"}},
			want: `
  groups[0] "selectors": except requires at least one country or category
  groups[0] "selectors" entries[0]: "!geoip: AA": countries must be set in a separate group (countries), not as an entry`,
		},
		{
			name: "even one excluded ordinary entry conflicts with a country selector",
			g:    Group{Entries: []string{"example.com"}, DisabledEntries: []string{"example.com"}, Countries: []string{"AA"}},
			want: `
  groups[0] "selectors": entries and countries or categories must be in separate groups`,
		},
		{
			name: "disabled group validates syntax but needs no database",
			g:    Group{Disabled: true, Categories: []string{"bad label", "GOOD-LABEL"}, Countries: []string{"zz"}},
			want: `
  groups[0] "selectors" categories[0]: "bad label" requires a label of Latin letters, digits and hyphens, such as RU-BLOCKED
  groups[0] "selectors" countries[0]: "zz" requires an uppercase two-letter ISO code, such as RU`,
		},
		{
			name: "excluded categories use normalized matching without rewriting labels",
			g: Group{
				Except: true, Categories: []string{"RU-BLOCKED", "LATENCY"}, DisabledCategories: []string{" ru-blocked ", "latency"},
			},
		},
		{
			name: "partial exclusion still requires database for remaining category",
			g:    Group{Categories: []string{"RU-BLOCKED", "OTHER"}, DisabledCategories: []string{" ru-blocked "}},
			want: `
  groups[0] "selectors": categories require an enabled category database in geoip.databases`,
		},
		{
			name: "enabled category database permits categories mixed with countries",
			g:    Group{Except: true, Categories: []string{"A", "B" + strings.Repeat("0", 39)}, Countries: []string{"AZ", "ZA"}},
			dbs:  []GeoIPDatabase{countryDB, activeDB},
		},
		{
			name: "country exclusions do not demand a category database",
			g:    Group{Except: true, Countries: []string{"ZA"}, DisabledCountries: []string{" za "}},
		},
		{
			name: "ordinary group accepts normalized entry syntax without rewriting input",
			g:    Group{Entries: []string{" *.Example.COM. # note ", " 192.0.2.99/24 ", "2001:db8::1", "m\u00fcnchen.example"}},
		},
		{
			name: "empty ordinary group does not require geography",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{}
			cfg.Defaults()
			tt.g.Name, tt.g.Target = "selectors", TargetDirect
			cfg.Groups = []Group{tt.g}
			cfg.GeoIP.Databases = tt.dbs
			before := tt.g
			before.Entries = slices.Clone(tt.g.Entries)
			before.DisabledEntries = slices.Clone(tt.g.DisabledEntries)
			before.Categories = slices.Clone(tt.g.Categories)
			before.DisabledCategories = slices.Clone(tt.g.DisabledCategories)
			before.Countries = slices.Clone(tt.g.Countries)
			before.DisabledCountries = slices.Clone(tt.g.DisabledCountries)
			beforeDBs := slices.Clone(tt.dbs)
			assertGroupLANValidation(t, cfg.Validate(), tt.want)
			if assert.Len(t, cfg.Groups, 1, "Validate changed selectors or database ownership") {
				assert.Equal(t, before, cfg.Groups[0], "Validate changed selectors or database ownership")
			}
			assert.Equal(t, beforeDBs, cfg.GeoIP.Databases, "Validate changed selectors or database ownership")
		})
	}
}

func TestLANInterfaceValidation(t *testing.T) {
	digest := strings.Repeat("0123456789abcdef", 4)
	for _, tt := range []struct {
		name string
		lan  LAN
		want string
	}{
		{
			name: "WAN then primary then indexed ingress then sorted confirmations",
			lan: LAN{
				Interface: "uplink+", WAN: "uplink+",
				AdditionalWANs:       []string{"uplink+", "lo", "wan0", "wan0"},
				AdditionalInterfaces: []string{"uplink+", "lo", "wan0", "lan1", "lan1", "LAN1"},
				ConfirmedLANs: map[string]string{
					"z-unselected": "", "wan0": digest, "lan1": digest, "lo": digest, "LAN1": digest,
				},
			},
			want: `
  lan.additional_wans[0]: expected one non-loopback interface name
  lan.additional_wans[0]: duplicate interface "uplink+"
  lan.additional_wans[1]: expected one non-loopback interface name
  lan.additional_wans[3]: duplicate interface "wan0"
  lan.interface: expected one interface name (use lan.additional_interfaces for more)
  lan.interface: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[0]: expected one interface name (use lan.additional_interfaces for more)
  lan.additional_interfaces[0]: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[0]: duplicate interface "uplink+"
  lan.additional_interfaces[1]: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[2]: cannot use loopback or the configured WAN interface
  lan.additional_interfaces[4]: duplicate interface "lan1"
  lan.confirmed_lans["lo"]: expected one non-loopback interface name
  lan.confirmed_lans["wan0"]: cannot confirm a configured WAN interface
  lan.confirmed_lans["z-unselected"]: expected a selected ingress interface
  lan.confirmed_lans["z-unselected"]: expected a SHA-256 digest of 64 lowercase hex characters`,
		},
		{
			name: "primary loopback remains valid as single ingress with unrelated WAN",
			lan:  LAN{Interface: "lo", AdditionalWANs: []string{"wan0"}},
		},
		{
			name: "primary loopback cannot be used with additional ingress",
			lan:  LAN{Interface: "lo", AdditionalInterfaces: []string{"lan1"}},
			want: `
  lan.interface: cannot use loopback or the configured WAN interface`,
		},
		{
			name: "primary loopback meeting both restrictions has just one diagnostic",
			lan:  LAN{Interface: "lo", WAN: "lo", AdditionalInterfaces: []string{"lan1"}},
			want: `
  lan.interface: cannot use loopback or the configured WAN interface`,
		},
		{
			name: "additional WAN excludes primary exact match",
			lan:  LAN{Interface: "lan0", AdditionalWANs: []string{"lan0"}},
			want: `
  lan.interface: cannot use loopback or the configured WAN interface`,
		},
		{
			name: "additional loopback rejected even without any configured WAN",
			lan:  LAN{Interface: "lan0", AdditionalInterfaces: []string{"lo"}},
			want: `
  lan.additional_interfaces[0]: cannot use loopback or the configured WAN interface`,
		},
		{
			name: "absent primary WAN is not an empty exclusion",
			lan:  LAN{},
			want: `
  lan.interface: expected one interface name (use lan.additional_interfaces for more)`,
		},
		{
			name: "invalid additional WANs still participate in duplicate detection",
			lan:  LAN{Interface: "lan0", AdditionalWANs: []string{"", ""}},
			want: `
  lan.additional_wans[0]: expected one non-loopback interface name
  lan.additional_wans[1]: expected one non-loopback interface name
  lan.additional_wans[1]: duplicate interface ""`,
		},
		{
			name: "name lengths use separate literal ingress and WAN boundaries",
			lan: LAN{
				Interface:            strings.Repeat("i", 15),
				AdditionalInterfaces: []string{strings.Repeat("i", 16)},
				AdditionalWANs:       []string{strings.Repeat("w", 127), strings.Repeat("w", 128)},
			},
			want: `
  lan.additional_wans[1]: expected one non-loopback interface name
  lan.additional_interfaces[0]: expected one interface name (use lan.additional_interfaces for more)`,
		},
		{
			name: "legacy WAN is opaque and neither exclusion nor confirmation normalizes names",
			lan: LAN{
				Interface: "lan0", WAN: " lan0+ ",
				AdditionalInterfaces: []string{"lan1"},
				AdditionalWANs:       []string{"LAN0", "LAN1"},
				ConfirmedLANs:        map[string]string{"lan0": digest, "lan1": digest},
			},
		},
		{
			name: "one confirmation is checked even with only primary ingress selected",
			lan: LAN{
				Interface: "lan0", WAN: "uplink", ConfirmedLANs: map[string]string{"uplink": digest},
			},
			want: `
  lan.confirmed_lans["uplink"]: cannot confirm a configured WAN interface`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{}
			cfg.Defaults()
			cfg.LAN = tt.lan
			before := tt.lan
			before.AdditionalInterfaces = slices.Clone(tt.lan.AdditionalInterfaces)
			before.AdditionalWANs = slices.Clone(tt.lan.AdditionalWANs)
			before.ConfirmedLANs = maps.Clone(tt.lan.ConfirmedLANs)
			assertGroupLANValidation(t, cfg.Validate(), tt.want)
			assert.Equal(t, before, cfg.LAN, "Validate changed LAN ownership")
		})
	}
}

func assertGroupLANValidation(t *testing.T, err error, diagnostics string) {
	t.Helper()
	if diagnostics == "" {
		assert.NoError(t, err)
		return
	}
	want := "invalid configuration:" + diagnostics
	assert.EqualError(t, err, want)
}
