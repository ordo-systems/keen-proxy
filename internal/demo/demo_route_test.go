package demo

import (
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDemoRouteIncludesDestinationPort(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg, journals: journal.NewSet("")}
	d.addDemoRoute(time.Unix(1, 0))
	entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "missing demo destination port: %+v", entries)
	require.Equal(t, uint16(443), entries[0].DestinationPort, "missing demo destination port: %+v", entries)
}

func TestDemoRouteIncludesRepeatedConnection(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg, journals: journal.NewSet("")}
	d.addDemoRoute(time.Unix(3, 0))
	entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 2, "missing repeated demo connection: %+v", entries)
	require.Equal(t, entries[1].Host, entries[0].Host, "missing repeated demo connection: %+v", entries)
	require.Equal(t, entries[1].Outbound, entries[0].Outbound, "missing repeated demo connection: %+v", entries)
	require.NotEqual(t, entries[1].Client, entries[0].Client, "missing repeated demo connection: %+v", entries)
}

func TestDemoRouteJournalPolicy(t *testing.T) {
	for _, name := range []string{"configured", "no eligible groups"} {
		t.Run(name, func(t *testing.T) {
			configured := name == "configured"
			cfg := &model.Config{}
			cfg.Defaults()
			cfg.Networks = nil
			cfg.Groups = []model.Group{
				{Name: "Global block", Target: "block", Entries: []string{"blocked.example"}},
				{Name: "Disabled group", Disabled: true, Target: "direct", Entries: []string{"disabled-group.example"}},
				{Name: "Disabled member", Target: "direct", Entries: []string{"disabled-only.example"}, DisabledEntries: []string{"disabled-only.example"}},
				{Name: "Not inverted", Target: "direct", Countries: []string{"DE"}},
				{Name: "Disabled exception", Disabled: true, Target: "direct", Countries: []string{"GB"}, Except: true},
				{Name: "Empty exception", Target: "direct", Countries: []string{"FR"}, DisabledCountries: []string{"FR"}, Except: true},
			}
			names := map[string]string{
				"192.168.7.21": "Office printer", "192.168.7.35": "demo-nas.local",
				"192.168.7.50": "", "192.168.7.52": "", "192.168.7.104": "",
			}
			if configured {
				cfg.Networks = []model.Network{
					{Name: "First LAN", CIDR: "192.168.7.0/25", Mode: model.ModeSplit},
					{Name: "Second LAN", CIDR: "192.168.7.0/24", Mode: model.ModeSplit},
				}
				cfg.Clients = []model.Client{
					{MAC: "a4:83:e7:10:20:30", Name: "My printer"},
					{MAC: "02:00:00:00:00:01", IP: "192.168.7.50", Name: "My laptop"},
					{MAC: "02:00:00:00:00:02", IP: "192.168.7.52", Name: "Another owner"},
					{MAC: "02:00:00:00:00:03", IP: "192.168.7.104", Name: "First owner"},
					{MAC: "02:00:00:00:00:04", IP: "192.168.7.104", Name: "Second owner"},
				}
				names["192.168.7.21"], names["192.168.7.50"] = "My printer", "My laptop"
				cfg.Connections = []model.Connection{{ID: "primary", Fallback: "backup"}, {ID: "backup"}, {ID: "geo-exit"}}
				cfg.Groups = append(cfg.Groups,
					model.Group{Name: "Explicit group", Target: "primary", Entries: []string{"disabled.example", "route.example"}, DisabledEntries: []string{"disabled.example"}},
					model.Group{Name: "First exception", Target: "geo-exit", Except: true, Countries: []string{"RU", "CA"}, DisabledCountries: []string{"CA"}, Categories: []string{"TEST"}},
					model.Group{Name: "Later exception", Target: "direct", Except: true, Countries: []string{"US"}},
				)
			}
			d := &Demo{cfg: cfg, journals: journal.NewSet("")}
			before, err := json.Marshal(d.Config())
			require.NoError(t, err, "marshal config before generation")

			// Use a bounded sample of the production randomness without a ticker
			// or mutable global seed. Every record must match one allowed outcome.
			const samples = 450
			for i := range samples {
				d.addDemoRoute(time.Unix(int64(3*i+1), 0))
			}
			entries := d.Journal(journal.Routes).Find(journal.Query{Limit: 1000}, nil).Entries
			require.Len(t, entries, samples, "route count")
			seenClients, seenHosts, seenNetworks := map[string]bool{}, map[string]bool{}, map[string]bool{}
			for i, entry := range entries {
				require.Equal(t, int64(3*(samples-1-i)+1), entry.Time.Unix(), "route %d timestamp (newest first)", i)
				client := demoRouteClientIP(t, entry.Client, 40000, 65000)
				want, ok := names[client]
				require.True(t, ok, "route %s unknown client", client)
				require.Equal(t, want, entry.ClientName, "route %s client name", client)
				seenClients[client] = true
				ip, err := netip.ParseAddr(entry.IP)
				require.NoError(t, err, "invalid synthetic destination: %+v", entry)
				require.True(t, ip.Is4(), "invalid synthetic destination: %+v", entry)
				require.Equal(t, uint16(443), entry.DestinationPort, "invalid synthetic destination: %+v", entry)
				require.Contains(t, []string{"tcp", "udp"}, entry.Network, "invalid synthetic transport: %+v", entry)
				seenNetworks[entry.Network] = true

				outbound, raw, rule := "direct", "source_ip_cidr=192.168.7.0/24", "network 192.168.7.0/24"
				if configured {
					raw, rule = "source_ip_cidr=192.168.7.0/25", "network \u00abFirst LAN\u00bb"
				}
				switch entry.Host {
				case "route.example", "www.route.example":
					require.True(t, configured, "ineligible explicit host emitted: %+v", entry)
					seenHosts[entry.Host] = true
					outbound, raw, rule = "backup", raw+" rule_set=group-6", rule+": group \u00abExplicit group\u00bb"
				case "ya.ru", "mail.ru", "vk.com", "gosuslugi.ru", "ozon.ru", "dzen.ru":
					seenHosts["domestic"] = true
					if configured {
						raw, rule = "", "no rule matched \u2014 direct"
					}
				case "api.github.com", "cdn.jsdelivr.net", "fonts.gstatic.com", "discord.com", "www.figma.com":
					seenHosts["foreign"] = true
					if configured {
						outbound = "geo-exit"
						raw += " && !(rule_set=[geoip-ru geocat-test])"
						rule += ": group \u00abFirst exception\u00bb (all except RU, TEST)"
					}
				default:
					require.FailNowf(t, "ineligible or unknown demo host emitted", "%+v", entry)
				}
				require.Equal(t, outbound, entry.Outbound, "route %s outbound", entry.Host)
				require.Equal(t, raw, entry.RuleRaw, "route %s raw rule", entry.Host)
				require.Equal(t, rule, entry.Rule, "route %s rule", entry.Host)
			}
			require.Len(t, seenClients, len(names), "fixture did not exercise expected clients: %v", seenClients)
			require.Len(t, seenNetworks, 2, "fixture did not exercise expected transports: %v", seenNetworks)
			require.True(t, seenHosts["domestic"], "fixture did not exercise domestic route class: %v", seenHosts)
			require.True(t, seenHosts["foreign"], "fixture did not exercise foreign route class: %v", seenHosts)
			if configured {
				require.True(t, seenHosts["route.example"], "fixture did not exercise route.example: %v", seenHosts)
				require.True(t, seenHosts["www.route.example"], "fixture did not exercise www.route.example: %v", seenHosts)
			}

			after, err := json.Marshal(d.Config())
			require.NoError(t, err, "demo route generation changed the active configuration")
			require.Equal(t, string(before), string(after), "demo route generation changed the active configuration")
			for _, kind := range []journal.Kind{journal.Audit, journal.System} {
				require.Empty(t, d.Journal(kind).Find(journal.Query{}, nil).Entries, "generating routes wrote to the %s journal", kind)
			}
		})
	}
}

func TestDemoRouteJournalRepeatedConnection(t *testing.T) {
	cfg := &model.Config{}
	cfg.Defaults()
	d := &Demo{cfg: cfg, journals: journal.NewSet("")}
	d.addDemoRoute(time.Unix(3, 0))
	d.addDemoRoute(time.Unix(4, 0))
	entries := d.Journal(journal.Routes).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 3, "records for one repeated and one ordinary connection")
	single, retry, first := entries[0], entries[1], entries[2]
	require.True(t, single.Time.Equal(time.Unix(4, 0)), "records are not newest first: %+v", entries)
	require.True(t, retry.Time.Equal(time.Unix(3, int64(time.Millisecond))), "records are not newest first: %+v", entries)
	require.True(t, first.Time.Equal(time.Unix(3, 0)), "records are not newest first: %+v", entries)
	require.Greater(t, single.ID, retry.ID, "records are not newest first: %+v", entries)
	require.Greater(t, retry.ID, first.ID, "records are not newest first: %+v", entries)
	require.Equal(t, demoRouteClientIP(t, first.Client, 40000, 65000), demoRouteClientIP(t, retry.Client, 65000, 65500), "repeated connection client IP")
	require.Equal(t, first.Host, retry.Host, "repeated connection host")
	require.Equal(t, first.IP, retry.IP, "repeated connection IP")
	require.Equal(t, first.DestinationPort, retry.DestinationPort, "repeated connection port")
	require.Equal(t, first.ClientName, retry.ClientName, "repeated connection client name")
	require.Equal(t, first.Network, retry.Network, "repeated connection network")
	require.Equal(t, first.Outbound, retry.Outbound, "repeated connection outbound")
	require.Equal(t, first.Rule, retry.Rule, "repeated connection rule")
	require.Equal(t, first.RuleRaw, retry.RuleRaw, "repeated connection raw rule")
}

func demoRouteClientIP(t *testing.T, addr string, low, high int) string {
	t.Helper()
	host, port, splitErr := net.SplitHostPort(addr)
	require.NoError(t, splitErr, "client address %q must have a port in [%d, %d)", addr, low, high)
	p, portErr := strconv.Atoi(port)
	require.NoError(t, portErr, "client address %q must have a port in [%d, %d)", addr, low, high)
	require.GreaterOrEqual(t, p, low, "client address %q must have a port in [%d, %d)", addr, low, high)
	require.Less(t, p, high, "client address %q must have a port in [%d, %d)", addr, low, high)
	return host
}
