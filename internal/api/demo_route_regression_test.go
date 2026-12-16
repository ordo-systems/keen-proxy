package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDemoRouteJournalPolicy(t *testing.T) {
	for _, name := range []string{"configured", "no eligible groups"} {
		t.Run(name, func(t *testing.T) {
			configured := name == "configured"
			s, fake := newServer()
			cfg := fake.cfg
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
			s.D = d
			h := s.Handler()
			before := do(t, h, http.MethodGet, "/api/config", "", s.Token, lan)
			if before.Code != http.StatusOK {
				t.Fatalf("read config before generation: %d %s", before.Code, before.Body)
			}

			// Use a bounded sample of the production randomness without a ticker
			// or mutable global seed. Every record must match one allowed outcome.
			const samples = 450
			for i := range samples {
				d.addDemoRoute(time.Unix(int64(3*i+1), 0))
			}
			entries := readDemoRouteEntries(t, h, s.Token, "/api/journal/routes?limit=1000")
			if len(entries) != samples {
				t.Fatalf("got %d routes, want %d", len(entries), samples)
			}
			seenClients, seenHosts, seenNetworks := map[string]bool{}, map[string]bool{}, map[string]bool{}
			for i, entry := range entries {
				if got, want := entry.Time.Unix(), int64(3*(samples-1-i)+1); got != want {
					t.Fatalf("route %d timestamp = %d, want %d (newest first)", i, got, want)
				}
				client := demoRouteClientIP(t, entry.Client, 40000, 65000)
				if want, ok := names[client]; !ok || entry.ClientName != want {
					t.Fatalf("route %s client name = %q, want %q (known: %t)", client, entry.ClientName, want, ok)
				}
				seenClients[client] = true
				ip, err := netip.ParseAddr(entry.IP)
				if err != nil || !ip.Is4() || entry.DestinationPort != 443 || entry.Network != "tcp" && entry.Network != "udp" {
					t.Fatalf("invalid synthetic destination or transport: %+v", entry)
				}
				seenNetworks[entry.Network] = true

				outbound, raw, rule := "direct", "source_ip_cidr=192.168.7.0/24", "network 192.168.7.0/24"
				if configured {
					raw, rule = "source_ip_cidr=192.168.7.0/25", "network \u00abFirst LAN\u00bb"
				}
				switch entry.Host {
				case "route.example", "www.route.example":
					if !configured {
						t.Fatalf("ineligible explicit host emitted: %+v", entry)
					}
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
					t.Fatalf("ineligible or unknown demo host emitted: %+v", entry)
				}
				if entry.Outbound != outbound || entry.RuleRaw != raw || entry.Rule != rule {
					t.Fatalf("route %s (outbound, raw, rule) = (%q, %q, %q), want (%q, %q, %q)",
						entry.Host, entry.Outbound, entry.RuleRaw, entry.Rule, outbound, raw, rule)
				}
			}
			if len(seenClients) != len(names) || len(seenNetworks) != 2 || !seenHosts["domestic"] || !seenHosts["foreign"] ||
				configured && (!seenHosts["route.example"] || !seenHosts["www.route.example"]) {
				t.Fatalf("fixture did not exercise expected clients, transports or route classes: %v %v %v", seenClients, seenNetworks, seenHosts)
			}

			after := do(t, h, http.MethodGet, "/api/config", "", s.Token, lan)
			if after.Code != http.StatusOK || after.Body.String() != before.Body.String() {
				t.Fatal("demo route generation changed the active configuration")
			}
			for _, kind := range []string{"audit", "system"} {
				if entries := readDemoRouteEntries(t, h, s.Token, "/api/journal/"+kind); len(entries) != 0 {
					t.Fatalf("generating routes wrote to the %s journal: %+v", kind, entries)
				}
			}
		})
	}
}

func TestDemoRouteJournalRepeatedConnection(t *testing.T) {
	s, fake := newServer()
	d := &Demo{cfg: fake.cfg, journals: journal.NewSet("")}
	s.D = d
	d.addDemoRoute(time.Unix(3, 0))
	d.addDemoRoute(time.Unix(4, 0))
	entries := readDemoRouteEntries(t, s.Handler(), s.Token, "/api/journal/routes")
	if len(entries) != 3 {
		t.Fatalf("got %d records for one repeated and one ordinary connection, want 3", len(entries))
	}
	single, retry, first := entries[0], entries[1], entries[2]
	if !single.Time.Equal(time.Unix(4, 0)) || !retry.Time.Equal(time.Unix(3, int64(time.Millisecond))) || !first.Time.Equal(time.Unix(3, 0)) ||
		single.ID <= retry.ID || retry.ID <= first.ID {
		t.Fatalf("records are not newest first: %+v", entries)
	}
	if demoRouteClientIP(t, first.Client, 40000, 65000) != demoRouteClientIP(t, retry.Client, 65000, 65500) ||
		retry.Host != first.Host || retry.IP != first.IP || retry.DestinationPort != first.DestinationPort ||
		retry.ClientName != first.ClientName || retry.Network != first.Network || retry.Outbound != first.Outbound ||
		retry.Rule != first.Rule || retry.RuleRaw != first.RuleRaw {
		t.Fatalf("repeated connection did not retain the route and client identity: first %+v, repeat %+v", first, retry)
	}
}

type demoRouteJournalEntry struct {
	journal.Entry
	ClientName string `json:"client_name"`
}

func readDemoRouteEntries(t *testing.T, h http.Handler, token, path string) []demoRouteJournalEntry {
	t.Helper()
	response := do(t, h, http.MethodGet, path, "", token, lan)
	if response.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", path, response.Code, response.Body)
	}
	var page struct {
		Entries []demoRouteJournalEntry `json:"entries"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatalf("%s: cannot decode journal: %v", path, err)
	}
	return page.Entries
}

func demoRouteClientIP(t *testing.T, addr string, low, high int) string {
	t.Helper()
	host, port, splitErr := net.SplitHostPort(addr)
	p, portErr := strconv.Atoi(port)
	if splitErr != nil || portErr != nil || p < low || p >= high {
		t.Fatalf("client address %q must have a port in [%d, %d)", addr, low, high)
	}
	return host
}
