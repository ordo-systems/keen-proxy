package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

const bundlePath = "/api/diagnostics/bundle"

type bundleStatusFixture struct {
	Daemon
	directSources []daemon.DirectSourceStatus
}

func (d bundleStatusFixture) Status(ctx context.Context) daemon.Status {
	status := d.Daemon.Status(ctx)
	status.DirectSources = d.directSources
	return status
}

func TestSupportBundleAuthorization(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	if got := do(t, h, "GET", bundlePath, "", "", lan).Code; got != http.StatusUnauthorized {
		t.Errorf("unauthenticated status = %d", got)
	}
	if got := do(t, h, "GET", bundlePath, "", s.Token, "8.8.8.8:1234").Code; got != http.StatusForbidden {
		t.Errorf("non-LAN status = %d", got)
	}
}

func readSupportBundle(t *testing.T, s *Server) map[string]string {
	t.Helper()
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("unexpected download: %d %v", w.Code, w.Header())
	}
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(raw)
	}
	return files
}

func TestSupportBundlePreservesDNSUDPFallbackEventsWithoutPrivateDetails(t *testing.T) {
	const endpoint = "10.20.0.54:5353"
	s, d := newServer()
	d.cfg.DNS.UDPFallback = endpoint
	d.journals[journal.Audit].Add(journal.Entry{
		Actor: "dns", Action: "Unencrypted DNS fallback attempted", Target: "dns", Result: "warn",
		Details: "timeout at " + endpoint + " for private-query.example",
	})
	d.journals[journal.Audit].Add(journal.Entry{
		Actor: "dns", Action: "Encrypted DNS restored", Target: "dns", Result: "ok",
		Details: "private-resolver.example",
	})
	files := readSupportBundle(t, s)
	for name, data := range files {
		for _, private := range []string{"10.20.0.54", "private-query.example", "private-resolver.example"} {
			if strings.Contains(data, private) {
				t.Errorf("%s exposes %q", name, private)
			}
		}
	}
	details := map[string]string{
		"Unencrypted DNS fallback attempted": "timeout",
		"Encrypted DNS restored":             "",
	}
	dec := json.NewDecoder(strings.NewReader(files["journals/audit.jsonl"]))
	for dec.More() {
		var event journal.Entry
		if err := dec.Decode(&event); err != nil {
			t.Fatal(err)
		}
		want, ok := details[event.Action]
		if !ok || event.Actor != "dns" || event.Target != "dns" || event.Details != want {
			t.Fatalf("unexpected support event: %+v", event)
		}
		delete(details, event.Action)
	}
	if len(details) != 0 {
		t.Fatalf("missing support events: %v", details)
	}
}

func TestSupportBundleInterceptionBypass(t *testing.T) {
	const primary, guest = "private-lan", "private-guest"
	const source, destination = "192.0.2.0/28", "198.51.100.27"
	for _, tc := range []struct {
		name  string
		rules []model.InterceptionBypass
	}{
		{name: "empty"},
		{name: "configured", rules: []model.InterceptionBypass{
			{Name: "private-first", Enabled: true, Interface: guest, Sources: []string{source}, Destinations: []string{destination}, Protocols: []string{"udp", "tcp"}},
			{Name: "private-inactive", Interface: primary, Sources: []string{"192.0.2.51"}, Destinations: []string{"203.0.113.0/24"}, Protocols: []string{"udp"}},
			// Inject malformed values directly so the export boundary is tested independently of validation.
			{Name: "private-malformed", Enabled: true, Protocols: []string{"TCP", "private-protocol", "", "tcp"}},
			{Name: "private-defaults"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newServer()
			d.cfg.LAN.Interface = primary
			d.cfg.LAN.AdditionalInterfaces = []string{guest}
			d.cfg.InterceptionBypass = tc.rules
			files := readSupportBundle(t, s)
			for name, data := range files {
				for _, value := range []string{"private-", "192.0.2.", "198.51.100.", "203.0.113."} {
					if strings.Contains(data, value) {
						t.Errorf("%s exposes %q", name, value)
					}
				}
			}
			var cfg struct {
				LAN struct {
					Interface            string   `json:"interface"`
					AdditionalInterfaces []string `json:"additional_interfaces"`
				} `json:"lan"`
				Bypass map[string]any `json:"interception_bypass"`
			}
			if err := json.Unmarshal([]byte(files["config.json"]), &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.LAN.Interface == "" || len(cfg.LAN.AdditionalInterfaces) != 1 ||
				cfg.LAN.AdditionalInterfaces[0] == "" || cfg.LAN.AdditionalInterfaces[0] == cfg.LAN.Interface {
				t.Fatalf("invalid LAN aliases: %+v", cfg.LAN)
			}
			want := map[string]any{"rule_count": float64(0), "rules": []any{}}
			if tc.name == "configured" {
				want = map[string]any{"rule_count": float64(4), "rules": []any{
					map[string]any{"enabled": true, "interface": cfg.LAN.AdditionalInterfaces[0], "protocols": []any{"udp", "tcp"}},
					map[string]any{"enabled": false, "interface": cfg.LAN.Interface, "protocols": []any{"udp"}},
					map[string]any{"enabled": true, "interface": "", "protocols": []any{"tcp"}},
					map[string]any{"enabled": false, "interface": "", "protocols": []any{}},
				}}
			}
			if !reflect.DeepEqual(cfg.Bypass, want) {
				t.Errorf("interception_bypass = %#v; want %#v", cfg.Bypass, want)
			}
		})
	}
}

func TestSupportBundleIncludesRetainedHistoryWithoutPrivateValues(t *testing.T) {
	s, d := newServer()
	s.Token = "private-panel-token"
	const source4, source6 = "192.0.2.78", "2001:db8::78"
	s.D = bundleStatusFixture{
		Daemon: d,
		directSources: []daemon.DirectSourceStatus{
			{Address: source4, State: "available"}, {Address: source6, State: "unavailable"},
		},
	}
	d.cfg.API.TokenFile = "/private/router/user/token"
	d.cfg.DNS.BypassSources = []string{"192.168.37.53"}
	d.cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.7.0/24", DirectSourceIPv6: source6}}
	d.cfg.Clients = []model.Client{{IP: "192.168.7.42", MAC: "aa:bb:cc:dd:ee:ff", Name: "private-device-name", DirectSourceIPv4: source4}}
	d.cfg.Connections = []model.Connection{{ID: "private-connection", Name: "private-tunnel-name", Type: model.ConnLink, Link: "vless://secret@example.net"}}
	d.cfg.Groups = []model.Group{{Name: "private rule name", Target: "private-connection", Entries: []string{"private-host.example"}}}
	d.cfg.Subscriptions = []model.Subscription{{ID: "private-feed", Mode: model.SubscriptionAuto, URL: "https://private-feed.example/list"}}
	d.cfg.Connections = append(d.cfg.Connections, model.Connection{
		ID: "private-member", Subscription: "private-feed", Type: model.ConnLink, Link: "trojan://private-key@private-server.example:443",
	})
	for _, id := range []string{"private-member", "private-missing", "", "private-inactive"} {
		d.cfg.Groups = append(d.cfg.Groups, model.Group{
			Name: "private-group-" + id, Target: "private-feed", SubscriptionMember: id,
			Disabled: id == "private-inactive",
			Preset:   &model.Preset{ID: "private-preset-" + id, Version: "v1"}, Entries: []string{"private-site.example"},
		})
	}
	path := t.TempDir() + "/routes.jsonl"
	d.journals[journal.Routes] = journal.New(journal.Options{File: path, Memory: 1})
	e := journal.Entry{Time: time.Now().Add(-72 * time.Hour), Client: "192.168.7.42:4040", Host: "private-host.example", IP: "203.0.113.9", DestinationPort: 443, Network: "tcp", Outbound: "private-connection", Rule: "DNS IP fallback: group «private rule name»"}
	e.RuleRaw = "outbound=direct-source-" + source4 + "_" + source6
	d.journals[journal.Routes].Add(e)
	// Seed retained history in the backup and reopen for current entries.
	d.journals[journal.Routes].Close()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	d.journals[journal.Routes] = journal.New(journal.Options{File: path, Memory: 2})
	defer d.journals[journal.Routes].Close()
	e.Time = time.Now()
	e.Client = "192.168.7.42:5050"
	e.ClientName = "private-route-label"
	e.Rule = "group «private rule name»"
	d.journals[journal.Routes].Add(e)
	d.journals[journal.Routes].Add(journal.Entry{Client: e.Client, ClientName: "private-dns-label", Host: e.Host, Network: "dns", Outbound: "block", Rule: "DNS: private-list-name"})
	// System/audit fields can contain arbitrary text from an old configuration.
	d.journals[journal.Audit].Add(journal.Entry{Actor: "user", Action: "Configuration rejected", Result: "error", Target: "config", Details: "retired-password https://private-url.example"})
	d.journals[journal.System].Add(journal.Entry{Source: "sing-box", Level: "WARN", Message: "connect failed: private-host.example: i/o timeout", Count: 4})
	d.journals[journal.System].Add(journal.Entry{Source: "keenproxy", Level: "WARN", Message: `journal persistence paused for "/private/journal.jsonl": no space left on device`})
	d.journals[journal.System].AddConnectionError(netip.MustParseAddr("192.0.2.10"), "connection: open connection to 203.0.113.22:22 using outbound/direct[direct]: certificate error")
	if page := d.journals[journal.System].Find(journal.Query{Text: "192.0.2.10"}, nil); len(page.Entries) != 1 {
		t.Fatal("expected the client diagnostic in the System panel before export")
	}
	archives := []map[string]string{readSupportBundle(t, s), readSupportBundle(t, s)}
	var previous string
	for _, files := range archives {
		for _, name := range []string{"README.txt", "config.json", "status.json", "journals/routes.jsonl", "journals/audit.jsonl", "journals/system.jsonl"} {
			if files[name] == "" {
				t.Errorf("missing %s", name)
			}
		}
		var status struct {
			Build struct {
				Arch string `json:"arch"`
			} `json:"build"`
		}
		if err := json.Unmarshal([]byte(files["status.json"]), &status); err != nil || status.Build.Arch != runtime.GOARCH {
			t.Errorf("archive missing build identity: %s", files["status.json"])
		}
		for name, data := range files {
			for _, secret := range []string{s.Token, "private", "retired-password", "192.168.7.42", "192.168.37.53", "aa:bb:cc:dd:ee:ff",
				"203.0.113.9", "vless://", "example.net", `"client_name"`, source4, source6, "192.0.2.10", "certificate error"} {
				if strings.Contains(data, secret) {
					t.Errorf("%s contains raw value %q", name, secret)
				}
			}
		}
		var config struct{ Groups []map[string]any }
		if err := json.Unmarshal([]byte(files["config.json"]), &config); err != nil || len(config.Groups) != 5 {
			t.Fatalf("invalid archived groups: %v", err)
		}
		available, stale, whole, inactive := config.Groups[1], config.Groups[2], config.Groups[3], config.Groups[4]
		if available["pinned"] != true || available["pin_blocked"] != false ||
			stale["pinned"] != true || stale["pin_blocked"] != true ||
			inactive["pinned"] != true || inactive["pin_blocked"] != false ||
			whole["pinned"] != nil || whole["pin_blocked"] != nil ||
			whole["target"] == nil || available["target"] != whole["target"] || stale["target"] != whole["target"] {
			t.Errorf("incorrect preset pin state in config.json: %v", config.Groups)
		}
		routeLines := strings.Split(strings.TrimSpace(files["journals/routes.jsonl"]), "\n")
		if len(routeLines) != 3 {
			t.Fatalf("expected rotated and current routes, got %d", len(routeLines))
		}
		var first, second, blocked journal.Entry
		if json.Unmarshal([]byte(routeLines[0]), &first) != nil || json.Unmarshal([]byte(routeLines[1]), &second) != nil ||
			json.Unmarshal([]byte(routeLines[2]), &blocked) != nil {
			t.Fatal("invalid JSONL")
		}
		if blocked.Network != "dns" || blocked.Outbound != "block" || blocked.Rule != "DNS blocked" || blocked.Host != first.Host {
			t.Errorf("DNS blocking context missing: %+v", blocked)
		}
		if first.Rule != "DNS IP fallback: "+second.Rule || !strings.Contains(files["config.json"], second.Rule) {
			t.Errorf("DNS IP fallback context missing: %+v %+v", first, second)
		}
		if first.Client == "" || first.Client != second.Client || first.Outbound == "" || first.Outbound == previous ||
			first.DestinationPort != 443 || first.Network != "tcp" || first.Time.After(time.Now().Add(-48*time.Hour)) ||
			!strings.Contains(files["config.json"], first.Outbound) {
			t.Errorf("routing correlation or anonymization failed: %+v %+v", first, second)
		}
		previous = first.Outbound
		if lines := strings.Count(files["journals/system.jsonl"], "\n"); lines != 2 {
			t.Errorf("expected only the two ordinary System records, got %d", lines)
		}
		if !strings.Contains(files["journals/audit.jsonl"], "Configuration rejected") ||
			!strings.Contains(files["journals/system.jsonl"], "timeout") ||
			!strings.Contains(files["journals/system.jsonl"], "journal persistence paused: out of storage") ||
			!strings.Contains(files["journals/system.jsonl"], `"count":4`) {
			t.Errorf("diagnostic event classes missing")
		}
	}
}
