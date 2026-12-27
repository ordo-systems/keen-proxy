package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/runtime/support"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	assert.Equal(t, http.StatusUnauthorized, do(t, h, "GET", bundlePath, "", "", lan).Code, "unauthenticated status")
	assert.Equal(t, http.StatusForbidden, do(t, h, "GET", bundlePath, "", s.Token, "8.8.8.8:1234").Code, "non-LAN status")
}

func readSupportBundle(t *testing.T, s *Server) map[string]string {
	t.Helper()
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "unexpected download: %v", w.Header())
	require.Equal(t, "application/zip", w.Header().Get("Content-Type"), "unexpected download: %v", w.Header())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "unexpected download: %v", w.Header())
	require.True(t, strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;"), "unexpected download: %v", w.Header())
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	files := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		require.NoError(t, err)
		raw, err := io.ReadAll(r)
		r.Close()
		require.NoError(t, err)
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
			assert.NotContains(t, data, private, "%s exposes %q", name, private)
		}
	}
	details := map[string]string{
		"Unencrypted DNS fallback attempted": "timeout",
		"Encrypted DNS restored":             "",
	}
	dec := json.NewDecoder(strings.NewReader(files["journals/audit.jsonl"]))
	for dec.More() {
		var event journal.Entry
		require.NoError(t, dec.Decode(&event))
		want, ok := details[event.Action]
		require.True(t, ok, "unexpected support event: %+v", event)
		require.Equal(t, "dns", event.Actor, "unexpected support event: %+v", event)
		require.Equal(t, "dns", event.Target, "unexpected support event: %+v", event)
		require.Equal(t, want, event.Details, "unexpected support event: %+v", event)
		delete(details, event.Action)
	}
	require.Empty(t, details, "missing support events")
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
					assert.NotContains(t, data, value, "%s exposes %q", name, value)
				}
			}
			var cfg struct {
				LAN struct {
					Interface            string   `json:"interface"`
					AdditionalInterfaces []string `json:"additional_interfaces"`
				} `json:"lan"`
				Bypass map[string]any `json:"interception_bypass"`
			}
			require.NoError(t, json.Unmarshal([]byte(files["config.json"]), &cfg))
			require.NotEmpty(t, cfg.LAN.Interface, "invalid LAN aliases: %+v", cfg.LAN)
			require.Len(t, cfg.LAN.AdditionalInterfaces, 1, "invalid LAN aliases: %+v", cfg.LAN)
			require.NotEmpty(t, cfg.LAN.AdditionalInterfaces[0], "invalid LAN aliases: %+v", cfg.LAN)
			require.NotEqual(t, cfg.LAN.Interface, cfg.LAN.AdditionalInterfaces[0], "invalid LAN aliases: %+v", cfg.LAN)
			want := map[string]any{"rule_count": float64(0), "rules": []any{}}
			if tc.name == "configured" {
				want = map[string]any{"rule_count": float64(4), "rules": []any{
					map[string]any{"enabled": true, "interface": cfg.LAN.AdditionalInterfaces[0], "protocols": []any{"udp", "tcp"}},
					map[string]any{"enabled": false, "interface": cfg.LAN.Interface, "protocols": []any{"udp"}},
					map[string]any{"enabled": true, "interface": "", "protocols": []any{"tcp"}},
					map[string]any{"enabled": false, "interface": "", "protocols": []any{}},
				}}
			}
			assert.Equal(t, want, cfg.Bypass, "interception_bypass")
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
	d.cfg.DNS.Records = []model.DNSRecord{{Name: "private-nas.home.arpa", IP: "192.168.37.54"}}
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
	require.NoError(t, os.Rename(path, path+".1"))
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
	require.Len(t, d.journals[journal.System].Find(journal.Query{Text: "192.0.2.10"}, nil).Entries, 1, "expected the client diagnostic in the System panel before export")
	archives := []map[string]string{readSupportBundle(t, s), readSupportBundle(t, s)}
	var previous string
	for _, files := range archives {
		for _, name := range []string{"README.txt", "config.json", "status.json", "journals/routes.jsonl", "journals/audit.jsonl", "journals/system.jsonl"} {
			assert.NotEmpty(t, files[name], "missing %s", name)
		}
		var status struct {
			Build struct {
				Arch string `json:"arch"`
			} `json:"build"`
		}
		if assert.NoError(t, json.Unmarshal([]byte(files["status.json"]), &status), "archive missing build identity: %s", files["status.json"]) {
			assert.Equal(t, runtime.GOARCH, status.Build.Arch, "archive missing build identity: %s", files["status.json"])
		}
		for name, data := range files {
			for _, secret := range []string{s.Token, "private", "retired-password", "192.168.7.42", "192.168.37.53", "home.arpa", "192.168.37.54", "aa:bb:cc:dd:ee:ff",
				"203.0.113.9", "vless://", "example.net", `"client_name"`, source4, source6, "192.0.2.10", "certificate error"} {
				assert.NotContains(t, data, secret, "%s contains raw value %q", name, secret)
			}
		}
		var config struct {
			Groups []map[string]any
			DNS    map[string]any
		}
		require.NoError(t, json.Unmarshal([]byte(files["config.json"]), &config))
		assert.EqualValues(t, 1, config.DNS["local_record_count"])
		require.Len(t, config.Groups, 5, "invalid archived groups")
		available, stale, whole, inactive := config.Groups[1], config.Groups[2], config.Groups[3], config.Groups[4]
		assert.Equal(t, true, available["pinned"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, false, available["pin_blocked"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, true, stale["pinned"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, true, stale["pin_blocked"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, true, inactive["pinned"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, false, inactive["pin_blocked"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Nil(t, whole["pinned"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Nil(t, whole["pin_blocked"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.NotNil(t, whole["target"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, whole["target"], available["target"], "incorrect preset pin state in config.json: %v", config.Groups)
		assert.Equal(t, whole["target"], stale["target"], "incorrect preset pin state in config.json: %v", config.Groups)
		routeLines := strings.Split(strings.TrimSpace(files["journals/routes.jsonl"]), "\n")
		require.Len(t, routeLines, 3, "expected rotated and current routes")
		var first, second, blocked journal.Entry
		require.NoError(t, json.Unmarshal([]byte(routeLines[0]), &first), "invalid JSONL")
		require.NoError(t, json.Unmarshal([]byte(routeLines[1]), &second), "invalid JSONL")
		require.NoError(t, json.Unmarshal([]byte(routeLines[2]), &blocked), "invalid JSONL")
		assert.Equal(t, "dns", blocked.Network, "DNS blocking context: %+v", blocked)
		assert.Equal(t, "block", blocked.Outbound, "DNS blocking context: %+v", blocked)
		assert.Equal(t, "DNS blocked", blocked.Rule, "DNS blocking context: %+v", blocked)
		assert.Equal(t, first.Host, blocked.Host, "DNS blocking context: %+v", blocked)
		assert.Equal(t, "DNS IP fallback: "+second.Rule, first.Rule, "DNS IP fallback context: %+v %+v", first, second)
		assert.Contains(t, files["config.json"], second.Rule, "DNS IP fallback context: %+v %+v", first, second)
		assert.NotEmpty(t, first.Client, "routing correlation: %+v %+v", first, second)
		assert.Equal(t, second.Client, first.Client, "routing correlation: %+v %+v", first, second)
		assert.NotEmpty(t, first.Outbound, "routing correlation: %+v %+v", first, second)
		assert.NotEqual(t, previous, first.Outbound, "routing correlation: %+v %+v", first, second)
		assert.Equal(t, uint16(443), first.DestinationPort, "routing correlation: %+v %+v", first, second)
		assert.Equal(t, "tcp", first.Network, "routing correlation: %+v %+v", first, second)
		assert.False(t, first.Time.After(time.Now().Add(-48*time.Hour)), "routing correlation: %+v %+v", first, second)
		assert.Contains(t, files["config.json"], first.Outbound, "routing correlation: %+v %+v", first, second)
		previous = first.Outbound
		assert.Equal(t, 2, strings.Count(files["journals/system.jsonl"], "\n"), "expected only the two ordinary System records")
		assert.Contains(t, files["journals/audit.jsonl"], "Configuration rejected", "diagnostic event classes missing")
		assert.Contains(t, files["journals/system.jsonl"], "timeout", "diagnostic event classes missing")
		assert.Contains(t, files["journals/system.jsonl"], "journal persistence paused: out of storage", "diagnostic event classes missing")
		assert.Contains(t, files["journals/system.jsonl"], `"count":4`, "diagnostic event classes missing")
	}
}

func TestSupportBundleFirewallDiagnostics(t *testing.T) {
	s, d := newServer()
	raw := `{"actor":"watchdog","action":"Interception rules not restored","target":"firewall","result":"error","details":"private-detail","firewall":{"trigger":"netfilter_hook","duration_ms":56,"outcome":"verify_failed","before":{"table":"nat","chain":"PREROUTING","target":"KEENPROXY_TCP","exit_code":1,"reason":"check_failed","error":"private-host: missing rule"},"after":{"table":"mangle","chain":"PREROUTING","target":"KEENPROXY_UDP","exit_code":4,"reason":"command_failed","error":"permission denied private-path"},"apply_error":"private-password","unknown":"private-value"}}`
	var entry journal.Entry
	require.NoError(t, json.Unmarshal([]byte(raw), &entry))
	path := t.TempDir() + "/audit.jsonl"
	d.journals[journal.Audit] = journal.New(journal.Options{File: path})
	d.journals[journal.Audit].Add(entry)
	d.journals[journal.Audit].Close()
	d.journals[journal.Audit] = journal.New(journal.Options{File: path})
	defer d.journals[journal.Audit].Close()
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	require.Equal(t, 200, w.Code, "bundle status")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	for _, f := range z.File {
		if f.Name != "journals/audit.jsonl" {
			continue
		}
		r, err := f.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(r)
		r.Close()
		require.NoError(t, err)
		require.NotContains(t, string(data), "private", "private diagnostic data leaked: %s", data)
		var got struct {
			Firewall *struct {
				Outcome    string
				Trigger    string
				DurationMS *int64 `json:"duration_ms"`
				Before     struct {
					Table, Chain, Target, Reason, Error string
					ExitCode                            int `json:"exit_code"`
				}
				After struct {
					Target, Error string
					ExitCode      int `json:"exit_code"`
				}
			}
		}
		require.NoError(t, json.Unmarshal(bytes.TrimSpace(data), &got))
		require.NotNil(t, got.Firewall, "diagnostics omitted from ZIP: %s", data)
		fw := got.Firewall
		require.Equal(t, "netfilter_hook", fw.Trigger, "diagnostics: %s", data)
		require.NotNil(t, fw.DurationMS, "diagnostics: %s", data)
		require.Equal(t, int64(56), *fw.DurationMS, "diagnostics: %s", data)
		require.Equal(t, "verify_failed", fw.Outcome, "diagnostics: %s", data)
		require.Equal(t, "nat", fw.Before.Table, "diagnostics: %s", data)
		require.Equal(t, "PREROUTING", fw.Before.Chain, "diagnostics: %s", data)
		require.Equal(t, "KEENPROXY_TCP", fw.Before.Target, "diagnostics: %s", data)
		require.Equal(t, 1, fw.Before.ExitCode, "diagnostics: %s", data)
		require.Equal(t, "check_failed", fw.Before.Reason, "diagnostics: %s", data)
		require.Equal(t, "KEENPROXY_UDP", fw.After.Target, "diagnostics: %s", data)
		require.Equal(t, 4, fw.After.ExitCode, "diagnostics: %s", data)
		require.Equal(t, "permission denied", fw.After.Error, "diagnostics: %s", data)
		return
	}
	require.Fail(t, "audit journal missing")
}

func TestSupportBundleRetainsJumpInsertionFailureWithoutRawEvidence(t *testing.T) {
	s, d := newServer()
	j := journal.New(journal.Options{File: t.TempDir() + "/audit.jsonl"})
	defer j.Close()
	d.journals[journal.Audit] = j
	want := journal.FirewallCheck{Table: "filter", Chain: "FORWARD", Target: "KEENPROXY_QUIC", ExitCode: 2, Reason: "missing_target"}
	local := want
	local.Error = "private stderr with permission denied"
	j.Add(journal.Entry{
		Actor: "watchdog", Action: "Interception rules not restored", Target: "firewall", Result: "error",
		Firewall: &journal.FirewallEvent{
			Outcome:    "apply_failed",
			Before:     &journal.FirewallCheck{Table: "nat", Chain: "PREROUTING", Target: "KEENPROXY_TCP", ExitCode: 1},
			ApplyError: "private command arguments",
			Insert:     &local,
		},
	})
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	require.Equal(t, 200, w.Code, "bundle status")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	data, err := fs.ReadFile(z, "journals/audit.jsonl")
	require.NoError(t, err)
	require.NotContains(t, string(data), "private", "private insertion evidence leaked: %s", data)
	var got journal.Entry
	require.NoError(t, json.Unmarshal(data, &got))
	f := got.Firewall
	require.NotNil(t, f, "insertion evidence missing: %s", data)
	require.NotNil(t, f.Insert, "insertion evidence missing: %s", data)
	require.Equal(t, want, *f.Insert, "insertion evidence: %s", data)
	require.NotNil(t, f.Before, "probe missing: %s", data)
	require.Equal(t, 1, f.Before.ExitCode, "probe exit code: %s", data)
}

func TestSupportBundleRetainsRestoreFailureWithoutRawEvidence(t *testing.T) {
	s, d := newServer()
	j := journal.New(journal.Options{File: t.TempDir() + "/audit.jsonl"})
	defer j.Close()
	d.journals[journal.Audit] = j
	j.Add(journal.Entry{
		Actor: "user", Action: "Configuration apply failed", Target: "config", Result: "error",
		Details: "iptables-restore: line 33 failed: private-address",
		FirewallApply: &journal.FirewallApplyDiagnostic{
			Restore: &journal.RestoreDiagnostic{
				ExitCode: 1, Line: 33, Table: "mangle", Operation: "append_rule", Chain: "KEENPROXY_UDP", Target: "TPROXY",
			},
			RollbackRestore: &journal.RestoreDiagnostic{
				Wait: true, ExitCode: 999, Line: 12, Table: "private-table", Operation: "private-op", Chain: "private-chain", Target: "private-target",
			},
		},
	})
	w := do(t, s.Handler(), "GET", bundlePath, "", s.Token, lan)
	require.Equal(t, 200, w.Code, "bundle status")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	require.NoError(t, err)
	data, err := fs.ReadFile(z, "journals/audit.jsonl")
	require.NoError(t, err)
	require.NotContains(t, string(data), "private", "private restore evidence leaked: %s", data)
	var got journal.Entry
	require.NoError(t, json.Unmarshal(data, &got))
	f := got.FirewallApply
	want := journal.RestoreDiagnostic{ExitCode: 1, Line: 33, Table: "mangle", Operation: "append_rule", Chain: "KEENPROXY_UDP", Target: "TPROXY"}
	wantRollback := journal.RestoreDiagnostic{Wait: true, ExitCode: -1, Line: 12}
	require.NotNil(t, f, "restore diagnostics missing: %s", data)
	require.NotNil(t, f.Restore, "restore diagnostics missing: %s", data)
	require.Equal(t, want, *f.Restore, "restore diagnostics: %s", data)
	require.NotNil(t, f.RollbackRestore, "rollback restore diagnostics missing: %s", data)
	require.Equal(t, wantRollback, *f.RollbackRestore, "rollback restore diagnostics: %s", data)
}

func archiveAliases() support.Alias {
	return support.NewArchiveAliases()
}

func supportConfig(c *model.Config, alias func(kind, value string) string) any {
	return support.Config(c, alias)
}

func supportEntry(kind journal.Kind, e journal.Entry, alias support.Alias) journal.Entry {
	return support.Entry(kind, e, alias)
}
