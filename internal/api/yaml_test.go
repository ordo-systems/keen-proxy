package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"gopkg.in/yaml.v3"
)

func TestYAMLExportBeforeStartup(t *testing.T) {
	s := &Server{D: daemon.New(daemon.Options{}), Token: "secret"}
	for _, path := range []string{"/api/config/yaml", "/api/config/yaml?redacted=1"} {
		w := do(t, s.Handler(), "GET", path, "", s.Token, lan)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Disposition") != "" {
			t.Fatalf("%s: expected startup error, got %d %s", path, w.Code, w.Body)
		}
	}
}

func TestYAMLPreviewAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	if w := do(t, h, "GET", "/api/config/yaml", "", "", lan); w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
	w := do(t, h, "POST", "/api/config/import", `{"yaml":"{}"}`, "secret", lan)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if d.applied != nil {
		t.Fatal("preview applied")
	}
	var c map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if c["schema_version"] != float64(1) {
		t.Fatal(c)
	}
	w = do(t, h, "POST", "/api/config/import", `{"yaml":"{}\n---\n{}"}`, "secret", lan)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	if w.Code != http.StatusOK || w.Header().Get("Content-Disposition") != `attachment; filename="keenproxy-backup.yaml"` ||
		w.Header().Get("Content-Type") != "application/yaml; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %v", w.Code, w.Header())
	}
	var wire model.Config
	if err := yaml.Unmarshal(w.Body.Bytes(), &wire); err != nil || wire.SchemaVersion != 2 || wire.Groups == nil || len(wire.Groups) != 0 {
		t.Fatalf("empty portable backup: version=%d groups=%#v (%v)", wire.SchemaVersion, wire.Groups, err)
	}
	if restored := previewYAMLBackup(t, h, w, s.Token); restored.SchemaVersion != 1 || len(restored.Groups) != 0 {
		t.Fatalf("empty backup preview: version=%d groups=%v", restored.SchemaVersion, restored.Groups)
	}
}

func TestPortableYAMLPreviewWithVersionLast(t *testing.T) {
	const backup = `
groups:
  - {name: Office, target: direct, entries: [office.test]}
  - {name: Lab, target: direct, entries: [lab.test]}
schema_version: 2
`
	s, d := newServer()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, yamlImportRequest(strings.NewReader(backup), s.Token))
	var draft model.Config
	if err := json.Unmarshal(w.Body.Bytes(), &draft); w.Code != http.StatusOK || err != nil {
		t.Fatalf("portable preview = %d %s (%v)", w.Code, w.Body, err)
	}
	want := []model.Group{
		{Name: "Office", Target: "direct", Entries: []string{"office.test"}},
		{Name: "Lab", Target: "direct", Entries: []string{"lab.test"}},
	}
	if draft.SchemaVersion != 1 || !reflect.DeepEqual(draft.Groups, want) || d.applyCalls != 0 {
		t.Errorf("portable preview = version %d, groups %+v, Apply calls %d; want version 1, groups %+v, no Apply",
			draft.SchemaVersion, draft.Groups, d.applyCalls, want)
	}
}

func TestPortableYAMLRoundTrip(t *testing.T) {
	const legacy = `schema_version: 1
api: {tls_cert_file: /etc/panel/cert.pem, tls_key_file: /etc/panel/key.pem}
ndms_profiles: [{id: work}]
groups:
  - name: mixed
    target: direct
    entries: [example.org, 192.0.2.0/24]
    disabled_entries: [example.org]
    ndms_profiles: [work]
    preset: {id: test, version: original, base: [example.org], auto_update: true}
  - name: geo-block
    target: block
    countries: [gb, de]
    disabled_countries: [gb]
    except: true
  - {name: empty, target: direct, disabled: true}
`
	source, d := newServer()
	h := source.Handler()
	legacyPreview := httptest.NewRecorder()
	h.ServeHTTP(legacyPreview, yamlImportRequest(strings.NewReader(legacy), source.Token))
	if legacyPreview.Code != http.StatusOK || d.applyCalls != 0 {
		t.Fatalf("legacy preview: %d %s, apply calls=%d", legacyPreview.Code, legacyPreview.Body, d.applyCalls)
	}
	// A save failure can leave the entire new revision live.
	d.afterApply = func(*model.Config) error { return daemon.ErrConfigNotSaved }
	if w := do(t, h, http.MethodPut, "/api/config", legacyPreview.Body.String(), source.Token, lan); w.Code != http.StatusOK {
		t.Fatalf("apply legacy preview: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodPost, "/api/config/import", `{"yaml":"schema_version: 2\ngroups: []"}`, source.Token, lan); w.Code != http.StatusOK {
		t.Fatalf("preview a different draft: %d %s", w.Code, w.Body)
	}
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", source.Token, lan)
	var wire model.Config
	if err := yaml.Unmarshal(backup.Body.Bytes(), &wire); backup.Code != http.StatusOK || err != nil || wire.SchemaVersion != 2 ||
		len(wire.Groups) != 3 || wire.Groups[0].Name != "mixed" || wire.Groups[1].Name != "geo-block" || wire.Groups[2].Name != "empty" {
		t.Fatalf("download did not embed applied groups in order: %d %s (%v)", backup.Code, backup.Body, err)
	}
	if d.cfg.SchemaVersion != 1 || d.applyCalls != 1 {
		t.Fatalf("export changed applied config: version=%d apply calls=%d", d.cfg.SchemaVersion, d.applyCalls)
	}

	target, fresh := newServer()
	h = target.Handler()
	preview := httptest.NewRecorder()
	h.ServeHTTP(preview, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), target.Token))
	var restored model.Config
	if err := json.Unmarshal(preview.Body.Bytes(), &restored); preview.Code != http.StatusOK || err != nil || restored.SchemaVersion != 1 ||
		!reflect.DeepEqual(restored.Groups, d.cfg.Groups) || !slices.Equal(restored.NDMSProfiles, d.cfg.NDMSProfiles) {
		t.Fatalf("portable preview lost rules or profile mappings: %d %s (%v)", preview.Code, preview.Body, err)
	}
	if restored.API.TLSCertFile != "/etc/panel/cert.pem" || restored.API.TLSKeyFile != "/etc/panel/key.pem" {
		t.Fatalf("portable preview lost TLS paths: %s", preview.Body)
	}
	redacted := do(t, source.Handler(), http.MethodGet, "/api/config/yaml?redacted=1", "", source.Token, lan)
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), "/etc/panel/") {
		t.Fatalf("redacted export exposed TLS paths: %d %s", redacted.Code, redacted.Body)
	}
	if fresh.applyCalls != 0 || len(fresh.cfg.Groups) != 0 {
		t.Fatal("portable preview changed the live configuration")
	}
	if w := do(t, h, http.MethodPut, "/api/config", preview.Body.String(), target.Token, lan); w.Code != http.StatusOK ||
		fresh.applyCalls != 1 || !reflect.DeepEqual(fresh.cfg.Groups, d.cfg.Groups) {
		t.Fatalf("apply portable preview: %d %s", w.Code, w.Body)
	}
}

func TestPortableYAMLRejectsInvalidInput(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	digest := strings.Repeat("a", 64)
	for _, tt := range []struct {
		name string
		yaml string
		want string
	}{
		{"disk root", "schema_version: 2\nsettings: {}\nrules: " + digest + "\nprevious: " + digest, "rules"},
		{"embedded and reference", "schema_version: 2\ngroups: []\nrules: " + digest, "rules"},
		{"previous reference", "schema_version: 2\ngroups: []\nprevious: " + digest, "previous"},
		{"reference in groups", "schema_version: 2\ngroups: {path: rules.yaml}", "cannot unmarshal"},
		{"include", "schema_version: 2\ngroups: !include /opt/etc/keenproxy/rules.yaml", "!include"},
		{"missing groups", "schema_version: 2", "groups"},
		{"null groups", "schema_version: 2\ngroups: null", "groups"},
		{"null group member", "schema_version: 2\ngroups: [null]", "groups"},
		{"merged headers", "<<: {schema_version: 2, groups: []}", "schema_version"},
		{"fractional version", "schema_version: 2.5\ngroups: []", "schema_version"},
		{"future version", "schema_version: 3\ngroups: []", "schema_version"},
		{"unknown nested field", "schema_version: 2\ngroups: [{name: test, target: direct, rule_path: rules.yaml}]", "rule_path"},
		{"duplicate field", "schema_version: 2\ngroups: []\ngroups: []", "groups"},
		{"extra document", "schema_version: 2\ngroups: []\n---\n{}", "exactly one YAML document"},
		{"redacted v2", "schema_version: 2\ngroups: []\nredacted: true", "redacted"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, yamlImportRequest(strings.NewReader(tt.yaml), s.Token))
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.want) || d.applyCalls != 0 {
				t.Fatalf("expected rejection mentioning %q: %d %s, apply calls=%d", tt.want, w.Code, w.Body, d.applyCalls)
			}
		})
	}
}

func TestAdditionalLANInterfacesAPIAndBackup(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"lan: {interface: br0, additional_interfaces: [guest-private, nwg0]}"}`, "secret", lan)
	if preview.Code != http.StatusOK || d.applied != nil {
		t.Fatalf("preview: %d %s", preview.Code, preview.Body)
	}
	configJSON := preview.Body.String()
	if w := do(t, h, "POST", "/api/config/validate", configJSON, "secret", lan); w.Code != http.StatusOK {
		t.Fatalf("validate: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "PUT", "/api/config", configJSON, "secret", lan); w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	want := []string{"guest-private", "nwg0"}
	current := do(t, h, "GET", "/api/config", "", "secret", lan)
	var cfg model.Config
	if err := json.Unmarshal(current.Body.Bytes(), &cfg); current.Code != http.StatusOK || err != nil || !slices.Equal(cfg.LAN.AdditionalInterfaces, want) {
		t.Fatalf("GET: %d %s (%v)", current.Code, current.Body, err)
	}
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	if !slices.Equal(restored.LAN.AdditionalInterfaces, want) {
		t.Fatalf("full backup additional interfaces: %v", restored.LAN.AdditionalInterfaces)
	}
	support := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if raw := support.Body.String(); support.Code != http.StatusOK || strings.Contains(raw, want[0]) ||
		strings.Contains(raw, want[1]) || strings.Contains(raw, "br0") ||
		!strings.Contains(raw, "interface:2") || !strings.Contains(raw, "interface:3") {
		t.Fatalf("support export: %d %s", support.Code, support.Body)
	}
	bad := do(t, h, "PUT", "/api/config", `{"lan":{"interface":"br0,br1"}}`, "secret", lan)
	if bad.Code != http.StatusUnprocessableEntity || !slices.Equal(d.Config().LAN.AdditionalInterfaces, want) {
		t.Fatalf("bad scalar changed live config: %d %s", bad.Code, bad.Body)
	}
	cleared := do(t, h, "PUT", "/api/config", `{"lan":{"interface":"br0","additional_interfaces":[]}}`, "secret", lan)
	if cleared.Code != http.StatusOK || strings.Contains(cleared.Body.String(), "additional_interfaces") {
		t.Fatalf("clear: %d %s", cleared.Code, cleared.Body)
	}
}

func TestAdditionalWANsAPIAndBackup(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const primary = " primary-wan+ "
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"lan: {wan: '`+primary+`', additional_wans: [backup-wan, policy-wan]}"}`, s.Token, lan)
	if preview.Code != http.StatusOK || d.applied != nil {
		t.Fatalf("preview: %d %s", preview.Code, preview.Body)
	}
	if w := do(t, h, "PUT", "/api/config", preview.Body.String(), s.Token, lan); w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	current := do(t, h, "GET", "/api/config", "", s.Token, lan)
	want := []string{"backup-wan", "policy-wan"}
	var got struct {
		LAN struct {
			WAN  string   `json:"wan"`
			More []string `json:"additional_wans"`
		} `json:"lan"`
	}
	if err := json.Unmarshal(current.Body.Bytes(), &got); current.Code != http.StatusOK || err != nil ||
		got.LAN.WAN != primary || !slices.Equal(got.LAN.More, want) {
		t.Fatalf("GET: %d %s (%v)", current.Code, current.Body, err)
	}

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	var support struct {
		LAN struct {
			WAN  string   `yaml:"wan"`
			More []string `yaml:"additional_wans"`
		} `yaml:"lan"`
	}
	if err := yaml.Unmarshal(redacted.Body.Bytes(), &support); redacted.Code != http.StatusOK || err != nil ||
		support.LAN.WAN != "interface:2" || !slices.Equal(support.LAN.More, []string{"interface:3", "interface:4"}) ||
		strings.Contains(redacted.Body.String(), "-wan") {
		t.Fatalf("support export: %d %s (%v)", redacted.Code, redacted.Body, err)
	}
	backup := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	if restored.LAN.WAN != primary || !slices.Equal(restored.LAN.AdditionalWANs, want) {
		t.Fatalf("portable backup after redaction lost WANs: %+v", restored.LAN)
	}

	bad := do(t, h, "PUT", "/api/config", `{"lan":{"wan":"","additional_wans":[null]}}`, s.Token, lan)
	if bad.Code != http.StatusUnprocessableEntity || !strings.Contains(bad.Body.String(), "lan.additional_wans[0]") ||
		d.cfg.LAN.WAN != primary || !slices.Equal(d.cfg.LAN.AdditionalWANs, want) {
		t.Fatalf("null entry applied: %d %s", bad.Code, bad.Body)
	}
	bad = do(t, h, "PUT", "/api/config", `{"lan":{"wan":["ppp0"]}}`, s.Token, lan)
	if bad.Code != http.StatusBadRequest || d.cfg.LAN.WAN != primary {
		t.Fatalf("WAN accepted as array: %d %s", bad.Code, bad.Body)
	}
	cleared := do(t, h, "PUT", "/api/config", `{"lan":{"wan":"","additional_wans":[]}}`, s.Token, lan)
	if cleared.Code != http.StatusOK || strings.Contains(cleared.Body.String(), "additional_wans") ||
		!strings.Contains(cleared.Body.String(), `"wan":""`) {
		t.Fatalf("clear: %d %s", cleared.Code, cleared.Body)
	}
}

func TestLANConfirmationsAreNotPortable(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const name = "private-lan"
	digest := strings.Repeat("ab", 32)
	cfg, err := model.Parse([]byte("lan: {interface: " + name + ", confirmed_lans: {" + name + ": " + digest + "}}"))
	if err != nil {
		t.Fatal(err)
	}
	d.cfg = cfg
	current := do(t, h, "GET", "/api/config", "", s.Token, lan)
	if current.Code != http.StatusOK || !strings.Contains(current.Body.String(), `"confirmed_lans":{"`+name+`":"`+digest+`"}`) {
		t.Fatalf("full configuration lost confirmation: %d %s", current.Code, current.Body)
	}

	backup := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	if backup.Code != http.StatusOK || !strings.Contains(backup.Body.String(), "strict_ingress: true") ||
		strings.Contains(backup.Body.String(), "confirmed_lans") || strings.Contains(backup.Body.String(), digest) {
		t.Fatalf("portable backup did not drop confirmation and require strict ingress: %d %s", backup.Code, backup.Body)
	}
	restored, err := json.Marshal(previewYAMLBackup(t, h, backup, s.Token))
	if err != nil || !bytes.Contains(restored, []byte(`"strict_ingress":true`)) || bytes.Contains(restored, []byte(`"confirmed_lans"`)) {
		t.Fatalf("portable preview lost strict ingress or introduced confirmation: %s (%v)", restored, err)
	}

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	if redacted.Code != http.StatusOK || !strings.Contains(redacted.Body.String(), "redacted: true") ||
		strings.Contains(redacted.Body.String(), "confirmed_lans") || strings.Contains(redacted.Body.String(), name) ||
		strings.Contains(redacted.Body.String(), digest) {
		t.Fatalf("support YAML exposed confirmation: %d %s", redacted.Code, redacted.Body)
	}

	for _, header := range []string{"", "schema_version: 2\ngroups: []\n"} {
		injected := httptest.NewRecorder()
		h.ServeHTTP(injected, yamlImportRequest(strings.NewReader(header+"lan: {interface: "+name+", confirmed_lans: {"+name+": "+digest+"}}"), s.Token))
		if injected.Code != http.StatusBadRequest || !strings.Contains(injected.Body.String(), "lan.confirmed_lans") ||
			strings.Contains(injected.Body.String(), digest) || d.applied != nil {
			t.Fatalf("portable preview accepted or exposed injected confirmation: %d %s", injected.Code, injected.Body)
		}
	}
	again := do(t, h, "GET", "/api/config", "", s.Token, lan)
	if again.Code != http.StatusOK || again.Body.String() != current.Body.String() {
		t.Fatalf("exports or preview changed the live configuration: %d %s", again.Code, again.Body)
	}
}

type previousDraftDaemon struct {
	*fakeDaemon
	previous    *model.Config
	configReads int
}

func (d *previousDraftDaemon) Config() *model.Config {
	d.configReads++
	return d.fakeDaemon.Config()
}

func (d *previousDraftDaemon) PreviousConfig() (*model.Config, error) {
	return d.previous, nil
}

func TestPreviousConfigFiltersLANConfirmations(t *testing.T) {
	old := strings.Repeat("a", 64)
	changed := strings.Repeat("b", 64)
	kept := strings.Repeat("c", 64)
	stored := map[string]string{"br0": old, "br1": kept}
	onlyKept := map[string]string{"br1": kept}
	for _, tc := range []struct {
		name       string
		noCurrent  bool
		grants     map[string]string
		want       map[string]string
		wantStrict bool
	}{
		{name: "revoked", grants: onlyKept, want: onlyKept, wantStrict: true},
		{name: "no current grants", wantStrict: true},
		{name: "no current snapshot", noCurrent: true, wantStrict: true},
		{name: "changed", grants: map[string]string{"br0": changed, "br1": kept}, want: onlyKept, wantStrict: true},
		{name: "identical grants", grants: map[string]string{"br0": old, "br1": kept, "br2": changed}, want: stored},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, d := newServer()
			previous := &model.Config{LAN: model.LAN{
				Interface: "br0", AdditionalInterfaces: []string{"br1"}, ConfirmedLANs: maps.Clone(stored),
			}}
			var wantRevision string
			if tc.noCurrent {
				d.cfg = nil
			} else {
				wantRevision = "live-revision"
				d.cfg.Revision = wantRevision
				d.cfg.LAN.AdditionalInterfaces = []string{"br1", "br2"}
				d.cfg.LAN.ConfirmedLANs = maps.Clone(tc.grants)
			}
			dd := &previousDraftDaemon{fakeDaemon: d, previous: previous}
			s.D = dd
			w := do(t, s.Handler(), "GET", "/api/config/previous", "", s.Token, lan)
			var draft model.Config
			if err := json.Unmarshal(w.Body.Bytes(), &draft); err != nil || w.Code != http.StatusOK ||
				draft.LAN.Interface != "br0" || !slices.Equal(draft.LAN.AdditionalInterfaces, []string{"br1"}) ||
				!maps.Equal(draft.LAN.ConfirmedLANs, tc.want) || draft.LAN.StrictIngress != tc.wantStrict {
				t.Fatalf("previous draft LAN did not retain only current grants: %d %s (%v)", w.Code, w.Body, err)
			}
			if draft.Revision != wantRevision || dd.configReads != 1 {
				t.Fatalf("draft revision = %q after %d live reads, want %q from one live snapshot", draft.Revision, dd.configReads, wantRevision)
			}
			if previous.Revision != "" || previous.LAN.StrictIngress || !maps.Equal(previous.LAN.ConfirmedLANs, stored) {
				t.Fatalf("previous snapshot changed: revision=%q LAN=%+v", previous.Revision, previous.LAN)
			}
			if d.applyCalls != 0 || (d.cfg != nil && (d.cfg.Revision != wantRevision || d.cfg.LAN.StrictIngress ||
				!maps.Equal(d.cfg.LAN.ConfirmedLANs, tc.grants))) {
				t.Fatal("reading previous draft changed the live configuration")
			}
		})
	}
}

func TestDNSBypassSourcesApplyAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const resolver = "192.168.37.53"
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"dns: {bypass_sources: [`+resolver+`]}"}`, "secret", lan)
	if preview.Code != http.StatusOK || d.applied != nil || !strings.Contains(preview.Body.String(), `"bypass_sources":["`+resolver+`"]`) {
		t.Fatalf("preview: %d %s, applied=%v", preview.Code, preview.Body, d.applied != nil)
	}
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	if applied.Code != http.StatusOK || !strings.Contains(applied.Body.String(), `"bypass_sources":["`+resolver+`"]`) {
		t.Fatalf("apply: %d %s", applied.Code, applied.Body)
	}
	bad := do(t, h, "PUT", "/api/config", `{"dns":{"bypass_sources":["192.168.37.0/24"]}}`, "secret", lan)
	if bad.Code != http.StatusUnprocessableEntity || !strings.Contains(bad.Body.String(), "dns.bypass_sources[0]") {
		t.Fatalf("invalid apply: %d %s", bad.Code, bad.Body)
	}
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), resolver) {
		t.Fatalf("redacted export: %d %s", redacted.Code, redacted.Body)
	}
	full := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	cfg := previewYAMLBackup(t, h, full, s.Token)
	if got := cfg.DNS.BypassSources; len(got) != 1 || got[0] != resolver {
		t.Fatalf("bypass sources in backup = %v", got)
	}
	cleared := do(t, h, "PUT", "/api/config", `{"dns":{"bypass_sources":[]}}`, "secret", lan)
	if cleared.Code != http.StatusOK || strings.Contains(cleared.Body.String(), "bypass_sources") {
		t.Fatalf("clear: %d %s", cleared.Code, cleared.Body)
	}
}

func TestFakeIPGroupApplyAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"intercept: {mode: tproxy}\ngroups: [{name: Work, target: direct, fake_ip: true, entries: [work.example]}]"}`, "secret", lan)
	if preview.Code != http.StatusOK || d.applied != nil {
		t.Fatalf("preview: %d %s", preview.Code, preview.Body)
	}
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	if applied.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", applied.Code, applied.Body)
	}
	var response struct {
		Groups []model.Group              `json:"groups"`
		DNS    map[string]json.RawMessage `json:"dns"`
	}
	if err := json.Unmarshal(applied.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Groups) != 1 || !response.Groups[0].FakeIP || response.DNS["fake_ip"] != nil {
		t.Fatalf("incorrect API FakeIP placement: %s", applied.Body)
	}
	full := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	if cfg := previewYAMLBackup(t, h, full, s.Token); !slices.Equal(cfg.FakeIPNames(), []string{"work.example"}) {
		t.Fatalf("backup lost FakeIP selection: %v", cfg.FakeIPNames())
	}
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if redacted.Code != http.StatusOK || !strings.Contains(redacted.Body.String(), "fake_ip: true") {
		t.Fatalf("redacted export: %d %s", redacted.Code, redacted.Body)
	}
}

func TestSupportExportRemovesURLSecrets(t *testing.T) {
	s, d := newServer()
	d.cfg.DNS.Upstreams = []string{"https://dns.example/private-token"}
	d.cfg.DNS.ClientIPUpstream = d.cfg.DNS.Upstreams[0]
	d.cfg.GeoIP.Databases = []model.GeoIPDatabase{{ID: "custom-1", URL: "https://geo.example/geo-token", Enabled: true}}
	d.cfg.Failover.URL = "https://health.example/health-token"
	d.cfg.OpenWrtScope = &model.OpenWrtScope{Ingress: "work-test", Group: "Work", DNSUpstream: "udp://10.77.0.53"}
	w := do(t, s.Handler(), "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, v := range []string{"private-token", "geo-token", "health-token", "openwrt_scope", "10.77.0.53", "work-test"} {
		if strings.Contains(w.Body.String(), v) {
			t.Fatal("secret leaked", v)
		}
	}
}

func TestSupportExportClearsSubscriptionUserAgent(t *testing.T) {
	s, d := newServer()
	const identity = "ProviderClient/private-identity-9.9"
	d.cfg.Subscriptions = []model.Subscription{{
		ID: "feed", Name: "Feed", URL: "https://feed.example/list?token=private-token",
		Mode: model.SubscriptionAuto, UserAgent: identity,
	}}
	h := s.Handler()
	full := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	if full.Code != http.StatusOK || !strings.Contains(full.Body.String(), identity) {
		t.Fatalf("full backup lost subscription User-Agent: %d %s", full.Code, full.Body)
	}
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if redacted.Code != http.StatusOK {
		t.Fatalf("redacted export: %d %s", redacted.Code, redacted.Body)
	}
	body := redacted.Body.String()
	for _, private := range []string{identity, "user_agent", "private-token"} {
		if strings.Contains(body, private) {
			t.Fatalf("redacted export contains %q: %s", private, body)
		}
	}
	support := readYAMLExportConfig(t, strings.TrimPrefix(body, yamlSupport))
	if len(support.Subscriptions) != 1 || support.Subscriptions[0].UserAgent != "" || support.Subscriptions[0].URL != "REDACTED" {
		t.Fatalf("redacted subscription = %+v", support.Subscriptions)
	}
	live := d.Config().Subscriptions
	if len(live) != 1 || live[0].UserAgent != identity || live[0].URL != d.cfg.Subscriptions[0].URL {
		t.Fatalf("redacted export mutated the active subscription: %+v", live)
	}
	after := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	if after.Code != http.StatusOK || !strings.Contains(after.Body.String(), identity) {
		t.Fatalf("redacted export changed the full backup: %d %s", after.Code, after.Body)
	}
}

func TestInterceptionBypassYAMLBackupAndRedaction(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const name, iface = "Private bypass", "br-private"
	const source, destination = "192.0.2.0/28", "198.51.100.27"
	d.cfg.LAN.AdditionalInterfaces = []string{iface}
	want := []model.InterceptionBypass{{
		Name: name, Enabled: true, Interface: iface, Sources: []string{source}, Destinations: []string{destination}, Protocols: []string{"udp", "tcp"},
	}}
	d.cfg.InterceptionBypass = want
	full := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	if restored := previewYAMLBackup(t, h, full, s.Token); !reflect.DeepEqual(restored.InterceptionBypass, want) {
		t.Errorf("backup bypass rules = %+v; want %+v", restored.InterceptionBypass, want)
	}

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	if redacted.Code != http.StatusOK {
		t.Fatalf("redacted export: %d %s", redacted.Code, redacted.Body)
	}
	for _, private := range []string{"interception_bypass", name, iface, source, destination} {
		if strings.Contains(redacted.Body.String(), private) {
			t.Errorf("redacted export contains %q", private)
		}
	}
	after := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	if after.Code != http.StatusOK || !bytes.Equal(after.Body.Bytes(), full.Body.Bytes()) {
		t.Fatal("redacted export changed the restorable backup")
	}
}

func TestRedactedYAMLOmitsAmneziaWGSecrets(t *testing.T) {
	s, d := newServer()
	const (
		privateKey = "AWG-PRIVATE-7f3a9c1e-not-a-wireguard-key"
		psk        = "AWG-PSK-91ab44d0-not-a-wireguard-key"
		hpk        = "AWG-HPK-c0ffee12-not-a-wireguard-key"
		endpoint   = "awg-endpoint-203-0-113-44.example:51820"
	)
	profile := "[Interface]\nPrivateKey = " + privateKey + "\nHeaderProtectionKey = " + hpk + "\n[Peer]\nPresharedKey = " + psk + "\nEndpoint = " + endpoint + "\n"
	d.cfg.Connections = []model.Connection{{ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: profile}}
	h := s.Handler()
	plain := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	if plain.Code != 200 {
		t.Fatal(plain.Code, plain.Body.String())
	}
	for _, secret := range []string{privateKey, psk, hpk, endpoint} {
		if !strings.Contains(plain.Body.String(), secret) {
			t.Fatalf("fixture did not retain %s", secret)
		}
	}
	w := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, secret := range []string{privateKey, psk, hpk, endpoint} {
		if strings.Contains(body, secret) {
			t.Fatalf("redacted YAML leaked %s", secret)
		}
	}
	if !strings.Contains(body, "redacted: true") || !strings.Contains(body, "type: amneziawg") {
		t.Fatalf("redacted export lost connection identity: %s", body)
	}
	if w.Header().Get("Content-Disposition") != `attachment; filename="keenproxy-support-redacted.yaml"` {
		t.Fatalf("support download: %v", w.Header())
	}
	rejected := httptest.NewRecorder()
	h.ServeHTTP(rejected, yamlImportRequest(strings.NewReader(body), s.Token))
	if rejected.Code != http.StatusBadRequest || !strings.Contains(rejected.Body.String(), "redacted") || d.applyCalls != 0 {
		t.Fatalf("support YAML was not rejected by its marker: %d %s", rejected.Code, rejected.Body)
	}
	if d.cfg.Connections[0].AmneziaWG != profile {
		t.Fatal("export mutated the live profile")
	}
}

func TestLocalPresetYAMLBackupAndRedaction(t *testing.T) {
	s, d := newServer()
	d.cfg.LocalPresets = []model.LocalPreset{{
		ID: "local-resources", Name: "Private resource list",
		Entries: []string{"internal-only.example"}, DisabledEntries: []string{"internal-only.example"},
	}}
	h := s.Handler()
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	if len(restored.LocalPresets) != 1 || len(restored.LocalPresets[0].DisabledEntries) != 1 || restored.LocalPresets[0].DisabledEntries[0] != "internal-only.example" {
		t.Fatalf("backup lost local preset: %+v", restored.LocalPresets)
	}
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), "local_presets") || strings.Contains(redacted.Body.String(), "internal-only.example") {
		t.Fatalf("unexpected redacted export: %d %s", redacted.Code, redacted.Body.String())
	}
	if len(d.cfg.LocalPresets) != 1 {
		t.Fatal("redacted export changed applied configuration")
	}
}

func TestGeoSiteCatalogYAMLBackupAndRedaction(t *testing.T) {
	const catalog = "https://lists.example/geosite.dat?token=private-catalog-token"
	s, d := newServer()
	d.cfg.GeoSiteURL = catalog
	h := s.Handler()
	backup := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	if restored := previewYAMLBackup(t, h, backup, s.Token); restored.GeoSiteURL != catalog {
		t.Fatal("backup lost the GeoSite registration")
	}
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	if redacted.Code != http.StatusOK || strings.Contains(redacted.Body.String(), "geosite_url") || strings.Contains(redacted.Body.String(), "private-catalog-token") {
		t.Fatalf("unexpected redacted export: %d %s", redacted.Code, redacted.Body.String())
	}
	if d.cfg.GeoSiteURL != catalog {
		t.Fatal("redacted export changed the applied catalog")
	}
}

func TestLargeLocalPresetConfigEndpoints(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	entries := make([]string, model.MaxLocalPresetEntries)
	label := strings.Repeat("x", 36)
	for i := range entries {
		entries[i] = fmt.Sprintf("%05d.%s.example", i, label)
	}
	preset := model.LocalPreset{
		ID:              "local-large",
		Name:            "Large local preset",
		Entries:         entries,
		DisabledEntries: entries[:500],
	}
	draft := *d.cfg
	draft.LocalPresets = []model.LocalPreset{preset}
	// Match the panel's copy-to-group action: retain both the values and their switches.
	draft.Groups = []model.Group{{
		Name:            preset.Name,
		Target:          model.TargetDirect,
		Entries:         slices.Clone(preset.Entries),
		DisabledEntries: slices.Clone(preset.DisabledEntries),
	}}
	encode := func(v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	checkCopies := func(c *model.Config) {
		t.Helper()
		if c == nil || len(c.LocalPresets) != 1 || len(c.Groups) == 0 {
			t.Fatal("missing local preset or copied group")
		}
		p, g := c.LocalPresets[0], c.Groups[0]
		if p.ID != preset.ID || p.Name != preset.Name || g.Name != preset.Name || g.Target != model.TargetDirect ||
			!slices.Equal(p.Entries, entries) || !slices.Equal(g.Entries, entries) ||
			!slices.Equal(p.DisabledEntries, preset.DisabledEntries) || !slices.Equal(g.DisabledEntries, preset.DisabledEntries) {
			t.Fatal("local preset or group copy changed")
		}
	}

	body := encode(draft)
	if len(body) <= 2<<20 || len(body) > daemon.MaxConfigJSONBytes {
		t.Fatalf("fixture outside large Apply range: %d bytes", len(body))
	}
	w := do(t, h, http.MethodPut, "/api/config", body, s.Token, lan)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	checkCopies(d.applied)
	applied := d.applied

	w = do(t, h, http.MethodPost, "/api/presets/preview", encode(map[string]any{
		"config": draft, "id": "steam", "target": model.TargetDirect,
	}), s.Token, lan)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	var preview struct {
		Config *model.Config `json:"config"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	checkCopies(preview.Config)
	if groups := preview.Config.Groups; len(groups) != 2 || groups[1].Preset == nil || groups[1].Preset.ID != "steam" {
		t.Fatal("bundled preset wasn't previewed")
	}

	w = do(t, h, http.MethodPost, "/api/dns/check", body, s.Token, lan)
	var dns daemon.DNSCheck
	if err := json.Unmarshal(w.Body.Bytes(), &dns); w.Code != http.StatusOK || err != nil || !dns.Demo {
		t.Fatalf("DNS check: status %d, response %+v, error %v", w.Code, dns, err)
	}

	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	if backup.Code != http.StatusOK {
		t.Fatal(backup.Code, backup.Body.String())
	}
	if backup.Body.Len() <= 2<<20 {
		t.Fatalf("backup did not exceed the legacy JSON envelope: %d bytes", backup.Body.Len())
	}
	if backup.Body.Len() > 3<<20 {
		t.Fatalf("large supported backup exceeds the panel budget: %d bytes", backup.Body.Len())
	}
	restore, untouched := newServer()
	w = httptest.NewRecorder()
	restore.Handler().ServeHTTP(w, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), restore.Token))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	var restored model.Config
	if err := json.Unmarshal(w.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	checkCopies(&restored)
	if untouched.applied != nil || len(untouched.cfg.LocalPresets) != 0 || len(untouched.cfg.Groups) != 0 {
		t.Fatal("backup preview changed live config")
	}
	if d.applied != applied || len(d.cfg.Groups) != 1 {
		t.Fatal("feature preview changed live config")
	}
}

func TestYAMLRawImportBodyLimit(t *testing.T) {
	const limit = 3 << 20 // Documented inclusive preview limit.
	const prefix = "groups: []\n#"
	for _, tc := range []struct {
		name       string
		size, want int
	}{
		{"below", limit - 1, http.StatusOK},
		{"exact", limit, http.StatusOK},
		{"above", limit + 1, http.StatusRequestEntityTooLarge},
	} {
		payload := prefix + strings.Repeat("x", tc.size-len(prefix)-1) + "\n"
		for _, mode := range []string{"declared", "unknown"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				s, d := newServer()
				body := &bodyReader{r: strings.NewReader(payload)}
				r := yamlImportRequest(body, s.Token)
				if mode == "declared" {
					r.ContentLength = int64(tc.size)
				}
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Errorf("import of %d bytes: status %d, want %d: %s", tc.size, w.Code, tc.want, w.Body)
				}
				if mode == "declared" && tc.want == http.StatusRequestEntityTooLarge && body.reads != 0 {
					t.Error("oversized declared body was read")
				}
				if d.applyCalls != 0 {
					t.Errorf("preview called Apply %d times", d.applyCalls)
				}
			})
		}
	}
}

func TestYAMLImportSerializesWithResourceExchangeBeforeReading(t *testing.T) {
	s, _ := newServer()
	h := s.Handler()
	started, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(unblock)
	body := &resourcePausedReader{Reader: strings.NewReader("{}"), started: started, resume: resume}
	done := startResourceRequest(h, yamlImportRequest(body, s.Token))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("YAML import did not start reading")
	}
	for _, tc := range []struct{ path, media string }{
		{"/api/config/import", "application/yaml"},
		{"/api/config/import", "application/json"},
		{resourcePreviewPath + "?format=txt", "application/octet-stream"},
	} {
		unread := &resourceUnreadBody{}
		r := resourceRequest(tc.path, tc.media, unread, s.Token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || unread.read || w.Header().Get("Connection") != "close" {
			t.Fatalf("competing %s (%s): %d read=%t %v %s", tc.path, tc.media, w.Code, unread.read, w.Header(), w.Body)
		}
	}
	unblock()
	select {
	case w := <-done:
		if w.Code != http.StatusOK {
			t.Fatalf("active YAML import: %d %s", w.Code, w.Body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("active YAML import did not finish")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, yamlImportRequest(strings.NewReader("{}"), s.Token))
	if w.Code != http.StatusOK {
		t.Fatalf("YAML import did not release gate: %d %s", w.Code, w.Body)
	}
}

func previewYAMLBackup(t *testing.T, h http.Handler, backup *httptest.ResponseRecorder, token string) *model.Config {
	t.Helper()
	if backup.Code != http.StatusOK {
		t.Fatalf("backup: %d %s", backup.Code, backup.Body)
	}
	preview := httptest.NewRecorder()
	h.ServeHTTP(preview, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), token))
	var restored model.Config
	if err := json.Unmarshal(preview.Body.Bytes(), &restored); preview.Code != http.StatusOK || err != nil {
		t.Fatalf("backup preview: %d %s (%v)", preview.Code, preview.Body, err)
	}
	return &restored
}

func yamlImportRequest(body io.Reader, token string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/config/import", body)
	r.RemoteAddr = lan
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/yaml; charset=utf-8")
	return r
}

func TestRedactedYAMLAliasesNetworkNames(t *testing.T) {
	s, d := newServer()
	d.cfg.Networks = []model.Network{
		{Name: "br-wan", CIDR: "192.0.2.0/24", Mode: model.ModeSplit},
	}
	d.cfg.LAN.AdditionalInterfaces = []string{"br-wan"}
	w := do(t, s.Handler(), "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "br-wan") {
		t.Fatalf("redacted YAML leaked network name: %s", body)
	}
	if !strings.Contains(body, "network:") {
		t.Fatalf("redacted YAML did not alias network name: %s", body)
	}
	backup := do(t, s.Handler(), "GET", "/api/config/yaml", "", "secret", lan)
	if !strings.Contains(backup.Body.String(), "br-wan") {
		t.Fatalf("backup lost network name: %s", backup.Body.String())
	}
}
