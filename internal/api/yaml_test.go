package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestYAMLExportBeforeStartup(t *testing.T) {
	s := &Server{D: daemon.New(daemon.Options{}), Token: "secret"}
	for _, path := range []string{"/api/config/yaml", "/api/config/yaml?redacted=1"} {
		w := do(t, s.Handler(), "GET", path, "", s.Token, lan)
		require.Equal(t, http.StatusServiceUnavailable, w.Code, "%s: expected startup error: %s", path, w.Body)
		require.Empty(t, w.Header().Get("Content-Disposition"), "%s: expected startup error: %s", path, w.Body)
	}
}

func TestYAMLPreviewAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	require.Equal(t, http.StatusUnauthorized, do(t, h, "GET", "/api/config/yaml", "", "", lan).Code)
	w := do(t, h, "POST", "/api/config/import", `{"yaml":"{}"}`, "secret", lan)
	require.Equal(t, 200, w.Code, "body: %s", w.Body.String())
	require.Nil(t, d.applied, "preview applied")
	var c map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &c))
	require.Equal(t, float64(1), c["schema_version"], "decoded: %v", c)
	w = do(t, h, "POST", "/api/config/import", `{"yaml":"{}\n---\n{}"}`, "secret", lan)
	require.Equal(t, 400, w.Code)
	w = do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "download: %v", w.Header())
	require.Equal(t, `attachment; filename="keenproxy-backup.yaml"`, w.Header().Get("Content-Disposition"), "download: %v", w.Header())
	require.Equal(t, "application/yaml; charset=utf-8", w.Header().Get("Content-Type"), "download: %v", w.Header())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "download: %v", w.Header())
	var wire model.Config
	require.NoError(t, yaml.Unmarshal(w.Body.Bytes(), &wire), "empty portable backup")
	require.Equal(t, 2, wire.SchemaVersion, "empty portable backup")
	require.NotNil(t, wire.Groups, "empty portable backup")
	require.Empty(t, wire.Groups, "empty portable backup")
	restored := previewYAMLBackup(t, h, w, s.Token)
	require.Equal(t, 1, restored.SchemaVersion, "empty backup preview")
	require.Empty(t, restored.Groups, "empty backup preview")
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
	require.Equal(t, http.StatusOK, w.Code, "portable preview: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &draft), "portable preview: %s", w.Body)
	want := []model.Group{
		{Name: "Office", Target: "direct", Entries: []string{"office.test"}},
		{Name: "Lab", Target: "direct", Entries: []string{"lab.test"}},
	}
	assert.Equal(t, 1, draft.SchemaVersion, "portable preview schema version")
	assert.Equal(t, want, draft.Groups, "portable preview groups")
	assert.Zero(t, d.applyCalls, "portable preview should not call Apply")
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
	require.Equal(t, http.StatusOK, legacyPreview.Code, "legacy preview: %s", legacyPreview.Body)
	require.Zero(t, d.applyCalls, "legacy preview apply calls")
	// A save failure can leave the entire new revision live.
	d.afterApply = func(*model.Config) error { return daemon.ErrConfigNotSaved }
	w := do(t, h, http.MethodPut, "/api/config", legacyPreview.Body.String(), source.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "apply legacy preview: %s", w.Body)
	w = do(t, h, http.MethodPost, "/api/config/import", `{"yaml":"schema_version: 2\ngroups: []"}`, source.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "preview a different draft: %s", w.Body)
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", source.Token, lan)
	var wire model.Config
	require.Equal(t, http.StatusOK, backup.Code, "download: %s", backup.Body)
	require.NoError(t, yaml.Unmarshal(backup.Body.Bytes(), &wire), "download: %s", backup.Body)
	require.Equal(t, 2, wire.SchemaVersion, "download schema version")
	require.Len(t, wire.Groups, 3, "download groups")
	require.Equal(t, "mixed", wire.Groups[0].Name, "download group order")
	require.Equal(t, "geo-block", wire.Groups[1].Name, "download group order")
	require.Equal(t, "empty", wire.Groups[2].Name, "download group order")
	require.Equal(t, 1, d.cfg.SchemaVersion, "export changed applied config")
	require.Equal(t, 1, d.applyCalls, "export changed applied config")

	target, fresh := newServer()
	h = target.Handler()
	preview := httptest.NewRecorder()
	h.ServeHTTP(preview, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), target.Token))
	var restored model.Config
	require.Equal(t, http.StatusOK, preview.Code, "portable preview: %s", preview.Body)
	require.NoError(t, json.Unmarshal(preview.Body.Bytes(), &restored), "portable preview: %s", preview.Body)
	require.Equal(t, 1, restored.SchemaVersion, "portable preview schema version")
	require.Equal(t, d.cfg.Groups, restored.Groups, "portable preview lost rules")
	require.Equal(t, d.cfg.NDMSProfiles, restored.NDMSProfiles, "portable preview lost profile mappings")
	require.Equal(t, "/etc/panel/cert.pem", restored.API.TLSCertFile, "portable preview lost TLS cert path: %s", preview.Body)
	require.Equal(t, "/etc/panel/key.pem", restored.API.TLSKeyFile, "portable preview lost TLS key path: %s", preview.Body)
	redacted := do(t, source.Handler(), http.MethodGet, "/api/config/yaml?redacted=1", "", source.Token, lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted export: %s", redacted.Body)
	require.NotContains(t, redacted.Body.String(), "/etc/panel/", "redacted export exposed TLS paths")
	require.Zero(t, fresh.applyCalls, "portable preview changed the live configuration")
	require.Empty(t, fresh.cfg.Groups, "portable preview changed the live configuration")
	w = do(t, h, http.MethodPut, "/api/config", preview.Body.String(), target.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "apply portable preview: %s", w.Body)
	require.Equal(t, 1, fresh.applyCalls, "apply portable preview")
	require.Equal(t, d.cfg.Groups, fresh.cfg.Groups, "apply portable preview")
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
			require.Equal(t, http.StatusBadRequest, w.Code, "expected rejection mentioning %q: %s", tt.want, w.Body)
			require.Contains(t, w.Body.String(), tt.want)
			require.Zero(t, d.applyCalls)
		})
	}
}

func TestAdditionalLANInterfacesAPIAndBackup(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"lan: {interface: br0, additional_interfaces: [guest-private, nwg0]}"}`, "secret", lan)
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Nil(t, d.applied)
	configJSON := preview.Body.String()
	w := do(t, h, "POST", "/api/config/validate", configJSON, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "validate: %s", w.Body)
	w = do(t, h, "PUT", "/api/config", configJSON, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "apply: %s", w.Body)
	want := []string{"guest-private", "nwg0"}
	current := do(t, h, "GET", "/api/config", "", "secret", lan)
	var cfg model.Config
	require.Equal(t, http.StatusOK, current.Code, "GET: %s", current.Body)
	require.NoError(t, json.Unmarshal(current.Body.Bytes(), &cfg), "GET: %s", current.Body)
	require.Equal(t, want, []string(cfg.LAN.AdditionalInterfaces))
	backup := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	require.Equal(t, want, []string(restored.LAN.AdditionalInterfaces), "full backup additional interfaces")
	support := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	raw := support.Body.String()
	require.Equal(t, http.StatusOK, support.Code, "support export: %s", support.Body)
	require.NotContains(t, raw, want[0], "support export")
	require.NotContains(t, raw, want[1], "support export")
	require.NotContains(t, raw, "br0", "support export")
	require.Contains(t, raw, "interface:2", "support export")
	require.Contains(t, raw, "interface:3", "support export")
	bad := do(t, h, "PUT", "/api/config", `{"lan":{"interface":"br0,br1"}}`, "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, bad.Code, "bad scalar: %s", bad.Body)
	require.Equal(t, want, []string(d.Config().LAN.AdditionalInterfaces), "bad scalar changed live config")
	cleared := do(t, h, "PUT", "/api/config", `{"lan":{"interface":"br0","additional_interfaces":[]}}`, "secret", lan)
	require.Equal(t, http.StatusOK, cleared.Code, "clear: %s", cleared.Body)
	require.NotContains(t, cleared.Body.String(), "additional_interfaces")
}

func TestAdditionalWANsAPIAndBackup(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const primary = " primary-wan+ "
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"lan: {wan: '`+primary+`', additional_wans: [backup-wan, policy-wan]}"}`, s.Token, lan)
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Nil(t, d.applied)
	w := do(t, h, "PUT", "/api/config", preview.Body.String(), s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "apply: %s", w.Body)
	current := do(t, h, "GET", "/api/config", "", s.Token, lan)
	want := []string{"backup-wan", "policy-wan"}
	var got struct {
		LAN struct {
			WAN  string   `json:"wan"`
			More []string `json:"additional_wans"`
		} `json:"lan"`
	}
	require.Equal(t, http.StatusOK, current.Code, "GET: %s", current.Body)
	require.NoError(t, json.Unmarshal(current.Body.Bytes(), &got), "GET: %s", current.Body)
	require.Equal(t, primary, got.LAN.WAN)
	require.Equal(t, want, got.LAN.More)

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	var support struct {
		LAN struct {
			WAN  string   `yaml:"wan"`
			More []string `yaml:"additional_wans"`
		} `yaml:"lan"`
	}
	require.Equal(t, http.StatusOK, redacted.Code, "support export: %s", redacted.Body)
	require.NoError(t, yaml.Unmarshal(redacted.Body.Bytes(), &support), "support export: %s", redacted.Body)
	require.Equal(t, "interface:2", support.LAN.WAN)
	require.Equal(t, []string{"interface:3", "interface:4"}, support.LAN.More)
	require.NotContains(t, redacted.Body.String(), "-wan")
	backup := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	require.Equal(t, primary, restored.LAN.WAN, "portable backup after redaction lost WANs: %+v", restored.LAN)
	require.Equal(t, want, []string(restored.LAN.AdditionalWANs), "portable backup after redaction lost WANs: %+v", restored.LAN)

	bad := do(t, h, "PUT", "/api/config", `{"lan":{"wan":"","additional_wans":[null]}}`, s.Token, lan)
	require.Equal(t, http.StatusUnprocessableEntity, bad.Code, "null entry applied: %s", bad.Body)
	require.Contains(t, bad.Body.String(), "lan.additional_wans[0]")
	require.Equal(t, primary, d.cfg.LAN.WAN)
	require.Equal(t, want, []string(d.cfg.LAN.AdditionalWANs))
	bad = do(t, h, "PUT", "/api/config", `{"lan":{"wan":["ppp0"]}}`, s.Token, lan)
	require.Equal(t, http.StatusBadRequest, bad.Code, "WAN accepted as array: %s", bad.Body)
	require.Equal(t, primary, d.cfg.LAN.WAN)
	cleared := do(t, h, "PUT", "/api/config", `{"lan":{"wan":"","additional_wans":[]}}`, s.Token, lan)
	require.Equal(t, http.StatusOK, cleared.Code, "clear: %s", cleared.Body)
	require.NotContains(t, cleared.Body.String(), "additional_wans")
	require.Contains(t, cleared.Body.String(), `"wan":""`)
}

func TestLANConfirmationsAreNotPortable(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const name = "private-lan"
	digest := strings.Repeat("ab", 32)
	cfg, err := model.Parse([]byte("lan: {interface: " + name + ", confirmed_lans: {" + name + ": " + digest + "}}"))
	require.NoError(t, err)
	d.cfg = cfg
	current := do(t, h, "GET", "/api/config", "", s.Token, lan)
	require.Equal(t, http.StatusOK, current.Code, "full configuration: %s", current.Body)
	require.Contains(t, current.Body.String(), `"confirmed_lans":{"`+name+`":"`+digest+`"}`, "full configuration lost confirmation")

	backup := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	require.Equal(t, http.StatusOK, backup.Code, "portable backup: %s", backup.Body)
	require.Contains(t, backup.Body.String(), "strict_ingress: true", "portable backup did not require strict ingress")
	require.NotContains(t, backup.Body.String(), "confirmed_lans", "portable backup did not drop confirmation")
	require.NotContains(t, backup.Body.String(), digest, "portable backup did not drop confirmation")
	restored, err := json.Marshal(previewYAMLBackup(t, h, backup, s.Token))
	require.NoError(t, err)
	require.Contains(t, string(restored), `"strict_ingress":true`, "portable preview lost strict ingress")
	require.NotContains(t, string(restored), `"confirmed_lans"`, "portable preview introduced confirmation")

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	require.Equal(t, http.StatusOK, redacted.Code, "support YAML: %s", redacted.Body)
	require.Contains(t, redacted.Body.String(), "redacted: true")
	require.NotContains(t, redacted.Body.String(), "confirmed_lans", "support YAML exposed confirmation")
	require.NotContains(t, redacted.Body.String(), name, "support YAML exposed confirmation")
	require.NotContains(t, redacted.Body.String(), digest, "support YAML exposed confirmation")

	for _, header := range []string{"", "schema_version: 2\ngroups: []\n"} {
		injected := httptest.NewRecorder()
		h.ServeHTTP(injected, yamlImportRequest(strings.NewReader(header+"lan: {interface: "+name+", confirmed_lans: {"+name+": "+digest+"}}"), s.Token))
		require.Equal(t, http.StatusBadRequest, injected.Code, "portable preview accepted injected confirmation: %s", injected.Body)
		require.Contains(t, injected.Body.String(), "lan.confirmed_lans")
		require.NotContains(t, injected.Body.String(), digest, "portable preview exposed injected confirmation")
		require.Nil(t, d.applied)
	}
	again := do(t, h, "GET", "/api/config", "", s.Token, lan)
	require.Equal(t, http.StatusOK, again.Code, "exports or preview changed the live configuration: %s", again.Body)
	require.Equal(t, current.Body.String(), again.Body.String(), "exports or preview changed the live configuration")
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
			require.Equal(t, http.StatusOK, w.Code, "previous draft: %s", w.Body)
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &draft), "previous draft: %s", w.Body)
			require.Equal(t, "br0", draft.LAN.Interface)
			require.Equal(t, []string{"br1"}, []string(draft.LAN.AdditionalInterfaces))
			if len(tc.want) == 0 {
				require.Empty(t, draft.LAN.ConfirmedLANs)
			} else {
				require.Equal(t, tc.want, draft.LAN.ConfirmedLANs)
			}
			require.Equal(t, tc.wantStrict, draft.LAN.StrictIngress)
			require.Equal(t, wantRevision, draft.Revision)
			require.Equal(t, 1, dd.configReads, "want one live snapshot read")
			require.Empty(t, previous.Revision, "previous snapshot changed")
			require.False(t, previous.LAN.StrictIngress, "previous snapshot changed")
			require.Equal(t, stored, previous.LAN.ConfirmedLANs, "previous snapshot changed")
			require.Zero(t, d.applyCalls, "reading previous draft changed the live configuration")
			if d.cfg != nil {
				require.Equal(t, wantRevision, d.cfg.Revision, "reading previous draft changed the live configuration")
				require.False(t, d.cfg.LAN.StrictIngress, "reading previous draft changed the live configuration")
				if len(tc.grants) == 0 {
					require.Empty(t, d.cfg.LAN.ConfirmedLANs, "reading previous draft changed the live configuration")
				} else {
					require.Equal(t, tc.grants, d.cfg.LAN.ConfirmedLANs, "reading previous draft changed the live configuration")
				}
			}
		})
	}
}

func TestDNSBypassSourcesApplyAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const resolver = "192.168.37.53"
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"dns: {bypass_sources: [`+resolver+`]}"}`, "secret", lan)
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Nil(t, d.applied)
	require.Contains(t, preview.Body.String(), `"bypass_sources":["`+resolver+`"]`)
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	require.Equal(t, http.StatusOK, applied.Code, "apply: %s", applied.Body)
	require.Contains(t, applied.Body.String(), `"bypass_sources":["`+resolver+`"]`)
	bad := do(t, h, "PUT", "/api/config", `{"dns":{"bypass_sources":["192.168.37.0/24"]}}`, "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, bad.Code, "invalid apply: %s", bad.Body)
	require.Contains(t, bad.Body.String(), "dns.bypass_sources[0]")
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted export: %s", redacted.Body)
	require.NotContains(t, redacted.Body.String(), resolver)
	full := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	cfg := previewYAMLBackup(t, h, full, s.Token)
	require.Equal(t, []string{resolver}, cfg.DNS.BypassSources, "bypass sources in backup")
	cleared := do(t, h, "PUT", "/api/config", `{"dns":{"bypass_sources":[]}}`, "secret", lan)
	require.Equal(t, http.StatusOK, cleared.Code, "clear: %s", cleared.Body)
	require.NotContains(t, cleared.Body.String(), "bypass_sources")
}

func TestDNSRecordsApplyAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	records := []model.DNSRecord{{Name: "nas.home.arpa", IP: "192.168.37.10"}, {Name: "*.apps.home.arpa", IP: "192.168.37.11"}}
	preview := do(t, h, "POST", "/api/config/import",
		`{"yaml":"dns: {ndms_records: true, records: [{name: nas.home.arpa, ip: 192.168.37.10}, {name: '*.apps.home.arpa', ip: 192.168.37.11}]}"}`, "secret", lan)
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Nil(t, d.applied)
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	require.Equal(t, http.StatusOK, applied.Code, "apply: %s", applied.Body)
	require.True(t, d.applied.DNS.NDMSRecords)
	require.Equal(t, records, d.applied.DNS.Records)
	bad := do(t, h, "PUT", "/api/config", `{"dns":{"records":[{"name":"private-*.home.arpa","ip":"192.168.37.10"}]}}`, "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, bad.Code, "invalid apply: %s", bad.Body)
	require.Contains(t, bad.Body.String(), "dns.records[0].name")
	require.NotContains(t, bad.Body.String(), "private-")
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted export: %s", redacted.Body)
	require.NotContains(t, redacted.Body.String(), "home.arpa")
	require.NotContains(t, redacted.Body.String(), "192.168.37.")
	require.Contains(t, redacted.Body.String(), "ndms_records: true")
	full := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	backup := previewYAMLBackup(t, h, full, s.Token)
	require.True(t, backup.DNS.NDMSRecords, "ndms_records in backup")
	require.Equal(t, records, backup.DNS.Records, "records in backup")
	cleared := do(t, h, "PUT", "/api/config", `{"dns":{"records":[]}}`, "secret", lan)
	require.Equal(t, http.StatusOK, cleared.Code, "clear: %s", cleared.Body)
	require.NotContains(t, cleared.Body.String(), `"records"`)
	require.NotContains(t, cleared.Body.String(), `"ndms_records"`)
}

func TestFakeIPGroupApplyAndExport(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	preview := do(t, h, "POST", "/api/config/import", `{"yaml":"intercept: {mode: tproxy}\ngroups: [{name: Work, target: direct, fake_ip: true, entries: [work.example]}]"}`, "secret", lan)
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Nil(t, d.applied)
	applied := do(t, h, "PUT", "/api/config", preview.Body.String(), "secret", lan)
	require.Equal(t, http.StatusOK, applied.Code, "apply: %s", applied.Body)
	var response struct {
		Groups []model.Group              `json:"groups"`
		DNS    map[string]json.RawMessage `json:"dns"`
	}
	require.NoError(t, json.Unmarshal(applied.Body.Bytes(), &response))
	require.Len(t, response.Groups, 1, "incorrect API FakeIP placement: %s", applied.Body)
	require.True(t, response.Groups[0].FakeIP, "incorrect API FakeIP placement: %s", applied.Body)
	require.Nil(t, response.DNS["fake_ip"], "incorrect API FakeIP placement: %s", applied.Body)
	full := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	cfg := previewYAMLBackup(t, h, full, s.Token)
	require.Equal(t, []string{"work.example"}, cfg.FakeIPNames(), "backup lost FakeIP selection")
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted export: %s", redacted.Body)
	require.Contains(t, redacted.Body.String(), "fake_ip: true")
}

func TestSupportExportRemovesURLSecrets(t *testing.T) {
	s, d := newServer()
	d.cfg.DNS.Upstreams = []string{"https://dns.example/private-token"}
	d.cfg.DNS.ClientIPUpstream = d.cfg.DNS.Upstreams[0]
	d.cfg.GeoIP.Databases = []model.GeoIPDatabase{{ID: "custom-1", URL: "https://geo.example/geo-token", Enabled: true}}
	d.cfg.Failover.URL = "https://health.example/health-token"
	d.cfg.OpenWrtScope = &model.OpenWrtScope{Ingress: "work-test", Group: "Work", DNSUpstream: "udp://10.77.0.53"}
	w := do(t, s.Handler(), "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, 200, w.Code)
	for _, v := range []string{"private-token", "geo-token", "health-token", "openwrt_scope", "10.77.0.53", "work-test"} {
		require.NotContains(t, w.Body.String(), v, "secret leaked")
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
	require.Equal(t, http.StatusOK, full.Code, "full backup: %s", full.Body)
	require.Contains(t, full.Body.String(), identity, "full backup lost subscription User-Agent")
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted export: %s", redacted.Body)
	body := redacted.Body.String()
	for _, private := range []string{identity, "user_agent", "private-token"} {
		require.NotContains(t, body, private, "redacted export contains %q", private)
	}
	support := readYAMLExportConfig(t, strings.TrimPrefix(body, yamlSupport))
	require.Len(t, support.Subscriptions, 1, "redacted subscription = %+v", support.Subscriptions)
	require.Empty(t, support.Subscriptions[0].UserAgent, "redacted subscription = %+v", support.Subscriptions)
	require.Equal(t, "REDACTED", support.Subscriptions[0].URL, "redacted subscription = %+v", support.Subscriptions)
	live := d.Config().Subscriptions
	require.Len(t, live, 1, "redacted export mutated the active subscription: %+v", live)
	require.Equal(t, identity, live[0].UserAgent, "redacted export mutated the active subscription: %+v", live)
	require.Equal(t, d.cfg.Subscriptions[0].URL, live[0].URL, "redacted export mutated the active subscription: %+v", live)
	after := do(t, h, "GET", "/api/config/yaml", "", "secret", lan)
	require.Equal(t, http.StatusOK, after.Code, "redacted export changed the full backup: %s", after.Body)
	require.Contains(t, after.Body.String(), identity, "redacted export changed the full backup")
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
	restored := previewYAMLBackup(t, h, full, s.Token)
	assert.Equal(t, want, restored.InterceptionBypass, "backup bypass rules")

	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	require.Equal(t, http.StatusOK, redacted.Code, "redacted export: %s", redacted.Body)
	for _, private := range []string{"interception_bypass", name, iface, source, destination} {
		assert.NotContains(t, redacted.Body.String(), private, "redacted export contains %q", private)
	}
	after := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	require.Equal(t, http.StatusOK, after.Code, "redacted export changed the restorable backup")
	require.Equal(t, full.Body.Bytes(), after.Body.Bytes(), "redacted export changed the restorable backup")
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
	require.Equal(t, 200, plain.Code, "body: %s", plain.Body.String())
	for _, secret := range []string{privateKey, psk, hpk, endpoint} {
		require.Contains(t, plain.Body.String(), secret, "fixture did not retain %s", secret)
	}
	w := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, 200, w.Code, "body: %s", w.Body.String())
	body := w.Body.String()
	for _, secret := range []string{privateKey, psk, hpk, endpoint} {
		require.NotContains(t, body, secret, "redacted YAML leaked %s", secret)
	}
	require.Contains(t, body, "redacted: true", "redacted export lost marker")
	require.Contains(t, body, "type: amneziawg", "redacted export lost connection identity")
	require.Equal(t, `attachment; filename="keenproxy-support-redacted.yaml"`, w.Header().Get("Content-Disposition"), "support download: %v", w.Header())
	rejected := httptest.NewRecorder()
	h.ServeHTTP(rejected, yamlImportRequest(strings.NewReader(body), s.Token))
	require.Equal(t, http.StatusBadRequest, rejected.Code, "support YAML was not rejected by its marker: %s", rejected.Body)
	require.Contains(t, rejected.Body.String(), "redacted")
	require.Zero(t, d.applyCalls)
	require.Equal(t, profile, d.cfg.Connections[0].AmneziaWG, "export mutated the live profile")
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
	require.Len(t, restored.LocalPresets, 1, "backup lost local preset: %+v", restored.LocalPresets)
	require.Equal(t, []string{"internal-only.example"}, restored.LocalPresets[0].DisabledEntries, "backup lost local preset: %+v", restored.LocalPresets)
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", "secret", lan)
	require.Equal(t, http.StatusOK, redacted.Code, "unexpected redacted export: %s", redacted.Body.String())
	require.NotContains(t, redacted.Body.String(), "local_presets")
	require.NotContains(t, redacted.Body.String(), "internal-only.example")
	require.Len(t, d.cfg.LocalPresets, 1, "redacted export changed applied configuration")
}

func TestGeoSiteCatalogYAMLBackupAndRedaction(t *testing.T) {
	const catalog = "https://lists.example/geosite.dat?token=private-catalog-token"
	s, d := newServer()
	d.cfg.GeoSiteURL = catalog
	h := s.Handler()
	backup := do(t, h, "GET", "/api/config/yaml", "", s.Token, lan)
	restored := previewYAMLBackup(t, h, backup, s.Token)
	require.Equal(t, catalog, restored.GeoSiteURL, "backup lost the GeoSite registration")
	redacted := do(t, h, "GET", "/api/config/yaml?redacted=1", "", s.Token, lan)
	require.Equal(t, http.StatusOK, redacted.Code, "unexpected redacted export: %s", redacted.Body.String())
	require.NotContains(t, redacted.Body.String(), "geosite_url")
	require.NotContains(t, redacted.Body.String(), "private-catalog-token")
	require.Equal(t, catalog, d.cfg.GeoSiteURL, "redacted export changed the applied catalog")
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
		require.NoError(t, err)
		return string(raw)
	}
	checkCopies := func(c *model.Config) {
		t.Helper()
		require.NotNil(t, c, "missing local preset or copied group")
		require.Len(t, c.LocalPresets, 1, "missing local preset or copied group")
		require.NotEmpty(t, c.Groups, "missing local preset or copied group")
		p, g := c.LocalPresets[0], c.Groups[0]
		require.Equal(t, preset.ID, p.ID, "local preset or group copy changed")
		require.Equal(t, preset.Name, p.Name, "local preset or group copy changed")
		require.Equal(t, preset.Name, g.Name, "local preset or group copy changed")
		require.Equal(t, model.TargetDirect, g.Target, "local preset or group copy changed")
		require.Equal(t, entries, p.Entries, "local preset or group copy changed")
		require.Equal(t, entries, g.Entries, "local preset or group copy changed")
		require.Equal(t, preset.DisabledEntries, p.DisabledEntries, "local preset or group copy changed")
		require.Equal(t, preset.DisabledEntries, g.DisabledEntries, "local preset or group copy changed")
	}

	body := encode(draft)
	require.Greater(t, len(body), 2<<20, "fixture outside large Apply range")
	require.LessOrEqual(t, len(body), daemon.MaxConfigJSONBytes, "fixture outside large Apply range")
	w := do(t, h, http.MethodPut, "/api/config", body, s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	checkCopies(d.applied)
	applied := d.applied

	w = do(t, h, http.MethodPost, "/api/presets/preview", encode(map[string]any{
		"config": draft, "id": "steam", "target": model.TargetDirect,
	}), s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var preview struct {
		Config *model.Config `json:"config"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &preview))
	checkCopies(preview.Config)
	require.Len(t, preview.Config.Groups, 2, "bundled preset wasn't previewed")
	require.NotNil(t, preview.Config.Groups[1].Preset, "bundled preset wasn't previewed")
	require.Equal(t, "steam", preview.Config.Groups[1].Preset.ID, "bundled preset wasn't previewed")

	w = do(t, h, http.MethodPost, "/api/dns/check", body, s.Token, lan)
	var dns daemon.DNSCheck
	require.Equal(t, http.StatusOK, w.Code, "DNS check: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dns), "DNS check: %s", w.Body)
	require.True(t, dns.Demo, "DNS check: %+v", dns)

	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	require.Equal(t, http.StatusOK, backup.Code, "body: %s", backup.Body.String())
	require.Greater(t, backup.Body.Len(), 2<<20, "backup did not exceed the legacy JSON envelope")
	require.LessOrEqual(t, backup.Body.Len(), 3<<20, "large supported backup exceeds the panel budget")
	restore, untouched := newServer()
	w = httptest.NewRecorder()
	restore.Handler().ServeHTTP(w, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), restore.Token))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var restored model.Config
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &restored))
	checkCopies(&restored)
	require.Nil(t, untouched.applied, "backup preview changed live config")
	require.Empty(t, untouched.cfg.LocalPresets, "backup preview changed live config")
	require.Empty(t, untouched.cfg.Groups, "backup preview changed live config")
	require.Same(t, applied, d.applied, "feature preview changed live config")
	require.Len(t, d.cfg.Groups, 1, "feature preview changed live config")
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
				assert.Equal(t, tc.want, w.Code, "import of %d bytes: %s", tc.size, w.Body)
				if mode == "declared" && tc.want == http.StatusRequestEntityTooLarge {
					assert.Zero(t, body.reads, "oversized declared body was read")
				}
				assert.Zero(t, d.applyCalls, "preview called Apply")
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
		require.Fail(t, "YAML import did not start reading")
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
		require.Equal(t, http.StatusServiceUnavailable, w.Code, "competing %s (%s): %v %s", tc.path, tc.media, w.Header(), w.Body)
		require.False(t, unread.read, "competing %s (%s): %v %s", tc.path, tc.media, w.Header(), w.Body)
		require.Equal(t, "close", w.Header().Get("Connection"), "competing %s (%s): %v %s", tc.path, tc.media, w.Header(), w.Body)
	}
	unblock()
	select {
	case w := <-done:
		require.Equal(t, http.StatusOK, w.Code, "active YAML import: %s", w.Body)
	case <-time.After(5 * time.Second):
		require.Fail(t, "active YAML import did not finish")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, yamlImportRequest(strings.NewReader("{}"), s.Token))
	require.Equal(t, http.StatusOK, w.Code, "YAML import did not release gate: %s", w.Body)
}

func previewYAMLBackup(t *testing.T, h http.Handler, backup *httptest.ResponseRecorder, token string) *model.Config {
	t.Helper()
	require.Equal(t, http.StatusOK, backup.Code, "backup: %s", backup.Body)
	preview := httptest.NewRecorder()
	h.ServeHTTP(preview, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), token))
	var restored model.Config
	require.Equal(t, http.StatusOK, preview.Code, "backup preview: %s", preview.Body)
	require.NoError(t, json.Unmarshal(preview.Body.Bytes(), &restored), "backup preview: %s", preview.Body)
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
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	body := w.Body.String()
	require.NotContains(t, body, "br-wan", "redacted YAML leaked network name")
	require.Contains(t, body, "network:", "redacted YAML did not alias network name")
	backup := do(t, s.Handler(), "GET", "/api/config/yaml", "", "secret", lan)
	require.Contains(t, backup.Body.String(), "br-wan", "backup lost network name")
}

const (
	yamlDownload = "/api/config/yaml"
	yamlSupport  = "# SUPPORT ONLY — secrets removed; not a restorable backup\nredacted: true\n"
)

// Use placeholder wire values without loading files or validating against a router.
const yamlExportFixture = `
schema_version: 1
api: {tls_cert_file: /placeholder/cert, tls_key_file: /placeholder/key}
lan:
  interface: placeholder-shared
  wan: placeholder-wan
  additional_interfaces: [placeholder-lan, placeholder-shared]
  additional_wans: [placeholder-wan, placeholder-extra-wan]
  confirmed_lans: {placeholder-shared: placeholder-confirmation}
dns:
  upstreams: [https://dns.example/resolver, tls://alt.example]
  client_ip_upstream: https://dns.example/resolver
  udp_fallback: udp://192.0.2.53
  bypass_sources: [192.0.2.54]
  bootstrap: {dns.example: 192.0.2.55}
geoip:
  databases: [{id: download, url: 'https://geo.example/db'}, {id: local, file: /placeholder/local.mmdb}]
geosite_url: https://geo.example/site
failover: {url: 'https://health.example/probe', interval: 17}
filters: {sources: [{id: filter, url: 'https://filter.example/list', enabled: true}]}
subscriptions: [{id: feed, url: 'https://feed.example/list', user_agent: ProviderClient/1.2}]
connections:
  - {id: tunnel, type: wireguard, link: placeholder-link, wireguard: {private_key: placeholder-wg, address: [192.0.2.20/32]}}
  - {id: raw-outbound, type: singbox, outbound: {server: outbound.example}}
  - {id: raw-endpoint, type: singbox, endpoint: {server: endpoint.example}}
  - {id: trust, type: trusttunnel, trusttunnel: {link: placeholder-trust}}
  - {id: awg, type: amneziawg, amneziawg: placeholder-awg}
groups:
  - name: rules
    target: direct
    entries: [keep.example]
    disabled_entries: [disabled.example]
    native_rule_sets: [native]
    ndms_profiles: [placeholder-policy, placeholder-shared, placeholder-policy]
ndms_policy: placeholder-shared
ndms_profiles: [{id: placeholder-shared, all_groups: true}, {id: placeholder-policy}]
networks:
  - {name: placeholder-shared, cidr: 192.0.2.0/24, mode: split, direct_source_ipv4: 192.0.2.10, direct_source_ipv6: '2001:db8::10'}
  - {name: "", cidr: 198.51.100.0/24, mode: split}
clients:
  - {name: example-client, mac: '02:00:00:00:00:01', ip: 192.0.2.11, direct_source_ipv4: 192.0.2.12, direct_source_ipv6: '2001:db8::12'}
local_presets: [{id: preset, name: example-preset, entries: [preset.example]}]
native_rule_sets: [{id: native, url: 'https://native.example/rules'}]
openwrt_scope: {ingress: placeholder-ingress, group: rules}
interception_bypass: [{name: example-bypass, sources: [192.0.2.0/28], destinations: [198.51.100.0/24], protocols: [tcp]}]
`

const yamlSupportFixture = `
schema_version: 1
lan:
  interface: "interface:3"
  wan: "interface:4"
  additional_interfaces: ["interface:5", "interface:3"]
  additional_wans: ["interface:4", "interface:6"]
  strict_ingress: true
dns:
  upstreams: [REDACTED]
  bootstrap: {dns.example: 192.0.2.55}
geoip:
  databases: [{id: download, url: REDACTED}, {id: local, file: /placeholder/local.mmdb}]
failover: {url: REDACTED, interval: 17}
filters: {sources: [{id: filter, url: REDACTED, enabled: true}]}
subscriptions: [{id: feed, url: REDACTED}]
connections:
  - {id: tunnel, type: wireguard, link: REDACTED}
  - {id: raw-outbound, type: singbox, link: REDACTED}
  - {id: raw-endpoint, type: singbox, link: REDACTED}
  - {id: trust, type: trusttunnel, link: REDACTED}
  - {id: awg, type: amneziawg, link: REDACTED}
groups:
  - {name: rules, target: direct, entries: [keep.example], ndms_profiles: ["ndms-policy:2", "ndms-policy:1", "ndms-policy:2"]}
ndms_policy: "ndms-policy:1"
ndms_profiles: [{id: "ndms-policy:1", all_groups: true}, {id: "ndms-policy:2"}]
networks:
  - {name: "network:7", cidr: 192.0.2.0/24, mode: split}
  - {name: "", cidr: 198.51.100.0/24, mode: split}
clients: [{name: example-client, mac: '02:00:00:00:00:01', ip: 192.0.2.11}]
`

func TestYAMLExportRegression(t *testing.T) {
	const backup, support = "keenproxy-backup.yaml", "keenproxy-support-redacted.yaml"
	live := readYAMLExportConfig(t, yamlExportFixture)
	live.Revision = "placeholder-revision"
	h := yamlExportTestHandler(&live)
	wantBackup := readYAMLExportConfig(t, yamlExportFixture)
	wantBackup.SchemaVersion = 2
	wantBackup.LAN.ConfirmedLANs = nil
	wantBackup.LAN.StrictIngress = true
	wantSupport := readYAMLExportConfig(t, yamlSupportFixture)
	before := yamlExportTestRequest(h, http.MethodGet, "/api/config", "", true)

	// Parallel requests share the same applied snapshot, not mutable backup data.
	t.Run("modes", func(t *testing.T) {
		for _, tc := range []struct {
			name, query, filename string
			want                  *model.Config
		}{
			{"ordinary", "", backup, &wantBackup},
			{"not-a-boolean", "?redacted=true", backup, &wantBackup},
			{"first-value-plain", "?redacted=0&redacted=1", backup, &wantBackup},
			{"first-value-support", "?redacted=1&redacted=0", support, &wantSupport},
			{"encoded-support", "?redacted=%31", support, &wantSupport},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				w := yamlExportTestRequest(h, http.MethodGet, yamlDownload+tc.query, "", true)
				raw := requireYAMLDownload(t, w, tc.filename)
				if tc.filename == support {
					var found bool
					raw, found = strings.CutPrefix(raw, yamlSupport)
					require.True(t, found, "support warning/marker missing at start: %.120q", raw)
				}
				assert.Equal(t, *tc.want, readYAMLExportConfig(t, raw), "export differs from expected configuration:\n%s", raw)
			})
		}
	})
	after := yamlExportTestRequest(h, http.MethodGet, "/api/config", "", true)
	require.Equal(t, http.StatusOK, before.Code, "export modified the applied configuration")
	require.Equal(t, http.StatusOK, after.Code, "export modified the applied configuration")
	require.Equal(t, before.Body.String(), after.Body.String(), "export modified the applied configuration")

	t.Run("empty", func(t *testing.T) {
		h := yamlExportTestHandler(&model.Config{SchemaVersion: 1})
		raw := requireYAMLDownload(t, yamlExportTestRequest(h, http.MethodGet, yamlDownload, "", true), backup)
		got := readYAMLExportConfig(t, raw)
		require.Equal(t, 2, got.SchemaVersion, "empty backup")
		require.NotNil(t, got.Groups, "empty backup")
		require.Empty(t, got.Groups, "empty backup")
		require.False(t, got.LAN.StrictIngress, "empty backup")
		w := yamlExportTestRequest(h, http.MethodPost, "/api/config/import", raw, true)
		var draft model.Config
		require.Equal(t, http.StatusOK, w.Code, "portable restore preview: %s", w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &draft), "portable restore preview: %s", w.Body)
		require.Equal(t, 1, draft.SchemaVersion, "portable restore preview")
		raw = requireYAMLDownload(t, yamlExportTestRequest(h, http.MethodGet, yamlDownload+"?redacted=1", "", true), support)
		got = readYAMLExportConfig(t, strings.TrimPrefix(raw, yamlSupport))
		require.Empty(t, got.NDMSPolicy, "empty fields acquired support aliases:\n%s", raw)
		require.Empty(t, got.LAN.Interface, "empty fields acquired support aliases:\n%s", raw)
		require.Empty(t, got.LAN.WAN, "empty fields acquired support aliases:\n%s", raw)
		require.False(t, got.LAN.StrictIngress, "empty fields acquired strict ingress:\n%s", raw)
		w = yamlExportTestRequest(h, http.MethodPost, "/api/config/import", raw, true)
		requireYAMLExportError(t, w, http.StatusBadRequest, "field redacted not found")
	})

	t.Run("error-priority", func(t *testing.T) {
		starting := yamlExportTestHandler(nil)
		for _, query := range []string{"", "?redacted=1"} {
			requireYAMLExportError(t, yamlExportTestRequest(starting, http.MethodGet, yamlDownload+query, "", false),
				http.StatusUnauthorized, "token login required")
			requireYAMLExportError(t, yamlExportTestRequest(starting, http.MethodGet, yamlDownload+query, "", true),
				http.StatusServiceUnavailable, "daemon is still starting")
		}
		// An unencodable in-memory raw object exercises the portable encoder's
		// failure rather than relying on a router or an injected handler seam.
		broken := yamlExportTestHandler(&model.Config{Connections: []model.Connection{{
			Outbound: map[string]any{"invalid": &yaml.Node{Kind: 255}},
		}}})
		requireYAMLExportError(t, yamlExportTestRequest(broken, http.MethodGet, yamlDownload, "", false),
			http.StatusUnauthorized, "token login required")
		w := yamlExportTestRequest(broken, http.MethodGet, yamlDownload, "", true)
		requireYAMLExportError(t, w, http.StatusInternalServerError, "cannot encode node with unknown kind")
	})
}

func TestYAMLExportLimitsRegression(t *testing.T) {
	// Export has no preview size cap, in either mode. Import checks the raw
	// 3 MiB limit before parsing even a support file with its rejection marker.
	const limit = 3 << 20
	largeName := strings.Repeat("x", limit)
	h := yamlExportTestHandler(&model.Config{SchemaVersion: 1, Groups: []model.Group{{Name: largeName}, {Name: "last-group"}}})
	for _, tc := range []struct{ query, filename string }{
		{"", "keenproxy-backup.yaml"},
		{"?redacted=1", "keenproxy-support-redacted.yaml"},
	} {
		w := yamlExportTestRequest(h, http.MethodGet, yamlDownload+tc.query, "", true)
		raw := requireYAMLDownload(t, w, tc.filename)
		require.Contains(t, raw, largeName, "large export was truncated: %d bytes", len(raw))
		require.Contains(t, raw, "name: last-group", "large export was truncated: %d bytes", len(raw))
		w = yamlExportTestRequest(h, http.MethodPost, "/api/config/import", raw, true)
		requireYAMLExportError(t, w, http.StatusRequestEntityTooLarge, "YAML configuration exceeds 3 MiB")
	}
}

func yamlExportTestHandler(c *model.Config) http.Handler {
	return (&Server{D: &fakeDaemon{cfg: c}, Token: "placeholder-token"}).Handler()
}

func yamlExportTestRequest(h http.Handler, method, path, body string, authorized bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host, r.RemoteAddr = "localhost", "127.0.0.1:1234"
	if authorized {
		r.Header.Set("Authorization", "Bearer placeholder-token")
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/yaml")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func requireYAMLDownload(t *testing.T, w *httptest.ResponseRecorder, filename string) string {
	t.Helper()
	header := w.Result().Header
	require.Equal(t, http.StatusOK, w.Code, "download %q: headers=%v", filename, header)
	require.Equal(t, "application/yaml; charset=utf-8", header.Get("Content-Type"), "download %q: headers=%v", filename, header)
	require.Equal(t, "no-store", header.Get("Cache-Control"), "download %q: headers=%v", filename, header)
	require.Equal(t, `attachment; filename="`+filename+`"`, header.Get("Content-Disposition"), "download %q: headers=%v", filename, header)
	return w.Body.String()
}

func requireYAMLExportError(t *testing.T, w *httptest.ResponseRecorder, code int, message string) {
	t.Helper()
	header := w.Result().Header
	var body struct{ Error string }
	assert.Equal(t, code, w.Code, "want error %d containing %q, got %d %v %.140s", code, message, w.Code, header, w.Body)
	if assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "want error %d containing %q, got %d %v %.140s", code, message, w.Code, header, w.Body) {
		assert.Contains(t, body.Error, message)
	}
	assert.Equal(t, "application/json; charset=utf-8", header.Get("Content-Type"))
	assert.Empty(t, header.Get("Content-Disposition"))
}

func readYAMLExportConfig(t *testing.T, raw string) model.Config {
	t.Helper()
	var c model.Config
	d := yaml.NewDecoder(strings.NewReader(raw))
	d.KnownFields(true)
	require.NoError(t, d.Decode(&c), "expected a configuration document")
	var extra yaml.Node
	require.Same(t, io.EOF, d.Decode(&extra), "expected exactly one configuration document")
	return c
}
