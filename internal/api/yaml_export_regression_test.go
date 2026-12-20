package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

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
	require.ErrorIs(t, d.Decode(&extra), io.EOF, "expected exactly one configuration document")
	return c
}
