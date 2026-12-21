package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// configPutDaemon implements only the in-memory operations used by these requests.
type configPutDaemon struct {
	Daemon
	current *model.Config
	apply   func(context.Context, *model.Config) error
}

func (d *configPutDaemon) Config() *model.Config { return d.current }
func (d *configPutDaemon) NoTokenFrom() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
}
func (d *configPutDaemon) Apply(ctx context.Context, cfg *model.Config) error {
	return d.apply(ctx, cfg)
}

func TestConfigPutContractRegression(t *testing.T) {
	const draft = `{"revision":"epoch:7","lan":{"strict_ingress":false}}`
	const token = "config-put-test-token"
	request := func(ctx context.Context, h http.Handler, method, body, bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, "/api/config", strings.NewReader(body))
		r.Host = "localhost:8086"
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	checkResponse := func(t *testing.T, w *httptest.ResponseRecorder, status int) {
		t.Helper()
		require.Equal(t, status, w.Code, "config response: %s", w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "config response headers: %v", w.Header())
		require.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"), "config response headers: %v", w.Header())
	}

	t.Run("invalid_json_precedes_apply", func(t *testing.T) {
		for _, tc := range []struct{ name, body, message string }{
			{"null", "null", "configuration must be a JSON object"},
			{"unknown_field", `{"unexpected":1}`, `unknown field "unexpected"`},
			{"trailing_value", "{} {}", "unexpected EOF"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls := 0
				d := &configPutDaemon{apply: func(context.Context, *model.Config) error {
					calls++
					return daemon.ErrConfigStarting
				}}
				w := request(t.Context(), (&Server{D: d, Token: token}).Handler(), http.MethodPut, tc.body, token)
				checkResponse(t, w, http.StatusBadRequest)
				var got map[string]string
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "response=%s", w.Body)
				require.Contains(t, got["error"], tc.message, "response=%s", w.Body)
				require.Zero(t, calls, "invalid draft reached Apply: response=%s", w.Body)
			})
		}
	})

	t.Run("response_priority", func(t *testing.T) {
		engine := fmt.Errorf("%w: synthetic construction detail", daemon.ErrEngineApply)
		for _, tc := range []struct {
			name, bearer  string
			applyErr      error
			status        int
			message, code string
		}{
			{"startup_before_stale", "", fmt.Errorf("%w: %w", daemon.ErrConfigStarting, daemon.ErrStaleConfig),
				503, "daemon is still starting: configuration revision is stale", ""},
			{"stale_before_panel_access", "", fmt.Errorf("%w: %w", daemon.ErrStaleConfig, daemon.ErrPanelAccess),
				409, "configuration revision is stale: panel token required for protected settings", ""},
			{"panel_access_before_missing_asset", "", fmt.Errorf("%w: %w", daemon.ErrPanelAccess, daemon.ErrNativeSRSMissing),
				403, "panel token required for protected settings: native SRS file is missing or damaged; upload or fetch it again", "panel_token_required"},
			{"missing_asset_before_not_saved", "", fmt.Errorf("%w: %w: synthetic asset detail", daemon.ErrNativeSRSMissing, daemon.ErrConfigNotSaved),
				422, "native SRS file is missing or damaged; upload or fetch it again", ""},
			{"rollback_before_engine_redaction", "", fmt.Errorf("%w: %w", &daemon.ApplyRollbackError{}, engine),
				422, "configuration could not be applied; rollback failed", ""},
			{"restricted_engine_error", "", engine, 422, "configuration could not be applied", ""},
			{"authenticated_engine_error", token, engine, 422, "sing-box could not apply the configuration: synthetic construction detail", ""},
			{"restricted_validation_error", "", errors.New("invalid draft setting"), 422, "invalid draft setting", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls := 0
				d := &configPutDaemon{apply: func(context.Context, *model.Config) error {
					calls++
					return tc.applyErr
				}}
				w := request(t.Context(), (&Server{D: d, Token: token}).Handler(), http.MethodPut, draft, tc.bearer)
				checkResponse(t, w, tc.status)
				var got struct{ Error, Code string }
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "Apply response = %s", w.Body)
				require.Equal(t, tc.message, got.Error, "Apply response = %s", w.Body)
				require.Equal(t, tc.code, got.Code, "Apply response = %s", w.Body)
				require.Equal(t, 1, calls, "Apply response = %s; want one Apply", w.Body)
			})
		}
	})

	t.Run("committed_snapshot", func(t *testing.T) {
		type snapshot struct {
			Revision      string `json:"revision"`
			SchemaVersion int    `json:"schema_version"`
			LAN           struct {
				StrictIngress bool `json:"strict_ingress"`
			} `json:"lan"`
		}
		for _, tc := range []struct {
			name     string
			applyErr error
		}{
			{"saved", nil},
			{"save_pending", fmt.Errorf("%w: synthetic write failure", daemon.ErrConfigNotSaved)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d := &configPutDaemon{}
				var applyCtx context.Context
				before := time.Now()
				d.apply = func(ctx context.Context, cfg *model.Config) error {
					applyCtx = ctx
					assert.Equal(t, "epoch:7", cfg.Revision)
					assert.Equal(t, 1, cfg.SchemaVersion)
					cfg.Revision, cfg.LAN.StrictIngress = "epoch:8", true
					// Publish a later owner's snapshot before the response is written.
					d.current = &model.Config{Revision: "epoch:9"}
					return tc.applyErr
				}
				h := (&Server{D: d, Token: token}).Handler()
				w := request(t.Context(), h, http.MethodPut, draft, token)
				after := time.Now()
				checkResponse(t, w, http.StatusOK)
				var got snapshot
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "PUT did not return its own canonical snapshot: %s", w.Body)
				require.Equal(t, "epoch:8", got.Revision, "PUT did not return its own canonical snapshot: %s", w.Body)
				require.Equal(t, 1, got.SchemaVersion, "PUT did not return its own canonical snapshot: %s", w.Body)
				require.True(t, got.LAN.StrictIngress, "PUT did not return its own canonical snapshot: %s", w.Body)
				require.NotNil(t, applyCtx, "request did not reach Apply")
				deadline, ok := applyCtx.Deadline()
				assert.True(t, ok, "Apply deadline missing")
				assert.False(t, deadline.Before(before.Add(time.Minute)), "Apply deadline = %v; want a one-minute bound", deadline)
				assert.False(t, deadline.After(after.Add(time.Minute)), "Apply deadline = %v; want a one-minute bound", deadline)
				assert.ErrorIs(t, applyCtx.Err(), context.Canceled, "want request completion canceled after PUT")
				w = request(t.Context(), h, http.MethodGet, "", token)
				checkResponse(t, w, http.StatusOK)
				var later snapshot
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &later), "GET did not return the later owner's snapshot: %s", w.Body)
				require.Equal(t, "epoch:9", later.Revision, "GET did not return the later owner's snapshot: %s", w.Body)
				require.False(t, later.LAN.StrictIngress, "GET did not return the later owner's snapshot: %s", w.Body)
			})
		}
	})
}

func TestPreviousConfigStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	s := &Server{D: daemon.New(daemon.Options{ConfigPath: path}), Token: "secret"}
	h := s.Handler()
	get := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		w := do(t, h, http.MethodGet, "/api/config/previous", "", s.Token, lan)
		require.Equal(t, want, w.Code, "previous: %s", w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "previous: %s", w.Body)
		return w
	}

	cfg, err := model.Parse([]byte("groups: [{name: Before, target: direct, entries: [before.example.org]}]\n"))
	require.NoError(t, err)
	require.NoError(t, configstore.Save(path, cfg))
	get(http.StatusNotFound)

	cfg.Groups[0].Name = "Current"
	require.NoError(t, configstore.Save(path, cfg))
	w := get(http.StatusOK)
	var saved model.Config
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &saved))
	require.Len(t, saved.Groups, 1, "previous revision: %+v", saved.Groups)
	require.Equal(t, "Before", saved.Groups[0].Name, "previous revision: %+v", saved.Groups)

	snapshots, err := filepath.Glob(filepath.Join(path+".store", "snapshot-*.yaml"))
	require.NoError(t, err)
	require.Len(t, snapshots, 1, "expected one referenced snapshot: %v", snapshots)
	require.NoError(t, os.Remove(snapshots[0]))
	w = get(http.StatusInternalServerError)
	require.Contains(t, w.Body.String(), "configuration data or storage check failed", "missing snapshot diagnostic")
	require.NotContains(t, w.Body.String(), filepath.Base(snapshots[0]), "missing snapshot diagnostic")
	require.NoError(t, os.Remove(path))
	w = get(http.StatusInternalServerError)
	require.Contains(t, w.Body.String(), "configuration file or directory is missing", "missing root diagnostic")
	require.NotContains(t, w.Body.String(), filepath.Dir(path), "missing root diagnostic")
}

type previousConfigResponseDaemon struct {
	Daemon
	previous *model.Config
	err      error
}

func (d previousConfigResponseDaemon) PreviousConfig() (*model.Config, error) {
	return d.previous, d.err
}

func (previousConfigResponseDaemon) Config() *model.Config {
	return &model.Config{LAN: model.LAN{Interface: "live-lan"}, Revision: "live-revision"}
}

func TestPreviousConfigResponseRegression(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend Daemon
		status  int
		message string
	}{
		{
			name: "saved_draft",
			backend: previousConfigResponseDaemon{previous: &model.Config{
				SchemaVersion: 1, LAN: model.LAN{Interface: "saved-lan"}, Revision: "saved-revision",
			}},
			status: http.StatusOK,
		},
		{
			name: "unavailable_in_demo", backend: struct{ Daemon }{},
			status: http.StatusNotFound, message: "Previous file is unavailable in demo",
		},
		{
			name:    "no_saved_draft",
			backend: previousConfigResponseDaemon{err: fmt.Errorf("fixture: %w", configstore.ErrNoPrevious)},
			status:  http.StatusNotFound, message: "No previous configuration",
		},
		{
			name:    "unreadable_saved_draft",
			backend: previousConfigResponseDaemon{err: &fs.PathError{Op: "open", Path: "/synthetic/backup.yaml", Err: fs.ErrPermission}},
			status:  http.StatusInternalServerError, message: "Previous configuration could not be read: permission denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Server{D: tc.backend}
			r := httptest.NewRequest(http.MethodGet, "/api/config/previous", nil)
			w := httptest.NewRecorder()
			s.previousConfig(w, r)

			require.Equal(t, tc.status, w.Code, "previous config body %s", w.Body)
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"), "previous config body %s", w.Body)
			if tc.message != "" {
				var got map[string]string
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "previous config error body %s", w.Body)
				require.Equal(t, map[string]string{"error": tc.message}, got, "previous config error without raw error details: %s", w.Body)
				return
			}

			var got model.Config
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "previous config body %s", w.Body)
			require.Equal(t, 1, got.SchemaVersion, "previous config body %s", w.Body)
			require.Equal(t, "saved-lan", got.LAN.Interface, "previous config body %s", w.Body)
			require.Equal(t, "saved-revision", got.Revision, "previous config body %s", w.Body)
		})
	}
}

func TestOutboundFieldValidationRegression(t *testing.T) {
	type profile struct {
		outbound     string
		subscription string
	}
	check := func(t *testing.T, name, field string, profiles ...profile) {
		t.Helper()
		decode := func() []model.Connection {
			t.Helper()
			connections := make([]model.Connection, 0, len(profiles))
			for _, p := range profiles {
				c := model.Connection{Subscription: p.subscription}
				require.NoError(t, json.Unmarshal([]byte(p.outbound), &c.Outbound), "%s: invalid fixture", name)
				connections = append(connections, c)
			}
			return connections
		}
		cfg := &model.Config{Connections: decode()}
		want := decode()
		err := validateProfileFields(cfg)
		if field == "" {
			assert.NoError(t, err, "%s: unexpected field error", name)
		} else {
			assert.EqualError(t, err, "invalid connection field format: "+field, "%s", name)
		}
		assert.Equal(t, want, cfg.Connections, "%s: validation changed its input", name)
	}

	t.Run("required fields", func(t *testing.T) {
		for _, tc := range []struct{ name, outbound, field string }{
			{"server type before absent port and malformed UUID", `{"type":"vless","server":false,"uuid":"bad"}`, "server"},
			{"absent port before malformed UUID", `{"type":"vless","server":"fixture.invalid","uuid":"bad"}`, "server_port"},
			{"present null port", `{"type":"socks","server":"fixture.invalid","server_port":null}`, "server_port"},
			{"UUID format after server fields", `{"type":"vless","server":"fixture.invalid","server_port":443,"uuid":"bad"}`, "uuid"},
			{"case-insensitive UUID format", `{"type":"vless","server":"fixture.invalid","server_port":443,"uuid":"00000000-0000-0000-0000-0ABC00000000"}`, ""},
			{"non-string password", `{"type":"trojan","server":"fixture.invalid","server_port":443,"password":0}`, "password"},
			{"empty password", `{"type":"shadowsocks","server":"fixture.invalid","server_port":443,"password":""}`, "password"},
			{"optional password and deferred port type validation", `{"type":"socks","server":"fixture.invalid","server_port":"not-a-port"}`, ""},
			{"unhandled outbound type", `{"type":"direct"}`, ""},
			{"no raw outbound", `null`, ""},
		} {
			check(t, tc.name, tc.field, profile{outbound: tc.outbound})
		}
	})

	t.Run("feed port fallback", func(t *testing.T) {
		const hoppingOnly = `{"type":"hysteria2","server":"fixture.invalid","server_ports":["443:445","8443:8445"],"password":"fixture-only"}`
		for _, tc := range []struct{ name, outbound, subscription, field string }{
			{"feed member using ranges alone", hoppingOnly, "fixture-feed", ""},
			{"ordinary outbound cannot use ranges alone", hoppingOnly, "", "server_port"},
			{"explicit null cannot fall back", `{"type":"hysteria2","server":"fixture.invalid","server_port":null,"server_ports":"443:445","password":"fixture-only"}`, "fixture-feed", "server_port"},
			{"missing primary and invalid range", `{"type":"hysteria2","server":"fixture.invalid","server_ports":["445:443"]}`, "fixture-feed", "server_port"},
			{"ordinary port wins over invalid range", `{"type":"hysteria2","server":"fixture.invalid","server_port":443,"server_ports":"bad","password":"fixture-only"}`, "fixture-feed", ""},
			{"other feed protocol cannot use ranges alone", `{"type":"trojan","server":"fixture.invalid","server_ports":"443:445","password":"fixture-only"}`, "fixture-feed", "server_port"},
			{"feed still requires server", `{"type":"hysteria2","server_ports":"443:445","password":"fixture-only"}`, "fixture-feed", "server"},
			{"feed still requires password", `{"type":"hysteria2","server":"fixture.invalid","server_ports":"443:445"}`, "fixture-feed", "password"},
		} {
			check(t, tc.name, tc.field, profile{outbound: tc.outbound, subscription: tc.subscription})
		}
	})

	t.Run("connection order", func(t *testing.T) {
		valid := profile{outbound: `{"type":"socks","server":"fixture.invalid","server_port":1080}`}
		missingPassword := profile{outbound: `{"type":"trojan","server":"fixture.invalid","server_port":443}`}
		missingServer := profile{outbound: `{"type":"vless"}`}
		check(t, "password error is first", "password", valid, missingPassword, missingServer)
		check(t, "server error is first after reordering", "server", valid, missingServer, missingPassword)
	})
}

func TestPresetPreviewAppendAndReplace(t *testing.T) {
	original := catalog.Presets
	t.Cleanup(func() { catalog.Presets = original })
	catalog.Presets = []catalog.Preset{{
		ID: "fixture", Name: "Catalog name",
		Domains:  []string{"new.example", "off.example", "excluded.example"},
		Prefixes: []string{"192.0.2.20/32"},
	}}

	d := &fakeDaemon{cfg: &model.Config{Groups: []model.Group{{Name: "Live only", Target: "direct"}}}}
	const token = "preview-test-token"
	h := (&Server{D: d, Token: token}).Handler()
	liveBefore, err := json.Marshal(d.cfg)
	require.NoError(t, err)
	request := func(t *testing.T, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := doAt(t, h, "panel.localhost", http.MethodPost, "/api/presets/preview", body, token, "127.0.0.1:5000")
		liveAfter, err := json.Marshal(d.cfg)
		require.NoError(t, err, "preview changed live state")
		require.Equal(t, liveBefore, liveAfter, "preview changed live state: %s", liveAfter)
		require.Zero(t, d.applyCalls, "preview changed live state: %d Apply calls", d.applyCalls)
		return w
	}

	const draft = `{"api":{"listen":"127.0.0.1:18087"},"groups":[
		{"name":"Local name","target":"block","disabled":true,
		 "entries":["old.example","manual.example"],"disabled_entries":["off.example"],
		 "preset":{"id":"fixture","version":"old","base":["old.example","off.example","excluded.example"],"auto_update":true}},
		{"name":"Manual group","target":"direct","entries":["unchanged.example"]},
		{"name":"Other preset","target":"block","entries":["other.example"],
		 "preset":{"id":"other","version":"other-version","base":["other.example"]}}
	]}`
	const prefix = `{"config":` + draft + `,`
	for _, tc := range []struct{ name, body, message string }{
		{"malformed before lookup", prefix + `"id":"missing","index":"0"}`, "config and id required"},
		{"absent config before lookup", `{"id":"missing","index":-1}`, "config and id required"},
		{"trailing value", prefix + `"id":"fixture","target":"direct"} {}`, "config and id required"},
		{"unknown before index", prefix + `"id":"missing","index":-1}`, "unknown preset"},
		{"negative index", prefix + `"id":"fixture","index":-1}`, "group index out of range"},
		{"index at length", prefix + `"id":"fixture","index":3}`, "group index out of range"},
		{"manual group", prefix + `"id":"fixture","index":1}`, "different group preset"},
		{"mismatched preset", prefix + `"id":"fixture","index":2}`, "different group preset"},
		{"invalid draft after merge", prefix + `"id":"fixture","target":"missing"}`,
			"invalid configuration:\n  groups[3] \"Catalog name\": unknown target \"missing\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(t, tc.body)
			var body map[string]string
			require.Equal(t, http.StatusBadRequest, w.Code, "response body %s", w.Body)
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "response body %s", w.Body)
			require.Equal(t, map[string]string{"error": tc.message}, body, "response body %s", w.Body)
		})
	}

	const revision = "sha256-37a4da8971d98976e79bb499cc44073b07db48e5b6e4743a383663425a4704be"
	manual := model.Group{Name: "Manual group", Target: "direct", Entries: []string{"unchanged.example"}}
	other := model.Group{Name: "Other preset", Target: "block", Entries: []string{"other.example"},
		Preset: &model.Preset{ID: "other", Version: "other-version", Base: []string{"other.example"}}}
	local := model.Group{Name: "Local name", Target: "block", Disabled: true,
		Entries: []string{"old.example", "manual.example"}, DisabledEntries: []string{"off.example"},
		Preset: &model.Preset{ID: "fixture", Version: "old", Base: []string{"old.example", "off.example", "excluded.example"}, AutoUpdate: true}}
	bundledEntries := []string{"192.0.2.20/32", "excluded.example", "new.example", "off.example"}
	appended := model.Group{Name: "Catalog name", Target: "direct", Entries: bundledEntries,
		Preset: &model.Preset{ID: "fixture", Version: revision, Base: bundledEntries}}
	replaced := model.Group{Name: "Local name", Target: "block", Disabled: true,
		Entries: []string{"192.0.2.20/32", "manual.example", "new.example", "off.example"}, DisabledEntries: []string{"off.example"},
		Preset: &model.Preset{ID: "fixture", Version: revision, Base: bundledEntries, AutoUpdate: true}}

	for _, tc := range []struct {
		name, body string
		groups     []model.Group
		diff       catalog.Diff
	}{
		{"append", prefix + `"id":"fixture","target":"direct","index":null,"include_prefixes":false}`,
			[]model.Group{local, manual, other, appended}, catalog.Diff{Added: bundledEntries, Removed: []string{}}},
		{"replace", prefix + `"id":"fixture","target":"ignored","index":0}`,
			[]model.Group{replaced, manual, other}, catalog.Diff{Added: []string{"192.0.2.20/32", "new.example", "off.example"}, Removed: []string{"old.example"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(t, tc.body)
			var got struct {
				Config model.Config `json:"config"`
				Diff   catalog.Diff `json:"diff"`
			}
			require.Equal(t, http.StatusOK, w.Code, "preview response: %s", w.Body)
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "preview response: %s", w.Body)
			require.Equal(t, 1, got.Config.SchemaVersion, "preview lost draft settings or defaults")
			require.Equal(t, "127.0.0.1:18087", got.Config.API.Listen, "preview lost draft settings or defaults")
			require.Equal(t, tc.groups, got.Config.Groups, "group order or draft merge mismatch: %s", w.Body)
			require.Equal(t, tc.diff, got.Diff, "entry diff mismatch: %s", w.Body)
		})
	}
}

// Reuse the optional-feature fake; no filter manager is attached.
type refreshFiltersFixture struct {
	scopedFeatureDaemon
	refresh func(context.Context) error
	states  []filterlist.State
	reads   int
}

func (d *refreshFiltersFixture) RefreshFilters(ctx context.Context) error {
	return d.refresh(ctx)
}

func (d *refreshFiltersFixture) FilterStatus() []filterlist.State {
	d.reads++
	return d.states
}

func TestRefreshFiltersHandlerContract(t *testing.T) {
	const path = "/api/filters/refresh"
	t.Run("demo", func(t *testing.T) {
		w := httptest.NewRecorder()
		(&Server{D: &demo.Demo{}}).refreshFilters(w, httptest.NewRequest(http.MethodPost, path, nil))
		var got struct {
			Demo    bool   `json:"demo"`
			Message string `json:"message"`
		}
		require.Equal(t, http.StatusOK, w.Code, "demo refresh body: %s", w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "demo refresh body: %s", w.Body)
		require.True(t, got.Demo, "demo refresh body: %s", w.Body)
		require.Equal(t, "Demo: list downloads are disabled", got.Message, "demo refresh body: %s", w.Body)
	})

	const failure = "synthetic refresh failure"
	for _, tt := range []struct {
		name string
		err  error
	}{
		{name: "updated states"},
		{name: "backend failure", err: errors.New(failure)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &refreshFiltersFixture{}
			calls := 0
			var refreshContext context.Context
			start := time.Now()
			d.refresh = func(ctx context.Context) error {
				calls++
				refreshContext = ctx
				require.NotNil(t, ctx, "backend received a nil refresh context")
				deadline, ok := ctx.Deadline()
				assert.True(t, ok, "refresh deadline present; want two minutes after request start")
				if ok {
					assert.False(t, deadline.Before(start.Add(2*time.Minute)), "refresh deadline = %v; want two minutes after request start", deadline)
					assert.False(t, deadline.After(time.Now().Add(2*time.Minute)), "refresh deadline = %v; want two minutes after request start", deadline)
				}
				if tt.err != nil {
					return tt.err
				}
				d.states = []filterlist.State{{ID: "synthetic", Rules: 3, Version: "new", Enabled: true}}
				return nil
			}
			w := httptest.NewRecorder()
			(&Server{D: d}).refreshFilters(w, httptest.NewRequest(http.MethodPost, path, nil))
			assert.Equal(t, 1, calls, "backend refresh calls")
			require.NotNil(t, refreshContext, "expected a non-nil backend refresh context")
			assert.Same(t, context.Canceled, refreshContext.Err(), "backend refresh context after handler return")
			if tt.err != nil {
				var got map[string]string
				require.Equal(t, http.StatusBadGateway, w.Code, "failed refresh body: %s", w.Body)
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "failed refresh body: %s", w.Body)
				require.Equal(t, failure, got["error"], "failed refresh body: %s", w.Body)
				require.Zero(t, d.reads, "status reads on failed refresh")
				return
			}

			var got []filterlist.State
			want := []filterlist.State{{ID: "synthetic", Rules: 3, Version: "new", Enabled: true}}
			require.Equal(t, http.StatusOK, w.Code, "successful refresh body: %s", w.Body)
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "successful refresh body: %s", w.Body)
			require.Equal(t, want, got, "successful refresh updated states")
		})
	}
}

func TestInterceptionBypassFakeIPConflict(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const body = `{"intercept":{"mode":"tproxy"},"groups":[{"name":"Office","target":"direct","fake_ip":true,"entries":["office.test"]}],"interception_bypass":[{"name":"Office","enabled":true,"sources":["192.168.7.10"],"destinations":["198.18.25.0/24"],"protocols":["tcp"]}]}`
	for method, path := range map[string]string{"POST": "/api/config/validate", "PUT": "/api/config"} {
		w := do(t, h, method, path, body, "secret", lan)
		assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "%s: expected FakeIP conflict, body %s", method, w.Body)
		assert.Nil(t, d.applied, "%s: expected FakeIP conflict not to apply", method)
		assert.Contains(t, w.Body.String(), "reserved FakeIP range", "%s: expected FakeIP conflict", method)
	}
}

func TestPutInterceptionBypass(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const body = `{"lan":{"interface":"br0"},"interception_bypass":[{"name":"Office","enabled":true,"interface":"br0","sources":["192.168.7.10"],"destinations":["203.0.113.8"],"protocols":["tcp","udp"]}]}`
	for _, invalid := range []string{
		strings.Replace(body, `"interface":"br0","sources"`, `"interface":"br+","sources"`, 1),
		strings.Replace(body, `"192.168.7.10"`, "", 1),
		strings.Replace(body, "203.0.113.8", "::1", 1),
		strings.Replace(body, "203.0.113.8", "203.0.113.8/24", 1),
		strings.Replace(body, "tcp", "icmp", 1),
		strings.Replace(body, `"tcp","udp"`, "", 1),
		strings.Replace(body, `"203.0.113.8"`, strings.Repeat(`"203.0.113.8",`, 512)+`"203.0.113.9"`, 1),
	} {
		w := do(t, h, "PUT", "/api/config", invalid, "secret", lan)
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, "expected rejection before Apply: %s", w.Body)
		require.Nil(t, d.applied, "expected rejection before Apply: %s", w.Body)
		require.Contains(t, w.Body.String(), "interception_bypass", "expected rejection before Apply")
	}
	w := do(t, h, "PUT", "/api/config", body, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "exception did not round-trip: %s", w.Body)
	require.NotNil(t, d.applied, "exception did not round-trip: %s", w.Body)
	require.Len(t, d.applied.InterceptionBypass, 1, "exception did not round-trip: %s", w.Body)
	require.Contains(t, w.Body.String(), "203.0.113.8", "exception did not round-trip")
}

func TestDirectSourcesAPI(t *testing.T) {
	s, d := newServer()
	const peer = "192.168.7.10:12345"
	const path = "/api/direct-sources"
	h := s.Handler()
	require.Equal(t, http.StatusUnauthorized, do(t, h, http.MethodGet, path, "", "", peer).Code, "unauthenticated inventory")
	require.Equal(t, http.StatusForbidden, do(t, h, http.MethodGet, path, "", s.Token, "198.51.100.10:12345").Code, "public inventory request")
	want := []daemon.DirectSourceAddress{
		{Address: "192.0.2.90", Interface: "eth3"},
		{Address: "2001:db8::90", Interface: "eth3"},
	}
	d.directSources = want
	w := do(t, h, http.MethodGet, path, "", s.Token, peer)
	var got []daemon.DirectSourceAddress
	require.Equal(t, http.StatusOK, w.Code, "inventory headers %v, body %s", w.Header(), w.Body)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "body %s", w.Body)
	require.Equal(t, want, got)
	require.Contains(t, w.Body.String(), `"interface":"eth3"`)
	d.directSources = nil
	w = do(t, h, http.MethodGet, path, "", s.Token, peer)
	require.Equal(t, http.StatusOK, w.Code, "empty inventory: %s", w.Body)
	require.Equal(t, "[]", strings.TrimSpace(w.Body.String()), "empty inventory")
	d.directSourcesErr = errors.New("private inventory failure")
	w = do(t, h, http.MethodGet, path, "", s.Token, peer)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, "unavailable inventory: %s", w.Body)
	require.NotContains(t, w.Body.String(), "private", "unavailable inventory")
}

func TestDirectSourceDryRun(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	const draft = `{"clients":[{"name":"Local device","mac":"02:00:00:00:00:01","direct_source_ipv6":"2001:0DB8::90"}]}`
	preview := func() (int, string) {
		w := do(t, h, http.MethodPost, "/api/config/validate", draft, s.Token, "192.168.7.10:12345")
		return w.Code, w.Body.String()
	}
	code, body := preview()
	require.Equal(t, http.StatusUnprocessableEntity, code, "nonlocal dry-run: %s", body)
	require.Contains(t, body, "clients[0].direct_source_ipv6")
	require.Contains(t, body, "2001:db8::90")
	d.directSources = []daemon.DirectSourceAddress{{Address: "2001:db8::90", Interface: "eth3"}}
	code, body = preview()
	require.Equal(t, http.StatusOK, code, "local dry-run: %s", body)
	require.Zero(t, d.applyCalls, "dry-run changed the applied configuration")
	require.Empty(t, d.Config().Clients, "dry-run changed the applied configuration")
}

func TestDirectSourceBackupAndRedaction(t *testing.T) {
	s, d := newServer()
	d.cfg.Networks = []model.Network{{
		Name: "LAN", CIDR: "198.51.100.0/24", Mode: model.ModeSplit,
		DirectSourceIPv4: "192.0.2.90", DirectSourceIPv6: "2001:db8::90",
	}}
	d.cfg.Clients = []model.Client{{
		Name: "Client", MAC: "02:00:00:00:00:01", DirectSourceIPv4: "192.0.2.78", DirectSourceIPv6: "system",
	}}
	h := s.Handler()
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	got := previewYAMLBackup(t, h, backup, s.Token)
	require.Equal(t, d.cfg.Networks, got.Networks, "backup lost Direct sources")
	require.Equal(t, d.cfg.Clients, got.Clients, "backup lost Direct sources")
	support := do(t, h, http.MethodGet, "/api/config/yaml?redacted=1", "", s.Token, lan)
	require.Equal(t, http.StatusOK, support.Code, "support YAML: %s", support.Body)
	require.NotContains(t, support.Body.String(), "direct_source_", "support YAML exposed Direct sources")
}

func TestUDPPortGroupPortableBackup(t *testing.T) {
	s, d := newServer()
	source := `schema_version: 2
intercept: {mode: tproxy}
groups:
  - {name: Work, target: direct, entries: [work.example]}
  - {name: Media, target: direct, udp_ports: ["3478", "50000-50100"]}
  - {name: Paused, target: direct, udp_ports: ["3479"], disabled: true}
`
	h := s.Handler()
	preview := httptest.NewRecorder()
	h.ServeHTTP(preview, yamlImportRequest(strings.NewReader(source), s.Token))
	require.Equal(t, http.StatusOK, preview.Code, "preview: %s", preview.Body)
	require.Zero(t, d.applyCalls)
	w := do(t, h, http.MethodPut, "/api/config", preview.Body.String(), s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "apply: %s", w.Body)
	backup := do(t, h, http.MethodGet, "/api/config/yaml", "", s.Token, lan)
	require.Equal(t, http.StatusOK, backup.Code, "backup: %s", backup.Body)
	fresh, state := newServer()
	restored := httptest.NewRecorder()
	fresh.Handler().ServeHTTP(restored, yamlImportRequest(bytes.NewReader(backup.Body.Bytes()), fresh.Token))
	var cfg model.Config
	require.Equal(t, http.StatusOK, restored.Code, "restore: %s", restored.Body)
	require.NoError(t, json.Unmarshal(restored.Body.Bytes(), &cfg), "restore: %s", restored.Body)
	require.Len(t, cfg.Groups, 3, "restore groups")
	require.Zero(t, state.applyCalls)
	require.Equal(t, []string{"work.example"}, cfg.Groups[0].Entries, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, "Media", cfg.Groups[1].Name, "round trip changed groups: %+v", cfg.Groups)
	require.False(t, cfg.Groups[1].Disabled, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, []string{"3478", "50000-50100"}, cfg.Groups[1].UDPPorts, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, "Paused", cfg.Groups[2].Name, "round trip changed groups: %+v", cfg.Groups)
	require.True(t, cfg.Groups[2].Disabled, "round trip changed groups: %+v", cfg.Groups)
	require.Equal(t, []string{"3479"}, cfg.Groups[2].UDPPorts, "round trip changed groups: %+v", cfg.Groups)
}

func TestUDPPortGroupRejectsRedirectYAMLPreview(t *testing.T) {
	s, d := newServer()
	preview := httptest.NewRecorder()
	s.Handler().ServeHTTP(preview, yamlImportRequest(strings.NewReader(`intercept: {mode: redirect}
groups: [{name: Media, target: direct, udp_ports: ["3478"]}]
`), s.Token))
	require.Equal(t, http.StatusBadRequest, preview.Code, "preview: %s", preview.Body)
	require.Contains(t, preview.Body.String(), "requires TPROXY")
	require.Zero(t, d.applyCalls)
}

func TestUDPPortGroupApplyRejectsRedirectWithoutChangingLiveConfig(t *testing.T) {
	s, d := newServer()
	h := s.Handler()
	initial := d.cfg
	body := `{"intercept":{"mode":"redirect"},"groups":[{"name":"UDP","target":"direct","udp_ports":["3478"]}]}`
	w := do(t, h, http.MethodPut, "/api/config", body, s.Token, lan)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "invalid apply: %s", w.Body)
	require.Contains(t, w.Body.String(), "requires TPROXY")
	require.Same(t, initial, d.cfg, "live config changed")
	body = strings.Replace(body, `"target":"direct"`, `"target":"direct","disabled":true`, 1)
	w = do(t, h, http.MethodPut, "/api/config", body, s.Token, lan)
	require.Equal(t, http.StatusOK, w.Code, "disabled apply: %s", w.Body)
	require.Len(t, d.cfg.Groups, 1, "groups: %+v", d.cfg.Groups)
	require.True(t, d.cfg.Groups[0].Disabled, "groups: %+v", d.cfg.Groups)
	require.Equal(t, []string{"3478"}, d.cfg.Groups[0].UDPPorts, "groups: %+v", d.cfg.Groups)
}

// These tests observe process-wide state and must not run in parallel.
func holdMemoryLimit(t *testing.T) {
	t.Helper()
	before := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(before) })
}

// The demo API accepts and returns the recommendation without changing the host process.
func TestDemoMemoryLimitPreservedWithoutRuntimeChange(t *testing.T) {
	holdMemoryLimit(t)
	before := debug.SetMemoryLimit(-1)
	cfg := &model.Config{}
	cfg.Defaults()
	d := demo.New(cfg)
	next := d.Config()
	next.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	require.NoError(t, d.Apply(context.Background(), next))
	got := d.Config().System.MemoryLimitMiB
	require.NotNil(t, got, "demo dropped the memory limit")
	require.Equal(t, model.MemoryLimitMiB(400), *got, "demo dropped the memory limit")
	require.Equal(t, before, debug.SetMemoryLimit(-1), "demo changed the process memory limit")
	cleared := d.Config()
	cleared.System.MemoryLimitMiB = nil
	require.NoError(t, d.Apply(context.Background(), cleared))
	require.Nil(t, d.Config().System.MemoryLimitMiB, "demo kept a cleared memory limit")
	require.Equal(t, before, debug.SetMemoryLimit(-1), "demo changed the process memory limit")
}

// PUT /api/config is the only memory-limit route and still requires authentication.
func TestConfigRoutePreservesMemoryLimit(t *testing.T) {
	holdMemoryLimit(t)
	before := debug.SetMemoryLimit(-1)
	cfg := &model.Config{}
	cfg.Defaults()
	ui := fstest.MapFS{"index.html": {Data: []byte("<div id=app>")}}
	s := &Server{D: demo.New(cfg), Token: "secret", UI: ui}
	h := s.Handler()

	body := `{"system":{"memory_limit_mib":400}}`
	require.Equal(t, http.StatusUnauthorized, do(t, h, "PUT", "/api/config", body, "", lan).Code, "unauthenticated put")
	w := do(t, h, "PUT", "/api/config", body, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "put: %s", w.Body)
	require.Contains(t, w.Body.String(), `"memory_limit_mib":400`)
	w = do(t, h, "GET", "/api/config", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "get: %s", w.Body)
	require.Contains(t, w.Body.String(), `"memory_limit_mib":400`)
	w = do(t, h, "PUT", "/api/config", `{"system":{"memory_limit_mib":0}}`, "secret", lan)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "zero accepted: %s", w.Body)
	w = do(t, h, "GET", "/api/config", "", "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "rejected put changed the stored limit: %s", w.Body)
	require.Contains(t, w.Body.String(), `"memory_limit_mib":400`)
	w = do(t, h, "PUT", "/api/config", `{"system":{"memory_limit_mib":null}}`, "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "clear: %s", w.Body)
	require.NotContains(t, w.Body.String(), "memory_limit_mib")
	require.Equal(t, before, debug.SetMemoryLimit(-1), "config route changed the process memory limit")
}

// The panel validates the whole draft before staging a detoured connection
// edit. With several saved malformed links, a correction stages only after
// the other affected sources are switched off; the final draft with every
// source corrected and switched back on must validate for Apply.
func TestMalformedDetouredLinksStageWhileSwitchedOff(t *testing.T) {
	const (
		broken = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=/a;b"
		fixed  = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=%2Fa%3Bb"
	)
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	draft := func(native, iface string, off bool) []model.Connection {
		return []model.Connection{
			{ID: "native", Name: "native", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
				PrivateKey: key(1), Address: []string{"10.0.0.2/32"},
				Peer: model.WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: key(9)},
			}},
			{ID: "iface", Name: "iface", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}},
			{ID: "via-native", Name: "via-native", Type: model.ConnLink, Link: native, Detour: "native", Disabled: off},
			{ID: "via-iface", Name: "via-iface", Type: model.ConnLink, Link: iface, Detour: "iface", Disabled: off},
		}
	}
	for _, step := range []struct {
		name        string
		connections []model.Connection
		rejects     string
	}{
		{"correct one while the other is on", draft(fixed, broken, false), "via-iface"},
		{"correct the first while both are off", draft(fixed, broken, true), ""},
		{"correct the second while both are off", draft(fixed, fixed, true), ""},
		{"switch both back on for Apply", draft(fixed, fixed, false), ""},
	} {
		s, d := newServer()
		d.cfg.Connections = step.connections
		raw, err := json.Marshal(d.cfg)
		require.NoError(t, err)
		w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
		if step.rejects == "" {
			require.Equal(t, http.StatusOK, w.Code, "%s: body %s", step.name, w.Body)
		} else {
			require.Equal(t, http.StatusUnprocessableEntity, w.Code, "%s: body %s", step.name, w.Body)
			require.Contains(t, w.Body.String(), step.rejects, "%s: expected a rejection naming %s", step.name, step.rejects)
			require.NotContains(t, w.Body.String(), "a;b", "%s: expected a rejection without the query", step.name)
		}
	}
}

func TestMalformedLinkQueryDraftAndImportRequireExactSavedEntry(t *testing.T) {
	const (
		escape = "%QZ"
		link   = "anytls://fixture-link-password@vpn.example.test:443?security=none&sni=" + escape
	)
	for _, auth := range []struct{ name, token string }{{"token", "secret"}, {"trusted LAN", ""}} {
		t.Run(auth.name, func(t *testing.T) {
			s, d := newServer()
			d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
			h := s.Handler()
			check := func(path, body string, want int, reason string) {
				t.Helper()
				w := do(t, h, http.MethodPost, path, body, auth.token, lan)
				assert.Equal(t, want, w.Code, "%s: body %s", path, w.Body)
				assert.Contains(t, w.Body.String(), reason, "%s: body %s", path, w.Body)
				if want >= 400 {
					assert.NotContains(t, w.Body.String(), escape, "%s: response exposed the rejected link or parser details: %s", path, w.Body)
					assert.NotContains(t, w.Body.String(), "fixture-link-password", "%s: response exposed the rejected link or parser details: %s", path, w.Body)
					assert.NotContains(t, w.Body.String(), "vpn.example.test", "%s: response exposed the rejected link or parser details: %s", path, w.Body)
				}
			}
			validate := func(cn model.Connection, want int, reason string) {
				t.Helper()
				raw, err := json.Marshal(model.Config{Connections: []model.Connection{cn}})
				require.NoError(t, err)
				check("/api/config/validate", string(raw), want, reason)
			}
			const reason = `link has a malformed query; correct the link and apply`
			cn := model.Connection{ID: "saved", Type: model.ConnLink, Link: link, Disabled: true}
			validate(cn, http.StatusUnprocessableEntity, reason)
			d.cfg.Connections = []model.Connection{cn}
			validate(cn, http.StatusOK, "")
			modified := cn
			modified.Link += "#changed"
			validate(modified, http.StatusUnprocessableEntity, reason)
			modified = cn
			modified.Disabled = false
			validate(modified, http.StatusUnprocessableEntity, reason)
			d.cfg.Connections[0].Disabled = false
			validate(cn, http.StatusOK, "")
			check("/api/config/import", `{"yaml":"connections: [{id: saved, type: link, disabled: true, link: '`+link+`'}]"}`, http.StatusBadRequest, reason)
			check("/api/links/parse", `{"link":"`+link+`"}`, http.StatusUnprocessableEntity, "invalid link query")
		})
	}
}
