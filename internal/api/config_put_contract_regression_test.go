package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("config response = %d %v %s; want status %d, no-store JSON", w.Code, w.Header(), w.Body, status)
		}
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
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
					!strings.Contains(got["error"], tc.message) || calls != 0 {
					t.Fatalf("invalid draft reached Apply or lost its diagnosis: calls=%d, response=%s", calls, w.Body)
				}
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
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
					got.Error != tc.message || got.Code != tc.code || calls != 1 {
					t.Fatalf("Apply response = %s (calls=%d); want error=%q code=%q and one Apply", w.Body, calls, tc.message, tc.code)
				}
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
					if cfg.Revision != "epoch:7" || cfg.SchemaVersion != 1 {
						t.Errorf("Apply input: revision=%q schema_version=%d", cfg.Revision, cfg.SchemaVersion)
					}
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
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
					got.Revision != "epoch:8" || got.SchemaVersion != 1 || !got.LAN.StrictIngress {
					t.Fatalf("PUT did not return its own canonical snapshot: %s", w.Body)
				}
				if applyCtx == nil {
					t.Fatal("request did not reach Apply")
				}
				deadline, ok := applyCtx.Deadline()
				if !ok || deadline.Before(before.Add(time.Minute)) || deadline.After(after.Add(time.Minute)) ||
					!errors.Is(applyCtx.Err(), context.Canceled) {
					t.Errorf("Apply deadline = %v, request completion = %v; want a one-minute bound canceled after PUT", deadline, applyCtx.Err())
				}
				w = request(t.Context(), h, http.MethodGet, "", token)
				checkResponse(t, w, http.StatusOK)
				var later snapshot
				if err := json.Unmarshal(w.Body.Bytes(), &later); err != nil ||
					later.Revision != "epoch:9" || later.LAN.StrictIngress {
					t.Fatalf("GET did not return the later owner's snapshot: %s", w.Body)
				}
			})
		}
	})
}
