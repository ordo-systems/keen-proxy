package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
)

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
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
			w.Code != http.StatusOK || !got.Demo || got.Message != "Demo: list downloads are disabled" {
			t.Fatalf("demo refresh = %d %s, want 200 with the demo message", w.Code, w.Body)
		}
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
				if ctx == nil {
					t.Fatal("backend received a nil refresh context")
				}
				if deadline, ok := ctx.Deadline(); !ok ||
					deadline.Before(start.Add(2*time.Minute)) || deadline.After(time.Now().Add(2*time.Minute)) {
					t.Errorf("refresh deadline = %v, present = %t; want two minutes after request start", deadline, ok)
				}
				if tt.err != nil {
					return tt.err
				}
				d.states = []filterlist.State{{ID: "synthetic", Rules: 3, Version: "new", Enabled: true}}
				return nil
			}
			w := httptest.NewRecorder()
			(&Server{D: d}).refreshFilters(w, httptest.NewRequest(http.MethodPost, path, nil))
			if calls != 1 {
				t.Errorf("backend refresh calls = %d, want 1", calls)
			}
			if refreshContext == nil {
				t.Fatal("expected a non-nil backend refresh context")
			}
			if err := refreshContext.Err(); err != context.Canceled {
				t.Errorf("backend refresh context after handler return = %v, want context.Canceled", err)
			}
			if tt.err != nil {
				var got map[string]string
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
					w.Code != http.StatusBadGateway || got["error"] != failure || d.reads != 0 {
					t.Fatalf("failed refresh = %d %s, status reads = %d; want 502 with backend error and no status read", w.Code, w.Body, d.reads)
				}
				return
			}

			var got []filterlist.State
			want := []filterlist.State{{ID: "synthetic", Rules: 3, Version: "new", Enabled: true}}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
				w.Code != http.StatusOK || !slices.Equal(got, want) {
				t.Fatalf("successful refresh = %d %s, want 200 with updated states %+v", w.Code, w.Body, want)
			}
		})
	}
}
