package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/filterlist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			assert.ErrorIs(t, refreshContext.Err(), context.Canceled, "backend refresh context after handler return")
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
