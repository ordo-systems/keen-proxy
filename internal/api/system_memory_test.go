package api

import (
	"context"
	"net/http"
	"runtime/debug"
	"testing"
	"testing/fstest"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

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
