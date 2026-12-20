package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFirewallStatusIsAuthenticatedAndReadOnly(t *testing.T) {
	d := daemon.New(daemon.Options{Firewall: netfilter.NewFirewall(), RuleSetDir: t.TempDir()})
	h := (&Server{D: d, Token: "test-token"}).Handler()
	const path, peer = "/api/firewall/status", "127.0.0.1:1234"
	require.Equal(t, http.StatusUnauthorized, do(t, h, "GET", path, "", "", peer).Code, "anonymous status")
	gotMethod := do(t, h, "POST", path, "", "test-token", peer).Code
	require.Contains(t, []int{http.StatusMethodNotAllowed, http.StatusNotFound}, gotMethod, "status allowed mutation: %d", gotMethod)
	got := do(t, h, "GET", path, "", "test-token", peer)
	require.Equal(t, http.StatusOK, got.Code, "authenticated status: %s", got.Body)
	require.Equal(t, "no-store", got.Header().Get("Cache-Control"))
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(got.Body.Bytes(), &fields))
	for field, want := range map[string]string{
		"state": `"unknown"`, "process_running": `false`, "table_present": `null`,
		"generation": `null`, "hooks": `{}`, "last_reconcile": `null`, "last_error": `null`,
	} {
		assert.Equal(t, want, string(fields[field]), "field %s", field)
	}
}
