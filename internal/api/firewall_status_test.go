package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestFirewallStatusIsAuthenticatedAndReadOnly(t *testing.T) {
	d := daemon.New(daemon.Options{Firewall: netfilter.NewFirewall(), RuleSetDir: t.TempDir()})
	h := (&Server{D: d, Token: "test-token"}).Handler()
	const path, peer = "/api/firewall/status", "127.0.0.1:1234"
	if got := do(t, h, "GET", path, "", "", peer).Code; got != http.StatusUnauthorized {
		t.Fatalf("anonymous status: %d", got)
	}
	if got := do(t, h, "POST", path, "", "test-token", peer).Code; got != http.StatusMethodNotAllowed && got != http.StatusNotFound {
		t.Fatalf("status allowed mutation: %d", got)
	}
	got := do(t, h, "GET", path, "", "test-token", peer)
	if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authenticated status: %d, %q, %s", got.Code, got.Header().Get("Cache-Control"), got.Body)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(got.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{
		"state": `"unknown"`, "process_running": `false`, "table_present": `null`,
		"generation": `null`, "hooks": `{}`, "last_reconcile": `null`, "last_error": `null`,
	} {
		if string(fields[field]) != want {
			t.Errorf("%s = %s, want %s", field, fields[field], want)
		}
	}
}
