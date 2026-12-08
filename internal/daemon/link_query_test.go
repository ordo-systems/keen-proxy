package daemon

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// An enabled link saved by an earlier release with a malformed query pair
// must not activate as a partial outbound or stop the panel from starting.
func TestSavedLinkWithMalformedQueryLeavesManagementAvailable(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Connections = []model.Connection{{ID: "saved", Type: model.ConnLink, Link: "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=/a;b"}}
	path := writeSavedConfig(t, cfg)
	stale := [3]string{"nat", "PREROUTING", netfilter.ChainTCP}
	runner := &recoveryFirewall{
		jumps:  map[[3]string]bool{stale: true},
		chains: make(map[[2]string]bool),
	}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil {
		t.Fatalf("expected management-only startup, blocked=%t error=%v", blocked != nil, err)
	}
	if runner.jumps[stale] || d.Status(t.Context()).Firewall {
		t.Fatal("malformed saved link left interception active")
	}
	if reason := lastAudit(t, d, "Start keenProxy without interception"); !strings.Contains(reason, `"saved"`) || strings.Contains(reason, "a;b") {
		t.Fatalf("management-only reason must name the connection without the query: %q", reason)
	}
	draft := d.Config()
	draft.Connections[0].Link = "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=%2Fa%3Bb"
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatalf("could not recover by correcting the link: %v", err)
	}
	select {
	case <-blocked:
	default:
		t.Fatal("successful Apply did not release management-only startup")
	}
	if !d.Status(t.Context()).Firewall {
		t.Fatal("recovery did not activate the corrected configuration")
	}
	saved, err := configstore.Load(path)
	if err != nil || saved.Connections[0].Link != "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&path=%2Fa%3Bb" {
		t.Fatalf("corrected configuration did not persist: %v", err)
	}
}
