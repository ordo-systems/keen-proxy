package daemon

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const (
	malformedQueryLink = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=/a;b"
	correctedQueryLink = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=%2Fa%3Bb"
)

// A link saved by an earlier release with a malformed query pair must not
// activate as a partial outbound or stop the panel from starting. An enabled
// link blocks interception until it is corrected; a disabled one does not.
func TestSavedLinkWithMalformedQueryLeavesManagementAvailable(t *testing.T) {
	carriers := map[string][]model.Connection{
		"standalone": nil,
		"native carrier": {{ID: "carrier", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
			PrivateKey: testWGKey(1), Address: []string{"10.0.0.2/32"},
			Peer: model.WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: testWGKey(9)},
		}}},
		"router-interface carrier": {{ID: "carrier", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}}},
	}
	for name, carrier := range carriers {
		for _, disabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/disabled=%t", name, disabled), func(t *testing.T) {
				source := model.Connection{ID: "saved", Type: model.ConnLink, Link: malformedQueryLink, Disabled: disabled}
				if carrier != nil {
					source.Detour = "carrier"
				}
				checkLinkQueryRecovery(t, append(append([]model.Connection(nil), carrier...), source), disabled)
			})
		}
	}
}

func checkLinkQueryRecovery(t *testing.T, connections []model.Connection, disabled bool) {
	t.Helper()
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Connections = connections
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
	if err != nil {
		t.Fatalf("startup failed: %v", err)
	}
	if disabled {
		if blocked != nil || !d.Status(t.Context()).Firewall {
			t.Fatal("a disabled malformed link blocked startup")
		}
	} else {
		if blocked == nil {
			t.Fatal("expected management-only startup")
		}
		if runner.jumps[stale] || d.Status(t.Context()).Firewall {
			t.Fatal("malformed saved link left interception active")
		}
		if reason := lastAudit(t, d, "Start keenProxy without interception"); !strings.Contains(reason, `"saved"`) || strings.Contains(reason, "a;b") {
			t.Fatalf("management-only reason must name the connection without the query: %q", reason)
		}
	}
	draft := d.Config()
	draft.Connections[len(draft.Connections)-1].Link = correctedQueryLink
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatalf("could not recover by correcting the link: %v", err)
	}
	if blocked != nil {
		select {
		case <-blocked:
		default:
			t.Fatal("successful Apply did not release management-only startup")
		}
	}
	if !d.Status(t.Context()).Firewall {
		t.Fatal("recovery did not activate the corrected configuration")
	}
	saved, err := configstore.Load(path)
	if err != nil || saved.Connections[len(saved.Connections)-1].Link != correctedQueryLink {
		t.Fatalf("corrected configuration did not persist: %v", err)
	}
}

// Two enabled detoured links with malformed queries, one per carrier kind,
// follow the documented panel flow: the panel stages corrections only while
// the sources are off, and one Apply restores their switches and detours.
func TestSeveralMalformedDetouredLinksRecoverWithOneApply(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Connections = linkQueryRecoveryConnections(malformedQueryLink)
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)})
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || blocked == nil {
		t.Fatalf("expected management-only startup, blocked=%t error=%v", blocked != nil, err)
	}
	if d.Status(t.Context()).Firewall {
		t.Fatal("interception is active before the corrections are applied")
	}
	draft := d.Config()
	draft.Connections = linkQueryRecoveryConnections(correctedQueryLink)
	if err := d.Apply(t.Context(), draft); err != nil {
		t.Fatalf("one Apply with both corrections failed: %v", err)
	}
	select {
	case <-blocked:
	default:
		t.Fatal("successful Apply did not release management-only startup")
	}
	if !d.Status(t.Context()).Firewall {
		t.Fatal("recovery did not activate interception")
	}
	saved, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range saved.Connections[2:] {
		if c.Link != correctedQueryLink || c.Disabled || c.Detour == "" {
			t.Fatalf("corrected source did not keep its state: %+v", c)
		}
	}
}

// linkQueryRecoveryConnections returns both carrier kinds and an enabled
// detoured source on each, using the given link for both sources.
func linkQueryRecoveryConnections(link string) []model.Connection {
	return []model.Connection{
		{ID: "native", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
			PrivateKey: testWGKey(1), Address: []string{"10.0.0.2/32"},
			Peer: model.WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: testWGKey(9)},
		}},
		{ID: "iface", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}},
		{ID: "via-native", Type: model.ConnLink, Link: link, Detour: "native"},
		{ID: "via-iface", Type: model.ConnLink, Link: link, Detour: "iface"},
	}
}

// testWGKey returns a synthetic low-entropy WireGuard key.
func testWGKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}
