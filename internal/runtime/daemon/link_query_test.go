package daemon

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err, "startup failed")
	if disabled {
		require.Nil(t, blocked, "a disabled malformed link blocked startup")
		require.True(t, d.Status(t.Context()).Firewall, "a disabled malformed link blocked startup")
	} else {
		require.NotNil(t, blocked, "expected management-only startup")
		require.False(t, runner.jumps[stale], "malformed saved link left interception active")
		require.False(t, d.Status(t.Context()).Firewall, "malformed saved link left interception active")
		reason := lastAudit(t, d, "Start keenProxy without interception")
		require.Contains(t, reason, `"saved"`, "management-only reason must name the connection without the query: %q", reason)
		require.NotContains(t, reason, "a;b", "management-only reason must name the connection without the query: %q", reason)
	}
	draft := d.Config()
	draft.Connections[len(draft.Connections)-1].Link = correctedQueryLink
	require.NoError(t, d.Apply(t.Context(), draft), "could not recover by correcting the link")
	if blocked != nil {
		select {
		case <-blocked:
		default:
			require.Fail(t, "successful Apply did not release management-only startup")
		}
	}
	require.True(t, d.Status(t.Context()).Firewall, "recovery did not activate the corrected configuration")
	saved, err := configstore.Load(path)
	require.NoError(t, err, "corrected configuration did not persist")
	require.Equal(t, correctedQueryLink, saved.Connections[len(saved.Connections)-1].Link, "corrected configuration did not persist")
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
	require.NoError(t, err, "expected management-only startup")
	require.NotNil(t, blocked, "expected management-only startup")
	require.False(t, d.Status(t.Context()).Firewall, "interception is active before the corrections are applied")
	draft := d.Config()
	draft.Connections = linkQueryRecoveryConnections(correctedQueryLink)
	require.NoError(t, d.Apply(t.Context(), draft), "one Apply with both corrections failed")
	select {
	case <-blocked:
	default:
		require.Fail(t, "successful Apply did not release management-only startup")
	}
	require.True(t, d.Status(t.Context()).Firewall, "recovery did not activate interception")
	checkRecoveredSources(t, path, map[string]string{"via-native": "native", "via-iface": "iface"})
}

// checkRecoveredSources reloads the saved configuration and checks that each
// source kept its ID, enabled state and carrier and now has the corrected link.
func checkRecoveredSources(t *testing.T, path string, carriers map[string]string) {
	t.Helper()
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	found := 0
	for _, c := range saved.Connections {
		carrier, ok := carriers[c.ID]
		if !ok {
			continue
		}
		found++
		assert.Equal(t, correctedQueryLink, c.Link, "source %q link", c.ID)
		assert.False(t, c.Disabled, "source %q disabled", c.ID)
		assert.Equal(t, carrier, c.Detour, "source %q detour", c.ID)
	}
	require.Equal(t, len(carriers), found, "corrected sources after reload")
}

// The panel's local detour check rejects any link with whitespace, even a
// disabled one, so connection edits cannot stage these corrections. A full
// YAML export, corrected and imported, reaches Apply instead.
func TestMalformedRouterLinksRecoverThroughYAMLImport(t *testing.T) {
	const whitespaceLink = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=tls&sni=a.example&type=ws&path=/a b;c"
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Connections = []model.Connection{
		{ID: "iface-a", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "wg0"}},
		{ID: "iface-b", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "wg1"}},
		{ID: "via-a", Type: model.ConnLink, Link: whitespaceLink, Detour: "iface-a"},
		{ID: "via-b", Type: model.ConnLink, Link: whitespaceLink, Detour: "iface-b"},
	}
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)})
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "expected management-only startup")
	require.NotNil(t, blocked, "expected management-only startup")
	require.False(t, d.Status(t.Context()).Firewall, "interception is active before the corrections are applied")
	export, err := d.Config().Marshal()
	require.NoError(t, err)
	require.Contains(t, string(export), whitespaceLink, "the export does not contain the saved links to correct")
	imported, err := model.Parse([]byte(strings.ReplaceAll(string(export), whitespaceLink, correctedQueryLink)))
	require.NoError(t, err, "corrected export does not import")
	require.NoError(t, d.Apply(t.Context(), imported), "one Apply of the imported configuration failed")
	select {
	case <-blocked:
	default:
		require.Fail(t, "successful Apply did not release management-only startup")
	}
	require.True(t, d.Status(t.Context()).Firewall, "recovery did not activate interception")
	checkRecoveredSources(t, path, map[string]string{"via-a": "iface-a", "via-b": "iface-b"})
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
