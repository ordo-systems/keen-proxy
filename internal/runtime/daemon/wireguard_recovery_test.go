package daemon

import (
	"fmt"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func recoveryWireGuard(endpoint string) *model.WireGuard {
	return &model.WireGuard{
		PrivateKey: testWGKey(1), Address: []string{"10.0.0.2/32"},
		Peer: model.WGPeer{Endpoint: endpoint, PublicKey: testWGKey(9)},
	}
}

// startRecoveryDaemon saves cfg as an earlier release would have and starts
// the daemon from it.
func startRecoveryDaemon(t *testing.T, cfg *model.Config) (*Daemon, <-chan struct{}, string) {
	t.Helper()
	holdMemoryLimit(t)
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, &recoveryFirewall{jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)})
	t.Cleanup(d.shutdown)
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup failed")
	return d, blocked, path
}

// A WireGuard peer saved by an earlier release with port 0 must not stop the
// panel from starting. Disabled, it never activates and routing stays on;
// enabled, interception waits until the peer is corrected. Apply rejects the
// invalid peer while it is enabled and accepts the corrected draft.
func TestSavedInvalidWireGuardPeerLeavesManagementAvailable(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("disabled=%t", disabled), func(t *testing.T) {
			cfg := quietConfig(t)
			cfg.Connections = []model.Connection{
				{ID: "working", Type: model.ConnWireGuard, WireGuard: recoveryWireGuard("192.0.2.1:51820")},
				{ID: "saved", Type: model.ConnWireGuard, WireGuard: recoveryWireGuard("192.0.2.2:0"), Disabled: disabled},
			}
			d, blocked, path := startRecoveryDaemon(t, cfg)
			if disabled {
				require.Nil(t, blocked, "a disabled invalid peer blocked startup")
				require.True(t, d.Status(t.Context()).Firewall, "a disabled invalid peer blocked startup")
			} else {
				require.NotNil(t, blocked, "an enabled invalid peer must start without interception")
				require.False(t, d.Status(t.Context()).Firewall, "an enabled invalid peer must start without interception")
				reason := lastAudit(t, d, "Start keenProxy without interception")
				require.Contains(t, reason, `connection "saved": wireguard peer.endpoint: port must be`, "management-only reason must name the connection and field without the endpoint")
				require.NotContains(t, reason, "192.0.2.2", "management-only reason must name the connection and field without the endpoint")
			}

			invalid := d.Config()
			invalid.Connections[1].Disabled = false
			err := d.Apply(t.Context(), invalid)
			require.Error(t, err, "Apply accepted the enabled invalid peer")
			require.Contains(t, err.Error(), `connection "saved": peer.endpoint: port must be`, "Apply accepted the enabled invalid peer")
			savedConn := d.Config().Connections[1]
			require.Equal(t, "192.0.2.2:0", savedConn.WireGuard.Peer.Endpoint, "a rejected Apply changed the saved peer: %+v", savedConn)
			require.Equal(t, disabled, savedConn.Disabled, "a rejected Apply changed the saved peer: %+v", savedConn)

			corrected := d.Config()
			corrected.Connections[1].Disabled = false
			corrected.Connections[1].WireGuard = recoveryWireGuard("192.0.2.2:51820")
			require.NoError(t, d.Apply(t.Context(), corrected), "could not recover by correcting the peer")
			if blocked != nil {
				select {
				case <-blocked:
				default:
					require.FailNow(t, "successful Apply did not release management-only startup")
				}
			}
			require.True(t, d.Status(t.Context()).Firewall, "recovery did not activate the corrected configuration")
			saved, err := configstore.Load(path)
			require.NoError(t, err, "corrected configuration did not persist")
			require.Equal(t, "192.0.2.2:51820", saved.Connections[1].WireGuard.Peer.Endpoint, "corrected configuration did not persist")
			require.False(t, saved.Connections[1].Disabled, "corrected configuration did not persist")
		})
	}
}

// A secondary DNS upstream saved with port 0 must keep loading without being
// dropped or replaced, so DNS is not silently rerouted. Apply names the field
// until the user removes or corrects it.
func TestSavedDNSUpstreamPortZeroKeepsRoutingAndRejectsApply(t *testing.T) {
	cfg := quietConfig(t)
	cfg.DNS.Upstreams = []string{"1.1.1.1", "udp://192.0.2.53:0"}
	d, blocked, path := startRecoveryDaemon(t, cfg)
	require.Nil(t, blocked, "an unused port-0 DNS upstream blocked startup")
	require.True(t, d.Status(t.Context()).Firewall, "an unused port-0 DNS upstream blocked startup")
	require.Equal(t, cfg.DNS.Upstreams, d.Config().DNS.Upstreams, "saved DNS upstreams changed at startup")
	err := d.Apply(t.Context(), d.Config())
	require.Error(t, err, "Apply accepted the port-0 upstream")
	require.Contains(t, err.Error(), "dns.upstreams[1]: port must be", "Apply accepted the port-0 upstream")
	corrected := d.Config()
	corrected.DNS.Upstreams = []string{"1.1.1.1", "udp://192.0.2.53:53"}
	require.NoError(t, d.Apply(t.Context(), corrected), "could not apply the corrected upstream")
	saved, err := configstore.Load(path)
	require.NoError(t, err, "corrected upstreams did not persist")
	require.Equal(t, corrected.DNS.Upstreams, saved.DNS.Upstreams, "corrected upstreams did not persist")
}
