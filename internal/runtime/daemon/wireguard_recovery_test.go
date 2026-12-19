package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if err != nil {
		t.Fatalf("startup failed: %v", err)
	}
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
				if blocked != nil || !d.Status(t.Context()).Firewall {
					t.Fatal("a disabled invalid peer blocked startup")
				}
			} else {
				if blocked == nil || d.Status(t.Context()).Firewall {
					t.Fatal("an enabled invalid peer must start without interception")
				}
				reason := lastAudit(t, d, "Start keenProxy without interception")
				if !strings.Contains(reason, `connection "saved": wireguard peer.endpoint: port must be`) || strings.Contains(reason, "192.0.2.2") {
					t.Fatalf("management-only reason must name the connection and field without the endpoint: %q", reason)
				}
			}

			invalid := d.Config()
			invalid.Connections[1].Disabled = false
			if err := d.Apply(t.Context(), invalid); err == nil || !strings.Contains(err.Error(), `connection "saved": peer.endpoint: port must be`) {
				t.Fatalf("Apply accepted the enabled invalid peer: %v", err)
			}
			if saved := d.Config().Connections[1]; saved.WireGuard.Peer.Endpoint != "192.0.2.2:0" || saved.Disabled != disabled {
				t.Fatalf("a rejected Apply changed the saved peer: %+v", saved)
			}

			corrected := d.Config()
			corrected.Connections[1].Disabled = false
			corrected.Connections[1].WireGuard = recoveryWireGuard("192.0.2.2:51820")
			if err := d.Apply(t.Context(), corrected); err != nil {
				t.Fatalf("could not recover by correcting the peer: %v", err)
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
			if err != nil || saved.Connections[1].WireGuard.Peer.Endpoint != "192.0.2.2:51820" || saved.Connections[1].Disabled {
				t.Fatalf("corrected configuration did not persist: %v", err)
			}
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
	if blocked != nil || !d.Status(t.Context()).Firewall {
		t.Fatal("an unused port-0 DNS upstream blocked startup")
	}
	if got := d.Config().DNS.Upstreams; !slices.Equal(got, cfg.DNS.Upstreams) {
		t.Fatalf("saved DNS upstreams changed at startup: %v", got)
	}
	if err := d.Apply(t.Context(), d.Config()); err == nil || !strings.Contains(err.Error(), "dns.upstreams[1]: port must be") {
		t.Fatalf("Apply accepted the port-0 upstream: %v", err)
	}
	corrected := d.Config()
	corrected.DNS.Upstreams = []string{"1.1.1.1", "udp://192.0.2.53:53"}
	if err := d.Apply(t.Context(), corrected); err != nil {
		t.Fatalf("could not apply the corrected upstream: %v", err)
	}
	saved, err := configstore.Load(path)
	if err != nil || !slices.Equal(saved.DNS.Upstreams, corrected.DNS.Upstreams) {
		t.Fatalf("corrected upstreams did not persist: %v %v", saved, err)
	}
}
