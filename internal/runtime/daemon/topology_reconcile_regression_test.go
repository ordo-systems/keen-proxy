package daemon

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/require"
)

func TestTopologyFakeIPGuardFailureDetachesOnlyIneligibleIngress(t *testing.T) {
	for _, tc := range []struct {
		name       string
		interfaces []string
		ifIndex    int
		wantDetach bool
	}{
		{name: "eligible replacement", interfaces: []string{"lan0"}, ifIndex: 43},
		{name: "no eligible LAN", interfaces: []string{}, wantDetach: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := eventDaemon(t, time.Hour)
			runner := &topologyPoolCheckFailure{}
			d.opt.Firewall.Run = runner
			d.cfg.Intercept.Mode, d.plan.Mode = model.InterceptRedirect, model.InterceptRedirect
			d.cfg.LAN.Interface, d.plan.Interfaces = "lan0", []string{"lan0"}
			d.cfg.DNS.Listen = "127.0.0.1:0"
			d.plan.FakeIP = true
			d.dnsBoundIfIndex = 42
			listener := dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0", Admission: &d.dnsAdmission})
			require.NoError(t, listener.Start())
			t.Cleanup(func() { _ = listener.Close() })
			d.dnsAdmission.Resume()
			d.dns = listener
			t.Cleanup(d.closeDNSLocked)
			addr := listener.Addr()
			d.readTopology = func(*model.Config) (topology.Topology, error) {
				return topology.Topology{
					PrimaryIfIndex: tc.ifIndex,
					Ingress:        topology.IngressSelection{Interfaces: tc.interfaces},
				}, nil
			}

			d.checkFirewallEvent(t.Context(), "netfilter_hook")
			require.Equal(t, tc.wantDetach, runner.missing, "failed pool guard: detached TCP entry jump")
			require.Equal(t, 0, runner.applyCalls, "failed pool guard: restores")
			got := d.Status(t.Context())
			require.Empty(t, got.DNS, "failed pool guard reported services ready: DNS=%q firewall=%t", got.DNS, got.Firewall)
			require.False(t, got.Firewall, "failed pool guard reported services ready: DNS=%q firewall=%t", got.DNS, got.Firewall)
			packet, err := net.ListenPacket("udp4", addr)
			require.NoError(t, err, "stale UDP DNS socket was not released")
			defer packet.Close()
			stream, err := net.Listen("tcp4", addr)
			require.NoError(t, err, "stale TCP DNS socket was not released")
			defer stream.Close()
		})
	}
}

type topologyPoolCheckFailure struct{ watchdogRunner }

func (r *topologyPoolCheckFailure) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && slices.Equal(args, []string{"-w", "-t", "filter", "-C", netfilter.ChainQUIC, "-d", "198.18.0.0/15", "-j", "REJECT"}) {
		return errors.New("synthetic pool inspection failure")
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func TestTopologyBudgetRejectionDetachesRulesForRetiredIngress(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface, cfg.LAN.AdditionalInterfaces = "br0", []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Clients = []model.Client{{MAC: budgetClientMAC, Mode: model.ModeOff}}
	// A direct-source binding makes budget errors carry the rejected member
	// projection, so they can be handled differently from other compile errors.
	const source = "192.0.2.78"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "198.18.0.0/15", Mode: model.ModeSplit, DirectSourceIPv4: source}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	d.readDirectSources = func() ([]DirectSourceAddress, error) {
		return []DirectSourceAddress{{Address: source, Interface: "wan0"}}, nil
	}
	d.opt.ARPPath = oversizedIngressARP(t) // all the budget-expensive rows are on br0
	eligible := []string{"br1"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	require.NoError(t, d.Apply(t.Context(), cfg))
	require.False(t, runner.missing, "fixture did not install interception for br1")
	require.Contains(t, runner.restoreInput, "-i br1 ", "fixture did not install interception for br1")

	applies := runner.applyCalls
	eligible = []string{"br0"}
	d.checkFirewallEvent(t.Context(), "netfilter_hook")
	_, _, known, _ := d.AppliedIngress()
	require.True(t, runner.missing, "budget rejection kept retired ingress or installed a partial plan")
	require.False(t, known, "budget rejection kept retired ingress or installed a partial plan")
	require.Equal(t, applies, runner.applyCalls, "budget rejection kept retired ingress or installed a partial plan")

	d.opt.ARPPath = filepath.Join(t.TempDir(), "no-neighbors")
	d.checkFirewallEvent(t.Context(), "netfilter_hook")
	_, applied, known, _ := d.AppliedIngress()
	require.True(t, known, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.Equal(t, []string{"br0"}, applied.Interfaces, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.False(t, runner.missing, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.Equal(t, applies+1, runner.applyCalls, "recovery did not install only current br0 ingress: ingress=%+v", applied)
	require.Contains(t, runner.restoreInput, "-i br0 ", "recovery did not install only current br0 ingress")
	require.NotContains(t, runner.restoreInput, "-i br1 ", "recovery did not install only current br0 ingress")
}
