package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/stretchr/testify/assert"
)

func TestTopologyFakeIPRecoveryRegression(t *testing.T) {
	const (
		checkPool   = "-w -t filter -C KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT"
		checkJump   = "-w -t filter -C FORWARD -j KEENPROXY_QUIC"
		missingLAN  = "primary LAN interface missing; FakeIP DNS fenced"
		guardFailed = "preserve FakeIP forwarding guard during DNS rebind"
		bindFailed  = "rebind ordinary FakeIP DNS"
	)
	guard := []string{checkPool, checkJump}
	detach := []string{
		"-w -t mangle -D PREROUTING -j KEENPROXY_UDP",
		"-w -t filter -D FORWARD -j KEENPROXY_DNS_GUARD",
		"-w -t filter -D INPUT -j KEENPROXY_DNS_GUARD",
		"-w -t nat -D PREROUTING -j KEENPROXY_DNS",
		"-w -t nat -D PREROUTING -j KEENPROXY_TCP",
	}
	for _, tc := range []struct {
		name                               string
		disabled, inactive, recovering     bool
		oldIndex, index, failingPoolChecks int
		canceled                           bool
		wantReady, wantFence, wantDetach   bool
		wantOps, wantWarnings              []string
	}{
		{name: "disabled", disabled: true, oldIndex: 41, index: 42, wantReady: true},
		{name: "same binding", oldIndex: 41, index: 41, wantReady: true},
		{name: "already rebound but still fenced", oldIndex: 41, index: 41, recovering: true, wantReady: true, wantOps: guard},
		{name: "inactive without a listener", inactive: true, index: 42, wantReady: true},
		{name: "inactive retires both listeners", oldIndex: 41, index: 42, inactive: true, wantReady: true, wantFence: true, wantOps: guard},
		{name: "missing primary", oldIndex: 41, wantFence: true, wantOps: guard, wantWarnings: []string{missingLAN}},
		{name: "missing primary retry", recovering: true, wantFence: true, wantOps: guard},
		{name: "replacement blocked by guard error", oldIndex: 41, index: 42, failingPoolChecks: 1, wantFence: true, wantOps: []string{checkPool}, wantWarnings: []string{guardFailed}},
		{name: "canceled guard check", oldIndex: 41, index: 42, canceled: true, wantFence: true, wantOps: []string{checkPool}},
		{name: "replacement only attempted after guard", oldIndex: 41, index: 42, wantFence: true, wantOps: guard, wantWarnings: []string{bindFailed}},
		{name: "absent listener rebuilt even if index unchanged", index: 42, recovering: true, wantFence: true, wantOps: guard, wantWarnings: []string{bindFailed}},
		{name: "inactive guard error detaches stale ingress", oldIndex: 41, inactive: true, failingPoolChecks: 1, wantFence: true, wantDetach: true,
			wantOps: append([]string{checkPool, checkPool, checkJump}, detach...), wantWarnings: []string{guardFailed}},
		{name: "inactive detach still pending when guard recheck fails", oldIndex: 41, inactive: true, failingPoolChecks: 2, wantFence: true, wantDetach: true,
			wantOps: append([]string{checkPool, checkPool}, detach...), wantWarnings: []string{guardFailed, "detach stale interception"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			cfg := &model.Config{
				LAN: model.LAN{Interface: "fixture-lan"},
				// Numeric address and invalid numeric port fail before any Linux
				// socket creation; non-Linux device binding fails even earlier.
				DNS:    model.DNS{Listen: "192.0.2.53:65536"},
				Groups: []model.Group{{Target: model.TargetDirect, FakeIP: true, Entries: []string{"fixture.test"}}},
			}
			d := &Daemon{
				cfg: cfg,
				log: slog.New(slog.NewTextHandler(&logs, nil)),
				interceptionRuntime: interceptionRuntime{
					plan:                   netfilter.Plan{FakeIP: !tc.disabled},
					planOn:                 true,
					ingressInstalled:       true,
					dnsResumeAfterFirewall: tc.recovering,
					dnsBoundIfIndex:        tc.oldIndex,
				},
			}
			d.dnsAdmission.Resume()
			var published *fakeIPState
			if tc.oldIndex != 0 {
				d.dns = dnsfront.New(dnsfront.Config{})
				d.dnsScoped = dnsfront.New(dnsfront.Config{})
				d.dnsPolicy = cfg
				if !tc.recovering {
					published = &fakeIPState{resolver: d.dns}
					d.fakeIP.Store(published)
				}
			}
			ordinary, scoped, policy := d.dns, d.dnsScoped, d.dnsPolicy
			boundIndex := tc.oldIndex
			if ordinary == nil && tc.index != 0 && tc.recovering {
				// No listener exists; the cached index alone cannot establish readiness.
				d.dnsBoundIfIndex = tc.index
				boundIndex = tc.index
			}
			if tc.wantFence {
				ordinary, scoped, policy, boundIndex, published = nil, nil, nil, 0, nil
			}
			assertDNSOwnership := func() {
				t.Helper()
				assert.True(t, d.dns == ordinary && d.dnsScoped == scoped && d.dnsPolicy == policy &&
					d.dnsBoundIfIndex == boundIndex && d.fakeIP.Load() == published,
					"DNS listener, policy, index or published FakeIP state has the wrong owner")
				assert.Equal(t, tc.recovering || tc.wantFence, d.dnsResumeAfterFirewall, "dnsResumeAfterFirewall")
				assert.Equal(t, tc.wantFence, d.dependenciesPending, "dependenciesPending")
				assert.Equal(t, tc.wantFence, d.planPending, "planPending")
			}

			var ops []string
			poolChecks := 0
			d.opt.Firewall = &netfilter.Firewall{IPTables: "fixture-iptables", Run: topologyFakeIPRunner(func(ctx context.Context, input, name string, args ...string) error {
				op := strings.Join(args, " ")
				ops = append(ops, op)
				assertDNSOwnership()
				assert.Equal(t, "fixture-iptables", name, "unexpected operation or rebind attempted before the guard: %s %q %s", name, input, op)
				assert.Empty(t, input, "unexpected operation or rebind attempted before the guard: %s %q %s", name, input, op)
				assert.NotContains(t, logs.String(), bindFailed, "unexpected operation or rebind attempted before the guard: %s %q %s", name, input, op)
				assert.Equal(t, tc.canceled, ctx.Err() != nil, "guard context error = %v, want canceled=%t", ctx.Err(), tc.canceled)
				if op == checkPool {
					poolChecks++
					if tc.canceled {
						return ctx.Err()
					}
					if poolChecks <= tc.failingPoolChecks {
						return errors.New("fixture pool check failed")
					}
					return nil
				}
				if op == checkJump {
					return nil
				}
				if slices.Contains(detach, op) {
					return &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
				}
				assert.Failf(t, "unexpected firewall operation", "%s", op)
				return errors.New("unexpected fixture command")
			})}

			topology := topology.Topology{PrimaryIfIndex: tc.index}
			if !tc.inactive {
				topology.Ingress.Interfaces = []string{"fixture-lan"}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			d.mu.Lock()
			rebound, ready := d.prepareTopologyFakeIPLocked(ctx, topology)
			d.mu.Unlock()
			assert.False(t, rebound, "rebound")
			assert.Equal(t, tc.wantReady, ready, "ready")
			assertDNSOwnership()
			wantDetachPending := tc.wantDetach && tc.failingPoolChecks == 2
			assert.Equal(t, !tc.wantDetach, d.ingressInstalled, "ingressInstalled")
			assert.Equal(t, !tc.wantDetach || wantDetachPending, d.planOn, "planOn")
			assert.Equal(t, wantDetachPending, d.planDetachPending, "planDetachPending")
			if len(tc.wantOps) == 0 {
				assert.Empty(t, ops, "firewall operations")
			} else {
				assert.Equal(t, tc.wantOps, ops, "firewall operations")
			}
			remaining := logs.String()
			for _, warning := range tc.wantWarnings {
				line, rest, _ := strings.Cut(remaining, "\n")
				assert.Contains(t, line, warning, "warning")
				remaining = rest
			}
			assert.Empty(t, remaining, "unexpected warning")
		})
	}
}

type topologyFakeIPRunner func(context.Context, string, string, ...string) error

func (run topologyFakeIPRunner) Run(ctx context.Context, input, name string, args ...string) error {
	return run(ctx, input, name, args...)
}
