package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func TestRuntimeIngressEligibilityTracksNumberedInterface(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		homeMAC  = "02:00:00:00:00:01"
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	eligible := []string{"br0"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	require.Equal(t, []string{"br0"}, d.plan.Interfaces, "startup ingress")
	require.NotContains(t, runner.restoreInput, "-i br1 ", "unnumbered ingress received rules")
	require.NotContains(t, d.neighbors.Unique, guestMAC, "neighbor on an ineligible ingress entered the ARP snapshot")
	require.Contains(t, runner.restoreInput, "-i br0 -s 192.168.0.0/16", "numbered ingress lost its policy rules")

	eligible = []string{"br0", "br1"}
	d.watch(ctx)
	require.Len(t, d.plan.Interfaces, 2, "appeared ingress = %v, want [br0 br1]", d.plan.Interfaces)
	require.Equal(t, "br1", d.plan.Interfaces[1], "appeared ingress = %v, want [br0 br1]", d.plan.Interfaces)
	require.Contains(t, runner.restoreInput, "-i br1 -s 192.168.0.0/16 -p tcp -j REDIRECT", "newly numbered ingress did not start intercepting")
	require.Contains(t, d.neighbors.Unique, guestMAC, "newly eligible ingress neighbor was not discovered")
	require.True(t, d.Status(ctx).Firewall, "firewall is unhealthy after ingress gain")

	eligible = []string{"br0"}
	d.watch(ctx)
	require.Equal(t, []string{"br0"}, d.plan.Interfaces, "removed ingress")
	require.NotContains(t, runner.restoreInput, "-i br1 ", "removed ingress kept rules")
	require.Contains(t, runner.restoreInput, "-i br0 -s 192.168.0.0/16", "remaining ingress lost its rules")
	require.NotContains(t, d.neighbors.Unique, guestMAC, "neighbor on the removed ingress stayed in the ARP snapshot")

	eligible = []string{}
	d.watch(ctx)
	require.Empty(t, d.plan.Interfaces, "no eligible ingress must not fall back to the primary")
	require.NotContains(t, runner.restoreInput, "-i ", "no eligible ingress installed interface rules")
	require.True(t, d.Status(ctx).Firewall, "firewall entry jumps must stay verifiable with no eligible ingress")
}

func TestIngressChangeRefreshesDNSWithoutParticipatingSources(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	eligible := []string{"br0"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	require.Zero(t, d.plan.SourceCount(), "unexpected initial plan: %+v", d.plan)
	require.NotContains(t, runner.restoreInput, "-i br1 ", "unexpected initial plan: %+v", d.plan)
	eligible = []string{"br0", "br1"}
	d.watch(ctx)
	require.Zero(t, d.plan.SourceCount(), "DNS-only ingress update was not applied: %+v", d.plan)
	require.Len(t, d.plan.Interfaces, 2, "DNS-only ingress update was not applied: %+v", d.plan)
	require.Contains(t, runner.restoreInput, "-A "+netfilter.ChainDNS+" -i br1 -p udp -m udp --dport 53 -j REDIRECT", "newly eligible ingress lost DNS interception")
	require.Contains(t, runner.restoreInput, "-A "+netfilter.ChainDNS+" -i br0 -p udp -m udp --dport 53 -j REDIRECT", "primary ingress lost DNS interception")
}

func TestSingleIngressEligibilityChangesDNSAndDiscovery(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.77.0/24", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	path := writeSavedConfig(t, cfg)
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	const arp = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
`
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	selection := topology.IngressSelection{Interfaces: []string{"br0"}}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: selection}, nil
	}
	_, _, ok, _ := d.AppliedIngress()
	require.False(t, ok, "no ingress has been installed before Apply")
	check := func(wantIntercept bool) {
		t.Helper()
		assert.Equal(t, wantIntercept, strings.Contains(runner.restoreInput, "-A "+netfilter.ChainDNS+" -i br0 -p udp"), "DNS interception")
		assert.Equal(t, wantIntercept, strings.Contains(runner.restoreInput, "-i br0 -s 192.168.77.0/24 -p tcp -j REDIRECT"), "TCP interception")
		assert.Equal(t, wantIntercept, len(d.Devices()) == 1, "discovered %d devices; want visibility = %t", len(d.Devices()), wantIntercept)
		_, applied, ok, _ := d.AppliedIngress()
		assert.True(t, ok, "applied ingress = %+v (known=%t), want %+v", applied, ok, selection)
		if len(selection.Interfaces) == 0 {
			assert.Empty(t, applied.Interfaces, "applied ingress interfaces")
		} else {
			assert.Equal(t, selection.Interfaces, applied.Interfaces, "applied ingress interfaces")
		}
		if len(selection.Skipped) == 0 {
			assert.Empty(t, applied.Skipped, "applied ingress skipped")
		} else {
			assert.Equal(t, selection.Skipped, applied.Skipped, "applied ingress skipped")
		}
		for i := range applied.Interfaces {
			applied.Interfaces[i] = "changed"
		}
		for i := range applied.Skipped {
			applied.Skipped[i].Reason = "changed"
		}
		_, again, _, _ := d.AppliedIngress()
		require.NotContains(t, again.Interfaces, "changed", "caller mutated the installed snapshot")
		require.NotEqual(t, "changed", again.Reason("br0"), "caller mutated the installed snapshot")
	}
	require.NoError(t, d.Apply(ctx, cfg))
	check(true)
	selection = topology.IngressSelection{
		Interfaces: []string{},
		Skipped:    []topology.IngressSkip{{Interface: "br0", Reason: "provider default route"}},
	}
	d.checkFirewallEvent(ctx, "netfilter_hook")
	check(false)
	selection = topology.IngressSelection{
		Interfaces: []string{},
		Skipped:    []topology.IngressSkip{{Interface: "br0", Reason: "interface missing"}},
	}
	d.watch(ctx)
	check(false)
	arpPath := d.opt.ARPPath
	d.shutdown()
	d = newMemoryDaemon(t, path, runner)
	d.opt.ARPPath = arpPath
	t.Cleanup(d.shutdown)
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: selection}, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "restart with no eligible ingress")
	require.Nil(t, blocked, "restart with no eligible ingress")
	check(false)
	selection = topology.IngressSelection{Interfaces: []string{"br0"}}
	d.watch(ctx)
	check(true)
}

func TestAppliedIngressRefreshesLegacyExceptionWithoutReinstall(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	selection := topology.IngressSelection{Interfaces: []string{"br0"}, LegacyInterface: "br0"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: selection}, nil
	}
	check := func(want string) {
		t.Helper()
		_, applied, known, _ := d.AppliedIngress()
		assert.True(t, known, "applied ingress = %+v (known=%t), want br0 with legacy interface %q", applied, known, want)
		assert.Equal(t, []string{"br0"}, applied.Interfaces)
		assert.Equal(t, want, applied.LegacyInterface)
	}
	require.NoError(t, d.Apply(ctx, cfg))
	check("br0")
	applies := runner.applyCalls
	selection.LegacyInterface = ""
	d.watch(ctx)
	check("")
	selection.LegacyInterface = "br0"
	d.checkFirewallEvent(ctx, "netfilter_hook")
	check("br0")
	require.Equal(t, applies, runner.applyCalls, "metadata-only eligibility changes reinstalled the same rules")
}

func TestIneligibleIngressReasonIsLoggedOnce(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{
			Interfaces: []string{"br0"},
			Skipped:    []topology.IngressSkip{{Interface: "br1", Reason: "no IPv4 address"}},
		}}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	d.watch(ctx)
	require.Equal(t, 1, strings.Count(logs.String(), "br1: no IPv4 address"), "skipped-ingress reason logs:\n%s", logs.String())
}

func TestStartupUsesOneTopologySnapshot(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		homeMAC  = "02:00:00:00:00:01"
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	reads := 0
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		reads++
		if reads > 1 {
			// A second snapshot would silently widen eligibility.
			return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{"br0", "br1"}}}, nil
		}
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{"br0"}}}, nil
	}
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup")
	require.Equal(t, 1, reads, "startup read topology count")
	require.Equal(t, []string{"br0"}, d.plan.Interfaces, "startup plan widened")
	require.NotContains(t, d.neighbors.Unique, guestMAC, "startup ARP snapshot disagrees with the activation snapshot: %+v", d.neighbors)
	require.Equal(t, "192.168.77.10", d.neighbors.Unique[homeMAC].IP.String(), "startup ARP snapshot disagrees with the activation snapshot: %+v", d.neighbors)
}

func TestStartupTopologyErrorDoesNotUseConfiguredARP(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	const arp = `IP address HW type Flags HW address Mask Device
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, errors.New("route snapshot unavailable")
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "startup")
	require.NotNil(t, blocked, "startup")
	require.Empty(t, d.neighbors.Unique, "untrusted startup read fell back to configured ARP")
}

func TestTopologyChangeBuildsOnePlanWithARPAndProtection(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{{MAC: guestMAC, Mode: model.ModeOff}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	eligible, protected := []string{"br0"}, []netip.Prefix(nil)
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{
			ProtectedPrefixes: protected,
			Ingress:           topology.IngressSelection{Interfaces: eligible},
		}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	require.Empty(t, d.plan.ExcludedIngress, "initial plan unexpectedly had br1 state: %+v", d.plan)
	require.Empty(t, d.plan.ProtectedPrefixes, "initial plan unexpectedly had br1 state: %+v", d.plan)
	eligible = []string{"br0", "br1"}
	protected = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	applies := runner.applyCalls
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.Equal(t, applies+1, runner.applyCalls, "topology update installed plans")
	guest := netfilter.IngressSource{IP: netip.MustParseAddr("192.168.78.10"), Interface: "br1"}
	require.Len(t, d.plan.Interfaces, 2, "event path installed a partial plan: %+v", d.plan)
	require.Contains(t, d.plan.ProtectedPrefixes, protected[0], "event path installed a partial plan: %+v", d.plan)
	require.Contains(t, d.plan.ExcludedIngress, guest, "event path installed a partial plan: %+v", d.plan)
	require.Contains(t, runner.restoreInput, "-i br1 -s 192.168.78.10/32 -j RETURN", "installed plan lacks ARP or protected state")
	require.Contains(t, runner.restoreInput, "-d 203.0.113.0/24 -j RETURN", "installed plan lacks ARP or protected state")
}

func TestTopologyUpdateFailureDetachesStaleInterception(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.LAN.WAN = "wan0"
	cfg.LAN.AdditionalWANs = []string{"wan1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	eligible := []string{"br0"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	require.True(t, d.planOn, "initial plan is not active")
	checkSnapshot := func(wantKnown bool) {
		t.Helper()
		lan, got, known, _ := d.AppliedIngress()
		require.Equal(t, wantKnown, known, "ingress snapshot = %+v (known=%t), want known=%t", got, known, wantKnown)
		if known {
			require.Equal(t, []string{"br0"}, got.Interfaces, "ingress snapshot")
		} else {
			require.Empty(t, got.Interfaces, "ingress snapshot")
			require.Empty(t, got.Skipped, "ingress snapshot")
		}
		require.Equal(t, "br0", lan.Interface, "snapshot did not include current LAN configuration: %+v", lan)
		require.Equal(t, "wan0", lan.WAN, "snapshot did not include current LAN configuration: %+v", lan)
		require.Equal(t, []string{"br1"}, []string(lan.AdditionalInterfaces), "snapshot did not include current LAN configuration: %+v", lan)
		require.Equal(t, []string{"wan1"}, []string(lan.AdditionalWANs), "snapshot did not include current LAN configuration: %+v", lan)
		lan.AdditionalInterfaces[0] = "changed"
		lan.AdditionalWANs[0] = "changed"
		again, _, _, _ := d.AppliedIngress()
		require.Equal(t, "br1", again.AdditionalInterfaces[0], "caller mutated the daemon's LAN configuration")
		require.Equal(t, "wan1", again.AdditionalWANs[0], "caller mutated the daemon's LAN configuration")
	}
	checkSnapshot(true)
	eligible = []string{"br0", "br1"}
	runner.applyErr = errors.New("reject unsafe topology update")
	runner.applyErrAt = runner.applyCalls + 1
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.False(t, d.planOn, "failed topology update was not confirmed detached")
	require.True(t, d.planPending, "failed topology update was not confirmed detached")
	require.False(t, d.planDetachPending, "failed topology update was not confirmed detached")
	checkSnapshot(false)
}

func TestTopologyRevertWaitsForDependentRepublish(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		guestMAC = "02:00:00:00:00:02"
		arp      = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	cfg.Clients = []model.Client{{MAC: guestMAC, Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	eligible := []string{"br0"}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: eligible}}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	blocked := filepath.Join(d.opt.RuleSetDir, "clients-off.json")
	blockRuleSetDestination(t, blocked)
	eligible = []string{"br0", "br1"}
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.True(t, d.dependenciesPending, "failed publish did not stay detached")
	require.False(t, d.planOn, "failed publish did not stay detached")
	require.True(t, d.planPending, "failed publish did not stay detached")
	// Simulate a partially updated dependency file from the failed publish.
	split := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	require.NoError(t, os.WriteFile(split, []byte(`{"stale":true}`), 0o644))

	// The snapshot reverts, but dirty dependencies must block reactivation.
	eligible = []string{"br0"}
	applies := runner.applyCalls
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.False(t, d.planOn, "reverted snapshot restored jumps with dirty dependencies")
	require.True(t, d.dependenciesPending, "reverted snapshot restored jumps with dirty dependencies")
	require.Equal(t, applies, runner.applyCalls, "reverted snapshot restored jumps with dirty dependencies")
	d.checkFirewall(ctx, "watchdog")
	require.Equal(t, applies, runner.applyCalls, "firewall repair bypassed dirty dependencies")

	// A successful dependent republish is required before install.
	require.NoError(t, os.Remove(blocked))
	d.checkFirewallEvent(ctx, "netfilter_hook")
	require.False(t, d.dependenciesPending, "successful republish did not restore interception")
	require.True(t, d.planOn, "successful republish did not restore interception")
	require.Equal(t, applies+1, runner.applyCalls, "successful republish did not restore interception")
	raw, err := os.ReadFile(split)
	require.NoError(t, err, "partially updated rule-set was not republished")
	require.NotContains(t, string(raw), "stale", "partially updated rule-set was not republished")
}

func TestNeighborPublishFailureStaysDetachedUntilRepublish(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	const (
		clientMAC = "02:00:00:00:00:01"
		clientIP  = "192.168.77.10"
		arp       = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
`
	)
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Clients = []model.Client{{MAC: clientMAC, Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte("IP address HW type Flags HW address Mask Device\n"), 0o600))
	require.NoError(t, d.Apply(ctx, cfg))
	require.True(t, d.planOn, "initial plan is not active")
	applies := runner.applyCalls

	blocked := filepath.Join(d.opt.RuleSetDir, "clients-split.json")
	blockRuleSetDestination(t, blocked)
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	d.watch(ctx)
	require.NotContains(t, d.neighbors.Unique, clientMAC, "failed publication kept the unapplied neighbor snapshot")
	require.True(t, d.dependenciesPending, "partial publication did not stay detached")
	require.False(t, d.planOn, "partial publication did not stay detached")
	require.True(t, d.planPending, "partial publication did not stay detached")
	require.True(t, runner.missing, "partial publication did not stay detached")
	require.False(t, d.Status(ctx).Firewall, "firewall reported healthy while rule-sets are partially published")
	require.Equal(t, applies, runner.applyCalls, "partial publication installed firewall rules")
	d.checkFirewall(ctx, "watchdog")
	require.Equal(t, applies, runner.applyCalls, "firewall repair bypassed dirty dependencies")

	require.NoError(t, os.Remove(blocked))
	d.watch(ctx)
	require.False(t, d.dependenciesPending, "republish did not restore interception")
	require.True(t, d.planOn, "republish did not restore interception")
	require.False(t, d.planPending, "republish did not restore interception")
	require.Equal(t, applies+1, runner.applyCalls, "republish installed plans")
	require.Contains(t, d.neighbors.Unique, clientMAC, "republish did not adopt the new neighbor snapshot")
	raw, err := os.ReadFile(filepath.Join(d.opt.RuleSetDir, "clients-split.json"))
	require.NoError(t, err, "partially published rule-set was not rewritten")
	require.Contains(t, string(raw), clientIP+"/32", "partially published rule-set was not rewritten")
}

func TestApplyRejectsAmbiguousTopologyWithoutReplacingPlan(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.LAN.AdditionalInterfaces = []string{"br1"}
	cfg.DNS.Listen = "0.0.0.0:0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.0.0/16", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: topology.IngressSelection{Interfaces: []string{"br0", "br1"}}}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	accepted, plan := d.cfg, d.plan.Render()

	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{}, context.DeadlineExceeded
	}
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.168.77.53"}
	require.ErrorContains(t, d.Apply(ctx, draft), context.DeadlineExceeded.Error(), "ambiguous topology was accepted")
	require.Same(t, accepted, d.cfg, "rejected topology changed the working configuration or plan")
	require.Equal(t, plan, d.plan.Render(), "rejected topology changed the working configuration or plan")
	require.True(t, d.planOn, "rejected topology changed the working configuration or plan")
}

func TestApplyRollbackUsesFreshIngressEligibility(t *testing.T) {
	holdMemoryLimit(t)
	ctx := t.Context()
	cfg := quietConfig(t)
	cfg.LAN.Interface = "br0"
	cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.77.0/24", Mode: model.ModeSplit}}
	runner := &watchdogRunner{}
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), runner)
	t.Cleanup(d.shutdown)
	const arp = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
`
	require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(arp), 0o600))
	selection := topology.IngressSelection{Interfaces: []string{"br0"}}
	d.readTopology = func(*model.Config) (topology.Topology, error) {
		return topology.Topology{Ingress: selection}, nil
	}
	require.NoError(t, d.Apply(ctx, cfg))
	draft := d.Config()
	draft.LAN.AdditionalWANs = []string{"wan2"}
	runner.applyErr = errors.New("reject draft")
	runner.applyErrAt = runner.applyCalls + 1
	runner.onRestore = func(context.Context) {
		selection = topology.IngressSelection{
			Interfaces: []string{},
			Skipped:    []topology.IngressSkip{{Interface: "br0", Reason: "provider default route"}},
		}
	}
	require.ErrorIs(t, d.Apply(ctx, draft), runner.applyErr, "failing draft")
	require.Empty(t, d.Config().LAN.AdditionalWANs, "draft WAN exclusions became active")
	_, applied, ok, _ := d.AppliedIngress()
	require.True(t, ok, "rollback readmitted an ineligible interface or exposed its neighbors: %+v (known=%t)", applied, ok)
	require.Empty(t, applied.Interfaces, "rollback readmitted an ineligible interface: %+v", applied)
	require.NotEmpty(t, applied.Reason("br0"), "rollback readmitted an ineligible interface: %+v", applied)
	require.Empty(t, d.Devices(), "rollback exposed neighbors of ineligible interface")
	require.NotContains(t, runner.restoreInput, "-i br0 ", "rollback installed rules for ineligible interface")
}

func TestReadNeighborsUsesOnlyEligibleIngress(t *testing.T) {
	arp := filepath.Join(t.TempDir(), "arp")
	const rows = `IP address HW type Flags HW address Mask Device
192.168.77.10 0x1 0x2 02:00:00:00:00:01 * br0
192.168.78.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	require.NoError(t, os.WriteFile(arp, []byte(rows), 0o600))
	d := newMemoryDaemon(t, "", nil)
	d.opt.ARPPath = arp
	got := d.readNeighbors([]string{"br0"}, true)
	require.NotContains(t, got.Unique, "02:00:00:00:00:02", "snapshot includes an ineligible ingress: %+v", got)
	require.Equal(t, "192.168.77.10", got.Unique["02:00:00:00:00:01"].IP.String(), "snapshot includes an ineligible ingress: %+v", got)
}
