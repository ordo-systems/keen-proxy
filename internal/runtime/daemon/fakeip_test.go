package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/fakeip"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFakeIPEligibilityUsesInstalledSourcesAndProtectedDestinations(t *testing.T) {
	a := netip.MustParseAddr
	p := netip.MustParsePrefix
	state := fakeIPState{plan: netfilter.Plan{
		Interfaces:       []string{"lan0"},
		Sources:          []netip.Prefix{p("192.168.1.0/24"), p("192.168.2.12/32")},
		DNSBypassSources: []netip.Addr{a("192.168.1.20")},
		Excluded:         []netip.Addr{a("192.168.1.30")},
		ExcludedIngress: []netfilter.IngressSource{
			{IP: a("192.168.1.31"), Interface: "lan0"},
			{IP: a("192.168.1.32"), Interface: "guest0"},
		},
		Bypass:            append(netfilter.DefaultBypass(), p("203.0.113.11/32")),
		ProtectedPrefixes: []netip.Prefix{p("192.0.2.0/24")},
	}}
	for _, pair := range []struct {
		peer     string
		eligible bool
	}{
		{"192.168.1.21", true}, {"192.168.2.12", true}, {"192.168.1.20", false}, {"192.168.1.30", false}, {"192.168.2.9", false}, {"::1", false},
		{"192.168.1.31", false}, {"192.168.1.32", true},
	} {
		assert.Equal(t, pair.eligible, state.eligible(a(pair.peer)), "source %s eligible", pair.peer)
	}
	for _, pair := range []struct {
		addr    string
		allowed bool
	}{
		{"203.0.113.12", true}, {"203.0.113.11", false}, {"192.0.2.15", false}, {"198.18.0.1", false}, {"10.0.0.2", false}, {"::1", false},
	} {
		assert.Equal(t, pair.allowed, state.allowReal(a(pair.addr)), "real destination %s allowed", pair.addr)
	}
}

// Check the policy visible to the DNS frontend while the watchdog verifies a repair.
func TestFakeIPWaitsForFirewallRepairVerification(t *testing.T) {
	d, runner := eventDaemon(t, time.Hour)
	d.dns = dnsfront.New(dnsfront.Config{})
	t.Cleanup(func() { _ = d.dns.Close() })
	d.dnsBoundIfIndex, d.topology.PrimaryIfIndex = 12, 12
	d.eng.FakeIPRuntime.Path = filepath.Join(t.TempDir(), "aliases.db")
	payload := []byte(`{"dns":{"final":"local","servers":[{"type":"local","tag":"local"},{"type":"keenproxy-fakeip","tag":"mapping","names":["selected.test"]}]}}`)
	_, err := d.eng.Apply(payload)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.eng.Close() })
	peer := netip.MustParseAddr("192.168.1.2")
	d.plan.FakeIP = true
	d.plan.DNSPort = 53
	d.plan.Interfaces = []string{"lan0"}
	d.route.Interfaces = d.plan.Interfaces
	d.plan.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	probe := &fakeIPVerificationRunner{watchdogRunner: runner, duringCheck: func() {
		assert.Nil(t, d.clientFakeIP(peer).Address, "DNS could issue synthetic addresses before the repair was verified")
	}}
	d.opt.Firewall.Run = probe
	var event journal.FirewallEvent
	d.applyAndVerifyFirewall(t.Context(), &event)
	policy := d.clientFakeIP(peer)
	require.True(t, probe.checked, "repair did not verify and enable FakeIP: outcome=%q", event.Outcome)
	require.Equal(t, "restored", event.Outcome, "repair did not verify and enable FakeIP")
	require.NotNil(t, policy.Address, "repair did not verify and enable FakeIP")
	addr, ok := policy.Address("selected.test")
	require.True(t, ok, "verified repair did not activate selected aliases: %s", addr)
	require.True(t, fakeip.Prefix.Contains(addr), "verified repair did not activate selected aliases: %s", addr)
}

func TestFakeIPWatchdogFencesDNSUntilFirewallRecovers(t *testing.T) {
	const (
		offMAC  = "02:00:00:00:00:01"
		primary = "192.168.1.10"
		alias   = "192.168.1.11"
		realA   = "203.0.113.53"
	)
	for _, update := range []string{"neighbors", "topology"} {
		t.Run(update, func(t *testing.T) {
			d, runner := eventDaemon(t, time.Hour)
			d.opt.RuleSetDir = t.TempDir()
			d.eng.FakeIPRuntime.Path = filepath.Join(t.TempDir(), "aliases.db")
			d.cfg = quietConfig(t)
			// Exercise the real reconcile path with a portable core and DNS
			// sockets; the runner stands in for Linux TPROXY interception.
			d.cfg.Intercept.Mode = model.InterceptRedirect
			d.cfg.LAN.Interface = "lan0"
			d.cfg.Groups = []model.Group{{Name: "selected", Target: model.TargetDirect, FakeIP: true, Entries: []string{"selected.test"}}}
			d.cfg.Networks = []model.Network{{Name: "LAN", CIDR: "192.168.1.0/24", Mode: model.ModeSplit}}
			d.cfg.Clients = []model.Client{{MAC: offMAC, Mode: model.ModeOff}}
			topo := topology.Topology{
				PrimaryIfIndex: 12,
				Ingress:        topology.IngressSelection{Interfaces: d.cfg.LAN.IngressInterfaces()},
			}
			d.topology, d.dnsBoundIfIndex = topo, topo.PrimaryIfIndex
			d.readTopology = func(*model.Config) (topology.Topology, error) { return topo, nil }
			writeARP := func(withAlias bool) {
				t.Helper()
				table := "IP address HW type Flags HW address Mask Device\n"
				if withAlias {
					table += alias + " 0x1 0x2 " + offMAC + " * lan0\n"
				}
				table += primary + " 0x1 0x2 " + offMAC + " * lan0\n"
				require.NoError(t, os.WriteFile(d.opt.ARPPath, []byte(table), 0o600))
			}
			writeARP(false)
			d.neighbors = d.readNeighbors(topo.Ingress.Interfaces, false)
			out, err := d.compileLocked(nil)
			require.NoError(t, err)
			d.plan = out.Plan
			t.Cleanup(d.shutdown)
			_, err = d.applyCoreLocked(t.Context(), out.SingBox)
			require.NoError(t, err)
			upstream, _ := startTestUDPUpstream(t, map[string]string{"selected.test": realA})
			resolver, err := model.ParseUpstream(upstream)
			require.NoError(t, err)
			peers := []netip.Addr{netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr(primary), netip.MustParseAddr(alias)}
			var requestPeer atomic.Int32
			d.dns = dnsfront.New(dnsfront.Config{
				Listen:    d.cfg.DNS.Listen,
				Admission: &d.dnsAdmission,
				Upstreams: []model.Upstream{resolver},
				FakeIP: func(netip.Addr) dnsfront.FakeIPPolicy {
					// The ordinary socket uses a loopback transport in this test.
					return d.clientFakeIP(peers[requestPeer.Load()])
				},
			})
			require.NoError(t, d.dns.Start())
			require.NoError(t, d.installFirewall(t.Context()))
			d.dnsAdmission.Resume()
			assertDNS := func(phase string, want int, aliasOff bool) {
				t.Helper()
				client := &dns.Client{Timeout: time.Second}
				for i, wantFake := range []bool{true, false, !aliasOff} {
					peer := peers[i]
					requestPeer.Store(int32(i))
					resp, _, err := client.ExchangeContext(t.Context(), new(dns.Msg).SetQuestion("selected.test.", dns.TypeA), d.dns.Addr())
					if !assert.NoError(t, err, "%s: %s: want %s, got %v", phase, peer, dns.RcodeToString[want], resp) ||
						!assert.Equal(t, want, resp.Rcode, "%s: %s: want %s, got %v", phase, peer, dns.RcodeToString[want], resp) {
						continue
					}
					if want != dns.RcodeSuccess {
						assert.Empty(t, resp.Answer, "%s: %s: suspended DNS returned answers", phase, peer)
						continue
					}
					if len(resp.Answer) == 1 {
						if a, ok := resp.Answer[0].(*dns.A); ok {
							addr, valid := netip.AddrFromSlice(a.A)
							if (wantFake && valid && fakeip.Prefix.Contains(addr.Unmap())) ||
								(!wantFake && a.A.String() == realA) {
								continue
							}
						}
					}
					assert.Failf(t, "unexpected A answer", "%s: %s: expected one A answer (synthetic=%t), got %v", phase, peer, wantFake, resp.Answer)
				}
			}
			changeSnapshot := func(protected string, withAlias bool) {
				if update == "neighbors" {
					writeARP(withAlias)
				} else {
					topo.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix(protected)}
				}
			}
			assertDNS("before update", dns.RcodeSuccess, false)
			runner.onRestore = func(context.Context) { assertDNS("during restore", dns.RcodeServerFailure, false) }
			runner.applyErr = errors.New("synthetic restore failure")
			changeSnapshot("192.0.2.0/24", true)
			d.watch(t.Context())
			require.Equal(t, 2, runner.applyCalls, "watchdog did not attempt the runtime install")
			assertDNS("after failed restore", dns.RcodeServerFailure, false)

			runner.applyErr = nil
			d.watch(t.Context())
			require.Equal(t, 3, runner.applyCalls, "watchdog did not retry the runtime install")
			assertDNS("after verified retry", dns.RcodeSuccess, update == "neighbors")

			changeSnapshot("198.51.100.0/24", false)
			d.watch(t.Context())
			require.Equal(t, 4, runner.applyCalls, "watchdog did not apply the next runtime install")
			assertDNS("after verified update", dns.RcodeSuccess, false)

			if update == "topology" {
				runner.onRestore = func(context.Context) {
					assert.Nil(t, d.dns, "FakeIP could still answer while removing the now-ineligible ingress")
					assert.Nil(t, d.clientFakeIP(peers[0]).Address, "FakeIP could still answer while removing the now-ineligible ingress")
				}
				topo.PrimaryIfIndex = 0
				topo.Ingress = topology.IngressSelection{
					Interfaces: []string{},
					Skipped:    []topology.IngressSkip{{Interface: "lan0", Reason: "provider default route"}},
				}
				d.checkFirewallEvent(t.Context(), "netfilter_hook")
				_, applied, ok, _ := d.AppliedIngress()
				require.True(t, ok, "ineligible LAN still had FakeIP interception or DNS: ingress=%+v", applied)
				require.Empty(t, applied.Interfaces, "ineligible LAN still had FakeIP interception or DNS: ingress=%+v", applied)
				require.NotEmpty(t, applied.Reason("lan0"), "ineligible LAN still had FakeIP interception or DNS: ingress=%+v", applied)
				require.Empty(t, d.Status(t.Context()).DNS, "ineligible LAN still had FakeIP interception or DNS: ingress=%+v", applied)
				require.Nil(t, d.clientFakeIP(peers[0]).Address, "ineligible LAN still had FakeIP interception or DNS: ingress=%+v", applied)
				require.Contains(t, runner.restoreInput, "-d 198.18.0.0/15 -j REJECT", "ineligible LAN lost the pool fence")
				require.NotContains(t, runner.restoreInput, "-i lan0 ", "ineligible LAN retained interception")
			}
		})
	}
}

func TestFakeIPPendingDNSRebindRepairsOnlyPoolGuard(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	var logs bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.plan.FakeIP = true
	d.planOn = true
	d.cfg.LAN.Interface = "kp-test-missing"
	d.cfg.Groups = []model.Group{{Target: model.TargetDirect, FakeIP: true, Entries: []string{"selected.test"}}}
	d.dns = dnsfront.New(dnsfront.Config{})
	d.dnsBoundIfIndex = 42
	d.fakeIP.Store(&fakeIPState{})
	for _, index := range []int{0, 0, 43} {
		// First the device is absent and firmware removed the entire chain.
		// On the next event the listener cannot bind and only the fence is gone.
		runner := &fakeIPPoolGuardRunner{t: t, chain: index != 0, jump: index != 0}
		d.opt.Firewall.Run = runner
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			return topology.Topology{PrimaryIfIndex: index}, nil
		}
		d.checkFirewallEvent(t.Context(), "netfilter_hook")
		require.True(t, runner.reject, "index %d: owned pool rejection not verified", index)
		require.True(t, runner.jump, "index %d: FORWARD jump not verified", index)
		require.True(t, runner.verified, "index %d: owned pool guard not verified", index)
		require.Nil(t, d.dns, "stale DNS listeners survived device removal")
		require.Nil(t, d.fakeIP.Load(), "synthetic admission survived device removal")
		require.True(t, d.dnsResumeAfterFirewall, "stale DNS admission state survived device removal")
		require.Zero(t, d.dnsBoundIfIndex, "stale bound ifindex survived device removal")
		require.True(t, d.planOn, "pool firewall was discarded")
		require.True(t, d.planPending, "device recovery was not scheduled")
		require.True(t, d.dependenciesPending, "device recovery was not scheduled")
	}
	got := logs.String()
	require.Equal(t, 1, strings.Count(got, "primary LAN interface missing; FakeIP DNS fenced"), "missing-device diagnostic was absent or repeated: %s", got)
	require.Contains(t, got, "interface=kp-test-missing", "missing-device diagnostic was absent or repeated")
}

func TestFakeIPBoundDNSStaysFencedAcrossFailedInstallAndRetry(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	d.plan.FakeIP = true
	d.plan.DNSPort = 53
	d.dnsBoundIfIndex, d.topology.PrimaryIfIndex = 43, 43
	d.topology.Ingress.Interfaces = d.plan.Interfaces
	d.dns = dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0", Admission: &d.dnsAdmission})
	require.NoError(t, d.dns.Start())
	t.Cleanup(func() { _ = d.dns.Close() })
	d.dnsAdmission.Resume()
	d.fenceFakeIPRecoveryLocked() // Both sockets are now bound, but not admitted.
	runner := &fakeIPRecoveryRunner{
		guard: fakeIPPoolGuardRunner{t: t, chain: true, reject: true, jump: true},
		full:  watchdogRunner{missing: true, dropAfterInsert: true},
	}
	d.opt.Firewall.Run = runner
	require.ErrorContains(t, d.installFirewall(t.Context()), "verify FakeIP interception", "full firewall verification failed to notice a lost redirect")
	d.discardUnsafePlanLocked(t.Context())
	require.True(t, runner.detachedRedirect, "stale redirects were not detached")
	require.True(t, runner.guard.reject, "the pool guard was removed")
	require.True(t, runner.guard.jump, "the pool guard was removed")
	// Firmware rebuild can remove the guard between attempts while the
	// next topology snapshot is unavailable or still needs a detach retry.
	for _, pendingDetach := range []bool{false, true} {
		runner.guard = fakeIPPoolGuardRunner{t: t}
		d.planDetachPending = pendingDetach
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			return topology.Topology{}, errors.New("topology temporarily unavailable")
		}
		_, ok := d.refreshTopologyLocked(t.Context())
		require.False(t, ok, "pending detach %t: unexpected topology refresh success", pendingDetach)
		require.True(t, runner.guard.verified, "pending detach %t: recovery did not restore the pool guard", pendingDetach)
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) { return d.topology, nil }
	runner.guard = fakeIPPoolGuardRunner{t: t}
	_, ok := d.refreshTopologyLocked(t.Context())
	require.True(t, ok, "bound-socket retry did not reconcile the independent guard before a full install")
	require.True(t, runner.guard.verified, "bound-socket retry did not reconcile the independent guard before a full install")
	require.Equal(t, 1, runner.full.applyCalls, "bound-socket retry did not reconcile the independent guard before a full install")
	q := new(dns.Msg).SetQuestion("selected.test.", dns.TypeA)
	resp, _, err := (&dns.Client{Timeout: time.Second}).ExchangeContext(t.Context(), q, d.dns.Addr())
	require.NoError(t, err, "DNS admitted before the full plan passed verification: %v", resp)
	require.Equal(t, dns.RcodeServerFailure, resp.Rcode, "DNS admitted before the full plan passed verification: %v", resp)
	require.Nil(t, d.fakeIP.Load(), "DNS admitted before the full plan passed verification")
}

type fakeIPRecoveryRunner struct {
	guard            fakeIPPoolGuardRunner
	full             watchdogRunner
	detachedRedirect bool
}

func (r *fakeIPRecoveryRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && args[2] == "filter" && (args[4] == netfilter.ChainQUIC || args[len(args)-1] == netfilter.ChainQUIC) {
		return r.guard.Run(ctx, input, name, args...)
	}
	if name == "iptables" && args[3] == "-D" && args[len(args)-1] == netfilter.ChainTCP {
		r.detachedRedirect = true
	}
	return r.full.Run(ctx, input, name, args...)
}

type fakeIPPoolGuardRunner struct {
	t                            *testing.T
	chain, reject, jump          bool
	checkedAfterInsert, verified bool
}

func (r *fakeIPPoolGuardRunner) Run(_ context.Context, input, name string, args ...string) error {
	r.t.Helper()
	require.Equal(r.t, "iptables", name, "pending DNS rebind touched more than the filter pool guard: %s %v", name, args)
	require.Empty(r.t, input, "pending DNS rebind touched more than the filter pool guard: %s %v", name, args)
	require.GreaterOrEqual(r.t, len(args), 4, "pending DNS rebind touched more than the filter pool guard: %s %v", name, args)
	require.Equal(r.t, "-w -t filter", strings.Join(args[:3], " "), "pending DNS rebind touched more than the filter pool guard: %s %v", name, args)
	missing := &exec.ExitError{Stderr: []byte("Bad rule (does a matching rule exist in that chain?)")}
	switch strings.Join(args[3:], " ") {
	case "-C KEENPROXY_QUIC -d 198.18.0.0/15 -j REJECT":
		if !r.reject {
			return missing
		}
		r.checkedAfterInsert = r.jump
	case "-S KEENPROXY_QUIC":
		if !r.chain {
			return missing
		}
	case "-N KEENPROXY_QUIC":
		if r.chain {
			return errors.New("test runner: chain already exists")
		}
		r.chain = true
	case "-I KEENPROXY_QUIC 1 -d 198.18.0.0/15 -j REJECT":
		require.True(r.t, r.chain, "inserted rejection before creating the chain")
		r.reject = true
	case "-C FORWARD -j KEENPROXY_QUIC":
		if !r.jump {
			return missing
		}
		r.verified = r.checkedAfterInsert
	case "-I FORWARD 1 -j KEENPROXY_QUIC":
		require.True(r.t, r.reject, "installed jump before the owned chain rejected the pool")
		r.jump = true
	default:
		require.FailNowf(r.t, "unexpected pool guard command", "%v", args)
	}
	return nil
}

type fakeIPVerificationRunner struct {
	*watchdogRunner
	duringCheck func()
	checked     bool
}

func (r *fakeIPVerificationRunner) Run(ctx context.Context, input, name string, args ...string) error {
	if name == "iptables" && args[3] == "-C" && args[len(args)-1] == netfilter.ChainTCP && !r.missing {
		r.checked = true
		r.duringCheck()
	}
	return r.watchdogRunner.Run(ctx, input, name, args...)
}

func TestFakeIPResolutionGuard(t *testing.T) {
	const name = "recovery.invalid."
	ip := netip.MustParseAddr("192.0.2.71")
	peer := netip.MustParseAddrPort("198.51.100.12:12401")
	upstream := model.Upstream{Kind: model.UpstreamUDP, Host: "192.0.2.53", Port: 53}
	for _, tt := range []struct {
		name                               string
		inactive, protected, replace, peer bool
		wantErr                            string
		wantDial                           int
	}{
		{name: "inactive policy", inactive: true, wantErr: "FakeIP DNS policy is not active"},
		{name: "stable policy", wantDial: 1},
		{name: "protected destination", protected: true, wantDial: 1, wantErr: "FakeIP destination has no eligible IPv4 answer"},
		{name: "replaced during resolution", replace: true, wantDial: 1, wantErr: "FakeIP DNS policy changed during resolution"},
		{name: "metadata identifies blocked peer", peer: true, wantErr: "FakeIP real resolution failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// A zero generation requires no running engine. The configured
			// upstream always uses the existing socketless reply fixture.
			generation := engine.Generation{}
			d := &Daemon{}
			state := &fakeIPState{generation: generation}
			dial := probeResolutionReply(t, name, ip, 60)
			dialCalls := 0
			cfg := dnsfront.Config{
				Upstreams: []model.Upstream{upstream},
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					dialCalls++
					assert.Equal(t, generation, ctx.Value(fakeIPGenerationKey{}), "fake dial generation")
					return dial(ctx, network, address)
				},
				OnRoute: func(string) {
					if tt.replace {
						replacement := *state
						d.fakeIP.Store(&replacement)
					}
				},
			}
			ctx := t.Context()
			var blockedPeer string
			if tt.peer {
				ctx = adapter.WithContext(ctx, &adapter.InboundContext{Source: M.Socksaddr{Addr: peer.Addr(), Port: peer.Port()}})
				cfg.ClientIPUpstream = &upstream
				cfg.Blocked = func(string) bool { return true }
				cfg.OnBlock = func(_, client, _ string) { blockedPeer = client }
			}
			state.resolver = dnsfront.New(cfg)
			t.Cleanup(func() { _ = state.resolver.Close() })
			if tt.protected {
				state.plan.ProtectedPrefixes = []netip.Prefix{netip.PrefixFrom(ip, 32)}
			}
			if !tt.inactive {
				d.fakeIP.Store(state)
			}

			q := new(dns.Msg).SetQuestion(name, dns.TypeA)
			resp, err := d.resolveFakeIP(ctx, generation, q)
			assert.Equal(t, tt.wantDial, dialCalls, "fake dials")
			if tt.peer {
				assert.Equal(t, peer.String(), blockedPeer, "blocked peer")
			}
			if tt.wantErr != "" {
				assert.Nil(t, resp, "want no reply")
				assert.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err, "stable policy returned %v", resp)
			require.NotNil(t, resp, "stable policy returned nil reply")
			require.Equal(t, q.Id, resp.Id, "stable policy reply ID")
			require.Equal(t, dns.RcodeSuccess, resp.Rcode, "stable policy rcode")
			require.Len(t, resp.Answer, 1, "stable policy answer count")
			a, ok := resp.Answer[0].(*dns.A)
			if assert.True(t, ok, "stable policy answer = %v, want %s A %s", resp.Answer[0], name, ip) {
				assert.Equal(t, name, a.Hdr.Name)
				assert.Equal(t, ip.String(), a.A.String())
			}
		})
	}
}
