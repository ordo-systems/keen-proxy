package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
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
		if got := state.eligible(a(pair.peer)); got != pair.eligible {
			t.Errorf("source %s eligible: %t", pair.peer, got)
		}
	}
	for _, pair := range []struct {
		addr    string
		allowed bool
	}{
		{"203.0.113.12", true}, {"203.0.113.11", false}, {"192.0.2.15", false}, {"198.18.0.1", false}, {"10.0.0.2", false}, {"::1", false},
	} {
		if got := state.allowReal(a(pair.addr)); got != pair.allowed {
			t.Errorf("real destination %s allowed: %t", pair.addr, got)
		}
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
	if _, err := d.eng.Apply(payload); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.eng.Close() })
	peer := netip.MustParseAddr("192.168.1.2")
	d.plan.FakeIP = true
	d.plan.DNSPort = 53
	d.plan.Interfaces = []string{"lan0"}
	d.plan.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	probe := &fakeIPVerificationRunner{watchdogRunner: runner, duringCheck: func() {
		if d.clientFakeIP(peer).Address != nil {
			t.Error("DNS could issue synthetic addresses before the repair was verified")
		}
	}}
	d.opt.Firewall.Run = probe
	var event journal.FirewallEvent
	d.applyAndVerifyFirewall(t.Context(), &event)
	policy := d.clientFakeIP(peer)
	if !probe.checked || event.Outcome != "restored" || policy.Address == nil {
		t.Fatalf("repair did not verify and enable FakeIP: checked=%t, outcome=%q", probe.checked, event.Outcome)
	}
	if addr, ok := policy.Address("selected.test"); !ok || !fakeip.Prefix.Contains(addr) {
		t.Fatalf("verified repair did not activate selected aliases: %s", addr)
	}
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
				if err := os.WriteFile(d.opt.ARPPath, []byte(table), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			writeARP(false)
			d.neighbors = d.readNeighbors(topo.Ingress.Interfaces, false)
			out, err := d.compileLocked(nil)
			if err != nil {
				t.Fatal(err)
			}
			d.plan = out.Plan
			t.Cleanup(d.shutdown)
			if _, err := d.applyCoreLocked(t.Context(), out.SingBox); err != nil {
				t.Fatal(err)
			}
			upstream, _ := startTestUDPUpstream(t, map[string]string{"selected.test": realA})
			resolver, err := model.ParseUpstream(upstream)
			if err != nil {
				t.Fatal(err)
			}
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
			if err := d.dns.Start(); err != nil {
				t.Fatal(err)
			}
			if err := d.installFirewall(t.Context()); err != nil {
				t.Fatal(err)
			}
			d.dnsAdmission.Resume()
			assertDNS := func(phase string, want int, aliasOff bool) {
				t.Helper()
				client := &dns.Client{Timeout: time.Second}
				for i, wantFake := range []bool{true, false, !aliasOff} {
					peer := peers[i]
					requestPeer.Store(int32(i))
					resp, _, err := client.ExchangeContext(t.Context(), new(dns.Msg).SetQuestion("selected.test.", dns.TypeA), d.dns.Addr())
					if err != nil || resp.Rcode != want {
						t.Errorf("%s: %s: want %s, got %v (%v)", phase, peer, dns.RcodeToString[want], resp, err)
						continue
					}
					if want != dns.RcodeSuccess {
						if len(resp.Answer) != 0 {
							t.Errorf("%s: %s: suspended DNS returned answers: %v", phase, peer, resp.Answer)
						}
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
					t.Errorf("%s: %s: expected one A answer (synthetic=%t), got %v", phase, peer, wantFake, resp.Answer)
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
			if runner.applyCalls != 2 {
				t.Fatalf("watchdog did not attempt the runtime install: %d restores", runner.applyCalls)
			}
			assertDNS("after failed restore", dns.RcodeServerFailure, false)

			runner.applyErr = nil
			d.watch(t.Context())
			if runner.applyCalls != 3 {
				t.Fatalf("watchdog did not retry the runtime install: %d restores", runner.applyCalls)
			}
			assertDNS("after verified retry", dns.RcodeSuccess, update == "neighbors")

			changeSnapshot("198.51.100.0/24", false)
			d.watch(t.Context())
			if runner.applyCalls != 4 {
				t.Fatalf("watchdog did not apply the next runtime install: %d restores", runner.applyCalls)
			}
			assertDNS("after verified update", dns.RcodeSuccess, false)

			if update == "topology" {
				runner.onRestore = func(context.Context) {
					if d.dns != nil || d.clientFakeIP(peers[0]).Address != nil {
						t.Error("FakeIP could still answer while removing the now-ineligible ingress")
					}
				}
				topo.PrimaryIfIndex = 0
				topo.Ingress = topology.IngressSelection{
					Interfaces: []string{},
					Skipped:    []topology.IngressSkip{{Interface: "lan0", Reason: "provider default route"}},
				}
				d.checkFirewallEvent(t.Context(), "netfilter_hook")
				_, applied, ok, _ := d.AppliedIngress()
				if !ok || len(applied.Interfaces) != 0 || applied.Reason("lan0") == "" ||
					d.Status(t.Context()).DNS != "" || d.clientFakeIP(peers[0]).Address != nil {
					t.Fatalf("ineligible LAN still had FakeIP interception or DNS: ingress=%+v known=%t", applied, ok)
				}
				if !strings.Contains(runner.restoreInput, "-d 198.18.0.0/15 -j REJECT") || strings.Contains(runner.restoreInput, "-i lan0 ") {
					t.Fatalf("ineligible LAN lost the pool fence or retained interception:\n%s", runner.restoreInput)
				}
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
		if !runner.reject || !runner.jump || !runner.verified {
			t.Fatalf("index %d: owned pool rejection and FORWARD jump not verified", index)
		}
		if d.dns != nil || d.fakeIP.Load() != nil || !d.dnsResumeAfterFirewall || d.dnsBoundIfIndex != 0 {
			t.Fatal("stale DNS listeners or synthetic admission survived device removal")
		}
		if !d.planOn || !d.planPending || !d.dependenciesPending {
			t.Fatal("pool firewall was discarded or device recovery was not scheduled")
		}
	}
	if got := logs.String(); strings.Count(got, "primary LAN interface missing; FakeIP DNS fenced") != 1 ||
		!strings.Contains(got, "interface=kp-test-missing") {
		t.Fatalf("missing-device diagnostic was absent or repeated: %s", got)
	}
}

func TestFakeIPBoundDNSStaysFencedAcrossFailedInstallAndRetry(t *testing.T) {
	d, _ := eventDaemon(t, time.Hour)
	d.plan.FakeIP = true
	d.plan.DNSPort = 53
	d.dnsBoundIfIndex, d.topology.PrimaryIfIndex = 43, 43
	d.topology.Ingress.Interfaces = d.plan.Interfaces
	d.dns = dnsfront.New(dnsfront.Config{Listen: "127.0.0.1:0", Admission: &d.dnsAdmission})
	if err := d.dns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.dns.Close() })
	d.dnsAdmission.Resume()
	d.fenceFakeIPRecoveryLocked() // Both sockets are now bound, but not admitted.
	runner := &fakeIPRecoveryRunner{
		guard: fakeIPPoolGuardRunner{t: t, chain: true, reject: true, jump: true},
		full:  watchdogRunner{missing: true, dropAfterInsert: true},
	}
	d.opt.Firewall.Run = runner
	if err := d.installFirewall(t.Context()); err == nil || !strings.Contains(err.Error(), "verify FakeIP interception") {
		t.Fatalf("full firewall verification failed to notice a lost redirect: %v", err)
	}
	d.discardUnsafePlanLocked(t.Context())
	if !runner.detachedRedirect || !runner.guard.reject || !runner.guard.jump {
		t.Fatal("stale redirects were not detached, or the pool guard was removed")
	}
	// Firmware rebuild can remove the guard between attempts while the
	// next topology snapshot is unavailable or still needs a detach retry.
	for _, pendingDetach := range []bool{false, true} {
		runner.guard = fakeIPPoolGuardRunner{t: t}
		d.planDetachPending = pendingDetach
		d.readTopology = func(*model.Config) (topology.Topology, error) {
			return topology.Topology{}, errors.New("topology temporarily unavailable")
		}
		if _, ok := d.refreshTopologyLocked(t.Context()); ok || !runner.guard.verified {
			t.Fatalf("pending detach %t: recovery did not restore the pool guard", pendingDetach)
		}
	}
	d.readTopology = func(*model.Config) (topology.Topology, error) { return d.topology, nil }
	runner.guard = fakeIPPoolGuardRunner{t: t}
	if _, ok := d.refreshTopologyLocked(t.Context()); !ok || !runner.guard.verified || runner.full.applyCalls != 1 {
		t.Fatal("bound-socket retry did not reconcile the independent guard before a full install")
	}
	q := new(dns.Msg).SetQuestion("selected.test.", dns.TypeA)
	resp, _, err := (&dns.Client{Timeout: time.Second}).ExchangeContext(t.Context(), q, d.dns.Addr())
	if err != nil || resp.Rcode != dns.RcodeServerFailure || d.fakeIP.Load() != nil {
		t.Fatalf("DNS admitted before the full plan passed verification: %v, %v", resp, err)
	}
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
	if name != "iptables" || input != "" || len(args) < 4 || strings.Join(args[:3], " ") != "-w -t filter" {
		r.t.Fatalf("pending DNS rebind touched more than the filter pool guard: %s %v", name, args)
	}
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
		if !r.chain {
			r.t.Fatal("inserted rejection before creating the chain")
		}
		r.reject = true
	case "-C FORWARD -j KEENPROXY_QUIC":
		if !r.jump {
			return missing
		}
		r.verified = r.checkedAfterInsert
	case "-I FORWARD 1 -j KEENPROXY_QUIC":
		if !r.reject {
			r.t.Fatal("installed jump before the owned chain rejected the pool")
		}
		r.jump = true
	default:
		r.t.Fatalf("unexpected pool guard command: %v", args)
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
