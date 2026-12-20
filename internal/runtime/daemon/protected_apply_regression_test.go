package daemon

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

func TestProtectedApplyRestartDeferralKeepsActiveDependencies(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.DNS.FirefoxCanary = true
	cfg.System.MemoryLimitMiB = new(model.MemoryLimitMiB(250))
	runner := &watchdogRunner{missing: true}
	d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
	t.Cleanup(d.shutdown)
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	before := d.Config()
	dnsAddr := d.Status(t.Context()).DNS
	generation := d.eng.Generation()

	next := d.Config()
	next.Intercept.TCPPort = freeRedirectTCPPort(t)
	next.DNS.FirefoxCanary = false
	next.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	busy := engine.WithRestartGate(t.Context(), func() bool { return false })
	if err := d.Apply(busy, next); !errors.Is(err, engine.ErrRestartDeferred) {
		t.Fatalf("busy Apply returned %v, want restart deferral", err)
	}

	requireLimit(t, 250*memoryMiB)
	if got := d.Config(); got.Revision != before.Revision || got.Intercept.TCPPort != before.Intercept.TCPPort {
		t.Fatalf("deferral changed the committed config: revision=%q TCP port=%d", got.Revision, got.Intercept.TCPPort)
	}
	if runner.applyCalls != 1 || d.eng.Generation() != generation {
		t.Fatalf("deferral replaced active interception: firewall installs=%d, core restarted=%t",
			runner.applyCalls, d.eng.Generation() != generation)
	}
	client := &dns.Client{Net: "tcp", Timeout: time.Second}
	res, _, err := client.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA), dnsAddr)
	if err != nil || res.Rcode != dns.RcodeNameError {
		t.Fatalf("old DNS policy no longer admitted queries after deferral: response=%v err=%v", res, err)
	}
}

func TestProtectedApplyReleasesNativeRouteOnlyAfterCommit(t *testing.T) {
	for _, tt := range []struct {
		name        string
		failCommit  bool
		failRelease bool
		want        []string
	}{
		{name: "committed", want: []string{"commit", "release"}},
		{name: "rejected commit", failCommit: true, want: []string{"commit", "commit", "release"}},
		{name: "failed release", failRelease: true, want: []string{"commit", "release", "commit", "release"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			holdMemoryLimit(t)
			ctx := t.Context()
			// Reserve DNS on both transports before selecting the redirect range.
			udp, tcp := listenDNSPair(t)
			defer udp.Close()
			defer tcp.Close()
			cfg := quietConfig(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.LAN.Interface = "br-lan"
			cfg.DNS.Listen = tcp.Addr().String()
			runner := &nativeLifecycleRunner{dnsPort: netip.MustParseAddrPort(cfg.DNS.Listen).Port()}
			d := newMemoryDaemon(t, filepath.Join(t.TempDir(), "config.yaml"), runner)
			d.opt.Firewall.IPTables = filepath.Join(t.TempDir(), "no-iptables")
			d.runCtx = ctx
			t.Cleanup(d.shutdown)
			if err := errors.Join(udp.Close(), tcp.Close()); err != nil {
				t.Fatal(err)
			}
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}

			// A prior native redirect commit can still hold a TPROXY lease
			// when route cleanup failed. Model that kernel boundary directly.
			failure := errors.New("synthetic native transition failure")
			var events []string
			var releases int
			d.route = netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
			d.routeReleasePending = true
			d.routeRelease = func() error {
				events = append(events, "release")
				releases++
				if tt.failRelease && releases == 1 {
					return failure
				}
				return nil
			}
			runner.onCommit = func(string) {
				events = append(events, "commit")
				runner.commitErr = nil
				if tt.failCommit && runner.nftCommits == 2 {
					runner.commitErr = failure
				}
			}
			before := d.Config()
			next := d.Config()
			next.DNS.FirefoxCanary = !before.DNS.FirefoxCanary
			err := d.Apply(ctx, next)
			if !slices.Equal(events, tt.want) {
				t.Errorf("kernel operations = %v, want %v", events, tt.want)
			}
			got := d.Config()
			if tt.failCommit || tt.failRelease {
				var rollback *ApplyRollbackError
				if !errors.Is(err, failure) || errors.As(err, &rollback) {
					t.Errorf("Apply returned %v, want original failure with successful rollback", err)
				}
				if errors.Is(err, errInstallInterception) != tt.failCommit {
					t.Errorf("Apply misclassified the failure: %v", err)
				}
				if got.Revision != before.Revision || got.DNS.FirefoxCanary != before.DNS.FirefoxCanary {
					t.Error("failed Apply advanced the committed DNS policy")
				}
			} else if err != nil || got.Revision == before.Revision || got.DNS.FirefoxCanary != next.DNS.FirefoxCanary {
				t.Errorf("Apply did not commit the new DNS policy: %v", err)
			}
			if got := d.FirewallStatus(ctx); got.State != "active" || d.routeRelease != nil || d.routeReleasePending {
				t.Errorf("native firewall or route lease did not settle: state=%s route release pending=%t", got.State, d.routeReleasePending)
			}
		})
	}
}
