package daemon

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	require.NoError(t, d.Apply(t.Context(), cfg))
	before := d.Config()
	dnsAddr := d.Status(t.Context()).DNS
	generation := d.eng.Generation()

	next := d.Config()
	next.Intercept.TCPPort = freeRedirectTCPPort(t)
	next.DNS.FirefoxCanary = false
	next.System.MemoryLimitMiB = new(model.MemoryLimitMiB(400))
	busy := engine.WithRestartGate(t.Context(), func() bool { return false })
	require.ErrorIs(t, d.Apply(busy, next), engine.ErrRestartDeferred, "busy Apply")

	requireLimit(t, 250*memoryMiB)
	got := d.Config()
	require.Equal(t, before.Revision, got.Revision, "deferral changed the committed config")
	require.Equal(t, before.Intercept.TCPPort, got.Intercept.TCPPort, "deferral changed the committed config")
	require.Equal(t, 1, runner.applyCalls, "deferral replaced active interception")
	require.True(t, d.eng.Generation() == generation, "deferral restarted core")
	client := &dns.Client{Net: "tcp", Timeout: time.Second}
	res, _, err := client.Exchange(new(dns.Msg).SetQuestion("use-application-dns.net.", dns.TypeAAAA), dnsAddr)
	require.NoError(t, err, "old DNS policy no longer admitted queries after deferral")
	require.Equal(t, dns.RcodeNameError, res.Rcode, "old DNS policy no longer admitted queries after deferral: response=%v", res)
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
			require.NoError(t, errors.Join(udp.Close(), tcp.Close()))
			require.NoError(t, d.Apply(ctx, cfg))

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
			assert.Equal(t, tt.want, events, "kernel operations")
			got := d.Config()
			if tt.failCommit || tt.failRelease {
				var rollback *ApplyRollbackError
				assert.ErrorIs(t, err, failure, "Apply should return original failure")
				assert.False(t, errors.As(err, &rollback), "Apply should roll back cleanly, got %v", err)
				if tt.failCommit {
					assert.ErrorIs(t, err, errInstallInterception, "Apply misclassified the failure")
				} else {
					assert.NotErrorIs(t, err, errInstallInterception, "Apply misclassified the failure")
				}
				assert.Equal(t, before.Revision, got.Revision, "failed Apply advanced the committed DNS policy")
				assert.Equal(t, before.DNS.FirefoxCanary, got.DNS.FirefoxCanary, "failed Apply advanced the committed DNS policy")
			} else {
				assert.NoError(t, err, "Apply did not commit the new DNS policy")
				assert.NotEqual(t, before.Revision, got.Revision, "Apply did not commit the new DNS policy")
				assert.Equal(t, next.DNS.FirefoxCanary, got.DNS.FirefoxCanary, "Apply did not commit the new DNS policy")
			}
			assert.Equal(t, "active", d.FirewallStatus(ctx).State, "native firewall did not settle")
			assert.Nil(t, d.routeRelease, "route lease did not settle")
			assert.False(t, d.routeReleasePending, "route lease release still pending")
		})
	}
}
