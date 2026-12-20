package daemon

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func TestApplyTopologyEntryConfirmation(t *testing.T) {
	const consent = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const stale = `lan.confirmed_lans: confirmation for "br-work" is no longer current; reload interfaces and confirm again`
	const scopeConflict = "disable openwrt_scope before switching to nftables"
	for _, tt := range []struct {
		name                string
		save, stale, reject bool
		want                []string
		reason              string
	}{
		{name: "stale evidence precedes backend rejection", save: true, stale: true, reject: true, want: []string{"read"}, reason: stale},
		{name: "backend rejection follows confirmed authority", save: true, reject: true, want: []string{"read"}, reason: scopeConflict},
		{name: "confirmed snapshot supersedes startup snapshot", save: true, want: []string{"read", "route"}},
		{name: "saved activation uses startup snapshot", want: []string{"route"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, cfg := applyEntryFixture(t)
			cfg.Firewall.Backend = model.FirewallBackendNFTables
			cfg.Intercept.Mode = model.InterceptTProxy
			cfg.LAN.AdditionalInterfaces = []string{"br-work"}
			cfg.LAN.ConfirmedLANs = map[string]string{"br-work": consent}
			d.scopeMayExist = tt.reject
			d.apply.startupBlocked = make(chan struct{})
			startup := topology.Topology{PrimaryIfIndex: 12, Ingress: topology.IngressSelection{Interfaces: []string{"br-saved"}}}
			d.apply.startupTopology = &startup
			confirmed := topology.Topology{
				PrimaryIfIndex: 17,
				Ingress:        topology.IngressSelection{Interfaces: []string{"br-fixture", "br-work"}},
				LANConfirmationCandidates: map[string]string{
					"br-work": consent,
				},
			}
			if tt.stale {
				confirmed.LANConfirmationCandidates["br-work"] = strings.Repeat("b", 64)
			}
			var steps, rejected []string
			d.readTopology = func(*model.Config) (topology.Topology, error) {
				steps = append(steps, "read")
				return confirmed, nil
			}
			d.preflightTProxyRoute = func(netfilter.TProxyRoute) error {
				steps = append(steps, "route")
				return nil
			}
			got, err := prepareApplyTopologyEntry(t.Context(), d, cfg, tt.save, &rejected)
			want, pending := confirmed, &startup
			if tt.reason != "" {
				want = topology.Topology{}
				if err == nil || err.Error() != tt.reason || !slices.Equal(rejected, []string{tt.reason}) {
					t.Errorf("error/rejection = %v / %q, want %q", err, rejected, tt.reason)
				}
			} else {
				if err != nil || len(rejected) != 0 {
					t.Errorf("unexpected error/rejection = %v / %q", err, rejected)
				}
				if !tt.save {
					want, pending = startup, nil
				}
			}
			if !slices.Equal(steps, tt.want) || !reflect.DeepEqual(got, want) || d.apply.startupTopology != pending {
				t.Errorf("steps/snapshot/pending = %v / %+v / %p, want %v / %+v / %p",
					steps, got, d.apply.startupTopology, tt.want, want, pending)
			}
			if cfg.LAN.StrictIngress != tt.save || d.Config().LAN.StrictIngress {
				t.Errorf("confirmation changed wrong snapshot: candidate=%t live=%t", cfg.LAN.StrictIngress, d.Config().LAN.StrictIngress)
			}
		})
	}
}

func TestApplyTopologyEntryPreflight(t *testing.T) {
	const nft = model.FirewallBackendNFTables
	const ipt = model.FirewallBackendIPTables
	const routeStage = "preflight TPROXY policy routing"
	const scopeStage = "openwrt_scope requires nftables and the OpenWrt fw4 table"
	const topologyStage = "prepare runtime topology snapshot"
	const nativeRejection = `native SRS "fixture": native SRS file is missing or damaged; upload or fetch it again`
	failure := errors.New("fixture preflight detail")
	for _, tt := range []struct {
		name, from, to, stop, steps, rejection, stage string
		blocked, scope, redirect, fakeIP              bool
		wantErr, otherCause                           error
	}{
		{name: "native route veto precedes cleanup", from: ipt, to: nft, blocked: true, stop: "route", steps: "route", wantErr: failure, rejection: routeStage, stage: routeStage},
		{name: "native route then cleanup without legacy readiness", from: ipt, to: nft, blocked: true, steps: "route cleanup topology"},
		{name: "native redirect does not inspect policy route", from: ipt, to: nft, redirect: true, steps: "topology"},
		{name: "reverse route veto precedes readiness", from: nft, to: ipt, blocked: true, stop: "route", steps: "route", wantErr: failure, rejection: routeStage, stage: routeStage},
		{name: "reverse defers cleanup", from: nft, to: ipt, blocked: true, steps: "route readiness topology"},
		{name: "reverse redirect defers cleanup without a route check", from: nft, to: ipt, blocked: true, redirect: true, steps: "topology"},
		{name: "unblocked legacy leaves cleanup alone", from: ipt, to: ipt, steps: "readiness topology"},
		{name: "blocked legacy cleans before scope and readiness", from: ipt, to: ipt, blocked: true, scope: true, steps: "cleanup scope readiness topology"},
		{name: "cleanup failure is not a rejection audit", from: ipt, to: ipt, blocked: true, scope: true, stop: "cleanup", steps: "cleanup", wantErr: failure},
		{name: "missing SRS stops before scope", from: ipt, to: ipt, blocked: true, scope: true, stop: "srs", steps: "cleanup", wantErr: ErrNativeSRSMissing, rejection: nativeRejection, stage: "native SRS preflight"},
		{name: "scope veto precedes readiness", from: ipt, to: ipt, blocked: true, scope: true, stop: "scope", steps: "cleanup scope", wantErr: failure, rejection: scopeStage, stage: scopeStage},
		{name: "unavailable readiness stops before topology", from: ipt, to: ipt, scope: true, stop: "readiness", steps: "scope readiness", rejection: "TPROXY interception is unavailable (fixture unavailable)"},
		{name: "request canceled during readiness", from: ipt, to: ipt, stop: "cancel", steps: "readiness", wantErr: context.Canceled},
		{name: "daemon stopped during readiness", from: ipt, to: ipt, stop: "shutdown", steps: "readiness", wantErr: errDaemonStopping},
		{name: "read failure retains cause but hides detail", from: ipt, to: ipt, stop: "topology", steps: "readiness topology", wantErr: errProtectionPreflight, otherCause: failure, rejection: topologyStage},
		{name: "FakeIP requires eligible primary", from: ipt, to: ipt, fakeIP: true, stop: "primary", steps: "readiness topology", wantErr: errProtectionPreflight, rejection: topologyStage},
		{name: "FakeIP without an open address book", from: ipt, to: ipt, fakeIP: true, steps: "readiness topology"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, cfg := applyEntryFixture(t)
			d.cfg.Firewall.Backend, cfg.Firewall.Backend = tt.from, tt.to
			cfg.Intercept.Mode = model.InterceptTProxy
			if tt.redirect {
				cfg.Intercept.Mode = model.InterceptRedirect
			}
			if tt.blocked {
				d.apply.startupBlocked = make(chan struct{})
			}
			if tt.scope {
				cfg.OpenWrtScope = &model.OpenWrtScope{Ingress: "br-work"}
			}
			if tt.stop == "srs" {
				cfg.NativeRuleSets = []model.NativeRuleSet{{ID: "fixture", Digest: strings.Repeat("c", 64)}}
			}
			if tt.fakeIP {
				cfg.Groups = []model.Group{{Name: "FakeIP", Target: model.TargetDirect, FakeIP: true, Entries: []string{"fixture.example"}}}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runCtx, stop := context.WithCancel(t.Context())
			defer stop()
			d.runCtx = runCtx
			var steps, rejected []string
			step := func(name string) error {
				steps = append(steps, name)
				if name == tt.stop {
					return failure
				}
				return nil
			}
			cfg.Intercept.FWMark, cfg.Intercept.RouteTable = 0x4000, 121
			d.preflightTProxyRoute = func(route netfilter.TProxyRoute) error {
				if want := (netfilter.TProxyRoute{Mark: 0x4000, Table: 121}); route != want {
					t.Errorf("candidate route = %+v, want %+v", route, want)
				}
				return step("route")
			}
			d.routeReleasePending = true
			d.routeRelease = func() error { return step("cleanup") }
			d.opt.Firewall.Run = scopeRefreshRunnerFunc(func(_ context.Context, input, name string, args ...string) error {
				if input != "" || name != "nft" || !slices.Equal(args, []string{"list", "table", "inet", "fw4"}) {
					t.Errorf("unexpected firewall operation: %s %v", name, args)
					return failure
				}
				return step("scope")
			})
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				err := step("readiness")
				switch tt.stop {
				case "cancel":
					cancel()
				case "shutdown":
					stop()
				}
				if err != nil {
					return kmods.TProxyReadiness{State: kmods.TProxyUnavailable, Reason: "fixture unavailable"}
				}
				return kmods.TProxyReadiness{State: kmods.TProxyReady}
			}
			snapshot := topology.Topology{PrimaryIfIndex: 19, Ingress: topology.IngressSelection{Interfaces: []string{"br-fixture"}}}
			if tt.stop == "primary" {
				snapshot.PrimaryIfIndex = 0
			}
			d.readTopology = func(*model.Config) (topology.Topology, error) { return snapshot, step("topology") }

			got, err := prepareApplyTopologyEntry(ctx, d, cfg, true, &rejected)
			want := snapshot
			var reasons []string
			if tt.rejection != "" {
				reasons = []string{tt.rejection}
			}
			if tt.wantErr != nil || tt.rejection != "" {
				want = topology.Topology{}
				if err == nil || tt.wantErr != nil && !errors.Is(err, tt.wantErr) ||
					tt.otherCause != nil && !errors.Is(err, tt.otherCause) ||
					tt.stage != "" && configFailureReason(err) != tt.stage ||
					tt.wantErr == nil && err.Error() != tt.rejection {
					t.Errorf("error = %v, want cause %v / %v and stage %q", err, tt.wantErr, tt.otherCause, tt.stage)
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if !slices.Equal(steps, strings.Fields(tt.steps)) || !slices.Equal(rejected, reasons) || !reflect.DeepEqual(got, want) {
				t.Errorf("steps/rejections/topology = %v / %q / %+v, want %s / %q / %+v", steps, rejected, got, tt.steps, reasons, want)
			}
			wantPending := !slices.Contains(strings.Fields(tt.steps), "cleanup") || tt.stop == "cleanup"
			if d.routeReleasePending != wantPending {
				t.Errorf("residual route release pending=%t, want %t", d.routeReleasePending, wantPending)
			}
		})
	}
}

func prepareApplyTopologyEntry(ctx context.Context, d *Daemon, cfg *model.Config, save bool, rejected *[]string) (topology.Topology, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.prepareApplyTopologyLocked(ctx, cfg, save, func(reason string) { *rejected = append(*rejected, reason) })
}
