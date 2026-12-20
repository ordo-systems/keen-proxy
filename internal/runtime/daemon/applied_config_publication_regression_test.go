package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestAppliedConfigPublicationRegression(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		change                      func(*model.Config)
		first, blocked, saveFailed  bool
		discardProbe, discardHealth bool
		cancelDownload, wakeGeo     bool
	}{
		{name: "target_and_download_source_change", change: func(c *model.Config) {
			c.Failover.URL = "https://new.invalid/check"
			c.GeoIP.Databases[0].File = "synthetic-new.mmdb"
		}, saveFailed: true, discardProbe: true, discardHealth: true, cancelDownload: true, wakeGeo: true},
		{name: "dns_authority_and_database_enablement", change: func(c *model.Config) {
			c.DNS.Upstreams = []string{"192.0.2.54"}
			c.GeoIP.Databases[0].Enabled = true
		}, discardProbe: true, wakeGeo: true},
		{name: "listener_only", change: func(c *model.Config) {
			c.DNS.Listen = "127.0.0.1:1053"
		}},
		{name: "first_publication", first: true, blocked: true, cancelDownload: true, wakeGeo: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const mac = "02:00:00:00:00:11"
			ip := netip.MustParseAddr("192.0.2.11")
			now := time.Now()
			prev := &model.Config{
				Revision:       "fixture:1",
				Clients:        []model.Client{{MAC: mac, Name: "old client"}},
				Connections:    []model.Connection{{ID: "retired"}, {ID: "kept"}},
				NativeRuleSets: []model.NativeRuleSet{{ID: "old"}},
			}
			prev.Failover.URL = "https://old.invalid/check"
			prev.DNS.Upstreams = []string{"192.0.2.53"}
			prev.GeoIP.Databases = []model.GeoIPDatabase{{ID: "synthetic", File: "synthetic-old.mmdb"}}
			next := prev.Clone()
			next.System.LogLevel = "debug"
			next.Clients[0].Name = "new client"
			next.Connections = []model.Connection{{ID: "kept"}}
			next.NativeRuleSets = []model.NativeRuleSet{{ID: "new"}}
			if tc.first {
				prev = nil
			}
			if tc.change != nil {
				tc.change(next)
			}

			probe := probeAddress{name: "old.invalid", ip: netip.MustParseAddr("192.0.2.82"), expires: now.Add(time.Hour)}
			recovery := dnsRecovery{active: "kept", since: now}
			memberHealth := &health{known: true, since: now}
			d := &Daemon{
				cfg: next,
				apply: applyRuntime{
					revisionEpoch:       "fixture",
					revisionSeq:         1,
					unsaved:             &model.Config{},
					recoveryConfigStale: true,
				},
				failover: failoverRuntime{
					probeTargetGeneration: 7,
					probeAddr:             probe,
					dnsRecovery:           recovery,
					health:                map[string]*health{"kept": memberHealth},
					allDown:               map[string]bool{"kept": true},
				},
				geoRuntime: geoRuntime{
					geoWake:        make(chan struct{}, 1),
					nativeSRSState: map[string]NativeSRSStatus{"old": {ID: "old"}},
					geo:            geoState{conns: map[string]string{"obsolete": "ZZ"}},
				},
				subscriptions: subscriptionRuntime{subWake: make(chan struct{}, 1)},
				journals:      journal.NewSet(""),
				deviceRuntime: deviceRuntime{
					neighbors:      devices.Neighbors{Unique: map[string]devices.ARPBinding{mac: {IP: ip, Interface: "fixture-lan"}}},
					observedOwners: map[netip.Addr]string{ip: mac},
					observedUntil:  now.Add(time.Hour),
				},
			}
			d.live.Store(prev)
			d.publishClientsLocked(now)
			var activation chan struct{}
			if tc.blocked {
				activation = make(chan struct{})
				d.apply.startupBlocked = activation
				d.apply.startupNativeSRSRecovery, d.apply.startupGeoRecovery = true, true
				d.geo.activationFailures, d.geo.activationNext = 3, now.Add(time.Hour)
				d.plan = netfilter.Plan{FakeIP: true} // No listener or address book is opened.
			}
			var saveErr error
			if tc.saveFailed {
				saveErr = errors.New("synthetic disk failure")
			}
			debugLog := slog.New(journal.NewHandler(slog.DiscardHandler, d.journals[journal.System]))

			// Cancellation runs inline. It must see the newly published policy
			// and recovery state before any worker is notified.
			ctx, cancel := context.WithCancelCause(t.Context())
			t.Cleanup(func() { cancel(context.Canceled) })
			attempt := &geoUpdate{ctx: ctx, cancel: func(err error) {
				if got := d.live.Load(); got != next || got.Revision != "fixture:2" ||
					d.clientName(ip) != "new client" || d.apply.recoveryConfigStale || d.apply.startupBlocked != nil ||
					!debugLog.Enabled(t.Context(), slog.LevelDebug) || len(d.geoWake)+len(d.subscriptions.subWake) != 0 {
					t.Error("download cancellation ran outside the committed snapshot or after worker notification")
				}
				if activation != nil {
					select {
					case <-activation:
					default:
						t.Error("download cancellation preceded activation notification")
					}
				}
				cancel(err)
			}}
			d.geoUpdate = attempt

			d.mu.Lock()
			d.publishAppliedConfigLocked(prev, next, activation, saveErr)
			d.mu.Unlock()
			if got := d.live.Load(); got != next || got.Revision != "fixture:2" ||
				d.Config().Revision != "fixture:2" || d.clientName(ip) != "new client" || d.apply.recoveryConfigStale {
				t.Error("committed config, revision, or client identity was not published")
			}
			if tc.first == d.apply.retiredTags["retired"] || d.apply.retiredTags["kept"] ||
				d.nativeSRSState["new"].ID != "new" || d.nativeSRSState["old"].ID != "" {
				t.Error("rule-set source or removed connection ownership disagrees with the committed config")
			}
			var wantUnsaved *model.Config
			if tc.saveFailed {
				wantUnsaved = next
			}
			if d.apply.unsaved != wantUnsaved || !debugLog.Enabled(t.Context(), slog.LevelDebug) {
				t.Error("deferred persistence or journal level did not follow the committed config")
			}
			if tc.discardProbe {
				if d.failover.probeGenerationLocked() != 8 || d.failover.probeAddr != (probeAddress{}) || d.failover.dnsRecovery != (dnsRecovery{}) {
					t.Error("probe address or recovery evidence survived a change of authority")
				}
			} else if d.failover.probeGenerationLocked() != 7 || d.failover.probeAddr != probe || d.failover.dnsRecovery != recovery {
				t.Error("unchanged probe authority lost its evidence")
			}
			if tc.discardHealth {
				if len(d.failover.health) != 0 || len(d.failover.allDown) != 0 {
					t.Error("a changed probe target retained old health")
				}
			} else if d.failover.healthLocked("kept") != memberHealth || !d.failover.allDown["kept"] {
				t.Error("unchanged probe target lost its health")
			}
			if d.apply.startupBlocked != nil || d.apply.startupNativeSRSRecovery || d.apply.startupGeoRecovery ||
				d.geo.activationFailures != 0 || !d.geo.activationNext.IsZero() {
				t.Error("startup recovery ownership survived publication")
			}
			if tc.cancelDownload {
				if !errors.Is(context.Cause(ctx), errGeoSuperseded) || d.geoUpdate != nil {
					t.Error("the obsolete download reservation was not superseded")
				}
			} else if context.Cause(ctx) != nil || d.geoUpdate != attempt {
				t.Error("an unchanged download source lost its in-flight reservation")
			}
			if (len(d.geoWake) == 1) != tc.wakeGeo || len(d.subscriptions.subWake) != 1 {
				t.Errorf("worker signals = geo:%d subscriptions:%d, want geo wake=%t and one subscription wake", len(d.geoWake), len(d.subscriptions.subWake), tc.wakeGeo)
			}

			// With no configured server hosts there is no resolver call.
			// Observe the refresh result under its owning mutex before exiting.
			deadline := time.NewTimer(time.Second)
			defer deadline.Stop()
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for {
				d.mu.Lock()
				refreshed := len(d.geo.conns) == 0
				d.mu.Unlock()
				if refreshed {
					break
				}
				select {
				case <-tick.C:
				case <-deadline.C:
					t.Fatal("connection country refresh did not discard obsolete data")
				}
			}
		})
	}
}
