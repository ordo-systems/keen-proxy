package daemon

import (
	"bytes"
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
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
				got := d.live.Load()
				if assert.Same(t, next, got, "download cancellation ran outside the committed snapshot or after worker notification") {
					assert.Equal(t, "fixture:2", got.Revision, "download cancellation ran outside the committed snapshot or after worker notification")
				}
				assert.Equal(t, "new client", d.clientName(ip), "download cancellation ran outside the committed snapshot or after worker notification")
				assert.False(t, d.apply.recoveryConfigStale, "download cancellation ran outside the committed snapshot or after worker notification")
				assert.Nil(t, d.apply.startupBlocked, "download cancellation ran outside the committed snapshot or after worker notification")
				assert.True(t, debugLog.Enabled(t.Context(), slog.LevelDebug), "download cancellation ran outside the committed snapshot or after worker notification")
				assert.Zero(t, len(d.geoWake)+len(d.subscriptions.subWake), "download cancellation ran outside the committed snapshot or after worker notification")
				if activation != nil {
					select {
					case <-activation:
					default:
						assert.Fail(t, "download cancellation preceded activation notification")
					}
				}
				cancel(err)
			}}
			d.geoUpdate = attempt

			d.mu.Lock()
			d.publishAppliedConfigLocked(prev, next, activation, saveErr)
			d.mu.Unlock()
			got := d.live.Load()
			if assert.Same(t, next, got, "committed config, revision, or client identity was not published") {
				assert.Equal(t, "fixture:2", got.Revision, "committed config, revision, or client identity was not published")
			}
			assert.Equal(t, "fixture:2", d.Config().Revision, "committed config, revision, or client identity was not published")
			assert.Equal(t, "new client", d.clientName(ip), "committed config, revision, or client identity was not published")
			assert.False(t, d.apply.recoveryConfigStale, "committed config, revision, or client identity was not published")
			assert.Equal(t, !tc.first, d.apply.retiredTags["retired"], "rule-set source or removed connection ownership disagrees with the committed config")
			assert.False(t, d.apply.retiredTags["kept"], "rule-set source or removed connection ownership disagrees with the committed config")
			assert.Equal(t, "new", d.nativeSRSState["new"].ID, "rule-set source or removed connection ownership disagrees with the committed config")
			assert.Empty(t, d.nativeSRSState["old"].ID, "rule-set source or removed connection ownership disagrees with the committed config")
			if tc.saveFailed {
				assert.Same(t, next, d.apply.unsaved, "deferred persistence or journal level did not follow the committed config")
			} else {
				assert.Nil(t, d.apply.unsaved, "deferred persistence or journal level did not follow the committed config")
			}
			assert.True(t, debugLog.Enabled(t.Context(), slog.LevelDebug), "deferred persistence or journal level did not follow the committed config")
			if tc.discardProbe {
				assert.Equal(t, uint64(8), d.failover.probeGenerationLocked(), "probe address or recovery evidence survived a change of authority")
				assert.True(t, d.failover.probeAddr == (probeAddress{}), "probe address or recovery evidence survived a change of authority: %+v", d.failover.probeAddr)
				assert.Equal(t, dnsRecovery{}, d.failover.dnsRecovery, "probe address or recovery evidence survived a change of authority")
			} else {
				assert.Equal(t, uint64(7), d.failover.probeGenerationLocked(), "unchanged probe authority lost its evidence")
				assert.True(t, d.failover.probeAddr == probe, "unchanged probe authority lost its evidence: got %+v, want %+v", d.failover.probeAddr, probe)
				assert.Equal(t, recovery, d.failover.dnsRecovery, "unchanged probe authority lost its evidence")
			}
			if tc.discardHealth {
				assert.Empty(t, d.failover.health, "a changed probe target retained old health")
				assert.Empty(t, d.failover.allDown, "a changed probe target retained old health")
			} else {
				assert.Same(t, memberHealth, d.failover.healthLocked("kept"), "unchanged probe target lost its health")
				assert.True(t, d.failover.allDown["kept"], "unchanged probe target lost its health")
			}
			assert.Nil(t, d.apply.startupBlocked, "startup recovery ownership survived publication")
			assert.False(t, d.apply.startupNativeSRSRecovery, "startup recovery ownership survived publication")
			assert.False(t, d.apply.startupGeoRecovery, "startup recovery ownership survived publication")
			assert.Zero(t, d.geo.activationFailures, "startup recovery ownership survived publication")
			assert.True(t, d.geo.activationNext.IsZero(), "startup recovery ownership survived publication")
			if tc.cancelDownload {
				assert.ErrorIs(t, context.Cause(ctx), errGeoSuperseded, "the obsolete download reservation was not superseded")
				assert.Nil(t, d.geoUpdate, "the obsolete download reservation was not superseded")
			} else {
				assert.NoError(t, context.Cause(ctx), "an unchanged download source lost its in-flight reservation")
				assert.Same(t, attempt, d.geoUpdate, "an unchanged download source lost its in-flight reservation")
			}
			wantGeoWake := 0
			if tc.wakeGeo {
				wantGeoWake = 1
			}
			assert.Len(t, d.geoWake, wantGeoWake, "worker signals = geo:%d subscriptions:%d, want geo wake=%t and one subscription wake", len(d.geoWake), len(d.subscriptions.subWake), tc.wakeGeo)
			assert.Len(t, d.subscriptions.subWake, 1, "worker signals = geo:%d subscriptions:%d, want geo wake=%t and one subscription wake", len(d.geoWake), len(d.subscriptions.subWake), tc.wakeGeo)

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
					require.FailNow(t, "connection country refresh did not discard obsolete data")
				}
			}
		})
	}
}

func TestAppliedIngressWithPendingDependencies(t *testing.T) {
	const lanName = "br-lan"
	d := &Daemon{
		cfg: &model.Config{LAN: model.LAN{Interface: lanName}},
		interceptionRuntime: interceptionRuntime{
			plan:                netfilter.Plan{Interfaces: []string{lanName}},
			topology:            topology.Topology{Ingress: topology.IngressSelection{LegacyInterface: lanName}},
			ingressInstalled:    true,
			planOn:              true,
			dependenciesPending: true,
		},
	}

	lan, ingress, known, _ := d.AppliedIngress()
	assert.Equal(t, lanName, lan.Interface, "pending dependencies: want configured LAN")
	assert.False(t, known, "pending dependencies: want unknown ingress")
	assert.Equal(t, topology.IngressSelection{}, ingress, "pending dependencies: want unknown ingress")

	d.mu.Lock()
	d.dependenciesPending = false
	d.mu.Unlock()
	lan, ingress, known, _ = d.AppliedIngress()
	want := topology.IngressSelection{Interfaces: []string{lanName}, LegacyInterface: lanName}
	assert.Equal(t, lanName, lan.Interface, "ready dependencies: want configured LAN")
	assert.True(t, known, "ready dependencies: want known ingress")
	assert.Equal(t, want, ingress, "ready dependencies")
}

func TestBoundMembershipRetirementFence(t *testing.T) {
	const retained = "192.0.2.1/32"
	const moved = "192.0.2.2/32"
	const removed = "192.0.2.3/32"
	const added = "192.0.2.4/32"

	run := func(t *testing.T, d *Daemon, candidate map[string][]string) {
		t.Helper()
		var logs bytes.Buffer
		d.log = slog.New(slog.NewTextHandler(&logs, nil))
		d.mu.Lock()
		d.quarantineStaleBoundSourcesLocked(candidate)
		d.mu.Unlock()
		assert.Empty(t, logs.String(), "fencing with no active streams emitted a diagnostic")
	}
	check := func(t *testing.T, d *Daemon, pending bool, snapshot ndmsSnapshot, quarantined ...string) {
		t.Helper()
		assert.Equal(t, pending, d.boundClientFencePending)
		assert.Equal(t, snapshot, d.boundClientNDMS)
		want := map[string]bool{}
		for _, prefix := range quarantined {
			want[prefix] = true
		}
		for _, prefix := range []string{retained, moved, removed, added} {
			addr := netip.MustParsePrefix(prefix).Addr()
			assert.Equal(t, want[prefix], d.eng.SourceQuarantined(addr), "source %v quarantined", addr)
		}
	}
	latest := ndmsSnapshot{policies: []NDMSPolicy{{ID: "fresh"}}, hosts: map[string]string{"02:00:00:00:00:01": "fresh"}}
	previous := ndmsSnapshot{policies: []NDMSPolicy{{ID: "accepted"}}, hosts: map[string]string{"02:00:00:00:00:02": "accepted"}}
	active := &routeMetadata{boundClientMembers: map[string][]string{"old": {retained, moved}, "gone": {removed}}}

	t.Run("no_retirement", func(t *testing.T) {
		d := &Daemon{deviceRuntime: deviceRuntime{ndms: ndmsState{latest: latest}}}
		run(t, d, map[string][]string{"old": {retained}})
		check(t, d, false, ndmsSnapshot{})

		d.apply.activeRouteMetadata.Store(active)
		run(t, d, map[string][]string{"old": {retained, moved, added}, "gone": {removed}})
		check(t, d, false, ndmsSnapshot{})
	})

	t.Run("moved_and_removed", func(t *testing.T) {
		d := &Daemon{deviceRuntime: deviceRuntime{ndms: ndmsState{latest: latest}}}
		d.apply.activeRouteMetadata.Store(active)
		run(t, d, map[string][]string{"old": {retained}, "new": {moved, added}})
		check(t, d, true, latest, moved, removed)

		// A later fence adds to the old one until a replacement succeeds.
		d.ndms.latest = previous
		run(t, d, map[string][]string{"new": {moved}, "gone": {removed}})
		check(t, d, true, latest, retained, moved, removed)
	})

	t.Run("failed_observation", func(t *testing.T) {
		d := &Daemon{
			deviceRuntime: deviceRuntime{
				ndms:            ndmsState{latest: latest, reason: ndmsRead},
				boundClientNDMS: previous,
			},
		}
		d.apply.activeRouteMetadata.Store(&routeMetadata{boundClientMembers: map[string][]string{"only": {removed}}})
		run(t, d, nil)
		check(t, d, true, previous, removed)
	})
}
