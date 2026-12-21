package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dnsCheckEntryConfig() *model.Config {
	cfg := &model.Config{}
	cfg.Defaults()
	// No host resolver, even for the deliberately empty legacy-policy case.
	cfg.DNS.Fallback = ""
	return cfg
}

func dnsCheckEntryTunnel() *model.Config {
	cfg := dnsCheckEntryConfig()
	cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "vpn", "strict"
	cfg.DNS.Upstreams = []string{"tls://192.0.2.53"}
	cfg.Connections = []model.Connection{{
		ID: "vpn", Name: "Tunnel", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "socks", "server": "192.0.2.10", "server_port": 1080},
	}}
	return cfg
}

type dnsCheckEntryAccessContext struct {
	context.Context
	access func()
}

func (c dnsCheckEntryAccessContext) Value(key any) any {
	if _, ok := key.(restrictedKey); ok {
		c.access()
	}
	return c.Context.Value(key)
}

func assertDNSCheckEntrySERVFAIL(t *testing.T, got DNSCheck, err error) {
	t.Helper()
	latency := got.Latency
	got.Latency = 0
	assert.NoError(t, err)
	assert.Equal(t, DNSCheck{RCode: dns.RcodeServerFailure, Error: "SERVFAIL"}, got)
	assert.GreaterOrEqual(t, latency, int64(0), "want nonnegative latency")
}

func TestCheckDNSEntryValidationAndLegacyAvoidRuntimeLock(t *testing.T) {
	for _, tc := range []struct {
		name    string
		invalid bool
	}{{"legacy", false}, {"invalid connection", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := dnsCheckEntryConfig()
			if tc.invalid {
				cfg = dnsCheckEntryTunnel()
				cfg.DNS.Listen = "not-a-listener"
			}
			d := &Daemon{}
			ctx := dnsCheckEntryAccessContext{Context: RestrictPanelAccess(t.Context()), access: func() {
				if tc.invalid {
					assert.Fail(t, "authorization ran before validation")
				}
			}}
			done := make(chan struct{})
			d.mu.Lock()
			go func() {
				defer close(done)
				got, err := d.CheckDNS(ctx, cfg)
				if tc.invalid {
					assert.Equal(t, DNSCheck{}, got, "want zero result on invalid unapproved draft")
					assert.ErrorContains(t, err, "dns.listen:", "want listener validation error")
					return
				}
				assertDNSCheckEntrySERVFAIL(t, got, err)
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				assert.Fail(t, "CheckDNS waited for the runtime lock")
			}
			d.mu.Unlock()
			<-done
		})
	}
}

func TestCheckDNSEntryAuthorizesCapturedConnection(t *testing.T) {
	for _, tc := range []struct {
		name                string
		applied, restricted bool
		wantErr             error
	}{
		{name: "applied despite stale published profile", applied: true, restricted: true},
		{name: "restricted stale draft", restricted: true, wantErr: ErrPanelAccess},
		{name: "authorized stale draft", wantErr: errDNSConnectionNotApplied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draft := dnsCheckEntryTunnel()
			approved, stale := draft.Clone(), draft.Clone()
			stale.Connections[0].Outbound["server"] = "192.0.2.11"
			before, after := stale, approved
			if tc.applied {
				before, after = approved, stale
			}
			d := &Daemon{cfg: before, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			d.live.Store(after)
			ctx := t.Context()
			if tc.restricted {
				ctx = RestrictPanelAccess(ctx)
			}
			probe := dnsCheckEntryAccessContext{Context: ctx, access: func() {
				if !d.mu.TryLock() {
					assert.Fail(t, "authorization held the runtime lock")
					return
				}
				defer d.mu.Unlock()
				// Replace, never edit, the runtime snapshot just as an Apply can.
				d.cfg = after
			}}
			got, err := d.CheckDNS(probe, draft)
			if tc.wantErr == nil {
				assertDNSCheckEntrySERVFAIL(t, got, err)
			} else {
				assert.Equal(t, DNSCheck{}, got, "want zero result")
				assert.ErrorIs(t, err, tc.wantErr)
			}
			require.Same(t, after, d.cfg, "CheckDNS published a draft or changed running DNS status")
			require.Same(t, after, d.live.Load(), "CheckDNS published a draft or changed running DNS status")
			require.Equal(t, DNSInfo{}, d.DNSInfo(), "CheckDNS published a draft or changed running DNS status")
		})
	}
}

func TestCheckDNSOrdinarySuspendedUDPAdmission(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	var accepts atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			// Complete the synchronous DoT attempt without negotiating TLS.
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = upstream.Close()
		<-done
	})

	draft := dnsCheckEntryTunnel()
	draft.DNS.Upstreams = []string{"tls://" + upstream.Addr().String()}
	draft.DNS.Failure, draft.DNS.UDPFallback = "direct", "192.0.2.55:53"
	// No engine generation exists, so neither probe can send plaintext UDP.
	d := &Daemon{cfg: draft.Clone(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	probe := func(t *testing.T, wantAccepts int32) {
		t.Helper()
		got, err := d.CheckDNS(t.Context(), draft)
		assertDNSCheckEntrySERVFAIL(t, got, err)
		hits := accepts.Load()
		t.Logf("rcode=%s, total DoT accepts=%d", dns.RcodeToString[got.RCode], hits)
		assert.Equal(t, wantAccepts, hits, "DoT accepted connections")
	}
	t.Run("suspended", func(t *testing.T) { probe(t, 0) })
	d.dnsAdmission.Resume()
	t.Cleanup(d.dnsAdmission.Suspend)
	t.Run("resumed", func(t *testing.T) { probe(t, 1) })
}

func TestDNSRouteDiagnosticsRegression(t *testing.T) {
	type event struct {
		action, result, details string
	}
	direct := event{"Direct DNS fallback", "warn", "DNS tunnel did not respond: requests went directly to the encrypted resolver"}
	attempted := event{"Unencrypted DNS fallback attempted", "warn", "Neither encrypted DNS route responded"}
	encrypted := event{"Encrypted DNS restored", "ok", "An encrypted DNS route responded"}
	selected := event{"Restore selected DNS route", "ok", "connection:vpn"}

	newDaemon := func() *Daemon {
		// Construct only the listener callbacks; never start a resolver or a socket.
		return &Daemon{
			cfg: &model.Config{DNS: model.DNS{
				Route: "connection", Connection: "vpn", Failure: "direct", UDPFallback: "192.0.2.53:53",
			}},
			journals: journal.Set{journal.Audit: journal.New(journal.Options{})},
		}
	}
	assertAudit := func(t *testing.T, d *Daemon, want []event) {
		t.Helper()
		entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
		var got []event
		for i := len(entries) - 1; i >= 0; i-- {
			e := entries[i]
			require.Equal(t, "dns", e.Actor, "audit actor")
			require.Equal(t, "dns", e.Target, "audit target")
			got = append(got, event{e.Action, e.Result, e.Details})
		}
		if len(want) == 0 {
			require.Empty(t, got, "oldest-first audit")
		} else {
			require.Equal(t, want, got, "oldest-first audit")
		}
	}
	type step struct {
		name, route string
		fallbacks   uint64
		audit       []event
	}
	for _, tt := range []struct {
		name  string
		steps []step
	}{
		{"direct_fallback_and_restore", []step{
			{name: "first direct fallback", route: "direct-fallback", fallbacks: 1, audit: []event{direct}},
			{name: "repeat direct fallback", route: "direct-fallback", fallbacks: 2},
			{name: "selected route restored", route: "connection:vpn", fallbacks: 2, audit: []event{selected}},
			{name: "direct fallback returns", route: "direct-fallback", fallbacks: 3, audit: []event{direct}},
			{name: "plaintext is not a restoration", route: "udp-fallback", fallbacks: 4},
			{name: "connection from plaintext without an open episode", route: "connection:vpn", fallbacks: 4},
		}},
		{"failed_plaintext_attempts", []step{
			{name: "attempt before any answer", audit: []event{attempted}},
			{name: "repeat failed attempt"},
			{name: "legacy fallback is not encrypted", route: "system-fallback"},
			{name: "first plaintext answer", route: "udp-fallback", fallbacks: 1},
			{name: "repeat plaintext answer", route: "udp-fallback", fallbacks: 2},
			{name: "encrypted fallback closes episode", route: "direct-fallback", fallbacks: 3, audit: []event{encrypted}},
			{name: "ordinary selected-route restore follows", route: "connection:vpn", fallbacks: 3, audit: []event{selected}},
			{name: "a new failed attempt opens another episode", fallbacks: 3, audit: []event{attempted}},
			{name: "same selected route still closes episode", route: "connection:vpn", fallbacks: 3, audit: []event{encrypted}},
		}},
		{"encrypted_recovery_precedes_route_change", []step{
			{name: "direct fallback starts", route: "direct-fallback", fallbacks: 1, audit: []event{direct}},
			{name: "plaintext attempt has no answer", fallbacks: 1, audit: []event{attempted}},
			{name: "only encrypted recovery is journaled", route: "connection:vpn", fallbacks: 1, audit: []event{encrypted}},
			{name: "another direct fallback starts", route: "direct-fallback", fallbacks: 2, audit: []event{direct}},
			{name: "another unanswered attempt", fallbacks: 2, audit: []event{attempted}},
			{name: "same direct fallback closes episode", route: "direct-fallback", fallbacks: 3, audit: []event{encrypted}},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newDaemon()
			listener := d.dnsListenerConfig()
			var wantAudit []event
			for _, step := range tt.steps {
				before := d.DNSInfo()
				start := time.Now()
				if step.route == "" {
					listener.OnUDPFallback()
					assert.Equal(t, before, d.DNSInfo(), "%s: attempt changed DNS info", step.name)
				} else {
					listener.OnRoute(step.route)
					got := d.DNSInfo()
					assert.Equal(t, step.route, got.Route, "%s: DNS route", step.name)
					assert.Equal(t, step.fallbacks, got.Fallbacks, "%s: DNS fallbacks", step.name)
					assert.Equal(t, uint64(0), got.Blocked, "%s: DNS blocked", step.name)
					assert.False(t, got.Checked.Before(start), "%s: DNS check time %v before start %v", step.name, got.Checked, start)
					assert.False(t, got.Checked.After(time.Now()), "%s: DNS check time %v in the future", step.name, got.Checked)
				}
				wantAudit = append(wantAudit, step.audit...)
				assertAudit(t, d, wantAudit)
			}
		})
	}

	t.Run("retired_listener", func(t *testing.T) {
		d := newDaemon()
		retired := d.dnsListenerConfig()
		retired.OnUDPFallback()
		retired.OnRoute("udp-fallback")
		d.retireDNSStatus(true)
		active := d.dnsListenerConfig()
		active.OnUDPFallback()
		before := d.DNSInfo()
		require.Empty(t, before.Route, "retirement retained route: %+v", before)
		require.True(t, before.Checked.IsZero(), "retirement retained check time: %+v", before)
		require.Equal(t, uint64(1), before.Fallbacks, "retirement discarded lifetime count: %+v", before)
		retired.OnRoute("direct-fallback")
		assert.Equal(t, before, d.DNSInfo(), "retired callback changed DNS info")
		assertAudit(t, d, []event{attempted, attempted})
		active.OnRoute("connection:vpn")
		got := d.DNSInfo()
		assert.Equal(t, "connection:vpn", got.Route, "active listener DNS route")
		assert.Equal(t, uint64(1), got.Fallbacks, "active listener DNS fallbacks")
		assert.False(t, got.Checked.IsZero(), "active listener DNS check time")
		assertAudit(t, d, []event{attempted, attempted, encrypted})
	})

	t.Run("concurrent_fallbacks", func(t *testing.T) {
		d := newDaemon()
		listener := d.dnsListenerConfig()
		listener.OnRoute("connection:vpn")
		const count = 8
		start, done := make(chan struct{}), make(chan struct{}, count)
		for range count {
			go func() {
				<-start
				listener.OnRoute("direct-fallback")
				done <- struct{}{}
			}()
		}
		close(start)
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for range count {
			select {
			case <-done:
			case <-timer.C:
				require.FailNow(t, "concurrent route callbacks did not finish")
			}
		}
		got := d.DNSInfo()
		assert.Equal(t, "direct-fallback", got.Route, "concurrent DNS route")
		assert.Equal(t, uint64(count), got.Fallbacks, "concurrent DNS fallbacks")
		assert.False(t, got.Checked.IsZero(), "concurrent DNS check time")
		assertAudit(t, d, []event{direct})
	})
}

func TestDNSRouteMatchesRegression(t *testing.T) {
	chain := func() *model.Config {
		return &model.Config{
			DNS: model.DNS{Route: "connection", Connection: "primary"},
			Connections: []model.Connection{
				{ID: "primary", Name: "Primary", Fallback: "backup", Outbound: map[string]any{"server_port": 8443}},
				{ID: "backup", Name: "Backup", Fallback: model.TargetDirect, Detour: "carrier"},
				{ID: "carrier", Name: "Carrier", Fallback: "unrelated"},
				{ID: "unrelated", Name: "Unrelated"},
			},
		}
	}
	feed := func() *model.Config {
		cfg := chain()
		cfg.DNS.Connection = "feed"
		cfg.Subscriptions = []model.Subscription{{
			ID: "feed", Name: "Feed", URL: "https://feed.invalid/list",
			Mode: model.SubscriptionManual, Selected: "primary", ManualBackups: []string{"backup", "reserve"},
		}}
		cfg.Connections[0].Subscription, cfg.Connections[0].Fallback = "feed", ""
		cfg.Connections[1].Subscription, cfg.Connections[1].Fallback = "feed", ""
		cfg.Connections[1].Disabled = true
		cfg.Connections = append(cfg.Connections, model.Connection{ID: "reserve", Subscription: "feed"})
		return cfg
	}
	type edit func(*model.Config)
	type routeCase struct {
		name           string
		applied, draft edit
		match          bool
	}
	for _, suite := range []struct {
		name  string
		setup func() *model.Config
		cases []routeCase
	}{
		{"chain", chain, []routeCase{
			{"unchanged including direct", nil, nil, true},
			{"presentation renames", nil, func(c *model.Config) {
				c.Connections[0].Name, c.Connections[1].Name, c.Connections[2].Name = "A", "B", "C"
			}, true},
			{"raw number types and omitted empty endpoint", nil, func(c *model.Config) {
				c.Connections[0].Outbound["server_port"] = float64(8443)
				c.Connections[0].Endpoint = map[string]any{}
			}, true},
			{"raw number values", nil, func(c *model.Config) { c.Connections[0].Outbound["server_port"] = 8444 }, false},
			{"connection changed", nil, func(c *model.Config) { c.Connections[0].Disabled = true }, false},
			{"backup changed", nil, func(c *model.Config) { c.Connections[1].Disabled = true }, false},
			{"fallback edge changed", nil, func(c *model.Config) { c.Connections[0].Fallback = "" }, false},
			{"missing applied backup", func(c *model.Config) { c.Connections[1].ID = "missing" }, nil, false},
			{"missing draft backup", nil, func(c *model.Config) { c.Connections[1].ID = "missing" }, false},
			{"carrier changed", nil, func(c *model.Config) { c.Connections[2].Disabled = true }, false},
			{"exact carrier edge changed", nil, func(c *model.Config) { c.Connections[1].Detour = "unrelated" }, false},
			{"missing applied carrier", func(c *model.Config) { c.Connections[2].ID = "missing" }, nil, false},
			{"carrier fallback edge is still profile data", nil, func(c *model.Config) { c.Connections[2].Fallback = "" }, false},
			{"carrier fallback profile is not followed", nil, func(c *model.Config) { c.Connections[3].Disabled = true }, true},
			{"profile order does not change a chain", nil, func(c *model.Config) {
				c.Connections[0], c.Connections[1] = c.Connections[1], c.Connections[0]
			}, true},
			{"unrelated feed is ignored", nil, func(c *model.Config) {
				c.Subscriptions = []model.Subscription{{ID: "other", URL: "https://other.invalid/list"}}
				c.Connections[3].Subscription = "other"
			}, true},
			{"draft replaces chain with feed", nil, func(c *model.Config) {
				c.Subscriptions = []model.Subscription{{ID: "primary"}}
			}, false},
			{"applied feed replaced with chain", func(c *model.Config) {
				c.Subscriptions = []model.Subscription{{ID: "primary"}}
			}, nil, false},
		}},
		{"feed", feed, []routeCase{
			{"unchanged", nil, nil, true},
			{"metadata not part of equality", nil, func(c *model.Config) {
				s := &c.Subscriptions[0]
				s.Name, s.SendHWID, s.UserAgent, s.AutoUpdate, s.RefreshInterval = "Renamed", true, "ProviderClient/1.2", true, 600
			}, true},
			{"disabled", nil, func(c *model.Config) { c.Subscriptions[0].Disabled = true }, false},
			{"URL", nil, func(c *model.Config) { c.Subscriptions[0].URL = "https://other.invalid/list" }, false},
			{"mode", nil, func(c *model.Config) { c.Subscriptions[0].Mode = model.SubscriptionAuto }, false},
			{"selection", nil, func(c *model.Config) { c.Subscriptions[0].Selected = "reserve" }, false},
			{"selection required", nil, func(c *model.Config) { c.Subscriptions[0].SelectionRequired = true }, false},
			{"backup order", nil, func(c *model.Config) { c.Subscriptions[0].ManualBackups = []string{"reserve", "backup"} }, false},
			{"absent and empty backups", func(c *model.Config) { c.Subscriptions[0].ManualBackups = nil },
				func(c *model.Config) { c.Subscriptions[0].ManualBackups = []string{} }, true},
			{"member order", nil, func(c *model.Config) {
				c.Connections[0], c.Connections[1] = c.Connections[1], c.Connections[0]
			}, false},
			{"member leaves feed", nil, func(c *model.Config) { c.Connections[1].Subscription = "other" }, false},
			{"member joins feed", nil, func(c *model.Config) { c.Connections[3].Subscription = "feed" }, false},
			{"disabled member profile still compared", nil, func(c *model.Config) { c.Connections[1].Link = "placeholder" }, false},
			{"empty feed has equal membership", func(c *model.Config) { c.Connections = nil },
				func(c *model.Config) { c.Connections = []model.Connection{} }, true},
		}},
	} {
		t.Run(suite.name, func(t *testing.T) {
			for _, tc := range suite.cases {
				t.Run(tc.name, func(t *testing.T) {
					configure := func(change edit) *model.Config {
						cfg := suite.setup()
						if change != nil {
							change(cfg)
						}
						return cfg
					}
					current, next := configure(tc.applied), configure(tc.draft)
					wantCurrent, wantNext := configure(tc.applied), configure(tc.draft)
					assertInputsUnchanged := func(operation string) {
						t.Helper()
						require.Equal(t, wantCurrent, current, "%s modified the applied configuration", operation)
						require.Equal(t, wantNext, next, "%s modified the draft configuration", operation)
					}
					assert.Equal(t, tc.match, dnsRouteMatches(current, next), "route matches")
					assertInputsUnchanged("route comparison")
					assert.Equal(t, !tc.match, probeDNSPolicyChanged(current, next), "probe DNS policy changed")
					assertInputsUnchanged("probe policy comparison")
				})
			}
		})
	}
}

func TestDNSRouteAdmissionRegression(t *testing.T) {
	config := func() *model.Config {
		return &model.Config{
			DNS: model.DNS{
				Route: "connection", Connection: "primary", Failure: "strict",
				Upstreams: []string{"https://resolver.invalid/dns-query"},
			},
			// Typed profiles keep independent raw-profile restrictions out of the decision.
			Connections: []model.Connection{
				{ID: "primary", Type: model.ConnLink, Detour: "carrier"},
				{ID: "other", Type: model.ConnWireGuard},
				{ID: "carrier", Type: model.ConnWireGuard},
			},
		}
	}
	for _, tc := range []struct {
		name      string
		edit      func(*model.Config, *model.Config) *model.Config
		probe     error
		tokenless error
	}{
		{"same route", nil, nil, nil},
		{"no applied configuration", func(_, _ *model.Config) *model.Config { return nil },
			errDNSConnectionNotApplied, ErrPanelAccess},
		{"changed running profile", func(current, next *model.Config) *model.Config {
			next.Connections[0].Disabled = true
			return current
		}, errDNSConnectionNotApplied, ErrPanelAccess},
		{"only exact detour carrier changed", func(current, next *model.Config) *model.Config {
			next.Connections[2].Disabled = true
			return current
		}, errDNSConnectionNotApplied, ErrPanelAccess},
		{"only unrelated profile changed", func(current, next *model.Config) *model.Config {
			next.Connections[1].Disabled = true
			return current
		}, nil, nil},
		{"credentialed probe can select another unchanged running profile", func(current, next *model.Config) *model.Config {
			next.DNS.Connection = "other"
			return current
		}, nil, ErrPanelAccess},
		{"credentialed probe can use an applied profile outside the applied DNS route", func(current, _ *model.Config) *model.Config {
			current.DNS.Route = "direct"
			return current
		}, nil, ErrPanelAccess},
		{"failure policy change still requires a token", func(current, next *model.Config) *model.Config {
			next.DNS.Failure = "direct"
			return current
		}, nil, ErrPanelAccess},
		{"retained connection does not authorize another resolver", func(current, next *model.Config) *model.Config {
			next.DNS.Upstreams = []string{"https://other.invalid/dns-query"}
			return current
		}, nil, ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, next := config(), config()
			if tc.edit != nil {
				current = tc.edit(current, next)
			}
			assert.Equal(t, tc.probe, CheckDNSProbeAccess(t.Context(), current, next), "credentialed DNS probe")
			ctx := RestrictPanelAccess(t.Context())
			assert.Equal(t, tc.tokenless, CheckDNSProbeAccess(ctx, current, next), "token-exempt DNS probe")
			assert.Equal(t, tc.tokenless, CheckPanelAccess(ctx, current, next), "token-exempt Apply admission")
		})
	}
}
