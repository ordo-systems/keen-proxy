package daemon

import (
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
