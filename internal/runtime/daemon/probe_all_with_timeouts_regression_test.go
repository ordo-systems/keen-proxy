package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

func TestProbeAllWithTimeoutsOfflineRegression(t *testing.T) {
	const timeout = time.Minute
	const literalURL = "http://192.0.2.41/probe"
	ids := []string{"backup", "unconfigured", "primary"}

	t.Run("no_members_skip_target_resolution", func(t *testing.T) {
		retained := probeAddress{name: "probe.invalid.", ip: netip.MustParseAddr("192.0.2.41")}
		d := &Daemon{failover: failoverRuntime{probeAddr: retained}}
		got := d.probeAllWithTimeouts(t.Context(), nil, literalURL, 0, timeout, timeout)
		if got == nil || len(got) != 0 || d.failover.probeAddr != retained {
			t.Fatalf("empty cycle: results=%v, retained=%+v; want a nonnil empty map and untouched address", got, d.failover.probeAddr)
		}
	})

	for _, tt := range []struct {
		name, url, want string
	}{
		{"malformed_url_is_a_known_error_for_every_member", "not-a-url", "expected an http:// or https:// URL with a host"},
		{"literal_target_collects_each_offline_member", literalURL, "connection is not running"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := &Daemon{}
			got := d.probeAllWithTimeouts(t.Context(), ids, tt.url, 0, timeout, timeout)
			if len(got) != len(ids) {
				t.Fatalf("results=%v; want one result for each of %v", got, ids)
			}
			for _, id := range ids {
				r := got[id]
				if r.err == nil || r.err.Error() != tt.want || r.unknown || r.latency != 0 || r.recovery != recoveryNone {
					t.Errorf("%s: result=%+v; want known error %q, no latency or recovery evidence", id, r, tt.want)
				}
			}
		})
	}

	cancelCause := errors.New("fixture cycle canceled")
	for _, tt := range []struct {
		name, wantCause string
		cancel          bool
	}{
		{"active_cycle_records_recovery_for_eligible_members", "protected DNS returned SERVFAIL", false},
		{"canceled_cycle_keeps_unknown_without_recovery", "fixture cycle canceled", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// No listeners, upstreams or fallback: protected resolution fails in memory.
			dns := dnsfront.New(dnsfront.Config{})
			t.Cleanup(func() { _ = dns.Close() })
			cfg := &model.Config{
				DNS:         model.DNS{Route: "connection", Connection: "primary"},
				Connections: []model.Connection{{ID: "primary"}, {ID: "backup"}},
			}
			retained := probeAddress{
				name: "probe.invalid.", ip: netip.MustParseAddr("192.0.2.41"), resolver: dns, expires: time.Unix(1, 0),
			}
			d := &Daemon{
				cfg:                 cfg,
				interceptionRuntime: interceptionRuntime{dns: dns},
				failover: failoverRuntime{
					probeAddr: retained,
					chains:    []compile.FailoverChain{{ID: "primary", Chain: []string{"primary", "backup"}}},
				},
			}
			d.live.Store(cfg) // Configured members, but the engine is not running.
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if tt.cancel {
				cancel(cancelCause)
			}
			input := slices.Clone(ids)
			got := d.probeAllWithTimeouts(ctx, input, "http://probe.invalid/probe", 0, timeout, timeout)
			if len(got) != len(ids) || !slices.Equal(input, ids) || d.failover.probeAddr != retained {
				t.Fatalf("results=%v, input=%v, retained=%+v; want all IDs and unchanged input/address", got, input, d.failover.probeAddr)
			}
			for _, id := range ids {
				r := got[id]
				wantRecovery := recoveryNone
				if !tt.cancel && (id == "primary" || id == "backup") {
					wantRecovery = recoveryFailed
				}
				assertProbeResolutionCause(t, r.err, "probe.invalid", tt.wantCause)
				if !r.unknown || r.latency != 0 || r.recovery != wantRecovery || (tt.cancel && !errors.Is(r.err, cancelCause)) {
					t.Errorf("%s: result=%+v; want unknown DNS failure, zero latency, recovery=%v", id, r, wantRecovery)
				}
			}
		})
	}
}
