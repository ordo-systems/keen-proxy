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
