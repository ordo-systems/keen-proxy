package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if want := (DNSCheck{RCode: dns.RcodeServerFailure, Error: "SERVFAIL"}); got != want || err != nil || latency < 0 {
		t.Errorf("CheckDNS = %+v, %v, latency %dms; want %+v and nonnegative latency", got, err, latency, want)
	}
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
					t.Error("authorization ran before validation")
				}
			}}
			done := make(chan struct{})
			d.mu.Lock()
			go func() {
				defer close(done)
				got, err := d.CheckDNS(ctx, cfg)
				if tc.invalid {
					if got != (DNSCheck{}) || err == nil || !strings.Contains(err.Error(), "dns.listen:") {
						t.Errorf("invalid unapproved draft = %+v, %v; want listener validation error", got, err)
					}
					return
				}
				assertDNSCheckEntrySERVFAIL(t, got, err)
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("CheckDNS waited for the runtime lock")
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
					t.Error("authorization held the runtime lock")
					return
				}
				defer d.mu.Unlock()
				// Replace, never edit, the runtime snapshot just as an Apply can.
				d.cfg = after
			}}
			got, err := d.CheckDNS(probe, draft)
			if tc.wantErr == nil {
				assertDNSCheckEntrySERVFAIL(t, got, err)
			} else if got != (DNSCheck{}) || !errors.Is(err, tc.wantErr) {
				t.Errorf("CheckDNS = %+v, %v; want zero result with %v", got, err, tc.wantErr)
			}
			if d.cfg != after || d.live.Load() != after || d.DNSInfo() != (DNSInfo{}) {
				t.Fatal("CheckDNS published a draft or changed running DNS status")
			}
		})
	}
}

func TestCheckDNSOrdinarySuspendedUDPAdmission(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
		if hits != wantAccepts {
			t.Errorf("DoT accepted %d connections, want %d", hits, wantAccepts)
		}
	}
	t.Run("suspended", func(t *testing.T) { probe(t, 0) })
	d.dnsAdmission.Resume()
	t.Cleanup(d.dnsAdmission.Suspend)
	t.Run("resumed", func(t *testing.T) { probe(t, 1) })
}
