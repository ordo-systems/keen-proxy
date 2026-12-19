package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/route"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testDialErrorKey struct{}

type testTimeoutOutbound struct {
	outbound.Adapter
	started chan<- struct{}
	release <-chan struct{}
}

func (o *testTimeoutOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	o.started <- struct{}{}
	<-o.release
	return nil, ctx.Value(testDialErrorKey{}).(error)
}

func (*testTimeoutOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("expected connected UDP")
}

// Use the pinned ConnectionManager, replacing only route selection and the
// external dial so the real close and native error log paths still run.
type testConnectionErrorRouter struct {
	adapter.Router
	manager  *route.ConnectionManager
	outbound adapter.Outbound
}

func (r testConnectionErrorRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.manager.NewConnection(ctx, r.outbound, conn, m, onClose)
}

func (r testConnectionErrorRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
	m.UDPConnect = true
	r.manager.NewPacketConnection(ctx, r.outbound, conn, m, onClose)
}

func TestInterceptedConnectionErrorUsesFlowSource(t *testing.T) {
	for _, cfg := range []struct {
		name, options string
		errorsEnabled bool
		localKnown    bool
	}{
		{"warn", `{"level":"warn","timestamp":true}`, true, true},
		{"fatal", `{"level":"fatal","timestamp":true}`, false, true},
		{"disabled", `{"disabled":true}`, false, true},
		{"no local-address snapshot", `{"level":"warn","timestamp":true}`, true, false},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native.log")
			system := journal.New(journal.Options{Dedup: true})
			core := Engine{LogOutput: path, OnConnectionError: system.AddConnectionError}
			t.Cleanup(func() { core.Close() })
			if _, err := core.Apply([]byte(`{"log":` + cfg.options + `,"outbounds":[{"type":"direct","tag":"direct"}]}`)); err != nil {
				t.Fatal(err)
			}
			local := &localDeliveryTracker{}
			if cfg.localKnown {
				snapshot, err := newLocalDeliverySnapshot([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")})
				if err != nil {
					t.Fatal(err)
				}
				local.snapshot.Store(snapshot)
			}
			core.inbound.local = local
			destination := netip.MustParseAddrPort("203.0.113.22:22")
			flows := []struct {
				source, reason  string
				private, udp    bool
				overrideToDebug bool
			}{
				{source: "192.0.2.10", reason: "first dial", private: true},
				{source: "2001:db8::10", reason: "second dial", private: true},
				{source: "192.0.2.1", reason: "router-local dial"},
				{reason: "source unavailable"},
				{source: "198.51.100.10", reason: "packet dial", private: true, udp: true},
				{source: "192.0.2.11", reason: "debug dial", overrideToDebug: true},
			}
			if !cfg.errorsEnabled || !cfg.localKnown {
				flows = flows[:1]
			}
			started, release := make(chan struct{}, len(flows)), make(chan struct{})
			dialer := &testTimeoutOutbound{outbound.NewAdapter("synthetic", "test-hop", []string{"tcp", "udp"}, nil), started, release}
			factory := core.box.LogFactory()
			tp := &gatedTProxy{
				Adapter: inbound.NewAdapter("tproxy", "test-in"),
				router:  testConnectionErrorRouter{manager: route.NewConnectionManager(core.ctx, factory.NewLogger("connection")), outbound: dialer},
				logger:  factory.NewLogger("inbound/tproxy[test-in]"),
				local:   local,
				state:   core.inbound,
			}
			done := make(chan struct{}, len(flows))
			for _, flow := range flows {
				go func() {
					defer func() { done <- struct{}{} }()
					source, _ := netip.ParseAddr(flow.source)
					addr := netip.AddrPortFrom(source, 4080)
					cause := fmt.Errorf("%s: %w", flow.reason, os.ErrDeadlineExceeded)
					ctx := context.WithValue(core.ctx, testDialErrorKey{}, cause)
					if flow.overrideToDebug {
						ctx = log.ContextWithOverrideLevel(ctx, log.LevelDebug)
					}
					var closed bool
					onClose := func(err error) {
						if closed || !errors.Is(err, cause) {
							t.Errorf("%s: close handler repeated or got a different error: %v", flow.reason, err)
						}
						closed = true
					}
					if flow.udp {
						admission := core.inbound.barrier.admitUDP(time.Minute)
						packet := &closingPacketConn{}
						tp.NewPacketConnectionEx(context.WithValue(ctx, admissionKey{}, admission), packet,
							M.SocksaddrFromNetIP(addr), M.SocksaddrFromNetIP(destination), N.AppendClose(onClose, admission.closed))
						if !packet.closed {
							t.Errorf("%s: packet connection was not closed", flow.reason)
						}
					} else {
						conn := &stubAddrConn{local: net.TCPAddrFromAddrPort(destination)}
						if source.IsValid() {
							conn.remote = net.TCPAddrFromAddrPort(addr)
						}
						tp.NewConnection(ctx, conn, adapter.InboundContext{Source: M.SocksaddrFromNetIP(addr)}, onClose)
						if !conn.closed.Load() {
							t.Errorf("%s: TCP connection was not closed", flow.reason)
						}
					}
					if !closed {
						t.Errorf("%s: close handler was not called", flow.reason)
					}
				}()
			}
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			for range flows {
				select {
				case <-started:
				case <-timer.C:
					close(release)
					t.Fatal("not all connections reached the concurrent outbound dials")
				}
			}
			close(release)
			for range flows {
				select {
				case <-done:
				case <-timer.C:
					t.Fatal("outbound failures did not finish")
				}
			}
			if err := core.Close(); err != nil {
				t.Fatal(err)
			}

			// Read native output through the production pipe reader and mirror.
			var mirror bytes.Buffer
			if f, err := os.Open(path); err == nil {
				defer f.Close()
				journal.ReadSingBox(f, system, &mirror)
			} else if cfg.errorsEnabled || !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			for _, flow := range flows {
				operation := "open connection"
				if flow.udp {
					operation = "open packet connection"
				}
				wantNative := "connection: " + operation + " to 203.0.113.22:22 using outbound/synthetic[test-hop]: " + flow.reason + ": i/o timeout"
				logs := system.Find(journal.Query{Text: flow.reason}, journal.Fields[journal.System]).Entries
				if !cfg.errorsEnabled || flow.overrideToDebug {
					if len(logs) != 0 || strings.Contains(mirror.String(), flow.reason) {
						t.Errorf("suppressed dial failure was logged: %+v", logs)
					}
					continue
				}
				if !strings.Contains(mirror.String(), wantNative) || len(logs) == 0 || logs[0].Message != wantNative ||
					(flow.source != "" && strings.Contains(mirror.String(), flow.source)) {
					t.Errorf("native output lost the error or gained a client address: %+v / %s", logs, &mirror)
				}
				if flow.private && cfg.localKnown {
					want := "Client connection error from " + flow.source + ": " + wantNative
					if len(logs) != 2 || logs[1].Message != want {
						t.Errorf("%s: expected its own private diagnostic, got %+v", flow.reason, logs)
					}
				} else if len(logs) != 1 {
					t.Errorf("%s: unexpected source attribution: %+v", flow.reason, logs)
				}
			}
		})
	}
}
