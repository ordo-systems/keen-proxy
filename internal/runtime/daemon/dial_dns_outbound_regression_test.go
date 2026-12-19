package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// DNS dial fixtures implement only the boundary methods a stream dial can use.
// Neither the outbound nor the connection opens a socket.
type dnsDialFixtureOutbound struct {
	adapter.Outbound
	tag, kind string
	dial      func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o *dnsDialFixtureOutbound) Tag() string  { return o.tag }
func (o *dnsDialFixtureOutbound) Type() string { return o.kind }
func (o *dnsDialFixtureOutbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if o.dial == nil {
		return nil, errors.New("unexpected fixture dial")
	}
	return o.dial(ctx, network, dst)
}

type dnsDialFixtureGroup struct {
	*dnsDialFixtureOutbound
	selected adapter.Outbound
	members  []string
	attach   func(io.Closer) func()
}

func (g *dnsDialFixtureGroup) Selected(string) adapter.Outbound { return g.selected }
func (g *dnsDialFixtureGroup) All() []string                    { return g.members }
func (g *dnsDialFixtureGroup) AttachConnection(c io.Closer) func() {
	if g.attach == nil {
		return nil
	}
	return g.attach(c)
}

type dnsDialFixtureManager struct {
	adapter.OutboundManager
	members map[string]adapter.Outbound
}

func (m dnsDialFixtureManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.members[tag]
	return out, ok
}

type dnsDialFixtureConn struct {
	net.Conn
	closes   atomic.Int32
	writes   int
	closeErr error
	closed   chan struct{}
}

func (c *dnsDialFixtureConn) Close() error {
	if c.closes.Add(1) == 1 && c.closed != nil {
		close(c.closed)
	}
	return c.closeErr
}

func (c *dnsDialFixtureConn) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

const dnsDialFixtureAddress = "[2001:db8::5]:853"

func TestDialDNSOutboundAdmission(t *testing.T) {
	reserved := &dnsDialFixtureOutbound{tag: "direct", kind: "socks"}
	group := &dnsDialFixtureGroup{dnsDialFixtureOutbound: &dnsDialFixtureOutbound{tag: "waiting", kind: "selector"}}
	namedDirect := &dnsDialFixtureOutbound{tag: "tunnel", kind: "direct"}
	for _, tt := range []struct {
		name, address, reason string
		out                   adapter.Outbound
		running               bool
		safeDial              bool
		wantErr               error
	}{
		{name: "missing wins over reserved and malformed", address: "malformed", out: reserved, reason: "DNS connection route is not running"},
		{name: "nil wins over malformed", address: "malformed", running: true, reason: "DNS: direct in connection chain, use an explicit fallback"},
		{name: "reserved tag wins over malformed", address: "malformed", out: reserved, running: true, safeDial: true, reason: "DNS: direct in connection chain, use an explicit fallback"},
		{name: "unresolved wins over malformed", address: "malformed", out: group, running: true, safeDial: true, reason: "DNS connection route has no tunnel selected"},
		{name: "malformed address", address: "malformed", out: group, running: true, wantErr: &net.AddrError{}},
		{name: "out of range port before named direct", address: "resolver.test:65536", out: namedDirect, running: true, safeDial: true, wantErr: strconv.ErrRange},
		{name: "nonnumeric port", address: "resolver.test:dns", out: namedDirect, running: true, wantErr: strconv.ErrSyntax},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var direct dnsDirectDial
			if tt.safeDial {
				direct = func(context.Context, string, string, string) (net.Conn, error) {
					t.Error("named direct dial ran before admission")
					return nil, errors.New("unexpected named direct dial")
				}
			}
			conn, err := dialDNSOutbound(t.Context(), "tcp", tt.address, "route", tt.out, context.Background(), tt.running, direct)
			if conn != nil || err == nil {
				if conn != nil {
					defer conn.Close()
				}
				t.Fatalf("admission returned (%v, %v), want no connection and an error", conn, err)
			}
			switch tt.wantErr.(type) {
			case nil:
				if err.Error() != tt.reason {
					t.Errorf("error = %q, want %q", err, tt.reason)
				}
			case *net.AddrError:
				var addrErr *net.AddrError
				if !errors.As(err, &addrErr) || addrErr.Addr != "malformed" {
					t.Errorf("error = %v, want malformed host:port error", err)
				}
			default:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			}
		})
	}
}

func TestDialDNSOutboundRouting(t *testing.T) {
	for _, tt := range []struct {
		name, wantDial          string
		groupKind, unsafeMember string
		direct, named, pending  bool
		wantAttach              bool
	}{
		{name: "native selector", groupKind: "selector", direct: true, wantDial: "group"},
		{name: "unvetted caller dials original selector", groupKind: "selector", wantDial: "group"},
		{name: "unvetted unresolved selector dials normally", groupKind: "selector", pending: true, wantDial: "group"},
		{name: "unvetted named direct dials original", named: true, wantDial: "leaf"},
		{name: "vetted named direct uses supplied dial", named: true, direct: true, wantDial: "named"},
		{name: "vetted standalone proxy", direct: true, wantDial: "leaf"},
		{name: "named direct group member", groupKind: "selector", direct: true, named: true, wantDial: "named", wantAttach: true},
		{name: "non-selector group", groupKind: "urltest", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector without manager", groupKind: "selector", unsafeMember: "no-manager", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with missing alternate", groupKind: "selector", unsafeMember: "missing", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with named direct alternate", groupKind: "selector", unsafeMember: "named", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with reserved alternate tag", groupKind: "selector", unsafeMember: "reserved", direct: true, wantDial: "leaf", wantAttach: true},
		{name: "selector with nested alternate", groupKind: "selector", unsafeMember: "nested", direct: true, wantDial: "leaf", wantAttach: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			closeErr := errors.New("fixture close error")
			raw := &dnsDialFixtureConn{closeErr: closeErr}
			var dials []string
			record := func(kind, network, address string) (net.Conn, error) {
				dials = append(dials, kind)
				if network != "udp" || address != dnsDialFixtureAddress {
					t.Errorf("%s dial used %s %s, want udp %s", kind, network, address, dnsDialFixtureAddress)
				}
				return raw, nil
			}
			outbound := func(tag, dial string) *dnsDialFixtureOutbound {
				return &dnsDialFixtureOutbound{tag: tag, kind: "socks", dial: func(_ context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
					return record(dial, network, dst.String())
				}}
			}
			leaf := outbound("tunnel", "leaf")
			if tt.named {
				leaf.kind = "direct"
			}
			var direct dnsDirectDial
			if tt.direct {
				direct = func(_ context.Context, network, address, tag string) (net.Conn, error) {
					if tag != "tunnel" {
						t.Errorf("named direct tag = %q, want tunnel", tag)
					}
					return record("named", network, address)
				}
			}
			var out adapter.Outbound = leaf
			var attached, detached int
			eng := context.Background()
			if tt.groupKind != "" {
				base := outbound("group", "group")
				base.kind = tt.groupKind
				group := &dnsDialFixtureGroup{dnsDialFixtureOutbound: base, selected: leaf, members: []string{"tunnel", "alternate"}}
				if tt.pending {
					group.selected = nil
				}
				group.attach = func(c io.Closer) func() {
					attached++
					if c != raw || raw.closes.Load() != 0 {
						t.Error("group must attach the open dial result")
					}
					return func() {
						detached++
						if raw.closes.Load() != 1 {
							t.Error("group must detach after the socket is closed")
						}
					}
				}
				out = group
				alternate := outbound("alternate", "alternate")
				members := map[string]adapter.Outbound{"tunnel": leaf, "alternate": alternate}
				switch tt.unsafeMember {
				case "missing":
					delete(members, "alternate")
				case "named":
					alternate.kind = "direct"
				case "reserved":
					alternate.tag = "direct"
				case "nested":
					members["alternate"] = &dnsDialFixtureGroup{dnsDialFixtureOutbound: alternate}
				}
				if tt.unsafeMember != "no-manager" {
					eng = service.ContextWith[adapter.OutboundManager](eng, dnsDialFixtureManager{members: members})
				}
			}
			conn, err := dialDNSOutbound(t.Context(), "udp", dnsDialFixtureAddress, "route", out, eng, true, direct)
			if err != nil || conn == nil {
				if conn != nil {
					defer conn.Close()
				}
				t.Fatalf("dial returned (%v, %v), want an open connection", conn, err)
			}
			if len(dials) != 1 || dials[0] != tt.wantDial {
				t.Errorf("dialed %v, want only %s", dials, tt.wantDial)
			}
			wantAttach := 0
			if tt.wantAttach {
				wantAttach = 1
			}
			if attached != wantAttach || detached != 0 || raw.closes.Load() != 0 {
				t.Errorf("before close: attached=%d detached=%d closed=%d, want %d/0/0", attached, detached, raw.closes.Load(), wantAttach)
			}
			if err := conn.Close(); !errors.Is(err, closeErr) {
				t.Errorf("close error = %v, want %v", err, closeErr)
			}
			_ = conn.Close()
			if detached != wantAttach || raw.closes.Load() != 2 {
				t.Errorf("after two closes: detached=%d closed=%d, want %d/2", detached, raw.closes.Load(), wantAttach)
			}
		})
	}
}

func TestDialDNSOutboundReselection(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		native, legacy, fail bool
		detach               bool
	}{
		{name: "native switch closes result", native: true},
		{name: "guarded switch after attach closes and detaches", detach: true},
		{name: "guarded switch tolerates no detach"},
		{name: "original dial mode accepts switch", legacy: true},
		{name: "dial error wins over switch", fail: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := &dnsDialFixtureConn{closeErr: errors.New("fixture cleanup error")}
			dialErr := errors.New("original dial failed")
			leaf := &dnsDialFixtureOutbound{tag: "first", kind: "socks"}
			// Different outbound instance with the same tag: equal tags do not establish ownership.
			replacement := &dnsDialFixtureOutbound{tag: "first", kind: "socks"}
			group := &dnsDialFixtureGroup{
				dnsDialFixtureOutbound: &dnsDialFixtureOutbound{tag: "route", kind: "selector"},
				selected:               leaf,
				members:                []string{"first"},
			}
			var captured context.Context
			dial := func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				captured = ctx
				if tt.native || tt.legacy || tt.fail {
					group.selected = replacement
				}
				if tt.fail {
					return nil, dialErr
				}
				return raw, nil
			}
			group.dial, leaf.dial = dial, dial
			var attached, detached int
			group.attach = func(c io.Closer) func() {
				attached++
				group.selected = replacement
				if c != raw || raw.closes.Load() != 0 {
					t.Error("attached result was not the open dial result")
				}
				if !tt.detach {
					return nil
				}
				return func() {
					detached++
					if raw.closes.Load() != 1 {
						t.Error("rejected connection detached before close")
					}
				}
			}
			eng := context.Background()
			if tt.native {
				eng = service.ContextWith[adapter.OutboundManager](eng, dnsDialFixtureManager{members: map[string]adapter.Outbound{"first": leaf}})
			}
			var direct dnsDirectDial
			if !tt.legacy {
				direct = func(context.Context, string, string, string) (net.Conn, error) {
					return nil, errors.New("unexpected direct dial")
				}
			}
			conn, err := dialDNSOutbound(t.Context(), "tcp", "resolver.test:0", "route", group, eng, true, direct)
			defer func() {
				if conn != nil {
					_ = conn.Close()
				}
			}()
			switch {
			case tt.legacy:
				if err != nil || conn == nil || attached != 0 || raw.closes.Load() != 0 {
					t.Fatalf("original group dial: conn=%v err=%v attaches=%d closes=%d", conn, err, attached, raw.closes.Load())
				}
				_ = conn.Close()
				conn = nil
			case tt.fail:
				if conn != nil || !errors.Is(err, dialErr) || raw.closes.Load() != 0 || attached != 0 {
					t.Errorf("failed dial: conn=%v err=%v attaches=%d closes=%d", conn, err, attached, raw.closes.Load())
				}
			default:
				wantAttach, wantDetach := 0, 0
				if !tt.native {
					wantAttach = 1
				}
				if tt.detach {
					wantDetach = 1
				}
				if conn != nil || err == nil || err.Error() != "DNS connection route changed during dial" ||
					attached != wantAttach || detached != wantDetach || raw.closes.Load() != 1 {
					t.Errorf("reselection: conn=%v err=%v attaches=%d detaches=%d closes=%d", conn, err, attached, detached, raw.closes.Load())
				}
			}
			if captured == nil || captured.Err() != context.Canceled {
				t.Error("completion did not cancel the dial context")
			}
			if eng.Err() != nil || t.Context().Err() != nil {
				t.Error("completion canceled the caller or engine")
			}
		})
	}
}

func TestDialDNSOutboundCancellation(t *testing.T) {
	type key struct{}
	for _, name := range []string{"query deadline first", "engine deadline first", "query cancellation", "engine cancellation", "close releases the dial"} {
		t.Run(name, func(t *testing.T) {
			queryBase := context.WithValue(t.Context(), key{}, "query")
			engineBase := context.WithValue(context.Background(), key{}, "engine")
			query, cancelQuery := context.WithCancel(queryBase)
			eng, cancelEngine := context.WithCancel(engineBase)
			t.Cleanup(cancelQuery)
			t.Cleanup(cancelEngine)
			now := time.Now()
			var wantDeadline time.Time
			switch name {
			case "query deadline first", "engine deadline first":
				queryDeadline, engineDeadline := now.Add(time.Hour), now.Add(2*time.Hour)
				if name == "engine deadline first" {
					queryDeadline, engineDeadline = engineDeadline, queryDeadline
				}
				wantDeadline = now.Add(time.Hour)
				var stopQueryDeadline, stopEngineDeadline context.CancelFunc
				query, stopQueryDeadline = context.WithDeadline(query, queryDeadline)
				eng, stopEngineDeadline = context.WithDeadline(eng, engineDeadline)
				t.Cleanup(stopQueryDeadline)
				t.Cleanup(stopEngineDeadline)
			}
			raw := &dnsDialFixtureConn{closed: make(chan struct{})}
			var captured context.Context
			out := &dnsDialFixtureOutbound{tag: "proxy", kind: "socks", dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				captured = ctx
				return raw, nil
			}}
			conn, err := dialDNSOutbound(query, "tcp", "resolver.test:443", "route", out, eng, true, nil)
			if conn == nil || err != nil || captured == nil {
				if conn != nil {
					defer conn.Close()
				}
				t.Fatalf("dial returned (%v, %v), want a connection", conn, err)
			}
			if got := captured.Value(key{}); got != "engine" {
				t.Errorf("dial context value = %v, want engine", got)
			}
			if got, ok := captured.Deadline(); ok != !wantDeadline.IsZero() || !got.Equal(wantDeadline) {
				t.Errorf("dial deadline = (%v, %v), want %v", got, ok, wantDeadline)
			}
			switch name {
			case "query cancellation":
				cancelQuery()
			case "engine cancellation":
				cancelEngine()
			default:
				_ = conn.Close()
			}
			select {
			case <-captured.Done():
				if captured.Err() != context.Canceled {
					t.Errorf("dial context error = %v, want canceled", captured.Err())
				}
			case <-time.After(time.Second):
				t.Error("dial context stayed active")
			}
			switch name {
			case "query cancellation":
				if n, err := conn.Write([]byte("query")); n != 5 || err != nil || raw.writes != 1 || raw.closes.Load() != 0 {
					t.Errorf("query cancellation retired pooled connection: write=%d/%v writes=%d closes=%d", n, err, raw.writes, raw.closes.Load())
				}
				_ = conn.Close()
			case "engine cancellation":
				select {
				case <-raw.closed:
				case <-time.After(time.Second):
					t.Error("retiring the generation did not close the socket")
				}
				if n, err := conn.Write([]byte("query")); n != 0 || !errors.Is(err, context.Canceled) || raw.writes != 0 {
					t.Errorf("retired generation allowed a write: %d/%v writes=%d", n, err, raw.writes)
				}
				_ = conn.Close()
			default:
				if query.Err() != nil || eng.Err() != nil || raw.closes.Load() != 1 {
					t.Errorf("close: query=%v engine=%v socket closes=%d", query.Err(), eng.Err(), raw.closes.Load())
				}
			}
		})
	}
}
