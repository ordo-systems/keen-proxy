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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
					assert.Fail(t, "named direct dial ran before admission")
					return nil, errors.New("unexpected named direct dial")
				}
			}
			conn, err := dialDNSOutbound(t.Context(), context.Background(), "tcp", tt.address, "route", tt.out, tt.running, direct)
			if conn != nil {
				defer conn.Close()
			}
			require.True(t, conn == nil, "admission returned a connection: %T", conn)
			require.Error(t, err, "admission returned no error")
			var wantAddrErr *net.AddrError
			switch {
			case tt.wantErr == nil:
				assert.EqualError(t, err, tt.reason)
			case errors.As(tt.wantErr, &wantAddrErr):
				var addrErr *net.AddrError
				if assert.ErrorAs(t, err, &addrErr, "error = %v, want malformed host:port error", err) {
					assert.Equal(t, "malformed", addrErr.Addr, "error = %v, want malformed host:port error", err)
				}
			default:
				assert.ErrorIs(t, err, tt.wantErr)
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
				assert.Equal(t, "udp", network, "%s dial network", kind)
				assert.Equal(t, dnsDialFixtureAddress, address, "%s dial address", kind)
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
					assert.Equal(t, "tunnel", tag, "named direct tag")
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
					assert.Same(t, raw, c, "group must attach the open dial result")
					assert.Equal(t, int32(0), raw.closes.Load(), "group must attach the open dial result")
					return func() {
						detached++
						assert.Equal(t, int32(1), raw.closes.Load(), "group must detach after the socket is closed")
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
			conn, err := dialDNSOutbound(t.Context(), eng, "udp", dnsDialFixtureAddress, "route", out, true, direct)
			if err != nil && conn != nil {
				defer conn.Close()
			}
			require.NoError(t, err, "dial returned error")
			require.NotNil(t, conn, "dial returned nil connection")
			assert.Equal(t, []string{tt.wantDial}, dials, "dialed targets")
			wantAttach := 0
			if tt.wantAttach {
				wantAttach = 1
			}
			assert.Equal(t, wantAttach, attached, "before close attached")
			assert.Equal(t, 0, detached, "before close detached")
			assert.Equal(t, int32(0), raw.closes.Load(), "before close closes")
			assert.ErrorIs(t, conn.Close(), closeErr, "close error")
			_ = conn.Close()
			assert.Equal(t, wantAttach, detached, "after two closes detached")
			assert.Equal(t, int32(2), raw.closes.Load(), "after two closes closes")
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
				assert.Same(t, raw, c, "attached result was not the open dial result")
				assert.Equal(t, int32(0), raw.closes.Load(), "attached result was not the open dial result")
				if !tt.detach {
					return nil
				}
				return func() {
					detached++
					assert.Equal(t, int32(1), raw.closes.Load(), "rejected connection detached before close")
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
			conn, err := dialDNSOutbound(t.Context(), eng, "tcp", "resolver.test:0", "route", group, true, direct)
			defer func() {
				if conn != nil {
					_ = conn.Close()
				}
			}()
			switch {
			case tt.legacy:
				require.NoError(t, err, "original group dial")
				require.NotNil(t, conn, "original group dial")
				require.Equal(t, 0, attached, "original group dial attaches")
				require.Equal(t, int32(0), raw.closes.Load(), "original group dial closes")
				_ = conn.Close()
				conn = nil
			case tt.fail:
				assert.True(t, conn == nil, "failed dial conn: %T", conn)
				assert.ErrorIs(t, err, dialErr, "failed dial err")
				assert.Equal(t, int32(0), raw.closes.Load(), "failed dial closes")
				assert.Equal(t, 0, attached, "failed dial attaches")
			default:
				wantAttach, wantDetach := 0, 0
				if !tt.native {
					wantAttach = 1
				}
				if tt.detach {
					wantDetach = 1
				}
				assert.True(t, conn == nil, "reselection conn: %T", conn)
				assert.EqualError(t, err, "DNS connection route changed during dial", "reselection err")
				assert.Equal(t, wantAttach, attached, "reselection attaches")
				assert.Equal(t, wantDetach, detached, "reselection detaches")
				assert.Equal(t, int32(1), raw.closes.Load(), "reselection closes")
			}
			if assert.NotNil(t, captured, "completion did not cancel the dial context") {
				assert.Same(t, context.Canceled, captured.Err(), "completion did not cancel the dial context")
			}
			assert.NoError(t, eng.Err(), "completion canceled the engine")
			assert.NoError(t, t.Context().Err(), "completion canceled the caller")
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
			conn, err := dialDNSOutbound(query, eng, "tcp", "resolver.test:443", "route", out, true, nil)
			if (conn == nil || err != nil || captured == nil) && conn != nil {
				defer conn.Close()
			}
			require.NoError(t, err, "dial returned error")
			require.NotNil(t, conn, "dial returned nil connection")
			require.NotNil(t, captured, "dial did not capture context")
			assert.Equal(t, "engine", captured.Value(key{}), "dial context value")
			got, ok := captured.Deadline()
			assert.Equal(t, !wantDeadline.IsZero(), ok, "dial deadline ok")
			assert.True(t, got.Equal(wantDeadline), "dial deadline = %v, want %v", got, wantDeadline)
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
				assert.Same(t, context.Canceled, captured.Err(), "dial context error")
			case <-time.After(time.Second):
				assert.Fail(t, "dial context stayed active")
			}
			switch name {
			case "query cancellation":
				n, err := conn.Write([]byte("query"))
				assert.Equal(t, 5, n, "query cancellation write bytes")
				assert.NoError(t, err, "query cancellation write error")
				assert.Equal(t, 1, raw.writes, "query cancellation writes")
				assert.Equal(t, int32(0), raw.closes.Load(), "query cancellation closes")
				_ = conn.Close()
			case "engine cancellation":
				select {
				case <-raw.closed:
				case <-time.After(time.Second):
					assert.Fail(t, "retiring the generation did not close the socket")
				}
				n, err := conn.Write([]byte("query"))
				assert.Equal(t, 0, n, "retired generation allowed a write")
				assert.ErrorIs(t, err, context.Canceled, "retired generation write error")
				assert.Equal(t, 0, raw.writes, "retired generation writes")
				_ = conn.Close()
			default:
				assert.NoError(t, query.Err(), "close query error")
				assert.NoError(t, eng.Err(), "close engine error")
				assert.Equal(t, int32(1), raw.closes.Load(), "close socket closes")
			}
		})
	}
}
