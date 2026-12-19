//go:build with_awg && with_gvisor

package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestNativeDetourTraffic(t *testing.T) {
	const (
		carrierIP       = "192.0.2.1"
		carrierClientIP = "192.0.2.2"
		innerIP         = "198.51.100.1"
		innerClientIP   = "198.51.100.2"
		testUUID        = "11111111-2222-3333-4444-555555555555"
	)
	for _, carrier := range []struct {
		name    string
		version int
	}{{"WG", 0}, {"AWG31", 3}} {
		for _, inner := range []string{"WG", "AWG31", "VLESS-link", "VLESS-raw"} {
			t.Run(inner+"-via-"+carrier.name, func(t *testing.T) {
				// Each case runs several tunnel stacks with packet deadlines.
				// Run them serially so race instrumentation does not starve the peers.
				carrierStack, port, public, private, _ := officialTunnelServer(t, carrier.version, conn.NewDefaultBind(), carrierIP, carrierClientIP, 1)
				outer := interopTunnel("carrier", carrier.version, carrierClientIP, fmt.Sprintf("127.0.0.1:%d", port), carrierIP+"/32", public, private)
				outer.Fallback = model.TargetDirect
				var endpoint, target netip.AddrPort
				var childAt func(netip.AddrPort, netip.Addr) model.Connection
				switch inner {
				case "WG", "AWG31":
					version := 0
					if inner == "AWG31" {
						version = 3
					}
					bind := &carrierUDPBind{stack: carrierStack, address: netip.MustParseAddr(carrierIP)}
					innerStack, port, public, private, _ := officialTunnelServer(t, version, bind, innerIP, innerClientIP, 3)
					endpoint = netip.AddrPortFrom(bind.address, uint16(port))
					target = serveInteropTCP(t, innerStack, innerIP, func(c net.Conn) { _, _ = io.Copy(c, c) })
					childAt = func(server netip.AddrPort, allowed netip.Addr) model.Connection {
						return interopTunnel("child", version, innerClientIP, server.String(), netip.PrefixFrom(allowed, 32).String(), public, private)
					}
				default:
					target = netip.MustParseAddrPort(innerIP + ":8080")
					service := vless.NewService[string](logger.NOP(), interopVLESS{target})
					service.UpdateUsers([]string{"test"}, []string{testUUID}, []string{""})
					endpoint = serveInteropTCP(t, carrierStack, carrierIP, func(c net.Conn) {
						_ = service.NewConnection(context.Background(), c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
					})
					childAt = func(server netip.AddrPort, _ netip.Addr) model.Connection {
						if inner == "VLESS-link" {
							return model.Connection{ID: "child", Type: model.ConnLink, Link: "vless://" + testUUID + "@" + server.String()}
						}
						return model.Connection{ID: "child", Type: model.ConnSingBox, Outbound: map[string]any{
							"type": "vless", "server": server.Addr().String(), "server_port": server.Port(), "uuid": testUUID,
						}}
					}
				}

				child := childAt(endpoint, target.Addr())
				child.Detour = outer.ID
				if err := interopRoundTrip(t, target, 8*time.Second, child, outer); err != nil {
					t.Fatalf("echo through %s: %v", t.Name(), err)
				}
				if err := interopRoundTrip(t, target, 750*time.Millisecond, childAt(endpoint, target.Addr())); err == nil {
					t.Fatal("the same inner peer was reachable without its carrier")
				}
				if err := interopRoundTrip(t, target, 8*time.Second, child, outer); err != nil {
					t.Fatalf("echo after the negative control: %v", err)
				}
				t.Run("disabled-carrier-with-direct-fallback", func(t *testing.T) {
					// Use reachable host sockets so a carrier fallback or bypass cannot
					// appear to fail only because the real peer is on a private stack.
					tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer tcp.Close()
					directTarget := tcp.Addr().(*net.TCPAddr).AddrPort()
					directPeer := directTarget
					var udp *net.UDPConn
					if inner == "WG" || inner == "AWG31" {
						udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
						if err != nil {
							t.Fatal(err)
						}
						defer udp.Close()
						directPeer = udp.LocalAddr().(*net.UDPAddr).AddrPort()
					}
					child := childAt(directPeer, directTarget.Addr())
					child.Detour = outer.ID
					outer.Disabled = true
					if err := interopRoundTrip(t, directTarget, 750*time.Millisecond, child, outer); err == nil {
						t.Fatal("child routed traffic despite its disabled carrier")
					}
					deadline := time.Now().Add(25 * time.Millisecond)
					if err := tcp.SetDeadline(deadline); err != nil {
						t.Fatal(err)
					}
					if c, err := tcp.AcceptTCP(); err == nil {
						_ = c.Close()
						t.Error("disabled carrier leaked a direct TCP connection")
					} else if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatal(err)
					}
					if udp != nil {
						if err := udp.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
							t.Fatal(err)
						}
						var buf [1]byte
						if _, _, err := udp.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
							t.Fatalf("expected no direct UDP packet with the carrier disabled; read error: %v", err)
						}
					}
				})
			})
		}
	}
}

func interopTunnel(id string, version int, clientIP, endpoint, allowed, serverPublic, clientPrivate string) model.Connection {
	if version != 0 {
		return model.Connection{ID: id, Type: model.ConnAmneziaWG, AmneziaWG: awgInteropProfile(version, clientIP, endpoint, allowed, serverPublic, clientPrivate)}
	}
	return model.Connection{ID: id, Type: model.ConnWireGuard, WireGuard: &model.WireGuard{
		PrivateKey: clientPrivate, Address: []string{clientIP + "/32"}, MTU: 1280,
		Peer: model.WGPeer{Endpoint: endpoint, PublicKey: serverPublic, AllowedIPs: []string{allowed}},
	}}
}

func serveInteropTCP(t *testing.T, stack *netstack.Net, address string, serve func(net.Conn)) netip.AddrPort {
	t.Helper()
	ln, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			serve(c)
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

func interopRoundTrip(t *testing.T, target netip.AddrPort, timeout time.Duration, profiles ...model.Connection) error {
	t.Helper()
	cfg := &model.Config{Connections: profiles}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := compile.Compile(compile.Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	// Use the runtime connection graph, without requiring router intercept listeners or LAN rule sets.
	var graph struct {
		Log       json.RawMessage `json:"log"`
		Outbounds json.RawMessage `json:"outbounds"`
		Endpoints json.RawMessage `json:"endpoints,omitempty"`
	}
	if err := json.Unmarshal(plan.SingBox, &graph); err != nil {
		t.Fatal(err)
	}
	graph.Log = json.RawMessage(`{"disabled":true}`)
	raw, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	var e engine.Engine
	defer e.Close()
	if _, err := e.Apply(raw); err != nil {
		t.Fatal(err)
	}
	for _, profile := range profiles {
		if profile.Fallback == model.TargetDirect && !profile.Disabled &&
			!e.Select(compile.FailoverTagPrefix+profile.ID, model.TargetDirect) {
			t.Fatalf("cannot select carrier %q's direct fallback", profile.ID)
		}
	}
	out, base, ok := e.Outbound("child")
	if !ok {
		t.Fatal("runtime child outbound not found")
	}
	ctx, cancel := context.WithTimeout(base, timeout)
	defer cancel()
	c, err := out.DialContext(ctx, "tcp", M.SocksaddrFromNetIP(target))
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	const payload = "nested transport echo\x00"
	if _, err := io.WriteString(c, payload); err != nil {
		return err
	}
	var reply [len(payload)]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return err
	}
	if string(reply[:]) != payload {
		t.Fatalf("unexpected echo reply: %q", reply[:])
	}
	return nil
}

// The inner server only receives WireGuard datagrams from the carrier's
// userspace stack. There is deliberately no host UDP listener for this peer.
type carrierUDPBind struct {
	stack   *netstack.Net
	address netip.Addr
	pc      net.PacketConn
}

func (b *carrierUDPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	pc, err := b.stack.ListenUDPAddrPort(netip.AddrPortFrom(b.address, port))
	if err != nil {
		return nil, 0, err
	}
	b.pc = pc
	return []conn.ReceiveFunc{func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		n, addr, err := pc.ReadFrom(packets[0])
		if errors.Is(err, io.EOF) {
			return 0, net.ErrClosed
		}
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		endpoints[0] = &conn.StdNetEndpoint{AddrPort: addr.(*net.UDPAddr).AddrPort()}
		return 1, nil
	}}, pc.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}

func (b *carrierUDPBind) Close() error {
	if b.pc == nil {
		return nil
	}
	err := b.pc.Close()
	b.pc = nil
	return err
}

func (*carrierUDPBind) SetMark(uint32) error { return nil }
func (*carrierUDPBind) BatchSize() int       { return 1 }

func (*carrierUDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return (*conn.StdNetBind)(nil).ParseEndpoint(s)
}

func (b *carrierUDPBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	addr := net.UDPAddrFromAddrPort(endpoint.(*conn.StdNetEndpoint).AddrPort)
	for _, packet := range packets {
		if _, err := b.pc.WriteTo(packet, addr); err != nil {
			return err
		}
	}
	return nil
}

type interopVLESS struct{ target netip.AddrPort }

func (s interopVLESS) NewConnectionEx(_ context.Context, c net.Conn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	if destination.AddrPort() == s.target {
		_, _ = io.Copy(c, c)
	}
}

func (interopVLESS) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = c.Close()
}
