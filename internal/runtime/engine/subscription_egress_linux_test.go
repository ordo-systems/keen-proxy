//go:build linux && keenproxy_netns

package engine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

// TestSubscriptionEgressLinuxSocketBinding verifies that the shared Linux
// route and socket binding guard constrains a real socket to the approved WAN
// interface and rejects router-owned and on-link IPv6 addresses.
func TestSubscriptionEgressLinuxSocketBinding(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ip    string
		lan   []string
		allow bool
	}{
		{name: "router WAN IPv4", ip: "192.0.2.2"},
		{name: "on-link IPv4", ip: "192.0.2.10"},
		{name: "routed through LAN", ip: "203.0.113.2", lan: []string{"srswan"}},
		{name: "routed through WAN", ip: "203.0.113.2", allow: true},
		{name: "router IPv6", ip: "2001:db8:1::2"},
		{name: "LAN on-link IPv6", ip: "2001:db8:1::10"},
		{name: "IPv6 routed through WAN", ip: "2001:db8:2::2", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, err := publicip.EgressDevice(t.Context(), netip.MustParseAddr(tc.ip), tc.lan)
			if tc.allow {
				require.NoError(t, err, "EgressDevice(%s)", tc.ip)
				require.NotEmpty(t, device, "EgressDevice(%s)", tc.ip)
			} else {
				require.ErrorIs(t, err, publicip.ErrEgressNotAllowed, "EgressDevice(%s) = %q", tc.ip, device)
			}
		})
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	require.NoError(t, err)
	file := os.NewFile(uintptr(fd), "subscription-egress-udp")
	defer file.Close()
	raw, err := file.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, publicip.BindEgress(t.Context(), netip.MustParseAddr("203.0.113.2"), []string{"srslan"}, raw), "BindEgress UDP")
	require.NoError(t, publicip.VerifySocketDevice(raw, "srswan"), "VerifySocketDevice(srswan)")
	require.ErrorIs(t, publicip.VerifySocketDevice(raw, "srslan"), publicip.ErrEgressNotAllowed, "VerifySocketDevice(srslan)")
	var _ syscall.RawConn = raw
}

// TestSubscriptionEgressLinuxProductionDialer exercises the production
// subscription-egress outbound (newSubscriptionEgress / publicSocketDialer)
// against real Linux sockets in the egress namespace fixture.
func TestSubscriptionEgressLinuxProductionDialer(t *testing.T) {
	const (
		peerNS      = "sub-egress-peer"
		wanDev      = "subwan"
		wanPeerDev  = "subwan-peer"
		lanDev      = "sublan"
		wanPeerIP   = "8.8.8.8"
		routerWANIP = "1.1.1.2"
		onLinkWANIP = "1.1.1.10"
		routerLAN6  = "2606:4700:1::2"
		onLinkLAN6  = "2606:4700:1::10"
	)

	for _, rawIP := range []string{wanPeerIP, routerWANIP, onLinkWANIP, routerLAN6, onLinkLAN6} {
		require.True(t, publicip.Allowed(netip.MustParseAddr(rawIP)), "fixture IP %s must pass publicip.Allowed", rawIP)
	}

	runIP := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput()
		require.NoError(t, err, "ip %v: %s", args, out)
	}

	runIP("netns", "add", peerNS)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", peerNS).Run() })
	runIP("-n", peerNS, "link", "set", "lo", "up")

	runIP("link", "add", wanDev, "type", "veth", "peer", "name", wanPeerDev, "netns", peerNS)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", wanDev).Run() })
	runIP("addr", "add", routerWANIP+"/24", "dev", wanDev)
	runIP("link", "set", wanDev, "up")
	runIP("-n", peerNS, "addr", "add", "1.1.1.1/24", "dev", wanPeerDev)
	runIP("-n", peerNS, "link", "set", wanPeerDev, "up")
	runIP("-n", peerNS, "addr", "add", wanPeerIP+"/32", "dev", "lo")
	runIP("route", "add", wanPeerIP+"/32", "via", "1.1.1.1", "dev", wanDev)

	runIP("link", "add", lanDev, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", lanDev).Run() })
	runIP("-6", "addr", "add", routerLAN6+"/64", "dev", lanDev, "nodad")
	runIP("link", "set", lanDev, "up")

	tcpPort, udpPort := startSubscriptionEgressPeerServers(t, peerNS, wanPeerIP)

	// Listen on the router-owned WAN IP to prove rejection happens before connect.
	localTCP, err := net.Listen("tcp4", routerWANIP+":0")
	require.NoError(t, err, "listen router WAN")
	t.Cleanup(func() { _ = localTCP.Close() })
	var localAccepted atomic.Int32
	go func() {
		for {
			c, err := localTCP.Accept()
			if err != nil {
				return
			}
			localAccepted.Add(1)
			_ = c.Close()
		}
	}()
	localTCPPort := uint16(localTCP.Addr().(*net.TCPAddr).Port)

	e := &Engine{}
	t.Cleanup(func() { _ = e.Close() })
	_, err = e.Apply([]byte(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"subscription-egress","tag":"guard","lan_interfaces":["` + lanDev + `"]}]
	}`))
	require.NoError(t, err, "Engine.Apply")
	out, baseCtx, ok := e.Outbound("guard")
	require.True(t, ok, "missing subscription-egress outbound")
	ctx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
	defer cancel()

	// Allowed WAN TCP path succeeds and exchanges data over the bound socket.
	wanAddr := netip.MustParseAddr(wanPeerIP)
	tcpConn, err := out.DialContext(ctx, "tcp", M.SocksaddrFrom(wanAddr, tcpPort))
	require.NoError(t, err, "WAN TCP dial")
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = tcpConn.Write([]byte("ping"))
	require.NoError(t, err, "WAN TCP write")
	buf := make([]byte, 4)
	_, err = io.ReadFull(tcpConn, buf)
	require.NoError(t, err, "WAN TCP read")
	require.Equal(t, "pong", string(buf), "WAN TCP reply")

	// Allowed WAN connected UDP path succeeds.
	udpConn, err := out.DialContext(ctx, "udp", M.SocksaddrFrom(wanAddr, udpPort))
	require.NoError(t, err, "WAN UDP dial")
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = udpConn.Write([]byte("ping"))
	require.NoError(t, err, "WAN UDP write")
	n, err := udpConn.Read(buf)
	require.NoError(t, err, "WAN UDP read")
	require.Equal(t, "pong", string(buf[:n]), "WAN UDP reply")

	// Allowed WAN unconnected UDP path succeeds via ListenPacket + WriteTo.
	pkt, err := out.ListenPacket(ctx, M.SocksaddrFrom(wanAddr, udpPort))
	require.NoError(t, err, "WAN ListenPacket")
	defer pkt.Close()
	_ = pkt.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = pkt.WriteTo([]byte("ping"), M.SocksaddrFrom(wanAddr, udpPort))
	require.NoError(t, err, "WAN WriteTo")
	n, _, err = pkt.ReadFrom(buf)
	require.NoError(t, err, "WAN ReadFrom")
	require.Equal(t, "pong", string(buf[:n]), "WAN packet reply")

	// Rejected router-owned WAN, on-link WAN, and LAN global IPv6 paths are
	// blocked before connect/send on TCP, UDP, ListenPacket, and WriteTo.
	for _, tc := range []struct {
		name string
		ip   string
		port uint16
	}{
		{name: "router WAN IPv4", ip: routerWANIP, port: localTCPPort},
		{name: "on-link WAN IPv4", ip: onLinkWANIP, port: 443},
		{name: "router LAN IPv6", ip: routerLAN6, port: 443},
		{name: "LAN global on-link IPv6", ip: onLinkLAN6, port: 443},
	} {
		dst := M.SocksaddrFrom(netip.MustParseAddr(tc.ip), tc.port)
		for _, network := range []string{"tcp", "udp"} {
			c, err := out.DialContext(ctx, network, dst)
			if c != nil {
				_ = c.Close()
			}
			require.ErrorIs(t, err, errSubscriptionDestination, "%s %s", network, tc.name)
		}
		p, err := out.ListenPacket(ctx, dst)
		if p != nil {
			_ = p.Close()
		}
		require.ErrorIs(t, err, errSubscriptionDestination, "ListenPacket %s", tc.name)
		_, err = pkt.WriteTo([]byte("nope"), dst)
		require.ErrorIs(t, err, errSubscriptionDestination, "WriteTo %s", tc.name)
	}
	require.Zero(t, localAccepted.Load(), "router WAN listener accepted connections")
}

func startSubscriptionEgressPeerServers(t *testing.T, peerNS, bindIP string) (tcpPort, udpPort uint16) {
	t.Helper()
	peer, err := os.Open("/run/netns/" + peerNS)
	require.NoError(t, err)
	defer peer.Close()

	runtime.LockOSThread()
	home, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		require.NoError(t, err)
	}
	defer home.Close()

	if err := unix.Setns(int(peer.Fd()), unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		require.NoError(t, err)
	}
	defer func() {
		require.NoError(t, unix.Setns(int(home.Fd()), unix.CLONE_NEWNET), "restore namespace")
		runtime.UnlockOSThread()
	}()

	tcpLn, err := net.Listen("tcp4", bindIP+":0")
	require.NoError(t, err, "peer TCP listen")
	udpConn, err := net.ListenPacket("udp4", bindIP+":0")
	if err != nil {
		_ = tcpLn.Close()
		require.NoError(t, err, "peer UDP listen")
	}

	t.Cleanup(func() {
		_ = tcpLn.Close()
		_ = udpConn.Close()
	})

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				_, _ = conn.Write([]byte("pong"))
			}(c)
		}
	}()

	go func() {
		buf := make([]byte, 64)
		for {
			_, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo([]byte("pong"), addr)
		}
	}()

	return uint16(tcpLn.Addr().(*net.TCPAddr).Port), uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
}
