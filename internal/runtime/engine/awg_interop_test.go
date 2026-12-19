//go:build with_awg && with_gvisor

package engine_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/curve25519"
)

// Exercise exported profiles against the official AWG implementation, not the
// client's own fork. Everything runs on loopback and userspace stacks, without TUN.
func TestAWGProfileTCPUDPInterop(t *testing.T) {
	for _, version := range []int{2, 3} {
		t.Run(fmt.Sprintf("AWG%d", version), func(t *testing.T) {
			stack, profile, _ := officialAWGServer(t, version)
			var echo sync.WaitGroup
			// Close the echo sockets, then join their senders before device cleanup.
			defer echo.Wait()
			tcp, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort("10.77.0.1:8080"))
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			echo.Go(func() {
				c, err := tcp.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				io.Copy(c, c)
			})
			udp, err := stack.ListenUDPAddrPort(netip.MustParseAddrPort("10.77.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			echo.Go(func() {
				var b [2048]byte
				for {
					n, addr, err := udp.ReadFrom(b[:])
					if err != nil {
						return
					}
					if _, err := udp.WriteTo(b[:n], addr); err != nil {
						return
					}
				}
			})
			cfg := &model.Config{Connections: []model.Connection{{ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: profile}}}
			cfg.Defaults()
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			raw, err := compile.ConnectionValidationConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var e engine.Engine
			t.Cleanup(func() { e.Close() })
			if _, err := e.Apply(raw); err != nil {
				t.Fatal(err)
			}
			out, ctx, ok := e.Outbound("awg")
			if !ok {
				t.Fatal("applied AWG endpoint is unavailable")
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			c, err := out.DialContext(ctx, "tcp", M.ParseSocksaddr("10.77.0.1:8080"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			assertAWGEcho(t, c, bytes.Repeat([]byte("tcp-over-awg\x00"), 1024))
			pc, err := out.ListenPacket(ctx, M.ParseSocksaddr("10.77.0.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			pc.SetDeadline(time.Now().Add(10 * time.Second))
			for _, payload := range [][]byte{[]byte("udp-over-awg"), bytes.Repeat([]byte{0x71}, 1100)} {
				if _, err := pc.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(10, 77, 0, 1), Port: 443}); err != nil {
					t.Fatal(err)
				}
				var b [2048]byte
				n, _, err := pc.ReadFrom(b[:])
				if err != nil || !bytes.Equal(b[:n], payload) {
					t.Fatalf("AWG UDP reply mismatch: bytes=%d err=%v", n, err)
				}
			}
		})
	}
}

const vlessAWGTestUUID = "11111111-2222-4333-8444-555555555555"

func TestVLESSDetourThroughAWG(t *testing.T) {
	stack, profile, down := officialAWGServer(t, 2)
	carrier := model.Connection{
		ID: "awg", Type: model.ConnAmneziaWG, AmneziaWG: profile, Fallback: model.TargetDirect,
	}
	destination := M.ParseSocksaddr("192.0.2.10:443")

	t.Run("live and lost carrier", func(t *testing.T) {
		listener, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort("10.77.0.1:0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		payload := []byte("VLESS stream over AWG")
		served := make(chan error, 1)
		go func() { served <- serveVLESSAWGEcho(listener, destination, len(payload)) }()

		e := startVLESSAWGDetour(t, carrier, listener.Addr().String())
		// The carrier's own traffic may use direct, but the VLESS transport
		// must continue to address the actual AWG endpoint.
		if !e.Select(compile.FailoverTagPrefix+"awg", model.TargetDirect) {
			t.Fatal("cannot select the carrier's direct fallback")
		}
		out, base, ok := e.Outbound("vless")
		if !ok {
			t.Fatal("VLESS outbound is missing")
		}
		ctx, cancel := context.WithTimeout(base, 10*time.Second)
		defer cancel()
		c, err := out.DialContext(ctx, "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		deadline, _ := ctx.Deadline()
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		assertAWGEcho(t, c, payload)
		if err := <-served; err != nil {
			t.Fatal(err)
		}

		if err := down(); err != nil {
			t.Fatal(err)
		}
		lossCtx, cancelLoss := context.WithTimeout(base, time.Second)
		defer cancelLoss()
		if c, err := out.DialContext(lossCtx, "tcp", destination); err == nil {
			_ = c.Close()
			t.Fatal("VLESS connected after the AWG peer went down")
		}
	})

	t.Run("disabled carrier with direct fallback", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		disabled := carrier
		disabled.Disabled = true
		e := startVLESSAWGDetour(t, disabled, listener.Addr().String())
		fallback, base, ok := e.Outbound(compile.FailoverTagPrefix + "awg")
		if !ok {
			t.Fatal("carrier fallback selector is missing")
		}
		ctx, cancel := context.WithTimeout(base, 5*time.Second)
		defer cancel()
		// A direct connection to the exact VLESS server address would succeed.
		c, err := fallback.DialContext(ctx, "tcp", M.SocksaddrFromNet(listener.Addr()))
		if err != nil {
			t.Fatalf("carrier fallback could not connect directly: %v", err)
		}
		_ = c.Close()

		out, _, ok := e.Outbound("vless")
		if !ok {
			t.Fatal("VLESS outbound is missing")
		}
		c, err = out.DialContext(ctx, "tcp", destination)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("VLESS dial with disabled carrier: want block rejection, got %v", err)
		}
	})
}

func startVLESSAWGDetour(t *testing.T, carrier model.Connection, server string) *engine.Engine {
	t.Helper()
	cfg := &model.Config{Connections: []model.Connection{
		carrier,
		{ID: "vless", Type: model.ConnLink, Link: "vless://" + vlessAWGTestUUID + "@" + server, Detour: carrier.ID},
	}}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := compile.Compile(compile.Input{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	// Start the compiled connection graph without router interception.
	var runtime map[string]json.RawMessage
	if err := json.Unmarshal(plan.SingBox, &runtime); err != nil {
		t.Fatal(err)
	}
	delete(runtime, "inbounds")
	delete(runtime, "route")
	runtime["log"] = json.RawMessage(`{"disabled":true}`)
	raw, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	e := new(engine.Engine)
	t.Cleanup(func() { _ = e.Close() })
	if _, err := e.Apply(raw); err != nil {
		t.Fatal(err)
	}
	return e
}

func serveVLESSAWGEcho(listener net.Listener, destination M.Socksaddr, payloadSize int) error {
	c, err := listener.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if from := M.AddrFromNet(c.RemoteAddr()).Unmap(); from != netip.MustParseAddr("10.77.0.2") {
		return fmt.Errorf("VLESS server received a connection from %v, not the AWG client", from)
	}
	request, err := vless.ReadRequest(c)
	if err != nil {
		return err
	}
	if request.Command != vmess.CommandTCP || request.Destination != destination ||
		hex.EncodeToString(request.UUID[:]) != strings.ReplaceAll(vlessAWGTestUUID, "-", "") {
		return fmt.Errorf("unexpected VLESS request: %+v", request)
	}
	if _, err := c.Write([]byte{vless.Version, 0}); err != nil {
		return err
	}
	_, err = io.CopyN(c, c, int64(payloadSize))
	return err
}

func assertAWGEcho(t *testing.T, c net.Conn, payload []byte) {
	t.Helper()
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("AWG TCP reply differs from the application payload")
	}
}

func awgClientProfile(version int, clientPrivate, serverPublic string, port int) string {
	return awgInteropProfile(version, "10.77.0.2", fmt.Sprintf("127.0.0.1:%d", port), "10.77.0.0/24", serverPublic, clientPrivate)
}

func awgInteropProfile(version int, clientIP, endpoint, allowed, serverPublic, clientPrivate string) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
MTU = 1280
Jc = 2
Jmin = 40
Jmax = 60
S1 = 20
S2 = 30
S3 = 12
S4 = 12
H1 = 1001-1010
H2 = 2001-2010
H3 = 3001-3010
H4 = 4001-4010
%s
[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s
`, clientPrivate, clientIP, awg3Profile(version), serverPublic, endpoint, allowed)
}

func awg3Profile(version int) string {
	if version == 2 {
		return ""
	}
	return "HeaderProtectionKey = " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)) + "\nContentPaddingAddition = 0-16\nRandomTrailers = true\n"
}

func officialAWGServer(t *testing.T, version int) (*netstack.Net, string, func() error) {
	t.Helper()
	stack, port, public, private, down := officialTunnelServer(t, version, conn.NewDefaultBind(), "10.77.0.1", "10.77.0.2", 1)
	return stack, awgClientProfile(version, private, public, port), down
}

// With no obfuscation fields, the official AWG implementation speaks WireGuard.
func officialTunnelServer(t *testing.T, version int, bind conn.Bind, serverIP, clientIP string, seed byte) (*netstack.Net, int, string, string, func() error) {
	t.Helper()
	serverKey := bytes.Repeat([]byte{seed}, 32)
	clientKey := bytes.Repeat([]byte{seed + 1}, 32)
	serverPublic, err := curve25519.X25519(serverKey, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	clientPublic, err := curve25519.X25519(clientKey, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(serverIP)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	d := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, "test-awg: "))
	t.Cleanup(d.Close)
	extra := ""
	if version != 0 {
		extra = "jc=2\njmin=40\njmax=60\ns1=20\ns2=30\ns3=12\ns4=12\nh1=1001-1010\nh2=2001-2010\nh3=3001-3010\nh4=4001-4010\n"
	}
	if version == 3 {
		extra += "header_protection_key=" + hex.EncodeToString(bytes.Repeat([]byte{5}, 32)) + "\ncontent_padding_addition=0-16\nrandom_trailers=1\n"
	}
	ipc := fmt.Sprintf("private_key=%s\nlisten_port=0\n%spublic_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(serverKey), extra, hex.EncodeToString(clientPublic), clientIP)
	if err := d.IpcSet(ipc); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	state, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(state, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(value)
			if err != nil || port == 0 {
				t.Fatalf("invalid AWG listen port: %q", value)
			}
			return stack, port, base64.StdEncoding.EncodeToString(serverPublic), base64.StdEncoding.EncodeToString(clientKey), d.Down
		}
	}
	t.Fatal("official AWG server did not expose its UDP port")
	return nil, 0, "", "", nil
}
