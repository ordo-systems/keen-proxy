//go:build linux && with_awg && with_gvisor

package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Shared native-platform listeners stay below the usual Linux ephemeral port
// range (32768-60999) to avoid collisions with ephemeral connections from
// earlier package downloads.
const (
	platformAPIListen    = "127.0.0.1:28086"
	platformDNSListen    = "0.0.0.0:25354"
	platformRedirectPort = 27901
)

// TestPlatformNativeDetourTraffic runs only in the privileged platform containers.
// The runners provide the real daemon, firewall binaries and the LAN/WAN veth pairs.
func TestPlatformNativeDetourTraffic(t *testing.T) {
	iptables, restore := os.Getenv("KP_PLATFORM_IPTABLES"), os.Getenv("KP_PLATFORM_IPTABLES_RESTORE")
	if iptables == "" && restore == "" {
		t.Skip("requires the native platform container")
	}
	require.True(t, filepath.IsAbs(iptables) && filepath.IsAbs(restore), "KP_PLATFORM_IPTABLES and KP_PLATFORM_IPTABLES_RESTORE must both be absolute paths")
	const (
		targetIP        = "203.0.113.70"
		carrierIP       = "203.0.113.71"
		carrierClientIP = "203.0.113.72"
		innerClientIP   = "203.0.113.73"
		token           = "platform-detour-fixture-token"
		payload         = "platform AWG 3.1 through AWG 3.1"
	)
	carrierStack, carrierPort, carrierPublic, carrierPrivate, _ := officialTunnelServer(t, 3, conn.NewDefaultBind(), carrierIP, carrierClientIP, 1)
	outer := interopTunnel("carrier", 3, carrierClientIP, fmt.Sprintf("127.0.0.1:%d", carrierPort), carrierIP+"/32", carrierPublic, carrierPrivate)
	outer.Fallback = model.TargetDirect
	bind := &carrierUDPBind{stack: carrierStack, address: netip.MustParseAddr(carrierIP)}
	innerStack, innerPort, innerPublic, innerPrivate, _ := officialTunnelServer(t, 3, bind, targetIP, innerClientIP, 3)
	peer := netip.AddrPortFrom(bind.address, uint16(innerPort))
	child := interopTunnel("child", 3, innerClientIP, peer.String(), targetIP+"/32", innerPublic, innerPrivate)
	child.Detour = outer.ID
	target := serveInteropTCP(t, innerStack, targetIP, func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		defer r.Body.Close()
		if r.Method != http.MethodPost || r.URL.Path != "/echo" || r.ContentLength != int64(len(payload)) {
			return
		}
		body, err := io.ReadAll(r.Body)
		if err == nil {
			_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		}
	})

	// The genuine services exist only inside gVisor. Give their addresses a
	// separate, reachable kernel route to empty WAN ports and count direct
	// packets there. An erroneous fallback cannot hide behind an absent route.
	run := func(name string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		require.NoError(t, err, "%s %v\n%s", name, args, out)
		return string(out)
	}
	for _, addr := range []string{targetIP + "/32", carrierIP + "/32"} {
		run("ip", "-n", "wan", "addr", "add", addr, "dev", "eth0")
		t.Cleanup(func() { run("ip", "-n", "wan", "addr", "del", addr, "dev", "eth0") })
	}
	route := []string{"203.0.113.70/31", "via", "198.51.100.2", "dev", "kp-wan"}
	run("ip", append([]string{"route", "add"}, route...)...)
	t.Cleanup(func() { run("ip", append([]string{"route", "del"}, route...)...) })

	// A rule with no target counts the packet without changing its fate. The
	// egress check sees both forwarded LAN traffic and daemon-originated leaks.
	watchDirect := func(proto string, socket netip.AddrPort) string {
		port := strconv.Itoa(int(socket.Port()))
		args := []string{"POSTROUTING", "-o", "kp-wan", "-d", socket.Addr().String(), "-p", proto, "--dport", port}
		run(iptables, append([]string{"-w", "-t", "mangle", "-A"}, args...)...)
		t.Cleanup(func() { run(iptables, append([]string{"-w", "-t", "mangle", "-D"}, args...)...) })
		return "dpt:" + port
	}
	tcpMatch := watchDirect("tcp", target)
	udpMatch := watchDirect("udp", peer)
	counter := func(table, chain string, match ...string) uint64 {
		t.Helper()
		out := run(iptables, "-w", "-t", table, "-L", chain, "-n", "-v", "-x")
		for line := range strings.SplitSeq(out, "\n") {
			fields := strings.Fields(line)
			for i := range fields {
				fields[i] = strings.TrimSuffix(fields[i], "/32")
			}
			if len(fields) > 0 && !slices.ContainsFunc(match, func(s string) bool { return !slices.Contains(fields, s) }) {
				if n, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					return n
				}
			}
		}
		require.FailNowf(t, "missing iptables counter", "counter for %v missing in %s/%s:\n%s", match, table, chain, out)
		return 0
	}
	type counts struct{ tcp, udp uint64 }
	direct := func() counts {
		return counts{
			tcp: counter("mangle", "POSTROUTING", "tcp", "kp-wan", tcpMatch, targetIP),
			udp: counter("mangle", "POSTROUTING", "udp", "kp-wan", udpMatch, carrierIP),
		}
	}
	before := direct()
	c, err := net.DialTimeout("tcp4", target.String(), time.Second)
	if c != nil {
		_ = c.Close()
	}
	require.ErrorIs(t, err, syscall.ECONNREFUSED, "WAN TCP control: expected a reachable closed port at %v", target)
	udp, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(peer))
	require.NoError(t, err)
	_, err = udp.Write([]byte("WAN counter control"))
	_ = udp.Close()
	require.NoError(t, err)
	baseline := direct()
	require.Greater(t, baseline.tcp, before.tcp, "direct packet counters did not see TCP positive control: before %+v, after %+v", before, baseline)
	require.Greater(t, baseline.udp, before.udp, "direct packet counters did not see UDP positive control: before %+v, after %+v", before, baseline)

	dir := t.TempDir()
	configPath, tokenPath := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "token")
	cfg := model.Config{
		API:         model.API{Listen: platformAPIListen, TokenFile: tokenPath},
		LAN:         model.LAN{Interface: "kp-lan", WAN: "kp-wan"},
		DNS:         model.DNS{Listen: platformDNSListen, Upstreams: []string{"udp://198.51.100.2:53"}},
		Intercept:   model.Intercept{Mode: model.InterceptRedirect, TCPPort: platformRedirectPort},
		Failover:    model.Failover{URL: "http://127.0.0.1:1/", Interval: 60},
		Connections: []model.Connection{child, outer},
		Networks:    []model.Network{{Name: "LAN client", CIDR: "192.0.2.2/32", Mode: model.ModeFull, Target: child.ID}},
	}
	cfg.Defaults()
	for i := range cfg.GeoIP.Databases {
		cfg.GeoIP.Databases[i].Enabled = false
	}
	raw, err := cfg.Marshal()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configPath, raw, 0o600))
	require.NoError(t, os.WriteFile(tokenPath, []byte(token+"\n"), 0o600))
	done := startPlatformDetourDaemon(t, dir, configPath, iptables, restore)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	api := func(method string, body []byte) (model.Config, error) {
		var applied model.Config
		r, err := http.NewRequest(method, "http://"+platformAPIListen+"/api/config", bytes.NewReader(body))
		if err != nil {
			return applied, err
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		res, err := client.Do(r)
		if err != nil {
			return applied, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			detail, _ := io.ReadAll(res.Body)
			return applied, fmt.Errorf("%s /api/config: %s: %s", method, res.Status, detail)
		}
		err = json.NewDecoder(res.Body).Decode(&applied)
		return applied, err
	}
	var snapshot model.Config
	for deadline := time.Now().Add(10 * time.Second); ; {
		snapshot, err = api(http.MethodGet, nil)
		if err == nil && snapshot.Revision != "" {
			break
		}
		if time.Now().After(deadline) {
			require.FailNowf(t, "daemon did not publish its initial config", "%v", err)
		}
		select {
		case <-done:
			require.FailNow(t, "daemon exited before initial Apply")
		case <-time.After(100 * time.Millisecond):
		}
	}

	redirected := func() uint64 {
		return counter("nat", "KEENPROXY_TCP", "REDIRECT", "kp-lan", "192.0.2.2")
	}
	lanRequest := func(timeout string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "ip", "netns", "exec", "lan", "curl", "--disable", "--noproxy", "*", "-fsS",
			"--max-time", timeout, "--data-binary", payload, "http://"+target.String()+"/echo").Output()
	}
	start := redirected()
	body, err := lanRequest("8")
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Logf("LAN curl: %s", exit.Stderr)
		}
	}
	require.NoError(t, err, "LAN AWG 3.1 via AWG 3.1 echo: got %q", body)
	require.Equal(t, payload, string(body), "LAN AWG 3.1 via AWG 3.1 echo")
	require.Greater(t, redirected(), start, "successful request did not hit native LAN REDIRECT")
	require.Equal(t, baseline, direct(), "successful tunneled request emitted direct WAN packets")
	t.Log("LAN received the exact echoed payload through both AWG 3.1 peers and native REDIRECT")

	cfg.Revision = snapshot.Revision
	cfg.Connections[1].Disabled = true // Keep the child detour and the carrier's direct fallback.
	draft, err := json.Marshal(&cfg)
	require.NoError(t, err)
	applied, err := api(http.MethodPut, draft)
	require.NoError(t, err)
	require.NotEmpty(t, applied.Revision, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	require.NotEqual(t, cfg.Revision, applied.Revision, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	require.Len(t, applied.Connections, 2, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	require.Equal(t, outer.ID, applied.Connections[0].Detour, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	require.Equal(t, outer.ID, applied.Connections[1].ID, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	require.True(t, applied.Connections[1].Disabled, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	require.Equal(t, model.TargetDirect, applied.Connections[1].Fallback, "Apply did not commit the disabled carrier with the original child detour and direct fallback")
	start = redirected()
	body, err = lanRequest("2")
	var exit *exec.ExitError
	require.Empty(t, body, "disabled carrier: expected no response")
	require.ErrorAs(t, err, &exit, "disabled carrier: expected a curl transfer failure")
	require.Contains(t, []int{28, 52, 55, 56}, exit.ExitCode(), "disabled carrier: expected a curl transfer failure")
	require.Greater(t, redirected(), start, "disabled-carrier probe did not hit native LAN REDIRECT")
	require.Equal(t, baseline, direct(), "disabled carrier leaked direct TCP or nested peer UDP")
	t.Log("disabled carrier still intercepted LAN TCP but sent neither direct application TCP nor direct inner-peer UDP")
}

func startPlatformDetourDaemon(t *testing.T, dir, config, iptables, restore string) <-chan struct{} {
	t.Helper()
	logPath := filepath.Join(dir, "daemon.log")
	log, err := os.Create(logPath)
	require.NoError(t, err)
	cmd := exec.Command("/work/keenproxy", "-config", config, "-rule-sets", filepath.Join(dir, "rules"), "-watch", "10m",
		"-iptables", iptables, "-iptables-restore", restore)
	cmd.Env = append(cmd.Environ(), "KEENPROXY_STARTUP_STATE_FILE=", "KEENPROXY_FW4_EVENTS=0")
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Start()
	_ = log.Close()
	require.NoError(t, err)
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
			assert.Fail(t, "daemon exited before shutdown")
		default:
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
				assert.NoError(t, err, "signaling daemon")
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				assert.Fail(t, "daemon did not shut down on SIGTERM")
				_ = cmd.Process.Kill()
				<-done
			}
		}
		assert.NoError(t, waitErr, "daemon exit")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, iptables, "-w", "-t", "nat", "-S", "PREROUTING").CombinedOutput()
		if assert.NoError(t, err, "reading native firewall after shutdown:\n%s", out) {
			assert.NotContains(t, string(out), "KEENPROXY_TCP", "daemon left native TCP interception attached")
		}
		if t.Failed() {
			if raw, err := os.ReadFile(logPath); err == nil {
				t.Logf("daemon log:\n%s", raw)
			}
		}
	})
	return done
}
