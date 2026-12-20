//go:build linux && keenproxy_netns

package daemon

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	dnsPeerNS    = "dns-peer-test"
	dnsWAN       = "dnswan"
	dnsPeerWAN   = "dnswan-peer"
	dnsWG        = "dnswg"
	dnsPeerWG    = "dnswg-peer"
	dnsResolver  = "203.0.113.53"
	dnsVPNAnswer = "203.0.113.10"
	dnsWANAnswer = "203.0.113.20"
)

// Both paths reach the very same IP:port and TLS hostname. Binding separate
// listeners to their ingress devices makes an unbound resolver visibly use WAN.
func TestRouterVPNDNSEgress(t *testing.T) {
	if os.Getenv("KEENPROXY_DNS_NETNS") != "1" {
		t.Skip("requires the disposable namespaces from make integration")
	}
	require.Equal(t, "dns-router-test", routerDNSCommand(t, "", "ip", "netns", "identify"), "expected the disposable DNS router namespace")
	if resolver := os.Getenv("KEENPROXY_DNS_TEST_RESOLVER"); resolver != "" {
		checkRouterVPNDNS(t, resolver, os.Getenv("KEENPROXY_DNS_TEST_DOT"))
		return
	}

	setupRouterDNSNetwork(t)
	wanListener, vpnListener := routerDNSPeerListeners(t)
	wan := startRouterDNSPeer(t, wanListener, dnsWANAnswer)
	vpn := startRouterDNSPeer(t, vpnListener, dnsVPNAnswer)
	wanTLSListener, vpnTLSListener := routerDNSPeerListeners(t)
	wanTLS := startRouterDNSPeerTLS(t, wanTLSListener, wan.server.TLS.Certificates, dnsWANAnswer)
	vpnTLS := startRouterDNSPeerTLS(t, vpnTLSListener, wan.server.TLS.Certificates, dnsVPNAnswer)

	// The production CheckDNS path uses system roots. Set the test trust anchor
	// before the child starts so process-wide root caching cannot affect the test.
	cert := wan.server.Certificate()
	caPath := filepath.Join(t.TempDir(), "resolver-ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600))
	exe, err := os.Executable()
	require.NoError(t, err)
	endpoint := net.JoinHostPort(cert.DNSNames[0], strconv.Itoa(wanListener.Addr().(*net.TCPAddr).Port))
	dotEndpoint := net.JoinHostPort(cert.DNSNames[0], strconv.Itoa(wanTLSListener.Addr().(*net.TCPAddr).Port))
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestRouterVPNDNSEgress$", "-test.v", "-test.timeout=15s")
	cmd.Env = append(cmd.Environ(), "SSL_CERT_FILE="+caPath, "KEENPROXY_DNS_TEST_RESOLVER="+endpoint, "KEENPROXY_DNS_TEST_DOT="+dotEndpoint)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "DNS client:\n%s", out)
	// The wildcard is the ordinary CheckDNS query. Neither strict failure may
	// open a TCP connection on WAN, even one that never issues a DNS request.
	vpn.checkTraffic(t, "WireGuard", "healthy.router-dns.test.", "", "healthy-fallback.router-dns.test.")
	wan.checkTraffic(t, "WAN", "wan-before.router-dns.test.", "wan-during.router-dns.test.", "wan-after.router-dns.test.", "", "fallback.router-dns.test.")
	vpnTLS.checkTraffic(t, "WireGuard DoT", "healthy-dot.router-dns.test.")
	wanTLS.checkTraffic(t, "WAN DoT", "wan-dot.router-dns.test.")
}

func checkRouterVPNDNS(t *testing.T, endpoint, dotEndpoint string) {
	t.Helper()
	host, port, err := net.SplitHostPort(endpoint)
	require.NoError(t, err)
	cfg := &model.Config{
		LAN: model.LAN{Interface: "lo", WAN: dnsWAN},
		Connections: []model.Connection{{
			ID: "router-vpn", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "direct", "bind_interface": dnsWG},
		}},
		DNS: model.DNS{
			Listen: "127.0.0.1:0", Route: "connection", Connection: "router-vpn", Failure: "strict",
			Upstreams: []string{"https://" + endpoint + "/dns-query"}, Bootstrap: map[string]string{host: dnsResolver},
		},
	}
	cfg.Defaults()
	require.NoError(t, cfg.Validate())
	require.NoError(t, ValidateDNSRouterVPN(cfg, nil), "admit native WireGuard DNS route")
	d := New(Options{RuleSetDir: t.TempDir()})
	d.cfg = cfg
	d.live.Store(cfg)
	compiled, err := d.compileLocked(nil)
	require.NoError(t, err)
	_, err = d.eng.Apply(compiled.SingBox)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, d.eng.Close())
	})
	startFrontend := func(applied *model.Config) *dnsfront.Server {
		t.Helper()
		d.cfg = applied
		d.live.Store(applied)
		c := d.dnsListenerConfig()
		c.Timeout = time.Second
		s := dnsfront.New(c)
		t.Cleanup(func() {
			assert.NoError(t, s.Close())
		})
		require.NoError(t, s.Start())
		d.dnsAdmission.Resume()
		return s
	}
	frontend := startFrontend(cfg)
	client := &dns.Client{Timeout: 3 * time.Second}
	query := func(s *dnsfront.Server, name, answer string) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		r, _, err := client.ExchangeContext(t.Context(), q, s.Addr())
		require.NoError(t, err, "%s: exchange", name)
		assertRouterDNSAnswer(t, name, r, answer)
	}
	probe := func(policy *model.Config, rcode int, route string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		check, err := d.CheckDNS(ctx, policy)
		require.NoError(t, err, "CheckDNS: got %+v", check)
		require.Equal(t, rcode, check.RCode, "CheckDNS: got %+v", check)
		require.Equal(t, route, check.Route, "CheckDNS: got %+v", check)
	}
	direct := cfg.DNS
	direct.Route, direct.Connection, direct.Failure = "direct", "", ""
	wan := dnsfront.New(d.dnsConfig(direct, cfg))
	defer wan.CloseIdle()
	controlWAN := func(s *dnsfront.Server, name string) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		r, _ := s.ResolveRaw(t.Context(), q)
		assertRouterDNSAnswer(t, name, r, dnsWANAnswer)
	}

	controlWAN(wan, "wan-before.router-dns.test.")
	query(frontend, "healthy.router-dns.test.", dnsVPNAnswer)
	probe(cfg, dns.RcodeSuccess, "connection:router-vpn")
	t.Run("manual WAN altname blocks canonical DNS VPN", func(t *testing.T) {
		const alias = "dns-wan-backup"
		cmd := exec.CommandContext(t.Context(), "ip", "link", "property", "add", "dev", dnsWG, "altname", alias)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("cannot add an altname in the disposable namespace: %v: %s", err, out)
		}
		excluded := cfg.Clone()
		excluded.LAN.AdditionalWANs = []string{alias}
		require.NoError(t, excluded.Validate(), "the alias exclusion must reach the runtime identity check")
		require.True(t, DNSRouterVPN(dnsWG), "the configuration-free VPN lookup lost its positive topology evidence")
		require.False(t, VerifiedDNSRouterVPN(dnsWG, excluded.LAN), "the configuration-aware VPN lookup ignored the WAN altname")
		require.Error(t, ValidateDNSRouterVPN(excluded, nil), "Apply validation accepted a WireGuard device excluded by altname")
		require.Error(t, validateSavedDNSRouterVPN(excluded), "saved VPN validation accepted a WireGuard device excluded by altname")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		conn, err := dnsVPNDialer(excluded, excluded.DNS)(ctx, "tcp", net.JoinHostPort(dnsResolver, port), "router-vpn")
		if conn != nil {
			conn.Close()
		}
		require.ErrorContains(t, err, "not a verified outbound VPN", "the actual socket dial did not reject the excluded VPN")
	})
	fallback := cfg.Clone()
	fallback.DNS.Failure = "direct"
	query(startFrontend(fallback), "healthy-fallback.router-dns.test.", dnsVPNAnswer)
	info := d.DNSInfo()
	require.Equal(t, "connection:router-vpn", info.Route, "healthy tunnel must take priority over direct fallback: %+v", info)
	require.Equal(t, uint64(0), info.Fallbacks, "healthy tunnel must take priority over direct fallback: %+v", info)
	dot := cfg.Clone()
	dot.DNS.Upstreams = []string{"tls://" + dotEndpoint}
	dotFrontend := startFrontend(dot)
	query(dotFrontend, "healthy-dot.router-dns.test.", dnsVPNAnswer)
	d.cfg = cfg
	d.live.Store(cfg)

	// A name outside the scoped group uses ordinary DNS on the scoped
	// listener. Replace the core after admission but before the dial.
	scoped := cfg.Clone()
	scoped.OpenWrtScope = &model.OpenWrtScope{
		Ingress: "lo", Group: "private DNS", DNSListen: "127.0.0.1:0", DNSUpstream: "192.0.2.53",
	}
	scoped.Groups = []model.Group{{Name: "private DNS", Target: "router-vpn", Entries: []string{"private.example"}}}
	d.cfg = scoped
	scopedConfig := d.dnsListenerConfig()
	replacement := make(chan error, 1)
	scopedConfig.Blocked = func(string) bool {
		restarted, err := d.eng.ApplyCtx(engine.WithForcedRestart(t.Context()), compiled.SingBox)
		if err == nil && !restarted {
			err = fmt.Errorf("did not replace the core")
		}
		replacement <- err
		return false
	}
	require.NoError(t, d.startScopedDNS(scopedConfig))
	t.Cleanup(d.closeScopedDNSLocked)
	d.cfg = cfg
	query(d.dnsScoped, "outside-scope.router-dns.test.", "")
	require.NoError(t, <-replacement)

	// The peer goes down but the client's WireGuard link and its policy route
	// remain configured. The same TLS resolver is still reachable on WAN.
	routerDNSCommand(t, "", "ip", "-n", dnsPeerNS, "link", "set", dnsPeerWG, "down")
	query(frontend, "unreachable.router-dns.test.", "")
	probe(cfg, dns.RcodeServerFailure, "")
	controlWAN(wan, "wan-during.router-dns.test.")
	query(dotFrontend, "unreachable-dot.router-dns.test.", "")
	direct.Upstreams = dot.DNS.Upstreams
	wanTLS := dnsfront.New(d.dnsConfig(direct, cfg))
	defer wanTLS.CloseIdle()
	controlWAN(wanTLS, "wan-dot.router-dns.test.")

	routerDNSCommand(t, "", "ip", "link", "del", dnsWG)
	query(frontend, "removed.router-dns.test.", "")
	probe(cfg, dns.RcodeServerFailure, "")
	controlWAN(wan, "wan-after.router-dns.test.")

	probe(fallback, dns.RcodeSuccess, "direct-fallback")
	info = d.DNSInfo()
	require.Equal(t, uint64(0), info.Fallbacks, "strict DNS or the draft probe changed the applied fallback count: %+v", info)

	query(startFrontend(fallback), "fallback.router-dns.test.", dnsWANAnswer)
	info = d.DNSInfo()
	require.Equal(t, "direct-fallback", info.Route, "expected one reported direct fallback: %+v", info)
	require.Equal(t, uint64(1), info.Fallbacks, "expected one reported direct fallback: %+v", info)
}

func assertRouterDNSAnswer(t *testing.T, name string, r *dns.Msg, answer string) {
	t.Helper()
	if answer == "" {
		require.Equal(t, dns.RcodeServerFailure, r.Rcode, "%s: wanted SERVFAIL without answers, got %v", name, r)
		require.Empty(t, r.Answer, "%s: wanted SERVFAIL without answers, got %v", name, r)
		return
	}
	require.Equal(t, dns.RcodeSuccess, r.Rcode, "%s: wanted A %s, got %v", name, answer, r)
	require.Len(t, r.Answer, 1, "%s: wanted A %s, got %v", name, answer, r)
	a, ok := r.Answer[0].(*dns.A)
	require.True(t, ok, "%s: wanted A %s, got %v", name, answer, r)
	require.Equal(t, answer, a.A.String(), "%s: wanted A %s, got %v", name, answer, r)
}

func setupRouterDNSNetwork(t *testing.T) {
	t.Helper()
	ip := func(args ...string) { routerDNSCommand(t, "", "ip", args...) }
	peerIP := func(args ...string) { ip(append([]string{"-n", dnsPeerNS}, args...)...) }
	ip("link", "set", "lo", "up")
	peerIP("link", "set", "lo", "up")
	ip("link", "add", dnsWAN, "type", "veth", "peer", "name", dnsPeerWAN, "netns", dnsPeerNS)
	ip("addr", "add", "192.0.2.2/24", "dev", dnsWAN)
	peerIP("addr", "add", "192.0.2.1/24", "dev", dnsPeerWAN)
	ip("link", "set", dnsWAN, "up")
	peerIP("link", "set", dnsPeerWAN, "up")
	ip("-4", "route", "add", "default", "via", "192.0.2.1", "dev", dnsWAN)
	peerIP("addr", "add", dnsResolver+"/32", "dev", "lo")

	clientKey, clientPub := routerDNSKey(t)
	peerKey, peerPub := routerDNSKey(t)
	ip("link", "add", dnsWG, "type", "wireguard")
	peerIP("link", "add", dnsPeerWG, "type", "wireguard")
	ip("addr", "add", "198.51.100.2/24", "dev", dnsWG)
	peerIP("addr", "add", "198.51.100.1/24", "dev", dnsPeerWG)
	routerDNSCommand(t, "", "ip", "netns", "exec", dnsPeerNS, "wg", "set", dnsPeerWG,
		"listen-port", "51820", "private-key", peerKey, "peer", clientPub, "allowed-ips", "198.51.100.2/32")
	routerDNSCommand(t, "", "wg", "set", dnsWG, "private-key", clientKey,
		"peer", peerPub, "endpoint", "192.0.2.1:51820", "allowed-ips", "0.0.0.0/0")
	ip("link", "set", dnsWG, "up")
	peerIP("link", "set", dnsPeerWG, "up")
	// The selected device, not the unbound main-table default, uses WireGuard.
	ip("-4", "route", "add", "default", "dev", dnsWG, "table", "201")
	ip("-4", "rule", "add", "priority", "201", "oif", dnsWG, "lookup", "201")
	for _, device := range []string{"all", dnsWG} {
		require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/conf/"+device+"/rp_filter", []byte("0\n"), 0))
	}
}

func routerDNSKey(t *testing.T) (file, public string) {
	t.Helper()
	key := routerDNSCommand(t, "", "wg", "genkey") + "\n"
	file = filepath.Join(t.TempDir(), "wg.key")
	require.NoError(t, os.WriteFile(file, []byte(key), 0o600))
	return file, routerDNSCommand(t, key, "wg", "pubkey")
}

func routerDNSCommand(t *testing.T, input, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s %v: %s", name, args, out)
	return strings.TrimSpace(string(out))
}

// The listening sockets stay in the peer namespace after this thread leaves.
func routerDNSPeerListeners(t *testing.T) (net.Listener, net.Listener) {
	t.Helper()
	peer, err := os.Open("/run/netns/" + dnsPeerNS)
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
		require.NoError(t, unix.Setns(int(home.Fd()), unix.CLONE_NEWNET), "restore router namespace")
		runtime.UnlockOSThread()
	}()
	listen := func(device, address string) (net.Listener, error) {
		cfg := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
			var bindErr error
			if err := raw.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), device) }); err != nil {
				return err
			}
			return bindErr
		}}
		return cfg.Listen(t.Context(), "tcp4", address)
	}
	wan, err := listen(dnsPeerWAN, dnsResolver+":0")
	require.NoError(t, err)
	vpn, err := listen(dnsPeerWG, wan.Addr().String())
	if err != nil {
		wan.Close()
		require.NoError(t, err)
	}
	return wan, vpn
}

type routerDNSPeer struct {
	server *httptest.Server
	mu     sync.Mutex
	tcp    int
	names  []string
}

func startRouterDNSPeer(t *testing.T, ln net.Listener, answer string) *routerDNSPeer {
	t.Helper()
	p := new(routerDNSPeer)
	p.server = &httptest.Server{Listener: ln, Config: &http.Server{
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				p.mu.Lock()
				p.tcp++
				p.mu.Unlock()
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wire, err := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if err != nil || q.Unpack(wire) != nil || len(q.Question) != 1 || r.Method != "POST" || r.URL.Path != "/dns-query" {
				http.Error(w, "invalid DoH query", http.StatusBadRequest)
				return
			}
			name := q.Question[0].Name
			p.mu.Lock()
			p.names = append(p.names, name)
			p.mu.Unlock()
			m := new(dns.Msg).SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(answer)}}
			wire, err = m.Pack()
			if !assert.NoError(t, err) {
				http.Error(w, "invalid DoH response", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(wire)
		}),
	}}
	// Distinct names and a fresh TCP connection prevent a pooled session from
	// hiding the behavior immediately after a link failure.
	p.server.Config.SetKeepAlivesEnabled(false)
	p.server.StartTLS()
	t.Cleanup(p.server.Close)
	return p
}

// countedDNSListener records sockets even when TLS fails before DNS is read.
type countedDNSListener struct {
	net.Listener
	peer *routerDNSPeer
}

func (l countedDNSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.peer.mu.Lock()
		l.peer.tcp++
		l.peer.mu.Unlock()
	}
	return conn, err
}

func startRouterDNSPeerTLS(t *testing.T, ln net.Listener, certs []tls.Certificate, answer string) *routerDNSPeer {
	t.Helper()
	p := new(routerDNSPeer)
	ready, done := make(chan struct{}), make(chan error, 1)
	s := &dns.Server{
		Listener:          countedDNSListener{tls.NewListener(ln, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12}), p},
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			name := q.Question[0].Name
			p.mu.Lock()
			p.names = append(p.names, name)
			p.mu.Unlock()
			m := new(dns.Msg).SetReply(q)
			m.Answer = dnsAnswer(name, 60, answer).Answer
			assert.NoError(t, w.WriteMsg(m))
		}),
	}
	go func() { done <- s.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		require.FailNowf(t, "start DoT peer", "%v", err)
	}
	t.Cleanup(func() {
		assert.NoError(t, s.Shutdown())
		assert.NoError(t, <-done)
	})
	return p
}

func (p *routerDNSPeer) checkTraffic(t *testing.T, path string, want ...string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	require.Equal(t, len(want), p.tcp, "%s: got %d TCP connections and queries %q; wanted %d connections and queries %q", path, p.tcp, p.names, len(want), want)
	require.Len(t, p.names, len(want), "%s: got %d TCP connections and queries %q; wanted %d connections and queries %q", path, p.tcp, p.names, len(want), want)
	for i, name := range want {
		if name != "" {
			require.Equal(t, name, p.names[i], "%s: unexpected queries: got %q, wanted %q", path, p.names, want)
		}
	}
}
