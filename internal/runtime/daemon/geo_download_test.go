package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
)

func geoDownloadDaemon(t *testing.T) (*Daemon, *model.Config) {
	t.Helper()
	holdMemoryLimit(t)
	d := newMemoryDaemon(t, filepath.Join(savedConfigDir(t), "config.yaml"), &gateRunner{})
	t.Cleanup(d.shutdown)
	return d, quietConfig(t)
}

func geoBody(t *testing.T, country string) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db.mmdb")
	writeGeo(t, path, map[string]string{"10.0.0.0/8": country})
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return raw
}

func geoFixtureTLS(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     []string{"api.github.com", "resolver.geo.test", "asset.geo.test", "mirror.geo.test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pk, sk)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: sk}}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// geoConnectProxy forwards CONNECT tunnels to one test origin, standing in for
// an applied HTTP outbound without exposing the download to the LAN.
func geoConnectProxy(t *testing.T, target string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		remote, err := net.Dial("tcp", target)
		if err != nil {
			http.Error(w, "cannot reach test origin", http.StatusBadGateway)
			return
		}
		defer remote.Close()
		conn, rw, err := w.(http.Hijacker).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		rw.Flush()
		go func() {
			io.Copy(remote, rw.Reader)
			remote.Close()
		}()
		io.Copy(conn, remote)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A real engine HTTP proxy accepts only synthetic destination IPs, proving the
// downloader cannot get metadata, DNS, a redirected asset, or TLS via WAN.
func TestGeoDownloadExactAppliedOutbound(t *testing.T) {
	if engine.BuildVariant == "lite" {
		t.Skip("HTTP outbound is only registered in the full build")
	}
	const (
		dohIP    = "192.0.2.10"
		apiIP    = "192.0.2.11"
		assetIP  = "192.0.2.12"
		mirrorIP = "192.0.2.13"
	)
	ips := map[string]string{"api.github.com.": apiIP, "asset.geo.test.": assetIP, "mirror.geo.test.": mirrorIP}
	mmdb := geoBody(t, "DE")
	var doh, metadata, asset, mirror, literal atomic.Int32
	var slow atomic.Bool
	bodyStarted, bodyStopped := make(chan struct{}), make(chan struct{})
	srv := geoFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ":")[0]
		if host != "127.0.0.1" {
			assert.Equal(t, host, r.TLS.ServerName, "unexpected TLS identity for Host %q", host)
		}
		switch host {
		case "resolver.geo.test":
			doh.Add(1)
			assert.Equal(t, "/dns-query", r.URL.Path, "GeoIP sent an invalid DoH request: headers %v", r.Header)
			assert.Empty(t, r.Header.Get("X-Real-IP"), "GeoIP sent an invalid DoH request: headers %v", r.Header)
			raw, _ := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if !assert.NoError(t, q.Unpack(raw), "invalid DoH query") || !assert.Len(t, q.Question, 1, "invalid DoH query") {
				http.Error(w, "invalid query", http.StatusBadRequest)
				return
			}
			resp := new(dns.Msg)
			resp.SetReply(q)
			query := q.Question[0]
			if ip := ips[query.Name]; ip != "" && query.Qtype == dns.TypeA {
				hdr := dns.RR_Header{Name: query.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}
				if ip == mirrorIP {
					const canonical = "mirror-node.geo.test."
					resp.Answer = append(resp.Answer, &dns.CNAME{
						Hdr:    dns.RR_Header{Name: query.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
						Target: canonical,
					})
					hdr.Name = canonical
				}
				resp.Answer = append(resp.Answer, &dns.A{Hdr: hdr, A: net.ParseIP(ip)})
			}
			raw, _ = resp.Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(raw)
		case "api.github.com":
			metadata.Add(1)
			assert.Equal(t, "/repos/sapics/ip-location-db/releases/tags/latest", r.URL.Path, "unexpected release metadata path")
			fmt.Fprintf(w, `{"tag_name":"v1","assets":[{"name":"user-country.mmdb","browser_download_url":"https://asset.geo.test/artifact","digest":"sha256:%x"}]}`, sha256.Sum256(mmdb))
		case "asset.geo.test":
			asset.Add(1)
			http.Redirect(w, r, "https://mirror.geo.test/db.mmdb", http.StatusFound)
		case "mirror.geo.test":
			mirror.Add(1)
			assert.Empty(t, r.Header.Get("Referer"), "GeoIP redirect sent a Referer header through the configured route")
			if slow.Load() {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				close(bodyStarted)
				<-r.Context().Done()
				close(bodyStopped)
				return
			}
			w.Write(mmdb)
		case "127.0.0.1":
			literal.Add(1)
			w.Write(mmdb)
		default:
			http.Error(w, "unexpected host", http.StatusBadRequest)
		}
	}))

	seen := make(chan string, 16)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, err := net.SplitHostPort(r.Host)
		if !assert.NoError(t, err, "unexpected outbound request %s %s", r.Method, r.Host) ||
			!assert.Equal(t, http.MethodConnect, r.Method, "unexpected outbound request %s %s", r.Method, r.Host) ||
			!assert.Equal(t, "443", port, "unexpected outbound request %s %s", r.Method, r.Host) {
			http.Error(w, "unexpected target", http.StatusBadRequest)
			return
		}
		switch host {
		case dohIP, apiIP, assetIP, mirrorIP:
		default:
			assert.Failf(t, "name was not resolved to a pinned or agreed IP", "%s", host)
			http.Error(w, "unexpected target", http.StatusBadRequest)
			return
		}
		seen <- host
		remote, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			http.Error(w, "cannot reach test origin", http.StatusBadGateway)
			return
		}
		defer remote.Close()
		conn, rw, err := w.(http.Hijacker).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		rw.Flush()
		go func() {
			io.Copy(remote, rw.Reader)
			remote.Close()
		}()
		io.Copy(conn, remote)
	}))
	t.Cleanup(proxy.Close)

	d, cfg := geoDownloadDaemon(t)
	d.geoStore.Client = srv.Client()
	direct := d.geoStore.Client.Transport.(*http.Transport)
	direct.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != srv.Listener.Addr().String() {
			return nil, fmt.Errorf("unexpected direct address in synthetic test: %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	// Apply an explicit direct LAN resolver with client identity; the GeoIP
	// resolver still uses the selected profile, with no identity forwarding.
	const resolver = "https://resolver.geo.test/dns-query"
	cfg.DNS.Route, cfg.DNS.ClientIPUpstream = model.TargetDirect, resolver
	cfg.DNS.Upstreams = []string{resolver}
	cfg.DNS.Bootstrap = map[string]string{"resolver.geo.test": dohIP}
	cfg.GeoIP.DownloadVia = "download"
	cfg.GeoIP.Databases = append(cfg.GeoIP.Databases,
		model.GeoIPDatabase{ID: "literal", URL: srv.URL + "/literal"},
		model.GeoIPDatabase{ID: "slow", URL: "https://mirror.geo.test/slow"})
	cfg.Connections = []model.Connection{{ID: "download", Type: model.ConnSingBox, Fallback: model.TargetDirect,
		Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": proxy.Listener.Addr().(*net.TCPAddr).Port}}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, d.Apply(ctx, cfg))
	checkGeoDownloadReadiness(t, ctx, d)
	require.True(t, d.eng.Select(compile.FailoverTagPrefix+"download", model.TargetDirect), "could not select direct in the LAN fallback chain")
	require.NoError(t, d.UpdateGeo(ctx, "ip-location-db"))
	for _, want := range []string{dohIP, apiIP, assetIP, mirrorIP} {
		select {
		case got := <-seen:
			require.Equal(t, want, got, "outbound dial")
		default:
			require.FailNowf(t, "selected proxy never received expected IP", "%s", want)
		}
	}
	require.Equal(t, int32(3), doh.Load(), "DNS hits")
	require.Equal(t, int32(1), metadata.Load(), "metadata hits")
	require.Equal(t, int32(1), asset.Load(), "asset hits")
	require.Equal(t, int32(1), mirror.Load(), "mirror hits")
	got, err := os.ReadFile(d.geoStore.Path("ip-location-db"))
	require.NoError(t, err, "routed asset not installed")
	require.Equal(t, mmdb, got, "routed asset not installed")

	// A resolver-only Apply cannot publish or keep using the old route, even
	// though it does not restart this engine or alter the database URL.
	slow.Store(true)
	done := make(chan error, 1)
	go func() { done <- d.UpdateGeo(ctx, "slow") }()
	select {
	case <-bodyStarted:
	case <-ctx.Done():
		require.FailNow(t, "routed download never started")
	}
	next := d.Config()
	next.DNS.Bootstrap["resolver.geo.test"] = "192.0.2.14"
	require.NoError(t, d.Apply(ctx, next))
	require.False(t, d.apply.coreRestarted, "resolver policy restarted the engine")
	select {
	case err := <-done:
		require.ErrorIs(t, err, errGeoSuperseded, "want superseded routed update")
	case <-ctx.Done():
		require.FailNow(t, "routed update did not stop after Apply")
	}
	select {
	case <-bodyStopped:
	case <-ctx.Done():
		require.FailNow(t, "superseded routed socket remained open")
	}
	require.Equal(t, geoip.State{}, d.geoStore.State("slow"), "superseded routed update published state")
	_, err = os.Stat(d.geoStore.Path("slow"))
	require.ErrorIs(t, err, os.ErrNotExist, "superseded routed update published a database")

	// This TLS URL is directly reachable. A dead, then disabled, selected
	// profile still cannot fall through to direct or damage the last copy.
	lastGood := geoBody(t, "FI")
	require.NoError(t, os.WriteFile(d.geoStore.Path("literal"), lastGood, 0o600))
	proxy.Close()
	require.Error(t, d.UpdateGeo(ctx, "literal"), "dead profile bypassed the selected outbound")
	cfg = d.Config()
	cfg.Connections[0].Disabled = true
	require.NoError(t, d.Apply(ctx, cfg))
	require.ErrorContains(t, d.UpdateGeo(ctx, "literal"), "is disabled", "want disabled profile error")
	got, err = os.ReadFile(d.geoStore.Path("literal"))
	require.NoError(t, err, "fell through or replaced last good")
	require.Equal(t, lastGood, got, "fell through or replaced last good")
	require.Zero(t, literal.Load(), "fell through to direct")
	for _, info := range d.GeoDatabases() {
		if info.ID == "literal" {
			require.Equal(t, 2, info.Failures, "route failure not recorded for backoff: %+v", info)
			require.Contains(t, info.Error, "is disabled", "route failure not recorded for backoff: %+v", info)
		}
	}
}

// Check readiness with the same applied outbound in each case, without making a request.
func checkGeoDownloadReadiness(t *testing.T, ctx context.Context, d *Daemon) {
	t.Helper()
	for _, tt := range []struct {
		name  string
		block func(*Daemon)
	}{
		{name: "ready"},
		{name: "startup blocked", block: func(d *Daemon) { d.apply.startupBlocked = make(chan struct{}) }},
		{name: "rollback pending", block: func(d *Daemon) { d.apply.rollbackPending = d.cfg }},
		{name: "dependencies pending", block: func(d *Daemon) { d.dependenciesPending = true }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d.mu.Lock()
			defer d.mu.Unlock()
			require.Nil(t, d.apply.startupBlocked, "fixture is not ready and idle")
			require.Nil(t, d.apply.rollbackPending, "fixture is not ready and idle")
			require.False(t, d.dependenciesPending, "fixture is not ready and idle")
			require.Nil(t, d.geoUpdate, "fixture is not ready and idle")
			attemptCtx, cancel := context.WithCancelCause(ctx)
			a := &geoUpdate{ctx: attemptCtx, cancel: cancel}
			d.geoUpdate = a
			defer func() {
				cancel(nil)
				if a.close != nil {
					a.close()
				}
				d.geoUpdate = nil
				d.apply.startupBlocked, d.apply.rollbackPending, d.dependenciesPending = nil, nil, false
			}()
			if tt.block != nil {
				tt.block(d)
			}

			client, err := d.openGeoClientLocked(a, d.cfg)
			if tt.block == nil {
				require.NoError(t, err, "ready route did not open")
				require.NotNil(t, client, "ready route did not open")
			} else {
				require.ErrorContains(t, err, `"download" is not running`, "unready route")
				require.Nil(t, client, "unready route")
			}
		})
	}
}

func TestGeoDownloadBoundInterfaceRejectsUnboundAddresses(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(srv.Close)
	d, cfg := geoDownloadDaemon(t)
	d.geoStore.Client = srv.Client()
	cfg.GeoIP.DownloadVia = "bound"
	cfg.Connections = []model.Connection{{ID: "bound", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "direct", "bind_interface": "missing-bind"}}}
	cfg.GeoIP.Databases = append(cfg.GeoIP.Databases,
		model.GeoIPDatabase{ID: "literal", URL: srv.URL + "/ip"},
		model.GeoIPDatabase{ID: "named", URL: "https://localhost/ip"})
	cfg.DNS.Upstreams = []string{srv.URL + "/dns-query"}
	require.NoError(t, d.Apply(t.Context(), cfg))
	for id, msg := range map[string]string{"literal": "cannot dial destination", "named": "requires a usable DoH or DoT"} {
		assert.ErrorContains(t, d.UpdateGeo(t.Context(), id), msg, "%s", id)
	}
	require.Zero(t, hits.Load(), "loopback bypassed binding")
	for _, ip := range []string{"::ffff:127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%test"} {
		assert.False(t, geosrs.DialableIP(netip.MustParseAddr(ip), true), "bound interface accepted %s", ip)
	}
}

func TestGeoDownloadApplyCancelsStaleFiles(t *testing.T) {
	for _, change := range []string{"route", "source", "direct-dial"} {
		t.Run(change, func(t *testing.T) {
			good := geoBody(t, "FI")
			changed := geoBody(t, "DE")
			started, peerCanceled := make(chan struct{}), make(chan struct{})
			var attempts atomic.Int32
			var holdDial atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/replacement" {
					w.Write(changed)
					return
				}
				if attempts.Add(1) == 1 {
					w.Write(good)
					return
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				close(started)
				<-r.Context().Done()
				close(peerCanceled)
			}))
			t.Cleanup(srv.Close)
			d, cfg := geoDownloadDaemon(t)
			d.geoStore.Client = srv.Client()
			cfg.Connections = []model.Connection{{ID: "download", Type: model.ConnSingBox,
				Outbound: map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 1}}}
			cfg.GeoIP.Databases = append(cfg.GeoIP.Databases, model.GeoIPDatabase{ID: "downloaded", URL: srv.URL + "/db"})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if change == "direct-dial" {
				tr := d.geoStore.Client.Transport.(*http.Transport)
				tr.DisableKeepAlives = true
				tr.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
					if !holdDial.Load() {
						return (&net.Dialer{}).DialContext(dialCtx, network, addr)
					}
					close(started)
					select {
					case <-dialCtx.Done():
						close(peerCanceled)
						return nil, dialCtx.Err()
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			}
			require.NoError(t, d.Apply(ctx, cfg))
			require.NoError(t, d.UpdateGeo(ctx, "downloaded"))
			oldState := d.geoStore.State("downloaded")
			holdDial.Store(true)
			done := make(chan error, 1)
			go func() { done <- d.UpdateGeo(ctx, "downloaded") }()
			select {
			case <-started:
			case <-ctx.Done():
				require.FailNow(t, "download never started")
			}
			next := d.Config()
			if change != "source" {
				next.GeoIP.DownloadVia = "download"
			} else {
				next.GeoIP.Databases[len(next.GeoIP.Databases)-1].URL = srv.URL + "/replacement"
			}
			require.NoError(t, d.Apply(ctx, next))
			require.False(t, d.apply.coreRestarted, "GeoIP policy edit restarted the engine")
			select {
			case err := <-done:
				require.ErrorIs(t, err, errGeoSuperseded, "want superseded attempt")
			case <-ctx.Done():
				require.FailNow(t, "Apply did not stop the stale download")
			}
			select {
			case <-peerCanceled:
			case <-ctx.Done():
				require.FailNow(t, "old HTTP peer or detached direct dial still active after Apply")
			}
			got, err := os.ReadFile(d.geoStore.Path("downloaded"))
			require.NoError(t, err, "stale download damaged last good file")
			require.Equal(t, good, got, "stale download replaced last good file")
			require.Equal(t, oldState, d.geoStore.State("downloaded"), "stale download replaced last good state")
			if change == "source" {
				require.NoError(t, d.UpdateGeo(ctx, "downloaded"))
				require.Equal(t, (geoip.URLSource{URL: srv.URL + "/replacement"}).Key(), d.geoStore.State("downloaded").Source, "replacement source was not installed")
			}
		})
	}
}

func TestGeoDownloadChangedIgnoresConnectionName(t *testing.T) {
	route := func(name, key string) *model.Config {
		return &model.Config{
			GeoIP: model.GeoIP{DownloadVia: "download"},
			Connections: []model.Connection{{ID: "download", Name: name, Type: model.ConnWireGuard,
				WireGuard: &model.WireGuard{PrivateKey: key, Address: []string{"10.0.0.2/32"},
					Peer: model.WGPeer{Endpoint: "192.0.2.1:51820", PublicKey: "peer"}}}},
		}
	}
	prev, next := route("Primary", "secret"), route("Renamed", "secret")
	require.False(t, geoDownloadChanged(prev, next), "display name change canceled the download")
	require.Equal(t, "Primary", prev.Connections[0].Name, "route comparison mutated the applied configuration")
	require.Equal(t, "Renamed", next.Connections[0].Name, "route comparison mutated the applied configuration")
	require.True(t, geoDownloadChanged(route("Primary", "secret"), route("Primary", "rotated")), "credential rotation kept the old download route")
}

// A display-name edit is cosmetic for the download route: Apply must leave the
// in-flight attempt and its open connection intact.
func TestGeoDownloadApplyIgnoresConnectionRename(t *testing.T) {
	if engine.BuildVariant == "lite" {
		t.Skip("HTTP outbound is only registered in the full build")
	}
	mmdb := geoBody(t, "FI")
	started, release := make(chan struct{}), make(chan struct{})
	srv := geoFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !assert.Equal(t, "/db", r.URL.Path, "unexpected download path") {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-release:
			w.Write(mmdb)
		case <-r.Context().Done():
		}
	}))
	proxy := geoConnectProxy(t, srv.Listener.Addr().String())

	d, cfg := geoDownloadDaemon(t)
	d.geoStore.Client = srv.Client()
	cfg.GeoIP.DownloadVia = "download"
	cfg.GeoIP.Databases = append(cfg.GeoIP.Databases, model.GeoIPDatabase{ID: "downloaded", URL: srv.URL + "/db"})
	cfg.Connections = []model.Connection{{ID: "download", Name: "Primary", Type: model.ConnSingBox,
		Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": proxy.Listener.Addr().(*net.TCPAddr).Port}}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, d.Apply(ctx, cfg))
	done := make(chan error, 1)
	go func() { done <- d.UpdateGeo(ctx, "downloaded") }()
	select {
	case <-started:
	case <-ctx.Done():
		require.FailNow(t, "download never started")
	}
	next := d.Config()
	next.Connections[0].Name = "Renamed"
	require.NoError(t, d.Apply(ctx, next))
	require.False(t, d.apply.coreRestarted, "connection rename restarted the engine")
	select {
	case err := <-done:
		require.FailNowf(t, "rename canceled the in-flight download", "%v", err)
	default:
	}
	close(release)
	select {
	case err := <-done:
		require.NoError(t, err, "download failed after rename")
	case <-ctx.Done():
		require.FailNow(t, "download did not finish after rename")
	}
	got, err := os.ReadFile(d.geoStore.Path("downloaded"))
	require.NoError(t, err, "renamed connection did not publish the download")
	require.Equal(t, mmdb, got, "renamed connection did not publish the download")
}

type blockedGeoOutbound struct {
	adapter.Outbound
	started, stopped chan struct{}
}

func (o blockedGeoOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(o.started)
	<-ctx.Done()
	close(o.stopped)
	return nil, ctx.Err()
}

func TestGeoDownloadCancelsDetachedHTTPDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	lifetime, invalidate := context.WithCancel(ctx)
	defer invalidate()
	out := blockedGeoOutbound{started: make(chan struct{}), stopped: make(chan struct{})}
	client, closeClient := geosrs.NewOutboundClient(lifetime, t.Context(), out, false, dnsfront.Config{}, 0)
	defer closeClient()
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://192.0.2.2/file", nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-out.started:
	case <-ctx.Done():
		require.FailNow(t, "HTTP dial never started")
	}
	invalidate()
	select {
	case <-out.stopped:
	case <-ctx.Done():
		require.FailNow(t, "detached dial did not stop with the update lifetime")
	}
	require.ErrorIs(t, <-done, context.Canceled, "expected canceled dial")
}

func TestGeoDownloadResolverUsesOnlyPinnedEncryptedUpstreams(t *testing.T) {
	cfg := geosrs.DNSConfig(model.DNS{
		Route: "connection", Connection: "other", Failure: model.TargetDirect,
		Fallback: "127.0.0.1:53", ClientIPUpstream: "https://pinned.example/dns-query",
		Upstreams: []string{
			"192.0.2.1", "tls://unpinned.example", "https://pinned.example/dns-query",
			"tls://[2001:db8::1]", "https://void.example/dns-query",
		},
		Bootstrap: map[string]string{"pinned.example": "192.0.2.2", "void.example": "0.0.0.0"},
	}, false)
	require.Len(t, cfg.Upstreams, 2, "routed GeoIP resolver inherited unsafe DNS policy: %+v", cfg)
	require.Equal(t, "pinned.example", cfg.Upstreams[0].Host)
	require.Equal(t, "2001:db8::1", cfg.Upstreams[1].Host)
	require.Empty(t, cfg.Fallback)
	require.False(t, cfg.DirectFallback)
	require.Nil(t, cfg.ClientIPUpstream)
	require.True(t, cfg.RequireBootstrap)
}

func TestGeoDownloadViaSubscription(t *testing.T) {
	if engine.BuildVariant == "lite" {
		t.Skip("HTTP outbound is only registered in the full build")
	}
	const (
		dohIP   = "192.0.2.20"
		assetIP = "192.0.2.21"
	)
	mmdb1 := geoBody(t, "DE")
	mmdb2 := geoBody(t, "FI")
	var currentBody atomic.Pointer[[]byte]
	currentBody.Store(&mmdb1)
	var literalHits atomic.Int32
	srv := geoFixtureTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ":")[0]
		switch host {
		case "resolver.geo.test":
			raw, _ := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if err := q.Unpack(raw); err != nil || len(q.Question) != 1 {
				http.Error(w, "invalid query", http.StatusBadRequest)
				return
			}
			resp := new(dns.Msg)
			resp.SetReply(q)
			if q.Question[0].Name == "asset.geo.test." && q.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(assetIP),
				})
			}
			out, _ := resp.Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(out)
		case "asset.geo.test":
			w.Write(*currentBody.Load())
		case "127.0.0.1":
			literalHits.Add(1)
			w.Write(mmdb1)
		default:
			http.Error(w, "unexpected host", http.StatusBadRequest)
		}
	}))

	newMemberProxy := func(hits *atomic.Int32) *httptest.Server {
		p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, port, err := net.SplitHostPort(r.Host)
			if err != nil || r.Method != http.MethodConnect || port != "443" || (host != dohIP && host != assetIP) {
				http.Error(w, "unexpected target", http.StatusBadRequest)
				return
			}
			hits.Add(1)
			remote, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				http.Error(w, "cannot reach test origin", http.StatusBadGateway)
				return
			}
			defer remote.Close()
			conn, rw, err := w.(http.Hijacker).Hijack()
			if !assert.NoError(t, err) {
				return
			}
			defer conn.Close()
			fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
			rw.Flush()
			go func() {
				io.Copy(remote, rw.Reader)
				remote.Close()
			}()
			io.Copy(conn, remote)
		}))
		t.Cleanup(p.Close)
		return p
	}

	var proxy1Hits, proxy2Hits atomic.Int32
	proxy1 := newMemberProxy(&proxy1Hits)
	proxy2 := newMemberProxy(&proxy2Hits)

	d, cfg := geoDownloadDaemon(t)
	d.geoStore.Client = srv.Client()
	cfg.DNS.Upstreams = []string{"https://resolver.geo.test/dns-query"}
	cfg.DNS.Bootstrap = map[string]string{"resolver.geo.test": dohIP}
	cfg.GeoIP.DownloadVia = "feed"
	cfg.GeoIP.Databases = append(cfg.GeoIP.Databases,
		model.GeoIPDatabase{ID: "sub-db", URL: "https://asset.geo.test/db.mmdb"},
		model.GeoIPDatabase{ID: "literal", URL: srv.URL + "/literal"},
	)
	cfg.Subscriptions = []model.Subscription{{
		ID:   "feed",
		Name: "Feed",
		URL:  "https://feed.example/list",
		Mode: model.SubscriptionAuto,
	}}
	cfg.Connections = []model.Connection{
		{
			ID: "m1", Subscription: "feed", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": proxy1.Listener.Addr().(*net.TCPAddr).Port},
		},
		{
			ID: "m2", Subscription: "feed", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "http", "server": "127.0.0.1", "server_port": proxy2.Listener.Addr().(*net.TCPAddr).Port},
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, d.Apply(ctx, cfg))
	// Compiled subscription members use subscription-egress, which blocks loopback
	// proxy servers; swap the engine outbounds so local CONNECT proxies can verify
	// live selector resolution and member reselection end-to-end.
	rawEngine, err := json.Marshal(map[string]any{"outbounds": []map[string]any{
		{"type": "http", "tag": "m1", "server": "127.0.0.1", "server_port": proxy1.Listener.Addr().(*net.TCPAddr).Port},
		{"type": "http", "tag": "m2", "server": "127.0.0.1", "server_port": proxy2.Listener.Addr().(*net.TCPAddr).Port},
		{"type": "socks", "tag": "udp-only", "server": "127.0.0.1", "server_port": 1, "network": "udp"},
		{"type": "direct", "tag": model.TargetDirect},
		{"type": "block", "tag": model.TargetBlock},
		{"type": "selector", "tag": compile.SubscriptionTagPrefix + "feed", "outbounds": []string{"m1", "m2", "udp-only", model.TargetDirect}},
	}})
	require.NoError(t, err)
	_, err = d.eng.Apply(rawEngine)
	require.NoError(t, err)

	// First download goes through the active subscription member (m1).
	require.NoError(t, d.UpdateGeo(ctx, "sub-db"), "download via subscription active member m1 failed")
	require.NotZero(t, proxy1Hits.Load(), "unexpected member hits after initial download: m1=%d m2=%d", proxy1Hits.Load(), proxy2Hits.Load())
	require.Zero(t, proxy2Hits.Load(), "unexpected member hits after initial download: m1=%d m2=%d", proxy1Hits.Load(), proxy2Hits.Load())
	got, err := os.ReadFile(d.geoStore.Path("sub-db"))
	require.NoError(t, err, "m1 asset not installed")
	require.Equal(t, mmdb1, got, "m1 asset not installed")

	// Reselecting the subscription selector routes the next download through m2.
	p1Before := proxy1Hits.Load()
	require.True(t, d.eng.Select(compile.SubscriptionTagPrefix+"feed", "m2"), "could not reselect subscription member m2")
	currentBody.Store(&mmdb2)
	require.NoError(t, d.UpdateGeo(ctx, "sub-db"), "download via reselected subscription member m2 failed")
	require.Equal(t, p1Before, proxy1Hits.Load(), "reselected member m2 was not used: m1=%d (was %d) m2=%d", proxy1Hits.Load(), p1Before, proxy2Hits.Load())
	require.NotZero(t, proxy2Hits.Load(), "reselected member m2 was not used: m1=%d (was %d) m2=%d", proxy1Hits.Load(), p1Before, proxy2Hits.Load())
	got, err = os.ReadFile(d.geoStore.Path("sub-db"))
	require.NoError(t, err, "m2 asset not installed")
	require.Equal(t, mmdb2, got, "m2 asset not installed")

	// Non-TCP or direct selector target is rejected without falling back to direct.
	lastGood := geoBody(t, "NL")
	require.NoError(t, os.WriteFile(d.geoStore.Path("literal"), lastGood, 0o600))
	require.True(t, d.eng.Select(compile.SubscriptionTagPrefix+"feed", "udp-only"), "could not select udp-only member")
	require.ErrorContains(t, d.UpdateGeo(ctx, "literal"), "not a running TCP exit", "want non-TCP active exit error")
	require.True(t, d.eng.Select(compile.SubscriptionTagPrefix+"feed", model.TargetDirect), "could not select direct outbound in selector")
	require.ErrorContains(t, d.UpdateGeo(ctx, "literal"), "not a running TCP exit", "want direct active exit rejection")

	// Empty subscription (no active members) fails without direct fallback.
	empty := d.Config()
	empty.Connections = nil
	require.NoError(t, d.Apply(ctx, empty))
	require.ErrorContains(t, d.UpdateGeo(ctx, "literal"), "has no active exit", "want no active exit error")

	// Selection-required subscription fails without direct fallback.
	needSelect := d.Config()
	needSelect.Subscriptions[0].Mode = model.SubscriptionManual
	needSelect.Subscriptions[0].SelectionRequired = true
	require.NoError(t, d.Apply(ctx, needSelect))
	require.ErrorContains(t, d.UpdateGeo(ctx, "literal"), "requires selecting a connection", "want selection required error")

	// Disabled subscription fails without direct fallback.
	disabled := d.Config()
	disabled.Subscriptions[0].Disabled = true
	disabled.Subscriptions[0].Mode = model.SubscriptionAuto
	disabled.Subscriptions[0].SelectionRequired = false
	require.NoError(t, d.Apply(ctx, disabled))
	require.ErrorContains(t, d.UpdateGeo(ctx, "literal"), "is disabled", "want disabled subscription error")

	require.Zero(t, literalHits.Load(), "unavailable subscription fell back to direct")
	got, err = os.ReadFile(d.geoStore.Path("literal"))
	require.NoError(t, err, "failed subscription downloads damaged last good database")
	require.Equal(t, lastGood, got, "failed subscription downloads damaged last good database")
}

func TestGeoDownloadSubscriptionInUse(t *testing.T) {
	const feed = "feed"
	for _, tc := range []struct {
		name string
		via  string
		want bool
	}{
		{"targets_feed", feed, true},
		{"targets_other", "other", false},
		{"targets_direct", model.TargetDirect, false},
		{"unset", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{cfg: &model.Config{
				Subscriptions: []model.Subscription{{ID: feed}},
				GeoIP:         model.GeoIP{DownloadVia: tc.via},
			}}
			d.mu.Lock()
			got := d.subscriptionInUseLocked(feed)
			d.mu.Unlock()
			require.Equal(t, tc.want, got, "subscriptionInUseLocked(%q)", feed)
		})
	}
}

func TestGeoDownloadEntryDialHost(t *testing.T) {
	const host = "Asset.Example"
	v4First := netip.MustParseAddr("192.0.2.1")
	v4Next := netip.MustParseAddr("192.0.2.2")
	v6 := netip.MustParseAddr("2001:db8::1")
	firstFailure := errors.New("first address unavailable")
	lastFailure := errors.New("last address unavailable")
	canceled := errors.New("update replaced while resolving")

	for _, tt := range []struct {
		name        string
		v4, v6      string
		connect     netip.Addr
		stop        bool
		wantQueries []string
		wantDials   []netip.Addr
		wantErr     error
		wantText    string
	}{
		{
			name: "ordered aliases and de-duplicated A before fallback to AAAA", v4: "chain", v6: "address",
			connect: v6, wantQueries: []string{"udp A", "udp AAAA"}, wantDials: []netip.Addr{v4First, v4Next, v6},
		},
		{
			name: "first successful dial ends lookup", v4: "chain", v6: "address",
			connect: v4First, wantQueries: []string{"udp A"}, wantDials: []netip.Addr{v4First},
		},
		{
			name: "last dial error wins over DNS error", v4: "chain", v6: "refused",
			wantQueries: []string{"udp A", "udp AAAA"}, wantDials: []netip.Addr{v4First, v4Next}, wantErr: lastFailure,
		},
		{
			name: "truncation and case-changed echoed question are rejected", v4: "truncated", v6: "case-changed",
			wantQueries: []string{"udp A", "tcp A", "udp AAAA"}, wantText: "usable AAAA answer (NOERROR)",
		},
		{
			name: "refusal survives an empty family", v4: "refused",
			wantQueries: []string{"udp A", "udp AAAA"}, wantText: "usable A answer (REFUSED)",
		},
		{
			name:        "no addresses in either family",
			wantQueries: []string{"udp A", "udp AAAA"}, wantText: "DNS returned no addresses for Asset.Example",
		},
		{
			name: "cancellation after reply takes precedence over answer", v4: "chain", stop: true,
			wantQueries: []string{"udp A"}, wantErr: canceled,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var queries []string
			var wg sync.WaitGroup
			resolver := dnsfront.New(dnsfront.Config{
				Upstreams:        []model.Upstream{{Kind: model.UpstreamUDP, Host: "192.0.2.53", Port: 53}},
				RequireBootstrap: true,
				OnRoute: func(string) {
					if tt.stop {
						cancel(canceled)
					}
				},
				DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
					assert.Equal(t, "192.0.2.53:53", address, "unexpected resolver destination")
					client, peer := net.Pipe()
					_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
					wg.Go(func() {
						defer peer.Close()
						wire := peer
						if network == "udp" {
							wire = geoEntryDatagram{peer}
						}
						link := &dns.Conn{Conn: wire, UDPSize: dns.DefaultMsgSize}
						q, err := link.ReadMsg()
						if !assert.NoError(t, err, "read synthetic lookup") {
							return
						}
						if !assert.Len(t, q.Question, 1, "invalid canonical question: %v", q.Question) ||
							!assert.Equal(t, "asset.example.", q.Question[0].Name, "invalid canonical question: %v", q.Question) ||
							!assert.Equal(t, uint16(dns.ClassINET), q.Question[0].Qclass, "invalid canonical question: %v", q.Question) {
							return
						}
						kind := q.Question[0].Qtype
						queries = append(queries, network+" "+dns.TypeToString[kind])
						policy := tt.v4
						if kind == dns.TypeAAAA {
							policy = tt.v6
						}
						assert.NoError(t, link.WriteMsg(geoEntryDNSAnswer(q, policy)), "write synthetic lookup")
					})
					return client, nil
				},
			})
			defer resolver.CloseIdle()

			accepted, peer := net.Pipe()
			defer accepted.Close()
			defer peer.Close()
			var dials []netip.Addr
			conn, err := geosrs.DialHost(ctx, resolver, host, func(addr netip.Addr) (net.Conn, error) {
				dials = append(dials, addr)
				switch addr {
				case tt.connect:
					return accepted, nil
				case v4Next:
					return nil, lastFailure
				default:
					return nil, firstFailure
				}
			})
			wg.Wait()
			assert.Equal(t, tt.wantQueries, queries, "queries")
			assert.Equal(t, tt.wantDials, dials, "dials")
			if tt.connect.IsValid() {
				assert.NoError(t, err, "dial did not transfer the accepted connection")
				assert.Same(t, accepted, conn, "dial did not transfer the accepted connection")
			} else {
				assert.True(t, conn == nil, "dial returned unexpected conn: %T", conn)
				assertGeoEntryErrorMatches(t, err, tt.wantErr, tt.wantText)
			}
		})
	}
}

// The UDP fixture preserves a single DNS message per write; the same pipe
// without the wrapper uses DNS stream framing for the truncation retry.
type geoEntryDatagram struct{ net.Conn }

func (c geoEntryDatagram) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c geoEntryDatagram) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func geoEntryDNSAnswer(q *dns.Msg, policy string) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	switch policy {
	case "chain":
		r.Answer = []dns.RR{
			&dns.A{Hdr: geoEntryRR("glue.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 99)},
			&dns.CNAME{Hdr: geoEntryRR("asset.example.", dns.TypeCNAME), Target: "alias.example."},
			&dns.A{Hdr: geoEntryRR("asset.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 98)},
			&dns.A{Hdr: geoEntryRR("alias.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 1)},
			&dns.A{Hdr: geoEntryRR("ALIAS.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 1)},
			&dns.A{Hdr: geoEntryRR("alias.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 2)},
		}
	case "address":
		r.Answer = []dns.RR{&dns.AAAA{Hdr: geoEntryRR("asset.example.", dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::1")}}
	case "truncated":
		r.Truncated = true
		r.Answer = []dns.RR{&dns.A{Hdr: geoEntryRR("asset.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 96)}}
	case "case-changed":
		r.Question[0].Name = "ASSET.example."
		r.Answer = []dns.RR{&dns.AAAA{Hdr: geoEntryRR("asset.example.", dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::97")}}
	case "refused":
		r.Rcode = dns.RcodeRefused
		r.Answer = []dns.RR{&dns.A{Hdr: geoEntryRR("asset.example.", dns.TypeA), A: net.IPv4(192, 0, 2, 95)}}
	}
	return r
}

func geoEntryRR(name string, kind uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: kind, Class: dns.ClassINET, Ttl: 30}
}

func TestGeoDownloadEntryOpenGuards(t *testing.T) {
	const selected = "fixture-exit"
	const feed = "fixture-feed"
	canceled := errors.New("update replaced")
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for _, tt := range []struct {
		name, route string
		set         func(*Daemon, *geoUpdate, *model.Config)
		wantErr     error
		wantText    string
	}{
		{"cancellation precedes stopped daemon", "missing", func(d *Daemon, a *geoUpdate, _ *model.Config) {
			d.closed = true
			a.cancel(canceled)
		}, canceled, ""},
		{"shutdown precedes supersession", "missing", func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.closed, d.geoUpdate = true, nil
		}, context.Canceled, ""},
		{"stopped run precedes supersession", "missing", func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.runCtx, d.geoUpdate = stopped, nil
		}, context.Canceled, ""},
		{"supersession precedes stopped engine", "missing", func(d *Daemon, a *geoUpdate, _ *model.Config) {
			d.geoUpdate, a.engineCtx = nil, stopped
		}, errGeoSuperseded, ""},
		{"stopped engine precedes route validation", "missing", func(_ *Daemon, a *geoUpdate, _ *model.Config) {
			a.engineCtx = stopped
		}, errGeoEngineClosed, ""},
		{"unknown profile precedes startup gate", "missing", func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
		}, nil, `unknown connection "missing"`},
		{"block is not a download route", "block", nil, nil, `"block" is not a download route`},
		{"disabled precedes readiness", selected, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
			cfg.Connections[0].Disabled = true
		}, nil, `"fixture-exit" is disabled`},
		{"startup blocked", selected, func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
		}, nil, `"fixture-exit" is not running`},
		{"rollback pending", selected, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.rollbackPending = cfg
		}, nil, `"fixture-exit" is not running`},
		{"dependencies pending", selected, func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.dependenciesPending = true
		}, nil, `"fixture-exit" is not running`},
		{"no active engine", selected, nil, nil, `"fixture-exit" is not running`},
		{"disabled subscription precedes readiness", feed, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
			cfg.Subscriptions[0].Disabled = true
		}, nil, `GeoIP download subscription "fixture-feed" is disabled`},
		{"selection required subscription precedes readiness", feed, func(d *Daemon, _ *geoUpdate, cfg *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
			cfg.Subscriptions[0].Mode = model.SubscriptionManual
			cfg.Subscriptions[0].SelectionRequired = true
		}, nil, `GeoIP download subscription "fixture-feed" requires selecting a connection`},
		{"subscription startup blocked", feed, func(d *Daemon, _ *geoUpdate, _ *model.Config) {
			d.apply.startupBlocked = make(chan struct{})
		}, nil, `GeoIP download subscription "fixture-feed" is not running`},
		{"subscription no active engine", feed, nil, nil, `GeoIP download subscription "fixture-feed" is not running`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, a := geoEntryAttempt(t, &http.Client{Transport: geoEntryRoundTripper{}})
			cfg := &model.Config{
				GeoIP:         model.GeoIP{DownloadVia: tt.route},
				Connections:   []model.Connection{{ID: selected, Type: model.ConnWireGuard}},
				Subscriptions: []model.Subscription{{ID: feed, Mode: model.SubscriptionAuto}},
			}
			if tt.set != nil {
				tt.set(d, a, cfg)
			}
			initialEngine := a.engineCtx
			open := d.geoUpdateOptions(a, cfg).OpenClient
			client, err := open()
			assert.Nil(t, client)
			assertGeoEntryErrorMatches(t, err, tt.wantErr, tt.wantText)
			assert.Nil(t, a.close, "rejected open acquired transport ownership")
			assert.True(t, a.engineCtx == initialEngine, "rejected open acquired transport ownership")
		})
	}
}

func TestGeoDownloadEntryOpenDirect(t *testing.T) {
	for _, cfg := range []*model.Config{nil, {}, {GeoIP: model.GeoIP{DownloadVia: "direct"}}} {
		base := &http.Client{Transport: geoEntryRoundTripper{}}
		d, a := geoEntryAttempt(t, base)
		d.apply.startupBlocked = make(chan struct{})
		client, err := d.geoUpdateOptions(a, cfg).OpenClient()
		assert.NoError(t, err, "direct fallback (config present=%t)", cfg != nil)
		assert.Same(t, base, client, "direct fallback did not borrow the injected client (config present=%t)", cfg != nil)
		assert.Nil(t, a.close, "direct fallback (config present=%t)", cfg != nil)
		assert.Nil(t, a.engineCtx, "direct fallback (config present=%t)", cfg != nil)
	}
}

func TestGeoDownloadEntryOpenDirectOwnsTransport(t *testing.T) {
	left, peer := net.Pipe()
	t.Cleanup(func() { left.Close(); peer.Close() })
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	serverResult := make(chan error, 1)
	go func() {
		r := bufio.NewReader(peer)
		req, err := http.ReadRequest(r)
		if err == nil && (req.Host != "asset.example" || req.URL.Path != "/fixture") {
			err = errors.New("unexpected in-memory HTTP request")
		}
		if err == nil {
			_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody")
		}
		if err == nil {
			_, err = r.ReadByte()
		}
		serverResult <- err
	}()
	base := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return left, nil },
	}}
	d, a := geoEntryAttempt(t, base)
	open := d.geoUpdateOptions(a, &model.Config{}).OpenClient
	client, err := open()
	require.NoError(t, err, "direct open did not own a scoped client")
	require.NotNil(t, client, "direct open did not own a scoped client")
	require.NotSame(t, base, client, "direct open did not own a scoped client")
	require.NotSame(t, base.Transport, client.Transport, "direct open did not own a scoped client")
	require.Equal(t, 2*time.Second, client.Timeout)
	require.NotNil(t, a.close)
	require.Nil(t, a.engineCtx)
	again, err := open()
	require.NoError(t, err, "same attempt did not reuse its client")
	require.Same(t, client, again, "same attempt did not reuse its client")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://asset.example/fixture", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "body", string(body))
	a.close()
	assert.ErrorIs(t, <-serverResult, io.EOF, "attempt cleanup did not close the idle transport")
	cause := errors.New("download route changed")
	a.cancel(cause)
	conn, err := client.Transport.(*http.Transport).DialContext(t.Context(), "tcp", "asset.example:80")
	assert.True(t, conn == nil, "canceled attempt dial returned unexpected conn: %T", conn)
	assert.ErrorIs(t, err, cause, "canceled attempt dial want its cancellation cause")
}

func geoEntryAttempt(t *testing.T, client *http.Client) (*Daemon, *geoUpdate) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	t.Cleanup(func() { cancel(nil) })
	a := &geoUpdate{ctx: ctx, cancel: cancel}
	return &Daemon{
		geoRuntime: geoRuntime{
			geoUpdate: a,
			geoStore:  &geoip.Store{Client: client},
		},
	}, a
}

type geoEntryRoundTripper struct{}

func (geoEntryRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected request through injected client")
}

func assertGeoEntryErrorMatches(t *testing.T, err, want error, text string) {
	t.Helper()
	if want != nil {
		assert.ErrorIs(t, err, want)
		return
	}
	assert.ErrorContains(t, err, text)
}

func TestGeoDNSAnswerCandidatesRegression(t *testing.T) {
	const origin = "geo.example."
	a := func(owner, address string) *dns.A {
		ip := net.ParseIP(address)
		if ip != nil {
			ip = ip.To4()
		}
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: ip}
	}
	cname := func(owner, target string) *dns.CNAME {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: target}
	}
	check := func(t *testing.T, kind uint16, answer []dns.RR, addresses ...string) {
		t.Helper()
		var want []netip.Addr
		for _, address := range addresses {
			want = append(want, netip.MustParseAddr(address))
		}
		q := dns.Question{Name: origin, Qtype: kind, Qclass: dns.ClassINET}
		require.Equal(t, want, geosrs.AnswerIPs(q, answer), "answer candidates")
	}

	t.Run("empty", func(t *testing.T) {
		check(t, dns.TypeA, nil)
	})
	t.Run("alias_owner_class_order_and_normalization", func(t *testing.T) {
		const terminal = "terminal.example."
		wrongClass := a(terminal, "192.0.2.90")
		wrongClass.Hdr.Class = dns.ClassCHAOS
		wrongAlias := cname(terminal, "other.example.")
		wrongAlias.Hdr.Class = dns.ClassCHAOS
		dup := a(terminal, "192.0.2.20")
		dup.A = net.ParseIP("::ffff:192.0.2.20")
		malformed := a(terminal, "192.0.2.30")
		malformed.A = net.IP{192, 0, 2}
		check(t, dns.TypeA, []dns.RR{
			a("other.example.", "192.0.2.80"),
			a(origin, "192.0.2.70"),
			cname("GEO.example.", "earlier.example."),
			a("earlier.example.", "192.0.2.60"),
			a("TERMINAL.example.", "192.0.2.20"),
			wrongClass, malformed, dup,
			&dns.AAAA{Hdr: dns.RR_Header{Name: terminal, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("2001:db8::1")},
			a(terminal, "192.0.2.10"),
			cname(origin, "hop.example."),
			cname("HOP.example.", terminal),
			wrongAlias,
		}, "192.0.2.20", "192.0.2.10")
	})
	t.Run("aaaa_can_return_both_normalized_families", func(t *testing.T) {
		header := dns.RR_Header{Name: origin, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}
		check(t, dns.TypeAAAA, []dns.RR{
			a(origin, "192.0.2.90"),
			&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::2")},
			&dns.AAAA{Hdr: header, AAAA: net.ParseIP("::ffff:192.0.2.3")},
			&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")},
		}, "2001:db8::2", "192.0.2.3", "2001:db8::1")
	})
	t.Run("alias_cycle_discards_addresses", func(t *testing.T) {
		check(t, dns.TypeA, []dns.RR{
			cname(origin, "other.example."),
			cname("other.example.", origin),
			a(origin, "192.0.2.1"),
		})
	})
	t.Run("alias_depth_limit", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			hops int
			want []string
		}{
			{"last_reachable", 15, []string{"192.0.2.1"}},
			{"first_unreachable", 16, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				name := origin
				var answer []dns.RR
				for i := 1; i <= tc.hops; i++ {
					next := fmt.Sprintf("hop-%d.example.", i)
					answer = append(answer, cname(name, next))
					name = next
				}
				check(t, dns.TypeA, append(answer, a(name, "192.0.2.1")), tc.want...)
			})
		}
	})
	t.Run("candidate_limit_stops_scanning", func(t *testing.T) {
		var answer []dns.RR
		for i := 1; i <= 17; i++ {
			answer = append(answer, a(origin, fmt.Sprintf("192.0.2.%d", i)))
		}
		answer = append(answer, cname(origin, "too-late.example."), a("too-late.example.", "192.0.2.99"))
		check(t, dns.TypeA, answer, "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4",
			"192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "192.0.2.10",
			"192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15", "192.0.2.16")
	})
}

func TestGeoDownloadInputChangesRegression(t *testing.T) {
	config := func(route string) *model.Config {
		return &model.Config{
			Connections: []model.Connection{
				{ID: "download", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{PrivateKey: "fixture-key"}},
				{ID: "other", Type: model.ConnWireGuard, WireGuard: &model.WireGuard{PrivateKey: "other-fixture-key"}},
			},
			GeoIP: model.GeoIP{DownloadVia: route, Databases: []model.GeoIPDatabase{
				{ID: "remote", URL: "https://geo.example/db", Enabled: true},
				{ID: "local", File: "/synthetic/local.mmdb"},
			}},
			DNS: model.DNS{
				Upstreams: []string{"https://first.example/dns-query", "tls://second.example"},
				Bootstrap: map[string]string{"first.example": "192.0.2.1", "second.example": "192.0.2.2"},
			},
		}
	}
	for _, tc := range []struct {
		name  string
		route string
		edit  func(*model.Config)
		want  bool
	}{
		{name: "identical_selected_route", route: "download"},
		{name: "equivalent_direct_route_ignores_dns_and_tunnel_edits", route: "", edit: func(c *model.Config) {
			c.GeoIP.DownloadVia = model.TargetDirect
			c.DNS.Upstreams = nil
			c.DNS.Bootstrap = nil
			c.Connections[0].WireGuard.PrivateKey = "rotated-fixture-key"
		}},
		{name: "switch_to_direct", route: "download", edit: func(c *model.Config) {
			c.GeoIP.DownloadVia = model.TargetDirect
		}, want: true},
		{name: "select_tunnel", route: model.TargetDirect, edit: func(c *model.Config) {
			c.GeoIP.DownloadVia = "download"
		}, want: true},
		{name: "selected_connection_disabled", route: "download", edit: func(c *model.Config) {
			c.Connections[0].Disabled = true
		}, want: true},
		{name: "unselected_connection_edit", route: "download", edit: func(c *model.Config) {
			c.Connections[1].WireGuard.PrivateKey = "rotated-fixture-key"
		}},
		{name: "selected_route_no_longer_resolves", route: "download", edit: func(c *model.Config) {
			c.Connections = c.Connections[1:]
		}, want: true},
		{name: "dns_upstream_priority_changed", route: "download", edit: func(c *model.Config) {
			c.DNS.Upstreams[0], c.DNS.Upstreams[1] = c.DNS.Upstreams[1], c.DNS.Upstreams[0]
		}, want: true},
		{name: "dns_bootstrap_address_changed", route: "download", edit: func(c *model.Config) {
			c.DNS.Bootstrap["first.example"] = "192.0.2.3"
		}, want: true},
		{name: "ignore_listener_and_lan_resolver_settings", route: "download", edit: func(c *model.Config) {
			c.DNS.Listen = "192.0.2.8:53"
			c.DNS.Fallback = "192.0.2.9:53"
		}},
		{name: "database_priority_changed", route: model.TargetDirect, edit: func(c *model.Config) {
			c.GeoIP.Databases[0], c.GeoIP.Databases[1] = c.GeoIP.Databases[1], c.GeoIP.Databases[0]
		}},
		{name: "database_enabled_renamed_and_reclassified", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[1].Enabled = true
			c.GeoIP.Databases[1].Name = "Local categories"
			c.GeoIP.Databases[1].Kind = model.GeoIPKindCategory
		}},
		{name: "database_added", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases = append(c.GeoIP.Databases, model.GeoIPDatabase{ID: "another", File: "/synthetic/other.mmdb"})
		}, want: true},
		{name: "database_removed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases = c.GeoIP.Databases[:1]
		}, want: true},
		{name: "database_id_changed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[0].ID = "another"
		}, want: true},
		{name: "database_url_changed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[0].URL = "https://geo.example/other"
		}, want: true},
		{name: "database_file_changed", route: "download", edit: func(c *model.Config) {
			c.GeoIP.Databases[1].File = "/synthetic/other.mmdb"
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev, next := config(tc.route), config(tc.route)
			if tc.edit != nil {
				tc.edit(next)
			}
			require.Equal(t, tc.want, geoDownloadChanged(prev, next), "download policy changed")
		})
	}
	t.Run("no_previous_policy", func(t *testing.T) {
		require.True(t, geoDownloadChanged(nil, config(model.TargetDirect)), "first policy was not recognized as a change")
	})
	t.Run("subscription_route_changes", func(t *testing.T) {
		subConfig := func() *model.Config {
			c := config("feed")
			c.Subscriptions = []model.Subscription{{
				ID: "feed", Name: "Feed", URL: "https://feed.example/list",
				Mode: model.SubscriptionManual, Selected: "m1", ManualBackups: []string{"m2"},
			}}
			c.Connections = append(c.Connections,
				model.Connection{ID: "m1", Name: "One", Subscription: "feed", Type: model.ConnLink, Link: "vless://one@192.0.2.1:443"},
				model.Connection{ID: "m2", Name: "Two", Subscription: "feed", Type: model.ConnLink, Link: "vless://two@192.0.2.2:443"},
			)
			return c
		}
		for _, tc := range []struct {
			name string
			edit func(*model.Config)
			want bool
		}{
			{"cosmetic_subscription_and_member_edits", func(c *model.Config) {
				c.Subscriptions[0].Name = "Renamed"
				c.Subscriptions[0].URL = "https://feed.example/other"
				c.Subscriptions[0].AutoUpdate = true
				c.Subscriptions[0].RefreshInterval = 900
				c.Subscriptions[0].UserAgent = "Custom/1"
				c.Subscriptions[0].SendHWID = true
				c.Connections[2].Name = "Renamed One"
			}, false},
			{"subscription_disabled", func(c *model.Config) {
				c.Subscriptions[0].Disabled = true
			}, true},
			{"subscription_selected_member_changed", func(c *model.Config) {
				c.Subscriptions[0].Selected = "m2"
			}, true},
			{"subscription_member_credentials_changed", func(c *model.Config) {
				c.Connections[2].Link = "vless://rotated@192.0.2.1:443"
			}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prev, next := subConfig(), subConfig()
				tc.edit(next)
				require.Equal(t, tc.want, geoDownloadChanged(prev, next), "download policy changed")
			})
		}
	})
}
