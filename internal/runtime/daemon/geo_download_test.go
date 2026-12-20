package daemon

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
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
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func geoFixtureTLS(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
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
		if err != nil {
			t.Error(err)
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
		if host != "127.0.0.1" && r.TLS.ServerName != host {
			t.Errorf("unexpected TLS identity %q for Host %q", r.TLS.ServerName, host)
		}
		switch host {
		case "resolver.geo.test":
			doh.Add(1)
			if r.URL.Path != "/dns-query" || r.Header.Get("X-Real-IP") != "" {
				t.Errorf("GeoIP sent an invalid DoH request: path %s, headers %v", r.URL.Path, r.Header)
			}
			raw, _ := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if err := q.Unpack(raw); err != nil || len(q.Question) != 1 {
				t.Errorf("invalid DoH query: %v", err)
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
			if r.URL.Path != "/repos/sapics/ip-location-db/releases/tags/latest" {
				t.Errorf("unexpected release metadata path: %s", r.URL.Path)
			}
			fmt.Fprintf(w, `{"tag_name":"v1","assets":[{"name":"user-country.mmdb","browser_download_url":"https://asset.geo.test/artifact","digest":"sha256:%x"}]}`, sha256.Sum256(mmdb))
		case "asset.geo.test":
			asset.Add(1)
			http.Redirect(w, r, "https://mirror.geo.test/db.mmdb", http.StatusFound)
		case "mirror.geo.test":
			mirror.Add(1)
			if r.Header.Get("Referer") != "" {
				t.Error("GeoIP redirect sent a Referer header through the configured route")
			}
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
		if err != nil || r.Method != http.MethodConnect || port != "443" {
			t.Errorf("unexpected outbound request %s %s: %v", r.Method, r.Host, err)
			http.Error(w, "unexpected target", http.StatusBadRequest)
			return
		}
		switch host {
		case dohIP, apiIP, assetIP, mirrorIP:
		default:
			t.Errorf("name was not resolved to a pinned or agreed IP: %s", host)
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
		if err != nil {
			t.Error(err)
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	checkGeoDownloadReadiness(t, ctx, d)
	if !d.eng.Select(compile.FailoverTagPrefix+"download", model.TargetDirect) {
		t.Fatal("could not select direct in the LAN fallback chain")
	}
	if err := d.UpdateGeo(ctx, "ip-location-db"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{dohIP, apiIP, assetIP, mirrorIP} {
		select {
		case got := <-seen:
			if got != want {
				t.Fatalf("outbound dial %s, want %s", got, want)
			}
		default:
			t.Fatalf("selected proxy never received %s", want)
		}
	}
	if doh.Load() != 3 || metadata.Load() != 1 || asset.Load() != 1 || mirror.Load() != 1 {
		t.Fatalf("origin hits: DNS=%d metadata=%d asset=%d mirror=%d", doh.Load(), metadata.Load(), asset.Load(), mirror.Load())
	}
	if got, err := os.ReadFile(d.geoStore.Path("ip-location-db")); err != nil || !bytes.Equal(got, mmdb) {
		t.Fatalf("routed asset not installed: %v", err)
	}

	// A resolver-only Apply cannot publish or keep using the old route, even
	// though it does not restart this engine or alter the database URL.
	slow.Store(true)
	done := make(chan error, 1)
	go func() { done <- d.UpdateGeo(ctx, "slow") }()
	select {
	case <-bodyStarted:
	case <-ctx.Done():
		t.Fatal("routed download never started")
	}
	next := d.Config()
	next.DNS.Bootstrap["resolver.geo.test"] = "192.0.2.14"
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	if d.apply.coreRestarted {
		t.Fatal("resolver policy restarted the engine")
	}
	select {
	case err := <-done:
		if !errors.Is(err, errGeoSuperseded) {
			t.Fatalf("want superseded routed update, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("routed update did not stop after Apply")
	}
	select {
	case <-bodyStopped:
	case <-ctx.Done():
		t.Fatal("superseded routed socket remained open")
	}
	if st := d.geoStore.State("slow"); st != (geoip.State{}) {
		t.Fatalf("superseded routed update published state: %+v", st)
	}
	if _, err := os.Stat(d.geoStore.Path("slow")); !os.IsNotExist(err) {
		t.Fatalf("superseded routed update published a database: %v", err)
	}

	// This TLS URL is directly reachable. A dead, then disabled, selected
	// profile still cannot fall through to direct or damage the last copy.
	lastGood := geoBody(t, "FI")
	if err := os.WriteFile(d.geoStore.Path("literal"), lastGood, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy.Close()
	if err := d.UpdateGeo(ctx, "literal"); err == nil {
		t.Fatal("dead profile bypassed the selected outbound")
	}
	cfg = d.Config()
	cfg.Connections[0].Disabled = true
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateGeo(ctx, "literal"); err == nil || !strings.Contains(err.Error(), "is disabled") {
		t.Fatalf("want disabled profile error, got %v", err)
	}
	if got, err := os.ReadFile(d.geoStore.Path("literal")); err != nil || !bytes.Equal(got, lastGood) || literal.Load() != 0 {
		t.Fatalf("fell through or replaced last good: hits=%d error=%v", literal.Load(), err)
	}
	for _, info := range d.GeoDatabases() {
		if info.ID == "literal" && (info.Failures != 2 || !strings.Contains(info.Error, "is disabled")) {
			t.Fatalf("route failure not recorded for backoff: %+v", info)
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
			if d.apply.startupBlocked != nil || d.apply.rollbackPending != nil || d.dependenciesPending || d.geoUpdate != nil {
				t.Fatal("fixture is not ready and idle")
			}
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
				if err != nil || client == nil {
					t.Fatalf("ready route did not open: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), `"download" is not running`) || client != nil {
				t.Fatalf("unready route: client=%t error=%v; want not running", client != nil, err)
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
	if err := d.Apply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	for id, msg := range map[string]string{"literal": "cannot dial destination", "named": "requires a usable DoH or DoT"} {
		if err := d.UpdateGeo(t.Context(), id); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: expected %q, got %v", id, msg, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback bypassed binding: %d requests", hits.Load())
	}
	for _, ip := range []string{"::ffff:127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1%test"} {
		if geosrs.DialableIP(netip.MustParseAddr(ip), true) {
			t.Errorf("bound interface accepted %s", ip)
		}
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
			if err := d.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			if err := d.UpdateGeo(ctx, "downloaded"); err != nil {
				t.Fatal(err)
			}
			oldState := d.geoStore.State("downloaded")
			holdDial.Store(true)
			done := make(chan error, 1)
			go func() { done <- d.UpdateGeo(ctx, "downloaded") }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("download never started")
			}
			next := d.Config()
			if change != "source" {
				next.GeoIP.DownloadVia = "download"
			} else {
				next.GeoIP.Databases[len(next.GeoIP.Databases)-1].URL = srv.URL + "/replacement"
			}
			if err := d.Apply(ctx, next); err != nil {
				t.Fatal(err)
			}
			if d.apply.coreRestarted {
				t.Fatal("GeoIP policy edit restarted the engine")
			}
			select {
			case err := <-done:
				if !errors.Is(err, errGeoSuperseded) {
					t.Fatalf("want superseded attempt, got %v", err)
				}
			case <-ctx.Done():
				t.Fatal("Apply did not stop the stale download")
			}
			select {
			case <-peerCanceled:
			case <-ctx.Done():
				t.Fatal("old HTTP peer or detached direct dial still active after Apply")
			}
			got, err := os.ReadFile(d.geoStore.Path("downloaded"))
			if err != nil || !bytes.Equal(got, good) || d.geoStore.State("downloaded") != oldState {
				t.Fatalf("stale download replaced last good file or state: %v", err)
			}
			if change == "source" {
				if err := d.UpdateGeo(ctx, "downloaded"); err != nil {
					t.Fatal(err)
				}
				if s := d.geoStore.State("downloaded"); s.Source != (geoip.URLSource{URL: srv.URL + "/replacement"}).Key() {
					t.Fatalf("replacement source was not installed: %+v", s)
				}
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
	if geoDownloadChanged(prev, next) {
		t.Fatal("display name change canceled the download")
	}
	if prev.Connections[0].Name != "Primary" || next.Connections[0].Name != "Renamed" {
		t.Fatal("route comparison mutated the applied configuration")
	}
	if !geoDownloadChanged(route("Primary", "secret"), route("Primary", "rotated")) {
		t.Fatal("credential rotation kept the old download route")
	}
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
		if r.URL.Path != "/db" {
			t.Errorf("unexpected download path: %s", r.URL.Path)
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.UpdateGeo(ctx, "downloaded") }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("download never started")
	}
	next := d.Config()
	next.Connections[0].Name = "Renamed"
	if err := d.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	if d.apply.coreRestarted {
		t.Fatal("connection rename restarted the engine")
	}
	select {
	case err := <-done:
		t.Fatalf("rename canceled the in-flight download: %v", err)
	default:
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("download failed after rename: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("download did not finish after rename")
	}
	if got, err := os.ReadFile(d.geoStore.Path("downloaded")); err != nil || !bytes.Equal(got, mmdb) {
		t.Fatalf("renamed connection did not publish the download: %v", err)
	}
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
		_, err := client.Do(req)
		done <- err
	}()
	select {
	case <-out.started:
	case <-ctx.Done():
		t.Fatal("HTTP dial never started")
	}
	invalidate()
	select {
	case <-out.stopped:
	case <-ctx.Done():
		t.Fatal("detached dial did not stop with the update lifetime")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled dial, got %v", err)
	}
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
	if len(cfg.Upstreams) != 2 || cfg.Upstreams[0].Host != "pinned.example" || cfg.Upstreams[1].Host != "2001:db8::1" ||
		cfg.Fallback != "" || cfg.DirectFallback || cfg.ClientIPUpstream != nil || !cfg.RequireBootstrap {
		t.Fatalf("routed GeoIP resolver inherited unsafe DNS policy: %+v", cfg)
	}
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
			if err != nil {
				t.Error(err)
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
	if err := d.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.eng.Apply(rawEngine); err != nil {
		t.Fatal(err)
	}

	// First download goes through the active subscription member (m1).
	if err := d.UpdateGeo(ctx, "sub-db"); err != nil {
		t.Fatalf("download via subscription active member m1 failed: %v", err)
	}
	if proxy1Hits.Load() == 0 || proxy2Hits.Load() != 0 {
		t.Fatalf("unexpected member hits after initial download: m1=%d m2=%d", proxy1Hits.Load(), proxy2Hits.Load())
	}
	if got, err := os.ReadFile(d.geoStore.Path("sub-db")); err != nil || !bytes.Equal(got, mmdb1) {
		t.Fatalf("m1 asset not installed: %v", err)
	}

	// Reselecting the subscription selector routes the next download through m2.
	p1Before := proxy1Hits.Load()
	if !d.eng.Select(compile.SubscriptionTagPrefix+"feed", "m2") {
		t.Fatal("could not reselect subscription member m2")
	}
	currentBody.Store(&mmdb2)
	if err := d.UpdateGeo(ctx, "sub-db"); err != nil {
		t.Fatalf("download via reselected subscription member m2 failed: %v", err)
	}
	if proxy1Hits.Load() != p1Before || proxy2Hits.Load() == 0 {
		t.Fatalf("reselected member m2 was not used: m1=%d (was %d) m2=%d", proxy1Hits.Load(), p1Before, proxy2Hits.Load())
	}
	if got, err := os.ReadFile(d.geoStore.Path("sub-db")); err != nil || !bytes.Equal(got, mmdb2) {
		t.Fatalf("m2 asset not installed: %v", err)
	}

	// Non-TCP or direct selector target is rejected without falling back to direct.
	lastGood := geoBody(t, "NL")
	if err := os.WriteFile(d.geoStore.Path("literal"), lastGood, 0o600); err != nil {
		t.Fatal(err)
	}
	if !d.eng.Select(compile.SubscriptionTagPrefix+"feed", "udp-only") {
		t.Fatal("could not select udp-only member")
	}
	if err := d.UpdateGeo(ctx, "literal"); err == nil || !strings.Contains(err.Error(), "not a running TCP exit") {
		t.Fatalf("want non-TCP active exit error, got %v", err)
	}
	if !d.eng.Select(compile.SubscriptionTagPrefix+"feed", model.TargetDirect) {
		t.Fatal("could not select direct outbound in selector")
	}
	if err := d.UpdateGeo(ctx, "literal"); err == nil || !strings.Contains(err.Error(), "not a running TCP exit") {
		t.Fatalf("want direct active exit rejection, got %v", err)
	}

	// Empty subscription (no active members) fails without direct fallback.
	empty := d.Config()
	empty.Connections = nil
	if err := d.Apply(ctx, empty); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateGeo(ctx, "literal"); err == nil || !strings.Contains(err.Error(), "has no active exit") {
		t.Fatalf("want no active exit error, got %v", err)
	}

	// Selection-required subscription fails without direct fallback.
	needSelect := d.Config()
	needSelect.Subscriptions[0].Mode = model.SubscriptionManual
	needSelect.Subscriptions[0].SelectionRequired = true
	if err := d.Apply(ctx, needSelect); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateGeo(ctx, "literal"); err == nil || !strings.Contains(err.Error(), "requires selecting a connection") {
		t.Fatalf("want selection required error, got %v", err)
	}

	// Disabled subscription fails without direct fallback.
	disabled := d.Config()
	disabled.Subscriptions[0].Disabled = true
	disabled.Subscriptions[0].Mode = model.SubscriptionAuto
	disabled.Subscriptions[0].SelectionRequired = false
	if err := d.Apply(ctx, disabled); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateGeo(ctx, "literal"); err == nil || !strings.Contains(err.Error(), "is disabled") {
		t.Fatalf("want disabled subscription error, got %v", err)
	}

	if literalHits.Load() != 0 {
		t.Fatalf("unavailable subscription fell back to direct: %d hits", literalHits.Load())
	}
	if got, err := os.ReadFile(d.geoStore.Path("literal")); err != nil || !bytes.Equal(got, lastGood) {
		t.Fatalf("failed subscription downloads damaged last good database: %v", err)
	}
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
			if got != tc.want {
				t.Fatalf("subscriptionInUseLocked(%q) = %t, want %t", feed, got, tc.want)
			}
		})
	}
}
