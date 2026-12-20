//go:build linux && with_awg && with_gvisor

package engine_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

const (
	platformECHService = "198.51.100.2"
	platformECHPort    = "18085"
	platformECHRouter  = "192.0.2.1:53"
	platformECHName    = "media.routed.test."
	platformECHOther   = "unrelated.test."
	platformECHPublic  = "public.ech.test"
	// Two aliases share one ECH-capable CDN owner; only the first is in the rule.
	platformECHAlias   = "alias.routed.test."
	platformECHAliasNo = "alias.unrelated.test."
	platformECHShared  = "edge.cdn.test."
)

// platformECHNames covers direct owners, both aliases and the shared target.
var platformECHNames = []string{platformECHName, platformECHOther, platformECHAlias, platformECHAliasNo, platformECHShared}

// platformECHOrders warms an independent cache per entry: the two lookup orders
// from #139, and explicit CNAME or ANY questions for both aliases before any
// lookup.
var platformECHOrders = []struct {
	warm     []string
	warmType uint16
	names    []string
}{
	{names: []string{platformECHAliasNo, platformECHShared, platformECHAlias, platformECHName, platformECHOther}},
	{names: []string{platformECHAlias, platformECHAliasNo, platformECHShared, platformECHOther, platformECHName}},
	{
		warm:     []string{platformECHAliasNo, platformECHAlias},
		warmType: dns.TypeCNAME,
		names:    []string{platformECHAlias, platformECHAliasNo, platformECHShared, platformECHName, platformECHOther},
	},
	{
		warm:     []string{platformECHAliasNo, platformECHAlias},
		warmType: dns.TypeANY,
		names:    []string{platformECHAlias, platformECHAliasNo, platformECHShared, platformECHName, platformECHOther},
	},
}

// TestPlatformNativeECHRouting runs the DNS client and TLS origin in separate
// namespaces, using the platform's actual firewall binaries for interception.
func TestPlatformNativeECHRouting(t *testing.T) {
	switch os.Getenv("KP_ECH_FIXTURE") {
	case "origin":
		servePlatformECHOrigin(t, os.Getenv("KP_ECH_CERT"))
		return
	case "lan", "lan-disabled":
		checkPlatformECHClient(t, os.Getenv("KP_ECH_CERT"), os.Getenv("KP_ECH_FIXTURE") == "lan")
		return
	}
	iptables, restore := os.Getenv("KP_PLATFORM_IPTABLES"), os.Getenv("KP_PLATFORM_IPTABLES_RESTORE")
	if iptables == "" && restore == "" {
		t.Skip("requires the native platform container")
	}
	require.True(t, filepath.IsAbs(iptables) && filepath.IsAbs(restore), "native iptables and iptables-restore paths are required")
	exe, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "origin.der")
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	t.Cleanup(cancel)
	inNamespace := func(namespace, role string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", namespace, exe, "-test.run=^TestPlatformNativeECHRouting$", "-test.v")
		cmd.Env = append(cmd.Environ(), "KP_ECH_FIXTURE="+role, "KP_ECH_CERT="+certPath)
		return cmd
	}
	origin := inNamespace("wan", "origin")
	origin.Stdout, origin.Stderr = os.Stdout, os.Stderr
	require.NoError(t, origin.Start())
	originDone := make(chan error, 1)
	go func() { originDone <- origin.Wait(); close(originDone) }()
	t.Cleanup(func() { _ = origin.Process.Kill(); <-originDone })
	waitPlatformECH(t, ctx, "WAN DNS and TLS listeners", func() error {
		select {
		case err := <-originDone:
			require.FailNowf(t, "WAN fixture exited before readiness", "%v", err)
		default:
		}
		_, err := os.Stat(certPath)
		return err
	})

	const token = "platform-ech-fixture-token"
	configPath, tokenPath := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "token")
	cfg := model.Config{
		API:         model.API{Listen: platformAPIListen, TokenFile: tokenPath},
		LAN:         model.LAN{Interface: "kp-lan", WAN: "kp-wan"},
		DNS:         model.DNS{Listen: platformDNSListen, Upstreams: []string{"udp://" + platformECHService + ":53"}},
		Intercept:   model.Intercept{Mode: model.InterceptRedirect, TCPPort: platformRedirectPort},
		Connections: []model.Connection{{ID: "selected", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct"}}},
		Groups:      []model.Group{{Name: "ECH route", Target: "selected", Entries: []string{"routed.test"}}},
		Networks:    []model.Network{{Name: "LAN client", CIDR: "192.0.2.2/32", Mode: model.ModeSplit}},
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
	probeLAN := func(role string) []byte {
		t.Helper()
		out, err := inNamespace("lan", role).CombinedOutput()
		require.NoError(t, err, "LAN DNS/TLS probe (%s)\n%s", role, out)
		t.Logf("%s", out)
		return out
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	apiRequest := func(method, path string, body io.Reader, result any) error {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+platformAPIListen+"/api/"+path, body)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			detail, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, detail)
		}
		if result == nil {
			_, err := io.Copy(io.Discard, resp.Body)
			return err
		}
		return json.NewDecoder(resp.Body).Decode(result)
	}
	// The DNS jump can appear before startup finishes installing the other
	// firewall rules and resumes DNS admission. Wait for the active plan.
	waitPlatformECH(t, ctx, "active interception", func() error {
		select {
		case <-done:
			require.FailNow(t, "daemon exited before activating interception")
		default:
		}
		var status struct {
			Firewall bool   `json:"firewall"`
			DNS      string `json:"dns"`
		}
		if err := apiRequest(http.MethodGet, "status", nil, &status); err != nil {
			return err
		}
		if !status.Firewall || status.DNS == "" {
			return fmt.Errorf("interception not active: %+v", status)
		}
		return nil
	})
	// Each TLS probe reports its client address and expected outbound. Several
	// controls share the outer SNI, IP and port, so routes are matched by order:
	// probes run one at a time, and the daemon journals a connection before it
	// dials the origin, so journal IDs follow probe order. The client port is
	// not a key: REDIRECT sends every destination to one listener port, so when
	// the client reuses a source port of another tracked intercepted connection,
	// the kernel gives the redirected connection a new source port (#188).
	checkRoutes := func(after uint64, out []byte) uint64 {
		t.Helper()
		var probes [][3]string
		for _, line := range strings.Split(string(out), "\n") {
			if fields := strings.Fields(line); len(fields) == 4 && fields[0] == "probe" {
				probes = append(probes, [3]string(fields[1:]))
			}
		}
		require.Len(t, probes, len(platformECHOrders)*len(platformECHNames), "TLS probes")
		var routes []journal.Entry
		waitPlatformECH(t, ctx, "a route for each TLS probe", func() error {
			var page struct{ Entries []journal.Entry }
			if err := apiRequest(http.MethodGet, "journal/routes?limit=1000", nil, &page); err != nil {
				return err
			}
			routes = slices.DeleteFunc(page.Entries, func(row journal.Entry) bool {
				return row.ID <= after || row.Network != "tcp" || row.IP != platformECHService || row.DestinationPort != 18085
			})
			if len(routes) < len(probes) {
				return fmt.Errorf("%d of %d TLS probe routes journaled", len(routes), len(probes))
			}
			return nil
		})
		require.Len(t, routes, len(probes), "TLS routes: %+v", routes)
		slices.SortFunc(routes, func(a, b journal.Entry) int { return cmp.Compare(a.ID, b.ID) })
		for i, probe := range probes {
			row := routes[i]
			require.Equal(t, platformECHHost(t, probe[1]), platformECHHost(t, row.Client),
				"probe %d, %s from %s: route from %s (host %q)", i+1, probe[0], probe[1], row.Client, row.Host)
			require.Equal(t, probe[2], row.Outbound,
				"probe %d, %s from %s: route from %s (host %q)", i+1, probe[0], probe[1], row.Client, row.Host)
			if row.Client != probe[1] {
				t.Logf("probe %d, %s: the kernel changed source %s to %s after REDIRECT", i+1, probe[0], probe[1], row.Client)
			}
		}
		return routes[len(routes)-1].ID
	}
	last := checkRoutes(0, probeLAN("lan"))
	t.Log("same IPv4: each rule-matched TLS connection used its explicit route; each unrelated name kept real TLS ECH and used Direct")

	var applied model.Config
	require.NoError(t, apiRequest(http.MethodGet, "config", nil, &applied))
	require.Len(t, applied.Groups, 1, "unexpected applied routing rules: %+v", applied.Groups)
	require.Equal(t, "ECH route", applied.Groups[0].Name, "unexpected applied routing rules: %+v", applied.Groups)
	applied.Groups[0].Disabled = true
	body, err := json.Marshal(applied)
	require.NoError(t, err)
	require.NoError(t, apiRequest(http.MethodPut, "config", bytes.NewReader(body), nil))
	checkRoutes(last, probeLAN("lan-disabled"))
	t.Log("disabling the rule via Apply restores ECH and Direct for the previously matched names")
}

// platformECHHost returns the address part of a client socket.
func platformECHHost(t *testing.T, address string) string {
	t.Helper()
	host, _, err := net.SplitHostPort(address)
	require.NoError(t, err, "client address %q", address)
	return host
}

func waitPlatformECH(t *testing.T, ctx context.Context, label string, probe func() error) {
	t.Helper()
	for {
		err := probe()
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			require.FailNowf(t, "wait timed out", "waiting for %s: %v", label, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func servePlatformECHOrigin(t *testing.T, certPath string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"media.routed.test", "unrelated.test", "alias.routed.test", "alias.unrelated.test", "edge.cdn.test", platformECHPublic},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	require.NoError(t, err)
	echKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	ech := platformECHConfig(echKey.PublicKey().Bytes())
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config: ech[2:], PrivateKey: echKey.Bytes(),
		}},
	}
	listener, err := tls.Listen("tcp4", net.JoinHostPort(platformECHService, platformECHPort), tlsConfig)
	require.NoError(t, err)
	defer listener.Close()
	packetConn, err := net.ListenPacket("udp4", platformECHService+":53")
	require.NoError(t, err)
	defer packetConn.Close()
	resolver := dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg).SetReply(req)
		q := req.Question[0]
		owner := q.Name
		if q.Name == platformECHAlias || q.Name == platformECHAliasNo {
			// The in-answer chain carries the shared owner's terminal record.
			owner = platformECHShared
			m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30}, Target: owner}}
		}
		h := dns.RR_Header{Name: owner, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 30}
		if owner == platformECHName || owner == platformECHOther || owner == platformECHShared {
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: h, A: net.ParseIP(platformECHService)})
			case dns.TypeHTTPS:
				m.Answer = append(m.Answer, &dns.HTTPS{SVCB: dns.SVCB{
					Hdr: h, Priority: 1, Target: ".",
					Value: []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: ech}},
				}})
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = resolver.ActivateAndServe() }()
	require.NoError(t, os.WriteFile(certPath+".tmp", der, 0o600))
	require.NoError(t, os.Rename(certPath+".tmp", certPath))
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.ServerName)
	})}
	require.FailNowf(t, "origin server exited", "%v", server.Serve(listener))
}

func platformECHConfig(publicKey []byte) []byte {
	// RFC 9849: one X25519/HKDF-SHA256/AES-128-GCM config, no extensions.
	body := []byte{1, 0, 0x20, 0, 32}
	body = append(body, publicKey...)
	body = append(body, 0, 4, 0, 1, 0, 1, 0, byte(len(platformECHPublic)))
	body = append(body, platformECHPublic...)
	body = append(body, 0, 0)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(body)+4))
	list = binary.BigEndian.AppendUint16(list, 0xfe0d)
	list = binary.BigEndian.AppendUint16(list, uint16(len(body)))
	return append(list, body...)
}

// checkPlatformECHClient first checks the replies KeenProxy sends for each
// name over UDP and TCP. It then warms an independent, initially empty caching
// stub resolver for each entry in platformECHOrders and makes a real TLS 1.3
// connection for every name with the cached ECH configuration. Each connection
// prints its client socket and expected outbound for the route check.
func checkPlatformECHClient(t *testing.T, certPath string, ruleEnabled bool) {
	der, err := os.ReadFile(certPath)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, name := range platformECHNames {
		checkPlatformECHReplies(t, name, ruleEnabled)
	}
	for _, order := range platformECHOrders {
		cache := &platformDNSCache{records: map[platformCacheKey][]dns.RR{}}
		for _, name := range order.warm {
			_, flattened := platformECHExpectation(name, ruleEnabled)
			answer := cache.lookup(t, name, order.warmType)
			if flattened {
				require.Empty(t, answer, "%s question for %s", dns.TypeToString[order.warmType], name)
			} else {
				require.NotEmpty(t, answer, "%s question for %s", dns.TypeToString[order.warmType], name)
			}
		}
		for _, name := range order.names {
			checkPlatformECHConnection(t, roots, cache, name, ruleEnabled)
		}
		t.Logf("questions forwarded by one cache: %s", strings.Join(cache.forwarded, ", "))
	}
}

// platformECHExpectation reports whether a name keeps ECH and whether its
// reply should be flattened to records owned by the question.
func platformECHExpectation(name string, ruleEnabled bool) (wantECH, flattened bool) {
	routed := ruleEnabled && dns.IsSubDomain("routed.test.", name)
	return !routed, routed && name == platformECHAlias
}

func platformECHExchange(t *testing.T, network, name string, rrType uint16) *dns.Msg {
	t.Helper()
	c := dns.Client{Net: network, Timeout: 2 * time.Second}
	reply, _, err := c.Exchange(new(dns.Msg).SetQuestion(name, rrType), platformECHRouter)
	require.NoError(t, err, "DNS %s %s type %d", network, name, rrType)
	require.Equal(t, dns.RcodeSuccess, reply.Rcode, "DNS %s %s type %d: %v", network, name, rrType, reply)
	return reply
}

// checkPlatformECHReplies verifies the uncached reply shape for one name.
func checkPlatformECHReplies(t *testing.T, name string, ruleEnabled bool) {
	t.Helper()
	wantECH, flattened := platformECHExpectation(name, ruleEnabled)
	alias := name == platformECHAlias || name == platformECHAliasNo
	wantLen, wantOwner, wantTarget := 1, name, "."
	switch {
	case flattened:
		wantTarget = platformECHShared
	case alias:
		wantLen, wantOwner = 2, platformECHShared
	}
	var ech []byte
	for _, network := range []string{"udp", "tcp"} {
		for _, rrType := range []uint16{dns.TypeA, dns.TypeHTTPS} {
			reply := platformECHExchange(t, network, name, rrType)
			require.Len(t, reply.Answer, wantLen, "%s type %d via %s: %v", name, rrType, network, reply)
			rr := reply.Answer[wantLen-1]
			require.Equal(t, wantOwner, rr.Header().Name, "%s type %d via %s", name, rrType, network)
			if rrType == dns.TypeA {
				address, ok := rr.(*dns.A)
				require.True(t, ok, "%s did not resolve to the shared address: %v", name, rr)
				require.Equal(t, platformECHService, address.A.String(), "%s did not resolve to the shared address", name)
				continue
			}
			binding, ok := rr.(*dns.HTTPS)
			require.True(t, ok, "%s HTTPS via %s: %v", name, network, rr)
			require.Equal(t, uint16(1), binding.Priority, "%s HTTPS via %s: %v", name, network, rr)
			require.Equal(t, wantTarget, binding.Target, "%s HTTPS via %s: %v", name, network, rr)
			config := platformECHParameter(binding)
			if wantECH {
				require.NotNil(t, config, "%s HTTPS via %s: want ECH present", name, network)
			} else {
				require.Nil(t, config, "%s HTTPS via %s: want ECH absent", name, network)
			}
			if ech != nil {
				require.Equal(t, ech, config, "%s HTTPS via %s: want identical ECH over UDP/TCP", name, network)
			}
			ech = config
		}
	}
	t.Logf("%s: UDP/TCP replies owned by %s, HTTPS target %s, ECH = %t", name, wantOwner, wantTarget, wantECH)
}

func platformECHParameter(binding *dns.HTTPS) []byte {
	for _, value := range binding.Value {
		if config, ok := value.(*dns.SVCBECHConfig); ok {
			return config.ECH
		}
	}
	return nil
}

// checkPlatformECHConnection resolves through the shared stub cache, then
// verifies the real handshake. A routed name must reach KeenProxy with its own
// HTTPS question rather than a cached CNAME leading to the shared owner.
func checkPlatformECHConnection(t *testing.T, roots *x509.CertPool, cache *platformDNSCache, name string, ruleEnabled bool) {
	t.Helper()
	wantECH, _ := platformECHExpectation(name, ruleEnabled)
	addresses := cache.lookup(t, name, dns.TypeA)
	address, ok := addresses[len(addresses)-1].(*dns.A)
	require.True(t, ok, "cached %s did not resolve to the shared address: %v", name, addresses)
	require.Equal(t, platformECHService, address.A.String(), "cached %s did not resolve to the shared address", name)
	var ech []byte
	for _, rr := range cache.lookup(t, name, dns.TypeHTTPS) {
		if binding, ok := rr.(*dns.HTTPS); ok {
			ech = platformECHParameter(binding)
		}
	}
	if wantECH {
		require.NotNil(t, ech, "cached %s HTTPS: want ECH present", name)
	} else {
		require.Nil(t, ech, "cached %s HTTPS: want ECH absent", name)
		require.Contains(t, cache.forwarded, name+" HTTPS", "the HTTPS question for %s did not reach KeenProxy", name)
	}
	host := name[:len(name)-1]
	var client net.Addr
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil {
				client = conn.LocalAddr()
			}
			return conn, err
		},
		TLSClientConfig: &tls.Config{
			ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: ech,
		},
	}
	resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get("https://" + net.JoinHostPort(address.A.String(), platformECHPort))
	require.NoError(t, err, "TLS to %s", host)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err, "%s TLS", host)
	require.Equal(t, host, string(body), "%s TLS", host)
	require.Equal(t, wantECH, resp.TLS.ECHAccepted, "%s TLS", host)
	outbound := "direct"
	if !wantECH {
		outbound = "selected"
	}
	fmt.Printf("probe %s %s %s\n", host, client, outbound)
	t.Logf("%s: origin confirmed real name, TLS ECH accepted = %t", host, wantECH)
}

type platformCacheKey struct {
	name  string
	qtype uint16
}

// platformDNSCache models a caching stub resolver: it reuses any cached CNAME
// for every query type and forwards only the question it cannot answer.
type platformDNSCache struct {
	records   map[platformCacheKey][]dns.RR
	forwarded []string
}

func (c *platformDNSCache) lookup(t *testing.T, name string, qtype uint16) []dns.RR {
	t.Helper()
	var answer []dns.RR
	for range 8 {
		name = dns.CanonicalName(name)
		if records, ok := c.records[platformCacheKey{name, qtype}]; ok {
			return append(answer, records...)
		}
		if records := c.records[platformCacheKey{name, dns.TypeCNAME}]; len(records) > 0 {
			answer = append(answer, records[0])
			name = records[0].(*dns.CNAME).Target
			continue
		}
		c.forwarded = append(c.forwarded, name+" "+dns.TypeToString[qtype])
		reply := platformECHExchange(t, "udp", name, qtype)
		if len(reply.Answer) == 0 {
			c.records[platformCacheKey{name, qtype}] = []dns.RR{}
		}
		for _, rr := range reply.Answer {
			key := platformCacheKey{dns.CanonicalName(rr.Header().Name), rr.Header().Rrtype}
			c.records[key] = append(c.records[key], rr)
		}
	}
	require.FailNowf(t, "lookup did not finish", "cached lookup of %s type %d did not finish", name, qtype)
	return nil
}
