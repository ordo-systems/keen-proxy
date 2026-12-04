//go:build linux && with_awg && with_gvisor

package engine_test

import (
	"bytes"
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
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
	if !filepath.IsAbs(iptables) || !filepath.IsAbs(restore) {
		t.Fatal("native iptables and iptables-restore paths are required")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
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
	if err := origin.Start(); err != nil {
		t.Fatal(err)
	}
	originDone := make(chan error, 1)
	go func() { originDone <- origin.Wait(); close(originDone) }()
	t.Cleanup(func() { _ = origin.Process.Kill(); <-originDone })
	waitPlatformECH(t, ctx, "WAN DNS and TLS listeners", func() error {
		select {
		case err := <-originDone:
			t.Fatalf("WAN fixture exited before readiness: %v", err)
		default:
		}
		_, err := os.Stat(certPath)
		return err
	})

	const api = "127.0.0.1:38086"
	const token = "platform-ech-fixture-token"
	configPath, tokenPath := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "token")
	cfg := model.Config{
		API:         model.API{Listen: api, TokenFile: tokenPath},
		LAN:         model.LAN{Interface: "kp-lan", WAN: "kp-wan"},
		DNS:         model.DNS{Listen: "0.0.0.0:35354", Upstreams: []string{"udp://" + platformECHService + ":53"}},
		Intercept:   model.Intercept{Mode: model.InterceptRedirect, TCPPort: 37901},
		Connections: []model.Connection{{ID: "selected", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct"}}},
		Groups:      []model.Group{{Name: "ECH route", Target: "selected", Entries: []string{"routed.test"}}},
		Networks:    []model.Network{{Name: "LAN client", CIDR: "192.0.2.2/32", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	for i := range cfg.GeoIP.Databases {
		cfg.GeoIP.Databases[i].Enabled = false
	}
	raw, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := startPlatformDetourDaemon(t, dir, configPath, iptables, restore)
	probeLAN := func(role string) {
		t.Helper()
		if out, err := inNamespace("lan", role).CombinedOutput(); err != nil {
			t.Fatalf("LAN DNS/TLS probe (%s): %v\n%s", role, err, out)
		} else {
			t.Logf("%s", out)
		}
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	apiRequest := func(method, path string, body io.Reader, result any) error {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+api+"/api/"+path, body)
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
			t.Fatal("daemon exited before activating interception")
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
	probeLAN("lan")
	waitPlatformECH(t, ctx, "routes for both TLS connections", func() error {
		var page struct{ Entries []journal.Entry }
		if err := apiRequest(http.MethodGet, "journal/routes?limit=50", nil, &page); err != nil {
			return err
		}
		route := func(name string) string {
			for _, row := range page.Entries {
				if row.Network == "tcp" && row.IP == platformECHService && row.Host == name && row.DestinationPort == 18085 {
					return row.Outbound
				}
			}
			return ""
		}
		selected, alias, other := route("media.routed.test"), route("alias.routed.test"), route(platformECHPublic)
		if selected != "selected" || alias != "selected" || other != "direct" {
			return fmt.Errorf("selected name route = %q, routed alias route = %q, ECH public name route = %q", selected, alias, other)
		}
		return nil
	})
	t.Log("same IPv4: the rule-matched origin and CNAME alias used their explicit route; unrelated names kept real TLS ECH and used Direct")

	var applied model.Config
	if err := apiRequest(http.MethodGet, "config", nil, &applied); err != nil {
		t.Fatal(err)
	}
	if len(applied.Groups) != 1 || applied.Groups[0].Name != "ECH route" {
		t.Fatalf("unexpected applied routing rules: %+v", applied.Groups)
	}
	applied.Groups[0].Disabled = true
	body, err := json.Marshal(applied)
	if err != nil {
		t.Fatal(err)
	}
	if err := apiRequest(http.MethodPut, "config", bytes.NewReader(body), nil); err != nil {
		t.Fatal(err)
	}
	probeLAN("lan-disabled")
	t.Log("disabling the rule via Apply restores ECH for the previously matched name")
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
			t.Fatalf("waiting for %s: %v", label, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func servePlatformECHOrigin(t *testing.T, certPath string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"media.routed.test", "unrelated.test", "alias.routed.test", "alias.unrelated.test", "edge.cdn.test", platformECHPublic},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	echKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ech := platformECHConfig(echKey.PublicKey().Bytes())
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config: ech[2:], PrivateKey: echKey.Bytes(),
		}},
	}
	listener, err := tls.Listen("tcp4", net.JoinHostPort(platformECHService, platformECHPort), tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	packetConn, err := net.ListenPacket("udp4", platformECHService+":53")
	if err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(certPath+".tmp", der, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(certPath+".tmp", certPath); err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.ServerName)
	})}
	t.Fatal(server.Serve(listener))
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

// checkPlatformECHClient queries the router like a stub without a cache, so
// each lookup shows the reply KeenProxy actually sends. The second pass reverses
// the order to show that a lookup of one alias or the shared target does not
// change replies for the others.
func checkPlatformECHClient(t *testing.T, certPath string, ruleEnabled bool) {
	der, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	names := []string{platformECHName, platformECHOther, platformECHAlias, platformECHAliasNo, platformECHShared}
	reversed := slices.Clone(names)
	slices.Reverse(reversed)
	for _, name := range slices.Concat(names, reversed) {
		checkPlatformECHName(t, roots, name, ruleEnabled)
	}
}

// checkPlatformECHName verifies one name's UDP and TCP HTTPS replies and a real
// TLS 1.3 handshake that uses whatever ECH configuration the reply carries.
func checkPlatformECHName(t *testing.T, roots *x509.CertPool, name string, ruleEnabled bool) {
	t.Helper()
	wantECH := !ruleEnabled || !dns.IsSubDomain("routed.test.", name)
	alias := name == platformECHAlias || name == platformECHAliasNo
	// Only an enabled rule replaces the routed alias chain with its own binding.
	wantOwner := name
	if alias && wantECH {
		wantOwner = platformECHShared
	}
	query := func(network string, rrType uint16) dns.RR {
		t.Helper()
		c := dns.Client{Net: network, Timeout: 2 * time.Second}
		reply, _, err := c.Exchange(new(dns.Msg).SetQuestion(name, rrType), platformECHRouter)
		if err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
			t.Fatalf("DNS %s %s type %d: %v, %v", network, name, rrType, reply, err)
		}
		wantLen := 1
		if alias && (rrType == dns.TypeA || wantOwner != name) {
			wantLen = 2
		}
		if len(reply.Answer) != wantLen {
			t.Fatalf("DNS %s %s type %d: %d answers, want %d: %v", network, name, rrType, len(reply.Answer), wantLen, reply)
		}
		return reply.Answer[len(reply.Answer)-1]
	}
	address, ok := query("udp", dns.TypeA).(*dns.A)
	if !ok || address.A.String() != platformECHService {
		t.Fatalf("%s did not resolve to the shared address: %v", name, address)
	}
	var ech []byte
	for _, network := range []string{"udp", "tcp"} {
		rr := query(network, dns.TypeHTTPS)
		binding, ok := rr.(*dns.HTTPS)
		if !ok || binding.Priority != 1 || binding.Target != "." || binding.Hdr.Name != wantOwner {
			t.Fatalf("%s HTTPS via %s: %v, want a binding owned by %s", name, network, rr, wantOwner)
		}
		i := slices.IndexFunc(binding.Value, func(p dns.SVCBKeyValue) bool { return p.Key() == dns.SVCB_ECHCONFIG })
		if (i >= 0) != wantECH {
			t.Fatalf("%s HTTPS via %s: ECH present = %t, want %t", name, network, i >= 0, wantECH)
		}
		if i >= 0 {
			config := binding.Value[i].(*dns.SVCBECHConfig).ECH
			if len(config) == 0 || ech != nil && !bytes.Equal(ech, config) {
				t.Fatalf("%s: inconsistent UDP/TCP ECH configs", name)
			}
			ech = config
		}
	}
	host := name[:len(name)-1]
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: ech,
	}}
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	resp, err := client.Get("https://" + net.JoinHostPort(address.A.String(), platformECHPort))
	if err != nil {
		t.Fatalf("TLS to %s: %v", host, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	transport.CloseIdleConnections()
	if err != nil || string(body) != host || resp.TLS.ECHAccepted != wantECH {
		t.Fatalf("%s TLS: origin saw %q, accepted ECH = %t, error: %v", host, body, resp.TLS.ECHAccepted, err)
	}
	t.Logf("%s: matching UDP/TCP HTTPS answers owned by %s, origin confirmed real name, TLS ECH accepted = %t", host, wantOwner, wantECH)
}
