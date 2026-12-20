package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/stretchr/testify/require"
)

func startTestUDPUpstream(t *testing.T, answers map[string]string) (string, func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var queries []string
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) == 1 {
				qname := strings.ToLower(strings.TrimSuffix(r.Question[0].Name, "."))
				mu.Lock()
				queries = append(queries, qname)
				mu.Unlock()
				if ip, ok := answers[qname]; ok && r.Question[0].Qtype == dns.TypeA {
					rr, err := dns.NewRR(r.Question[0].Name + " 300 IN A " + ip)
					if err == nil {
						resp.Answer = []dns.RR{rr}
					}
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return "udp://" + pc.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), queries...)
	}
}

func TestBlockOnlyDomainsExcludedFromRefreshAndObservation(t *testing.T) {
	upstream, queries := startTestUDPUpstream(t, map[string]string{
		"evil.example":   "198.51.100.10",
		"shared.example": "198.51.100.20",
		"routed.example": "198.51.100.30",
	})

	dir := t.TempDir()
	cfg, err := model.Parse([]byte(`
lan: {interface: br0, wan: eth0}
dns: {upstreams: ["` + upstream + `"]}
intercept: {mode: redirect}
connections:
  - id: vpn
    type: singbox
    outbound: {type: direct}
groups:
  - {name: Blocked, target: block, entries: [evil.example, shared.example, "203.0.113.50/32"]}
  - {name: Routed, target: vpn, entries: [shared.example, routed.example]}
networks:
  - {name: Home, cidr: 192.0.2.0/24, mode: split}
`))
	require.NoError(t, err)

	d := New(Options{RuleSetDir: dir})
	d.cfg = cfg
	d.live.Store(cfg)
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	d.resetDomainGeneration()

	// DNS blocking for Block group domains remains active.
	dnsCfg := d.dnsListenerConfig()
	require.True(t, dnsCfg.Blocked("evil.example."), "DNS blocking no longer matches Block group domains")
	require.True(t, dnsCfg.Blocked("sub.evil.example."), "DNS blocking no longer matches Block group domains")
	require.True(t, dnsCfg.Blocked("shared.example."), "DNS blocking no longer matches Block group domains")
	require.False(t, dnsCfg.Blocked("routed.example."), "DNS blocking unexpectedly matched routed-only domain")

	// refreshDomainNames excludes Block-only roots and observed subdomains,
	// while keeping routed and shared names.
	now := time.Now()
	staleRecords := []domaincache.Record{
		{Name: "sub.evil.example", ObservedAt: now},
		{Name: "sub.routed.example", ObservedAt: now},
		{Name: "sub.shared.example", ObservedAt: now},
	}
	refresh := refreshDomainNames(cfg, staleRecords, now)
	require.False(t, containsName(refresh, "evil.example"), "Block-only domain scheduled for refresh: %v", refresh)
	require.False(t, containsName(refresh, "sub.evil.example"), "Block-only domain scheduled for refresh: %v", refresh)
	for _, want := range []string{"routed.example", "shared.example", "sub.routed.example", "sub.shared.example"} {
		require.True(t, containsName(refresh, want), "expected %s in refresh list, got %v", want, refresh)
	}

	// observeDomainReply ignores Block-only domains completely.
	route := d.observeDomainReply("evil.example.", dnsAnswer("evil.example.", 300, "198.51.100.10"), now)
	require.Nil(t, route.Check, "Block-only domain produced an AnswerRoute: %+v", route)
	require.Nil(t, route.Publish, "Block-only domain produced an AnswerRoute: %+v", route)
	for _, r := range d.Domains().Records {
		require.NotEqual(t, "evil.example", r.Name, "Block-only domain was recorded in domain status: %+v", r)
	}

	// Background refresh resolves routed and shared domains, never Block-only domains.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.runDomains(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(3 * time.Second)
	for {
		got := queries()
		if slices.Contains(got, "routed.example") && slices.Contains(got, "shared.example") {
			break
		}
		if time.Now().After(deadline) {
			require.FailNowf(t, "timed out waiting for routed/shared background refresh", "queries=%v", got)
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Give the scheduler a brief moment to make sure no Block-only query is dispatched.
	time.Sleep(50 * time.Millisecond)
	require.NotContains(t, queries(), "evil.example", "background scheduler queried Block-only domain")

	require.True(t, d.flushDomains(), "flushDomains failed")
	blockFile := filepath.Join(dir, compile.DomainTag(cfg.Groups[0])+".json")
	_, err = os.Stat(blockFile)
	require.ErrorIs(t, err, os.ErrNotExist, "Block group DNS rule-set file exists: %s", blockFile)
	routedFile := filepath.Join(dir, compile.DomainTag(cfg.Groups[1])+".json")
	raw, err := os.ReadFile(routedFile)
	require.NoError(t, err, "routed DNS rule-set file missing")
	require.Contains(t, string(raw), "198.51.100.20/32", "routed DNS rule-set missing shared/routed IPs")
	require.Contains(t, string(raw), "198.51.100.30/32", "routed DNS rule-set missing shared/routed IPs")
	require.NotContains(t, string(raw), "198.51.100.10/32", "routed DNS rule-set leaked Block-only IP")
}

func TestSharedAndRoutedFirstConnectionGuarantee(t *testing.T) {
	dir := t.TempDir()
	cfg, err := model.Parse([]byte(`
lan: {interface: br0, wan: eth0}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
intercept: {mode: redirect}
connections:
  - id: vpn
    type: singbox
    outbound: {type: direct}
groups:
  - {name: Blocked, target: block, entries: [evil.example, shared.example]}
  - {name: Routed, target: vpn, entries: [routed.example, shared.example]}
networks:
  - {name: Home, cidr: 192.0.2.0/24, mode: split}
`))
	require.NoError(t, err)
	out, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: dir})
	require.NoError(t, err)
	for name, raw := range out.RuleSets {
		require.NoError(t, writeFile(dir, name, raw, 0o644))
	}

	d := New(Options{RuleSetDir: dir})
	d.cfg = cfg
	d.live.Store(cfg)
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	restarted, err := d.eng.ApplyCtx(engine.WithForcedRestart(t.Context()), out.SingBox)
	require.NoError(t, err, "initial engine load failed")
	require.True(t, restarted, "initial engine load failed")
	t.Cleanup(func() { _ = d.eng.Close() })

	for _, tc := range []struct{ name, ip string }{
		{"routed.example", "198.51.100.41"},
		{"shared.example", "198.51.100.42"},
	} {
		reply := dnsAnswer(tc.name+".", 300, tc.ip)
		route := d.observeDomainReply(tc.name+".", reply, time.Now())
		require.NotNil(t, route.Check, "%s: fresh answer before publication should wait", tc.name)
		require.False(t, route.Check(), "%s: fresh answer before publication should wait", tc.name)
		require.NotNil(t, route.Publish, "%s: fresh answer before publication should wait", tc.name)
		require.True(t, d.flushDomains(), "%s: flushDomains failed", tc.name)
		restarted, err := d.eng.ApplyCtx(engine.WithForcedRestart(t.Context()), out.SingBox)
		require.NoError(t, err, "%s: reload engine failed", tc.name)
		require.True(t, restarted, "%s: reload engine failed", tc.name)
		ready := d.observeDomainReply(tc.name+".", reply, time.Now())
		require.NotNil(t, ready.Check, "%s: published answer was not ready in routing fallback set", tc.name)
		require.True(t, ready.Check(), "%s: published answer was not ready in routing fallback set", tc.name)
	}
}
