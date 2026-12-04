package dnsfront

import (
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestDeviceHTTPSResponsePolicy(t *testing.T) {
	upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(req)
		m.AuthenticatedData = true
		name := req.Question[0].Name
		for _, data := range []string{
			`1 . alpn=h2 ech=AAE= ipv4hint=192.0.2.1`,
			`2 alternate.example. mandatory=ech ech=AAE=`,
		} {
			rr, err := dns.NewRR(name + " 300 IN HTTPS " + data)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	})
	s := startServer(t, Config{
		Upstreams: []model.Upstream{upstream},
		StripECH:  func(name string) bool { return name == "routed.example." },
	})
	for _, tc := range []struct {
		label     string
		name      string
		dnssec    bool
		requestAD bool
		wantECH   bool
		transport string
	}{
		{"unsigned routed", "routed.example.", false, false, false, "udp"},
		{"unrelated", "other.example.", false, false, true, "tcp"},
		{"DO", "routed.example.", true, false, true, "tcp"},
		{"AD without DO", "routed.example.", false, true, true, "udp"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			q := new(dns.Msg).SetQuestion(tc.name, dns.TypeHTTPS)
			q.AuthenticatedData = tc.requestAD
			if tc.dnssec {
				q.SetEdns0(1232, true)
			}
			c := dns.Client{Net: tc.transport, Timeout: time.Second}
			r, _, err := c.Exchange(q, s.Addr())
			if err != nil {
				t.Fatal(err)
			}
			wantAnswers := 1
			if tc.wantECH {
				wantAnswers++
			}
			if r.Rcode != dns.RcodeSuccess || len(r.Answer) != wantAnswers || r.AuthenticatedData != tc.wantECH {
				t.Fatalf("HTTPS response: %v", r)
			}
			first, ok := r.Answer[0].(*dns.HTTPS)
			if !ok || first.Priority != 1 || first.Target != "." {
				t.Fatalf("service binding: %v", r.Answer[0])
			}
			have := make(map[dns.SVCBKey]string)
			for _, param := range first.Value {
				have[param.Key()] = param.String()
			}
			if have[dns.SVCB_ALPN] != "h2" || have[dns.SVCB_IPV4HINT] != "192.0.2.1" || (have[dns.SVCB_ECHCONFIG] != "") != tc.wantECH {
				t.Fatalf("service parameters: %v", first.Value)
			}
		})
	}
}

func TestDeviceHTTPSAliasResponsePolicy(t *testing.T) {
	const question = "routed.example."
	parse := func(lines []string) []dns.RR {
		t.Helper()
		var records []dns.RR
		for _, line := range lines {
			rr, err := dns.NewRR(line)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, rr)
		}
		return records
	}
	for _, tc := range []struct {
		name       string
		answer     []string
		extra      []string
		wantKey    dns.SVCBKey
		wantValue  string
		additional bool
	}{
		{
			name:    "in-rule HTTPS alias supplied in Additional",
			answer:  []string{"routed.example. 300 IN HTTPS 0 svc.routed.example."},
			extra:   []string{"svc.routed.example. 300 IN HTTPS 1 . alpn=h2 ech=AAE="},
			wantKey: dns.SVCB_ALPN, wantValue: "h2",
			additional: true,
		},
		{
			name:   "signed HTTPS alias target supplied in Additional",
			answer: []string{"routed.example. 300 IN HTTPS 0 svc.routed.example."},
			extra: []string{
				"svc.routed.example. 300 IN HTTPS 1 . ech=AAE=",
				"svc.routed.example. 300 IN RRSIG HTTPS 13 3 300 20301231000000 20200101000000 12345 routed.example. AA==",
			},
			wantKey: dns.SVCB_ECHCONFIG, wantValue: "AAE=",
			additional: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, extra := parse(tc.answer), parse(tc.extra)
			upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg).SetReply(req)
				m.Answer, m.Extra = answer, extra
				return m
			})
			s := startServer(t, Config{
				Upstreams: []model.Upstream{upstream},
				StripECH:  func(name string) bool { return dns.IsSubDomain(question, name) },
			})
			r := query(t, s.Addr(), "tcp", question, dns.TypeHTTPS)
			if r.Rcode != dns.RcodeSuccess || len(r.Answer) != len(answer) || len(r.Extra) != len(extra) {
				t.Fatalf("HTTPS alias response: %v", r)
			}
			if !dns.IsDuplicate(r.Answer[0], answer[0]) {
				t.Fatalf("alias target changed: %v", r.Answer[0])
			}
			binding := r.Answer[len(r.Answer)-1]
			if tc.additional {
				binding = r.Extra[0]
			}
			https, ok := binding.(*dns.HTTPS)
			if !ok || len(https.Value) != 1 || https.Value[0].Key() != tc.wantKey || https.Value[0].String() != tc.wantValue {
				t.Fatalf("binding parameters: %v, want only %v=%s", binding, tc.wantKey, tc.wantValue)
			}
		})
	}
}

func TestDeviceSharedCNAMETarget(t *testing.T) {
	const (
		routed    = "routed.example."
		unrelated = "unrelated.example."
		shared    = "edge.cdn.test."
	)
	chain := []string{
		"routed.example. 300 IN CNAME edge.cdn.test.",
		"unrelated.example. 300 IN CNAME edge.cdn.test.",
	}
	https := func(data string) string { return "edge.cdn.test. 120 IN HTTPS " + data }
	for _, tc := range []struct {
		name      string
		question  string
		qtype     uint16
		answer    []string
		ns        []string
		dnssec    bool
		want      []string // nil keeps the upstream reply for the question
		wantNs    []string
		transport string
	}{
		{
			name:     "routed alias receives its own binding for the same endpoint",
			question: routed,
			answer:   []string{chain[0], https("1 . alpn=h2 port=8443 ech=AAE= ipv4hint=192.0.2.10")},
			want:     []string{"routed.example. 120 IN HTTPS 1 edge.cdn.test. alpn=\"h2\" port=\"8443\" ipv4hint=\"192.0.2.10\""},
		},
		{
			name:     "shortest chain lifetime",
			question: routed,
			answer: []string{
				"routed.example. 60 IN CNAME www.routed.example.",
				"www.routed.example. 300 IN CNAME edge.cdn.test.",
				https("1 . ech=AAE="),
				https("2 alt.cdn.test. alpn=h3 ech=AAE="),
			},
			want: []string{
				"routed.example. 60 IN HTTPS 1 edge.cdn.test.",
				"routed.example. 60 IN HTTPS 2 alt.cdn.test. alpn=\"h3\"",
			},
			transport: "tcp",
		},
		{
			name:     "routed alias address hides the shared owner",
			question: routed,
			qtype:    dns.TypeA,
			answer:   []string{chain[0], "edge.cdn.test. 30 IN A 192.0.2.10"},
			want:     []string{"routed.example. 30 IN A 192.0.2.10"},
		},
		{
			name:     "mandatory ECH binding omitted",
			question: routed,
			answer:   []string{chain[0], https("1 . mandatory=ech ech=AAE=")},
			want:     []string{},
		},
		{
			name:     "target without ECH",
			question: routed,
			answer:   []string{chain[0], https("1 . alpn=h2")},
			want:     []string{"routed.example. 120 IN HTTPS 1 edge.cdn.test. alpn=\"h2\""},
		},
		{
			name:     "AliasMode target",
			question: routed,
			answer:   []string{chain[0], https("0 svc.cdn.test.")},
			want:     []string{"routed.example. 120 IN HTTPS 0 svc.cdn.test."},
		},
		{
			name:     "SVCB keeps its endpoint and ECH",
			question: routed,
			qtype:    dns.TypeSVCB,
			answer:   []string{chain[0], "edge.cdn.test. 120 IN SVCB 1 . alpn=h2 port=8443 ech=AAE="},
			want:     []string{"routed.example. 120 IN SVCB 1 edge.cdn.test. alpn=\"h2\" port=\"8443\" ech=\"AAE=\""},
		},
		{
			name:     "NODATA negative lifetime capped by the alias",
			question: routed,
			qtype:    dns.TypeAAAA,
			answer:   []string{"routed.example. 5 IN CNAME edge.cdn.test."},
			ns:       []string{"cdn.test. 3600 IN SOA ns.cdn.test. host.cdn.test. 1 7200 3600 1209600 300"},
			want:     []string{},
			wantNs:   []string{"cdn.test. 5 IN SOA ns.cdn.test. host.cdn.test. 1 7200 3600 1209600 5"},
		},
		{name: "incomplete address chain stays followable", question: routed, qtype: dns.TypeA, answer: []string{chain[0]}},
		{name: "separate target address lookup", question: shared, qtype: dns.TypeA, answer: []string{"edge.cdn.test. 30 IN A 192.0.2.10"}},
		{name: "unrelated alias", question: unrelated, answer: []string{chain[1], https("1 . ech=AAE=")}},
		{name: "unrelated alias address", question: unrelated, qtype: dns.TypeA, answer: []string{chain[1], "edge.cdn.test. 30 IN A 192.0.2.10"}},
		{name: "shared target lookup", question: shared, answer: []string{https("1 . ech=AAE=")}, transport: "tcp"},
		{name: "DO request", question: routed, answer: []string{chain[0], https("1 . ech=AAE=")}, dnssec: true},
		{
			name:     "signed chain",
			question: routed,
			answer: []string{
				chain[0],
				"routed.example. 300 IN RRSIG CNAME 13 2 300 20301231000000 20200101000000 12345 routed.example. AA==",
				https("1 . ech=AAE="),
			},
		},
		{name: "CNAME cycle", question: routed, answer: []string{chain[0], "edge.cdn.test. 300 IN CNAME routed.example."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, ns := parseRRs(t, tc.answer), parseRRs(t, tc.ns)
			upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg).SetReply(req)
				m.AuthenticatedData = true
				for _, rr := range answer {
					m.Answer = append(m.Answer, dns.Copy(rr))
				}
				for _, rr := range ns {
					m.Ns = append(m.Ns, dns.Copy(rr))
				}
				return m
			})
			s := startServer(t, Config{
				Upstreams: []model.Upstream{upstream},
				StripECH:  func(name string) bool { return dns.IsSubDomain("routed.example.", dns.CanonicalName(name)) },
			})
			qtype := tc.qtype
			if qtype == 0 {
				qtype = dns.TypeHTTPS
			}
			q := new(dns.Msg).SetQuestion(tc.question, qtype)
			if tc.dnssec {
				q.SetEdns0(1232, true)
			}
			transport := tc.transport
			if transport == "" {
				transport = "udp"
			}
			c := dns.Client{Net: transport, Timeout: time.Second}
			r, _, err := c.Exchange(q, s.Addr())
			if err != nil {
				t.Fatal(err)
			}
			want, wantNs, wantAD := answer, ns, true
			if tc.want != nil {
				want, wantNs, wantAD = parseRRs(t, tc.want), parseRRs(t, tc.wantNs), false
			}
			if r.Rcode != dns.RcodeSuccess || r.AuthenticatedData != wantAD || len(r.Answer) != len(want) || len(r.Ns) != len(wantNs) {
				t.Fatalf("reply %v, want answer %v and authority %v", r, want, wantNs)
			}
			for i, got := range slices.Concat(r.Answer, r.Ns) {
				expected := slices.Concat(want, wantNs)[i]
				// Allow one second of TTL aging between upstream receipt and reply.
				got = dns.Copy(got)
				if expected.Header().Ttl-got.Header().Ttl <= 1 {
					got.Header().Ttl = expected.Header().Ttl
				}
				if soa, ok := got.(*dns.SOA); ok && expected.(*dns.SOA).Minttl-soa.Minttl <= 1 {
					soa.Minttl = expected.(*dns.SOA).Minttl
				}
				if got.String() != expected.String() {
					t.Fatalf("record %d = %v, want %v", i, got, expected)
				}
			}
		})
	}
}

func parseRRs(t *testing.T, lines []string) []dns.RR {
	t.Helper()
	records := []dns.RR{}
	for _, line := range lines {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rr)
	}
	return records
}
