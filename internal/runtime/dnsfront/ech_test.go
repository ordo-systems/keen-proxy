package dnsfront

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDeviceHTTPSResponsePolicy(t *testing.T) {
	upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(req)
		m.Authoritative = true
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
			require.NoError(t, err)
			wantAnswers := 1
			if tc.wantECH {
				wantAnswers++
			}
			require.Equal(t, dns.RcodeSuccess, r.Rcode, "HTTPS response: %v", r)
			require.Len(t, r.Answer, wantAnswers, "HTTPS response: %v", r)
			require.Equal(t, tc.wantECH, r.Authoritative, "HTTPS response: %v", r)
			require.Equal(t, tc.wantECH, r.AuthenticatedData, "HTTPS response: %v", r)
			first, ok := r.Answer[0].(*dns.HTTPS)
			require.True(t, ok, "service binding: %v", r.Answer[0])
			require.Equal(t, uint16(1), first.Priority, "service binding: %v", r.Answer[0])
			require.Equal(t, ".", first.Target, "service binding: %v", r.Answer[0])
			have := make(map[dns.SVCBKey]string)
			for _, param := range first.Value {
				have[param.Key()] = param.String()
			}
			require.Equal(t, "h2", have[dns.SVCB_ALPN], "service parameters: %v", first.Value)
			require.Equal(t, "192.0.2.1", have[dns.SVCB_IPV4HINT], "service parameters: %v", first.Value)
			require.Equal(t, tc.wantECH, have[dns.SVCB_ECHCONFIG] != "", "service parameters: %v", first.Value)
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
			require.NoError(t, err)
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
			require.Equal(t, dns.RcodeSuccess, r.Rcode, "HTTPS alias response: %v", r)
			require.Len(t, r.Answer, len(answer), "HTTPS alias response: %v", r)
			require.Len(t, r.Extra, len(extra), "HTTPS alias response: %v", r)
			require.True(t, dns.IsDuplicate(r.Answer[0], answer[0]), "alias target changed: %v", r.Answer[0])
			binding := r.Answer[len(r.Answer)-1]
			if tc.additional {
				binding = r.Extra[0]
			}
			https, ok := binding.(*dns.HTTPS)
			require.True(t, ok, "binding parameters: %v, want only %v=%s", binding, tc.wantKey, tc.wantValue)
			require.Len(t, https.Value, 1, "binding parameters: %v, want only %v=%s", binding, tc.wantKey, tc.wantValue)
			require.Equal(t, tc.wantKey, https.Value[0].Key(), "binding parameters: %v", binding)
			require.Equal(t, tc.wantValue, https.Value[0].String(), "binding parameters: %v", binding)
		})
	}
}

func TestDeviceOutsideReplyOmitsRoutedECHHints(t *testing.T) {
	const (
		question = "plain.example."
		alias    = "plain.example. 60 IN HTTPS 0 routed.example."
		hint     = "routed.example. 60 IN HTTPS 1 . mandatory=ech ech=AAE="
		outside  = "other.example. 60 IN HTTPS 1 . ech=AAE="
		ordinary = "routed.example. 60 IN HTTPS 2 . alpn=h2"
		mixed    = "Routed.example. 60 IN HTTPS 0 edge.example."
		pure     = "alias.routed.example. 60 IN HTTPS 0 edge.example."
		cname    = "plain.example. 60 IN CNAME routed.example."
		service  = "plain.example. 60 IN HTTPS 1 routed.example. mandatory=ech ech=AAE="
		sig      = "routed.example. 60 IN RRSIG HTTPS 13 2 60 20301231000000 20200101000000 12345 example. AA=="
	)
	for _, tc := range []struct {
		name       string
		answer     []string
		extra      []string
		wantAnswer string
		wantExtra  []string
	}{
		{name: "HTTPS alias", answer: []string{alias}, wantAnswer: alias, wantExtra: []string{outside, pure}},
		{name: "CNAME into rule", answer: []string{cname, hint}, wantAnswer: service, wantExtra: []string{outside, pure}},
		{name: "signed Additional", answer: []string{alias}, extra: []string{sig}, wantAnswer: alias, wantExtra: []string{hint, outside, ordinary, mixed, pure, sig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := parseRRs(t, tc.answer)
			extra := parseRRs(t, append([]string{hint, outside, ordinary, mixed, pure}, tc.extra...))
			upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
				resp := new(dns.Msg).SetReply(req)
				resp.Answer, resp.Extra = answer, extra
				return resp
			})
			s := startServer(t, Config{
				Upstreams: []model.Upstream{upstream},
				StripECH:  func(name string) bool { return dns.IsSubDomain("routed.example.", name) },
			})
			reply := query(t, s.Addr(), "tcp", question, dns.TypeHTTPS)
			wantAnswer := parseRRs(t, []string{tc.wantAnswer})
			wantExtra := parseRRs(t, tc.wantExtra)
			require.Equal(t, dns.RcodeSuccess, reply.Rcode, "reply %v, want answer %v and additional %v", reply, wantAnswer, wantExtra)
			require.True(t, slices.EqualFunc(reply.Answer, wantAnswer, dns.IsDuplicate), "reply %v, want answer %v", reply, wantAnswer)
			require.True(t, slices.EqualFunc(reply.Extra, wantExtra, dns.IsDuplicate), "reply %v, want additional %v", reply, wantExtra)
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
	const (
		intoRule  = "unrelated.example. 45 IN CNAME routed.example."
		outOfRule = "routed.example. 30 IN CNAME edge.cdn.example."
		nxSOA     = "example. 20 IN SOA ns.example. host.example. 1 7200 3600 1209600 12"
	)
	for _, tc := range []struct {
		name      string
		question  string
		qtype     uint16
		answer    []string
		ns        []string
		rcode     int
		dnssec    bool
		want      []string // nil keeps the upstream reply for the question
		wantNs    []string
		wantRcode int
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
			name:     "nested outside alias retains ECH",
			question: unrelated,
			answer:   []string{outOfRule, "edge.cdn.example. 120 IN HTTPS 1 . mandatory=ech ech=AAE=", intoRule},
			want:     []string{"unrelated.example. 30 IN HTTPS 1 edge.cdn.example. mandatory=\"ech\" ech=\"AAE=\""},
		},
		{
			name:     "nested outside alias address does not teach a routed CNAME",
			question: unrelated,
			qtype:    dns.TypeA,
			answer:   []string{intoRule, outOfRule, "edge.cdn.example. 120 IN A 192.0.2.10"},
			want:     []string{"unrelated.example. 30 IN A 192.0.2.10"},
		},
		{
			name:     "terminal owner in a routing rule",
			question: unrelated,
			answer:   []string{intoRule, "routed.example. 120 IN HTTPS 1 . ech=AAE="},
			want:     []string{"unrelated.example. 45 IN HTTPS 1 routed.example. ech=\"AAE=\""},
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
			name:     "implicit MX uses the canonical name with the negative TTL",
			question: routed,
			qtype:    dns.TypeMX,
			answer:   []string{outOfRule},
			ns:       []string{"cdn.example. 120 IN SOA ns.cdn.example. host.cdn.example. 1 7200 3600 1209600 12"},
			want:     []string{"routed.example. 12 IN MX 0 edge.cdn.example."},
		},
		{
			name:     "implicit MX lifetime capped by an intermediate alias",
			question: routed,
			qtype:    dns.TypeMX,
			answer:   []string{"routed.example. 45 IN CNAME next.example.", "next.example. 5 IN CNAME edge.cdn.example."},
			ns:       []string{"cdn.example. 20 IN SOA ns.cdn.example. host.cdn.example. 1 7200 3600 1209600 120"},
			want:     []string{"routed.example. 5 IN MX 0 edge.cdn.example."},
		},
		{
			name:     "a foreign SOA cannot establish implicit MX",
			question: routed,
			qtype:    dns.TypeMX,
			answer:   []string{outOfRule},
			ns:       []string{"mail.example. 20 IN SOA ns.mail.example. host.mail.example. 1 7200 3600 1209600 120"},
		},
		{
			name:     "cross-zone NODATA loses foreign authority",
			question: routed,
			qtype:    dns.TypeAAAA,
			answer:   []string{"routed.example. 5 IN CNAME edge.cdn.test."},
			ns:       []string{"cdn.test. 3600 IN SOA ns.cdn.test. host.cdn.test. 1 7200 3600 1209600 300"},
			want:     []string{},
			wantNs:   []string{},
		},
		{
			name:     "same-zone NODATA lifetime capped by the alias",
			question: routed,
			qtype:    dns.TypeAAAA,
			answer:   []string{"routed.example. 5 IN CNAME edge.example."},
			ns:       []string{"example. 3600 IN SOA ns.example. host.example. 1 7200 3600 1209600 300"},
			want:     []string{},
			wantNs:   []string{"example. 5 IN SOA ns.example. host.example. 1 7200 3600 1209600 300"},
		},
		{
			name:     "signed NODATA authority",
			question: routed,
			qtype:    dns.TypeAAAA,
			answer:   []string{"routed.example. 5 IN CNAME edge.example."},
			ns: []string{
				"example. 3600 IN SOA ns.example. host.example. 1 7200 3600 1209600 300",
				"example. 3600 IN RRSIG SOA 13 1 3600 20301231000000 20200101000000 12345 example. AA==",
			},
		},
		{
			name:     "explicit CNAME question",
			question: routed,
			qtype:    dns.TypeCNAME,
			answer:   []string{chain[0]},
			ns:       []string{"example. 3600 IN SOA ns.example. host.example. 1 7200 3600 1209600 300"},
			want:     []string{},
			wantNs:   []string{},
		},
		{
			name:     "cross-zone NODATA with target name servers",
			question: routed,
			qtype:    dns.TypeAAAA,
			answer:   []string{"routed.example. 5 IN CNAME edge.cdn.test."},
			ns: []string{
				"cdn.test. 3600 IN SOA ns.cdn.test. host.cdn.test. 1 7200 3600 1209600 300",
				"cdn.test. 3600 IN NS ns.cdn.test.",
			},
			want:   []string{},
			wantNs: []string{},
		},
		{
			name:     "same-zone NODATA drops foreign name servers",
			question: routed,
			qtype:    dns.TypeAAAA,
			answer:   []string{"routed.example. 5 IN CNAME edge.example."},
			ns: []string{
				"example. 3600 IN SOA ns.example. host.example. 1 7200 3600 1209600 300",
				"cdn.test. 3600 IN NS ns.cdn.test.",
			},
			want:   []string{},
			wantNs: []string{"example. 5 IN SOA ns.example. host.example. 1 7200 3600 1209600 300"},
		},
		{
			name:     "every binding omitted drops target authority",
			question: routed,
			answer:   []string{chain[0], https("1 . mandatory=ech ech=AAE=")},
			ns:       []string{"cdn.test. 3600 IN NS ns.cdn.test."},
			want:     []string{},
			wantNs:   []string{},
		},
		{name: "ANY question with a CNAME-only reply", question: routed, qtype: dns.TypeANY, answer: []string{chain[0]}, want: []string{}, wantNs: []string{}},
		{
			name:     "ANY question with terminal records",
			question: routed,
			qtype:    dns.TypeANY,
			answer: []string{
				chain[0],
				"edge.cdn.test. 0 IN A 192.0.2.10",
				"edge.cdn.test. 30 IN AAAA 2001:db8::10",
				"edge.cdn.test. 30 IN DNAME other.test.",
				https("1 . ech=AAE="),
			},
			ns:     []string{"cdn.test. 3600 IN NS ns.cdn.test."},
			want:   []string{},
			wantNs: []string{},
		},
		{
			name:     "DNAME question publishes no subtree redirect",
			question: routed,
			qtype:    dns.TypeDNAME,
			answer:   []string{chain[0], "edge.cdn.test. 30 IN DNAME other.test."},
			ns:       []string{"cdn.test. 3600 IN NS ns.cdn.test."},
			want:     []string{},
			wantNs:   []string{},
		},
		{name: "target DNAME lookup", question: shared, qtype: dns.TypeDNAME, answer: []string{"edge.cdn.test. 30 IN DNAME other.test."}},
		{
			name:     "SOA question publishes no alias zone apex",
			question: routed,
			qtype:    dns.TypeSOA,
			answer:   []string{"routed.example. 5 IN CNAME cdn.test.", "cdn.test. 3600 IN SOA ns.cdn.test. host.cdn.test. 1 7200 3600 1209600 300"},
			ns:       []string{"cdn.test. 3600 IN NS ns.cdn.test."},
			want:     []string{},
			wantNs:   []string{},
		},
		{
			name:     "NS question publishes no alias name servers",
			question: routed,
			qtype:    dns.TypeNS,
			answer:   []string{"routed.example. 5 IN CNAME cdn.test.", "cdn.test. 3600 IN NS ns.cdn.test."},
			want:     []string{},
			wantNs:   []string{},
		},
		{name: "target apex SOA lookup", question: "cdn.test.", qtype: dns.TypeSOA, answer: []string{"cdn.test. 3600 IN SOA ns.cdn.test. host.cdn.test. 1 7200 3600 1209600 300"}},
		{name: "target apex NS lookup", question: "cdn.test.", qtype: dns.TypeNS, answer: []string{"cdn.test. 3600 IN NS ns.cdn.test."}},
		{name: "alias DNSKEY lookup", question: routed, qtype: dns.TypeDNSKEY, answer: []string{chain[0], "edge.cdn.test. 30 IN DNSKEY 257 3 13 AAE="}, want: []string{}},
		{name: "target DNSKEY lookup", question: shared, qtype: dns.TypeDNSKEY, answer: []string{"edge.cdn.test. 30 IN DNSKEY 257 3 13 AAE="}},
		{name: "alias DS lookup", question: routed, qtype: dns.TypeDS, answer: []string{chain[0], "edge.cdn.test. 30 IN DS 12345 13 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}, want: []string{}},
		{name: "target DS lookup", question: shared, qtype: dns.TypeDS, answer: []string{"edge.cdn.test. 30 IN DS 12345 13 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}},
		{
			name:     "alias ZONEMD lookup",
			question: routed, qtype: dns.TypeZONEMD,
			answer: []string{chain[0], "edge.cdn.test. 30 IN ZONEMD 1 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},
			ns:     []string{"cdn.test. 3600 IN NS ns.cdn.test."},
			want:   []string{}, wantNs: []string{},
		},
		{name: "target ZONEMD lookup", question: shared, qtype: dns.TypeZONEMD, answer: []string{"edge.cdn.test. 30 IN ZONEMD 1 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}},
		{
			name:     "alias CSYNC lookup",
			question: routed, qtype: dns.TypeCSYNC,
			answer: []string{chain[0], "edge.cdn.test. 30 IN CSYNC 1 3 A NS AAAA"},
			ns:     []string{"cdn.test. 3600 IN NS ns.cdn.test."},
			want:   []string{}, wantNs: []string{},
		},
		{name: "target CSYNC lookup", question: shared, qtype: dns.TypeCSYNC, answer: []string{"edge.cdn.test. 30 IN CSYNC 1 3 A NS AAAA"}},
		{name: "ANY question for an unrelated alias", question: unrelated, qtype: dns.TypeANY, answer: []string{chain[1]}},
		{name: "unrelated CNAME question", question: unrelated, qtype: dns.TypeCNAME, answer: []string{chain[1]}},
		{name: "CNAME query hides a link into a rule", question: unrelated, qtype: dns.TypeCNAME, answer: []string{intoRule}, want: []string{}},
		{name: "ANY query hides a link into a rule", question: unrelated, qtype: dns.TypeANY, answer: []string{intoRule}, want: []string{}},
		{
			name:      "incomplete chain cannot publish a link into a rule",
			question:  unrelated,
			qtype:     dns.TypeA,
			answer:    []string{intoRule, outOfRule},
			want:      []string{},
			wantRcode: dns.RcodeServerFailure,
		},
		{
			name:      "NXDOMAIN cannot publish a CNAME into a rule",
			question:  unrelated,
			qtype:     dns.TypeA,
			answer:    []string{intoRule, outOfRule},
			ns:        []string{nxSOA},
			rcode:     dns.RcodeNameError,
			want:      []string{},
			wantRcode: dns.RcodeServerFailure,
		},
		{
			name:      "NXDOMAIN cannot publish a CNAME out of a rule",
			question:  routed,
			qtype:     dns.TypeMX,
			answer:    []string{outOfRule},
			ns:        []string{nxSOA},
			rcode:     dns.RcodeNameError,
			want:      []string{},
			wantRcode: dns.RcodeServerFailure,
		},
		{
			name:      "NXDOMAIN keeps an unrelated CNAME and SOA",
			question:  unrelated,
			qtype:     dns.TypeA,
			answer:    []string{"unrelated.example. 45 IN CNAME missing.example."},
			ns:        []string{nxSOA},
			rcode:     dns.RcodeNameError,
			wantRcode: dns.RcodeNameError,
		},
		{
			name:      "DNSSEC NXDOMAIN is passed through",
			question:  unrelated,
			qtype:     dns.TypeA,
			answer:    []string{intoRule, outOfRule},
			ns:        []string{nxSOA},
			dnssec:    true,
			rcode:     dns.RcodeNameError,
			wantRcode: dns.RcodeNameError,
		},
		{name: "incomplete address chain stays followable", question: routed, qtype: dns.TypeA, answer: []string{chain[0]}},
		{name: "separate target address lookup", question: shared, qtype: dns.TypeA, answer: []string{"edge.cdn.test. 30 IN A 192.0.2.10"}},
		{name: "unrelated alias", question: unrelated, answer: []string{chain[1], https("1 . ech=AAE=")}},
		{name: "unrelated alias address", question: unrelated, qtype: dns.TypeA, answer: []string{chain[1], "edge.cdn.test. 30 IN A 192.0.2.10"}},
		{
			name:     "unrelated chain does not follow another owner's CNAME",
			question: unrelated,
			answer:   []string{chain[1], https("1 . ech=AAE="), "other.example. 45 IN CNAME routed.example."},
		},
		{name: "shared target lookup", question: shared, answer: []string{https("1 . ech=AAE=")}, transport: "tcp"},
		{name: "DO request", question: routed, answer: []string{chain[0], https("1 . ech=AAE=")}, dnssec: true},
		{
			name:     "outside DO request",
			question: unrelated,
			answer:   []string{intoRule, outOfRule, "edge.cdn.example. 120 IN HTTPS 1 . ech=AAE="},
			dnssec:   true,
		},
		{
			name:     "signed chain",
			question: routed,
			answer: []string{
				chain[0],
				"routed.example. 300 IN RRSIG CNAME 13 2 300 20301231000000 20200101000000 12345 routed.example. AA==",
				https("1 . ech=AAE="),
			},
		},
		{
			name:     "signed outside chain",
			question: unrelated,
			answer: []string{
				intoRule, outOfRule,
				"edge.cdn.example. 120 IN HTTPS 1 . ech=AAE=",
				"edge.cdn.example. 120 IN RRSIG HTTPS 13 3 120 20301231000000 20200101000000 12345 cdn.example. AA==",
			},
		},
		{name: "CNAME cycle", question: routed, answer: []string{chain[0], "edge.cdn.test. 300 IN CNAME routed.example."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, ns := parseRRs(t, tc.answer), parseRRs(t, tc.ns)
			upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg).SetReply(req)
				m.Rcode = tc.rcode
				m.Authoritative = true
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
			require.NoError(t, err)
			want, wantNs, authoritative := answer, ns, true
			if tc.want != nil {
				want, wantNs, authoritative = parseRRs(t, tc.want), parseRRs(t, tc.wantNs), false
			}
			require.Equal(t, tc.wantRcode, r.Rcode, "reply %v, want rcode %s, answer %v and authority %v", r, dns.RcodeToString[tc.wantRcode], want, wantNs)
			require.Equal(t, authoritative, r.Authoritative, "reply %v", r)
			require.Equal(t, authoritative, r.AuthenticatedData, "reply %v", r)
			require.Len(t, r.Answer, len(want), "reply %v, want answer %v", r, want)
			require.Len(t, r.Ns, len(wantNs), "reply %v, want authority %v", r, wantNs)
			for i, got := range slices.Concat(r.Answer, r.Ns) {
				expected := slices.Concat(want, wantNs)[i]
				// Allow one second of TTL aging between upstream receipt and reply.
				got = dns.Copy(got)
				if expected.Header().Ttl-got.Header().Ttl <= 1 {
					got.Header().Ttl = expected.Header().Ttl
				}
				require.Equal(t, expected.String(), got.String(), "record %d", i)
			}
		})
	}
}

func TestDeviceScopedTCPReplySize(t *testing.T) {
	const question = "routed.example."
	// A maximum-length target compresses in the upstream CNAME and owner
	// names but must be sent uncompressed in each rewritten HTTPS TargetName.
	target := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 53) + ".example."
	for _, tc := range []struct {
		name    string
		records int
		rcode   int
	}{
		{"fits with compressed owners", 243, dns.RcodeSuccess},
		{"exceeds the TCP length prefix", 244, dns.RcodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg).SetReply(req)
				m.Compress = true
				m.Answer = make([]dns.RR, 1, tc.records+1)
				m.Answer[0] = &dns.CNAME{
					Hdr:    dns.RR_Header{Name: question, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120},
					Target: target,
				}
				for i := 1; i <= tc.records; i++ {
					m.Answer = append(m.Answer, &dns.HTTPS{SVCB: dns.SVCB{
						Hdr:      dns.RR_Header{Name: target, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 120},
						Priority: uint16(i),
						Target:   ".",
					}})
				}
				return m
			})
			s := startServer(t, Config{
				Upstreams: []model.Upstream{upstream},
				StripECH:  func(name string) bool { return name == question },
			})
			r := query(t, s.Addr(), "tcp", question, dns.TypeHTTPS)
			require.Equal(t, tc.rcode, r.Rcode, "rcode=%s, truncated=%t; want %s without truncation", dns.RcodeToString[r.Rcode], r.Truncated, dns.RcodeToString[tc.rcode])
			require.False(t, r.Truncated, "rcode=%s, truncated=%t; want %s without truncation", dns.RcodeToString[r.Rcode], r.Truncated, dns.RcodeToString[tc.rcode])
			if tc.rcode == dns.RcodeServerFailure {
				require.Empty(t, r.Answer, "oversized TCP reply returned DNS records")
				require.Empty(t, r.Ns, "oversized TCP reply returned DNS records")
				return
			}
			require.Len(t, r.Answer, tc.records, "HTTPS records count")
			for i, rr := range r.Answer {
				binding, ok := rr.(*dns.HTTPS)
				require.True(t, ok, "unexpected scoped HTTPS record: %v", rr)
				require.Equal(t, question, binding.Hdr.Name, "unexpected scoped HTTPS record: %v", rr)
				require.Equal(t, uint16(i+1), binding.Priority, "unexpected scoped HTTPS record: %v", rr)
				require.Equal(t, target, binding.Target, "unexpected scoped HTTPS record: %v", rr)
			}
		})
	}
}

func parseRRs(t *testing.T, lines []string) []dns.RR {
	t.Helper()
	records := []dns.RR{}
	for _, line := range lines {
		rr, err := dns.NewRR(line)
		require.NoError(t, err)
		records = append(records, rr)
	}
	return records
}

// A header that announces a question without one decodes to an empty question
// list. The reply policy must not index it, and the listener must keep serving.
func TestRoutedPolicyListenerSurvivesMissingQuestion(t *testing.T) {
	upstream := upstreamWithResponse(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(req)
		rr, err := dns.NewRR(req.Question[0].Name + " 30 IN A 192.0.2.10")
		if err != nil {
			panic(err)
		}
		m.Answer = []dns.RR{rr}
		return m
	})
	s := startServer(t, Config{
		Upstreams: []model.Upstream{upstream},
		StripECH:  func(name string) bool { return dns.IsSubDomain("routed.example.", name) },
	})
	conn, err := net.Dial("udp", s.Addr())
	require.NoError(t, err)
	defer conn.Close()
	// ID 0x1234, RD set, QDCOUNT 1, no question section.
	_, err = conn.Write([]byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0})
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	reply := new(dns.Msg)
	require.NoError(t, reply.Unpack(buf[:n]), "reply to a missing question: %v", reply)
	require.Equal(t, dns.RcodeFormatError, reply.Rcode, "reply to a missing question: %v", reply)
	r := query(t, s.Addr(), "udp", "routed.example.", dns.TypeA)
	require.Equal(t, dns.RcodeSuccess, r.Rcode, "listener did not answer the next query: %v", r)
	require.Len(t, r.Answer, 1, "listener did not answer the next query: %v", r)
}
