package dnsfront

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// FakeIPPolicy snapshots exact preprovisioned names and the real-address policy for an admitted LAN client.
// Current is checked again under admission before writing a modified answer.
type FakeIPPolicy struct {
	Address   func(string) (netip.Addr, bool)
	AllowReal func(netip.Addr) bool
	Current   func() bool
}

// dnssecPrecludesRewrite reports whether both messages have AD set or the
// request carries an EDNS0 OPT record with DO set.
func dnssecPrecludesRewrite(req, resp *dns.Msg) bool {
	if req.AuthenticatedData && resp.AuthenticatedData {
		return true
	}
	opt := req.IsEdns0()
	return opt != nil && opt.Do()
}

func rewriteFakeIP(req, resp *dns.Msg, receivedAt time.Time, policy FakeIPPolicy) (*dns.Msg, bool) {
	if policy.Address == nil || receivedAt.IsZero() || len(req.Question) != 1 || resp.Rcode != dns.RcodeSuccess || resp.Truncated || req.IsTsig() != nil || resp.IsTsig() != nil || dnssecPrecludesRewrite(req, resp) {
		return resp, false
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		return resp, false
	}
	addr, selected := policy.Address(normalizeName(q.Name))
	if !selected {
		return resp, false
	}
	switch q.Qtype {
	case dns.TypeHTTPS, dns.TypeSVCB:
		// Hints or an alternate target could otherwise bypass the synthetic A record.
		return reply(req, dns.RcodeSuccess), true
	case dns.TypeA:
	default:
		return resp, false
	}
	addresses, ttl := realAnswerA(q, resp, policy.AllowReal)
	if !addr.Is4() || len(addresses) == 0 || !time.Now().Before(receivedAt.Add(time.Duration(ttl)*time.Second)) {
		return resp, false
	}
	result := reply(req, dns.RcodeSuccess)
	// Use a short TTL and never outlive the winning address or its aliases.
	remaining := uint32(max(time.Until(receivedAt.Add(time.Duration(ttl)*time.Second)), 0) / time.Second)
	result.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: min(remaining, 30)}, A: addr.AsSlice()}}
	return result, true
}

// ResolveFakeIP uses the ordinary filtering and upstream policy without any
// socket-only rewriting or DNS route observation. The source of the intercepted
// connection is used only for the already opted-in trusted DoH resolver.
func (s *Server) ResolveFakeIP(ctx context.Context, req *dns.Msg, peer netip.AddrPort, allow func(netip.Addr) bool) (*dns.Msg, error) {
	if len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET || req.Question[0].Qtype != dns.TypeA {
		return nil, errors.New("FakeIP recovery requires an IPv4 DNS question")
	}
	if s.cfg.ClientIPUpstream != nil {
		if !peer.IsValid() {
			return nil, errors.New("FakeIP recovery requires a client address for per-device DNS")
		}
		ctx = context.WithValue(ctx, clientKey{}, peer.String())
	}
	upstream, when := s.resolve(ctx, req, legacyFallback)
	// A local answer has no receipt time. allow still guards its destination.
	local := false
	if s.cfg.LocalRecord != nil {
		_, local = s.cfg.LocalRecord(req.Question[0].Name)
	}
	if when.IsZero() && !local || upstream.Rcode != dns.RcodeSuccess || upstream.Truncated {
		return nil, errors.New("FakeIP real resolution failed")
	}
	addresses, ttl := realAnswerA(req.Question[0], upstream, allow)
	if len(addresses) == 0 {
		return nil, errors.New("FakeIP destination has no eligible IPv4 answer")
	}
	result := reply(req, dns.RcodeSuccess)
	for _, addr := range addresses {
		result.Answer = append(result.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: addr.AsSlice()})
	}
	return result, nil
}

// realAnswerA accepts only terminal A records connected to the question, and
// keeps mixed public/private answers out of FakeIP altogether.
func realAnswerA(q dns.Question, resp *dns.Msg, allow func(netip.Addr) bool) ([]netip.Addr, uint32) {
	type records struct {
		alias     string
		addresses []netip.Addr
		ttl       uint32
		invalid   bool
	}
	answers := make(map[string]records, len(resp.Answer))
	for _, rr := range resp.Answer {
		if rr.Header().Class != dns.ClassINET {
			continue
		}
		name := normalizeName(rr.Header().Name)
		r, exists := answers[name]
		switch rec := rr.(type) {
		case *dns.A:
			addr, ok := netip.AddrFromSlice(rec.A)
			addr = addr.Unmap()
			if !ok || !addr.Is4() || allow == nil || !allow(addr) {
				r.invalid = true
			} else {
				r.addresses = append(r.addresses, addr)
			}
		case *dns.CNAME:
			alias := normalizeName(rec.Target)
			if alias == "" || (r.alias != "" && r.alias != alias) {
				r.invalid = true
			}
			r.alias = alias
		default:
			continue
		}
		if !exists {
			r.ttl = rr.Header().Ttl
		} else {
			r.ttl = min(r.ttl, rr.Header().Ttl)
		}
		answers[name] = r
	}
	name, ttl := normalizeName(q.Name), ^uint32(0)
	for range len(answers) {
		r, ok := answers[name]
		if !ok || r.invalid {
			return nil, 0
		}
		ttl = min(ttl, r.ttl)
		if r.alias == "" {
			return r.addresses, ttl
		}
		if len(r.addresses) != 0 {
			return nil, 0
		}
		name = r.alias
	}
	return nil, 0
}
