package dnsfront

import (
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// scopeRoutingReply keeps a client's cached aliases from crossing the ECH
// policy boundary. Only questions covered by routing rules lose ECH.
func scopeRoutingReply(req, resp *dns.Msg, match func(string) bool) *dns.Msg {
	if (resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError) ||
		resp.Truncated || (req.AuthenticatedData && resp.AuthenticatedData) {
		return resp
	}
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		return resp
	}

	question := req.Question[0]
	var first *dns.CNAME
	var hasBinding bool
	for _, rr := range resp.Answer {
		switch record := rr.(type) {
		case *dns.CNAME:
			if first == nil && record.Hdr.Class == question.Qclass && strings.EqualFold(record.Hdr.Name, question.Name) {
				first = record
			}
		case *dns.HTTPS:
			hasBinding = hasBinding || record.Priority != 0
		}
	}
	hasExtraBinding := slices.ContainsFunc(resp.Extra, func(rr dns.RR) bool {
		record, ok := rr.(*dns.HTTPS)
		return ok && record.Priority != 0
	})
	if first == nil && !hasBinding && !hasExtraBinding {
		return resp
	}
	routed := match(question.Name)
	if !routed && first == nil && !hasExtraBinding {
		return resp
	}
	for _, section := range [3][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			switch rr.(type) {
			case *dns.RRSIG, *dns.SIG, *dns.TSIG:
				return resp
			}
		}
	}
	if !routed && hasExtraBinding && resp.Rcode == dns.RcodeSuccess {
		resp.Extra = omitRoutedHTTPSHints(resp.Extra, match)
	}

	if first != nil {
		if scoped := flattenAliasReply(req, resp, first, routed, match); scoped != nil {
			if routed {
				scoped.Extra = stripRoutedBindings(scoped, scoped.Extra, match)
			}
			return scoped
		}
	}
	if routed && resp.Rcode == dns.RcodeSuccess {
		if hasBinding {
			resp.Answer = stripRoutedBindings(resp, resp.Answer, match)
		}
		resp.Extra = stripRoutedBindings(resp, resp.Extra, match)
	}
	return resp
}

// omitRoutedHTTPSHints drops entire HTTPS RRsets containing routed service
// bindings. Rewriting ECH or publishing a partial RRset could change the
// binding an outside lookup uses via HTTPS AliasMode.
func omitRoutedHTTPSHints(section []dns.RR, match func(string) bool) []dns.RR {
	type owner struct {
		name  string
		class uint16
	}
	omitted := make(map[owner]struct{})
	for _, rr := range section {
		if binding, ok := rr.(*dns.HTTPS); ok && binding.Priority != 0 && match(binding.Hdr.Name) {
			omitted[owner{normalizeName(binding.Hdr.Name), binding.Hdr.Class}] = struct{}{}
		}
	}
	if len(omitted) == 0 {
		return section
	}
	return slices.DeleteFunc(section, func(rr dns.RR) bool {
		if binding, ok := rr.(*dns.HTTPS); ok {
			_, drop := omitted[owner{normalizeName(binding.Hdr.Name), binding.Hdr.Class}]
			return drop
		}
		return false
	})
}

func stripRoutedBindings(resp *dns.Msg, section []dns.RR, match func(string) bool) []dns.RR {
	return slices.DeleteFunc(section, func(rr dns.RR) bool {
		record, ok := rr.(*dns.HTTPS)
		if !ok || record.Priority == 0 || !match(record.Hdr.Name) {
			return false
		}
		omit := mandatoryECH(record)
		if omit || removeECH(record) {
			resp.Authoritative, resp.AuthenticatedData = false, false
		}
		return omit
	})
}

// flattenAliasReply replaces a chain that crosses the routing boundary with
// records owned by the question. Neither side can then reuse the other side's
// HTTPS binding from cache. A nil result means no chain was replaced.
func flattenAliasReply(req, resp *dns.Msg, first *dns.CNAME, routed bool, match func(string) bool) *dns.Msg {
	question := req.Question[0]
	start := normalizeName(question.Name)
	var links map[string]*dns.CNAME
	for _, rr := range resp.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok || cname == first || cname.Hdr.Class != question.Qclass {
			continue
		}
		owner := normalizeName(cname.Hdr.Name)
		if owner != start && links[owner] == nil {
			if links == nil {
				links = make(map[string]*dns.CNAME)
			}
			links[owner] = cname
		}
	}

	cname, ttl := first, first.Hdr.Ttl
	inRule := routed
	var terminal string
	var enteredRule, leftRule bool
	for range len(links) + 1 {
		terminal = cname.Target
		key := normalizeName(terminal)
		if key == start {
			return nil // Cycle through the question.
		}
		ttl = min(ttl, cname.Hdr.Ttl)
		nextInRule := match(terminal)
		enteredRule = enteredRule || (!inRule && nextInRule)
		leftRule = leftRule || (inRule && !nextInRule)
		inRule = nextInRule
		cname = links[key]
		if cname == nil {
			break
		}
	}
	if cname != nil || (!enteredRule && !leftRule) {
		return nil
	}
	if resp.Rcode == dns.RcodeNameError {
		// The missing name is the terminal owner, not the existing alias.
		// Forwarding the chain would publish a CNAME across the policy boundary.
		return reply(req, dns.RcodeServerFailure)
	}

	answer := resp.Answer[:0]
	switch question.Qtype {
	case dns.TypeCNAME, dns.TypeANY:
		// Publish neither a cacheable alias nor a negative authority.
		resp.Ns = nil
	default:
		var found bool
		answer, found = scopeTerminalAnswer(resp.Answer, question, terminal, ttl, routed)
		if !found {
			soa := negativeSOA(resp.Ns, question.Qclass, terminal)
			if soa == nil {
				if enteredRule {
					// The client cannot follow this partial chain without
					// learning a link into the stripped HTTPS cache.
					return reply(req, dns.RcodeServerFailure)
				}
				return nil // An incomplete chain heading out remains followable.
			}
			if question.Qtype == dns.TypeMX && question.Qclass == dns.ClassINET {
				// SMTP uses the canonical name as the implicit exchanger.
				answer = append(answer, &dns.MX{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeMX, Class: question.Qclass, Ttl: min(ttl, soa.Hdr.Ttl, soa.Minttl)},
					Mx:  terminal,
				})
				resp.Ns = nil
			} else {
				scopeNegativeAuthority(resp, question.Name, ttl, soa)
			}
		} else if len(answer) == 0 {
			// All terminal records were omitted; don't advertise a referral.
			resp.Ns = nil
		}
	}
	clear(resp.Answer[len(answer):])
	resp.Answer = answer
	resp.Authoritative, resp.AuthenticatedData = false, false
	return resp
}

// scopeTerminalAnswer reuses the already observed response's storage. When
// the terminal RRset is absent it leaves the original chain available.
func scopeTerminalAnswer(records []dns.RR, question dns.Question, terminal string, ttl uint32, routed bool) ([]dns.RR, bool) {
	answer := records[:0]
	found := false
	for _, rr := range records {
		header := rr.Header()
		if header.Rrtype != question.Qtype || header.Class != question.Qclass || !strings.EqualFold(header.Name, terminal) {
			continue
		}
		found = true
		if zoneBound(header.Rrtype) {
			continue
		}
		var binding *dns.SVCB
		switch record := rr.(type) {
		case *dns.HTTPS:
			if routed && record.Priority != 0 {
				if mandatoryECH(record) {
					continue
				}
				removeECH(record)
			}
			binding = &record.SVCB
		case *dns.SVCB:
			binding = record
		}
		// In ServiceMode "." refers to the original owner, not the alias.
		if binding != nil && binding.Priority != 0 && binding.Target == "." {
			binding.Target = header.Name
		}
		header.Name, header.Ttl = question.Name, min(header.Ttl, ttl)
		answer = append(answer, rr)
	}
	return answer, found
}

// negativeSOA identifies NODATA for the terminal owner, not a bare alias,
// referral, or authority for a different name or class.
func negativeSOA(authority []dns.RR, class uint16, terminal string) *dns.SOA {
	for _, rr := range authority {
		if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Class == class && dns.IsSubDomain(soa.Hdr.Name, terminal) {
			return soa
		}
	}
	return nil
}

// scopeNegativeAuthority retains negative proof only when its zone also
// contains the question. Cap its TTL by the remaining CNAME lifetime.
func scopeNegativeAuthority(resp *dns.Msg, question string, ttl uint32, soa *dns.SOA) {
	if !dns.IsSubDomain(soa.Hdr.Name, question) {
		resp.Ns = nil
		return
	}
	resp.Ns = slices.DeleteFunc(resp.Ns, func(rr dns.RR) bool {
		header := rr.Header()
		if header.Class != soa.Hdr.Class || !dns.IsSubDomain(header.Name, question) || (header.Rrtype == dns.TypeSOA && rr != soa) {
			return true
		}
		header.Ttl = min(header.Ttl, ttl)
		return false
	})
}

// zoneBound reports record types that describe the terminal owner's zone or
// subtree rather than the endpoint: renamed, they would make the alias a zone
// apex, a delegation or a subtree redirect that the upstream answer did not
// establish.
func zoneBound(rrtype uint16) bool {
	switch rrtype {
	case dns.TypeDNAME, dns.TypeSOA, dns.TypeNS, dns.TypeDS, dns.TypeDNSKEY,
		dns.TypeCDS, dns.TypeCDNSKEY, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM,
		dns.TypeZONEMD, dns.TypeCSYNC:
		return true
	}
	return false
}

// mandatoryECH reports a binding that clients must not use without ECH.
func mandatoryECH(record *dns.HTTPS) bool {
	for _, value := range record.Value {
		if mandatory, ok := value.(*dns.SVCBMandatory); ok && slices.Contains(mandatory.Code, dns.SVCB_ECHCONFIG) {
			return true
		}
	}
	return false
}

// removeECH deletes the ech parameter and reports whether it was present.
func removeECH(record *dns.HTTPS) bool {
	before := len(record.Value)
	record.Value = slices.DeleteFunc(record.Value, func(value dns.SVCBKeyValue) bool {
		return value.Key() == dns.SVCB_ECHCONFIG
	})
	return len(record.Value) != before
}
