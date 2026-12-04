package dnsfront

import (
	"slices"

	"github.com/miekg/dns"
)

// scopeRoutedReply prepares a device reply for a question in the routing rules
// so the client exposes an ordinary TLS name. It removes ECH from matching
// service bindings, including alias targets supplied in Additional. The
// queried name alone does not grant permission to rewrite a different owner:
// a CNAME target outside the rules is replaced by records owned by the
// question, never edited in place. DNSSEC clients and AliasMode records are
// untouched.
func scopeRoutedReply(req, resp *dns.Msg, match func(string) bool) {
	if resp.Rcode != dns.RcodeSuccess || resp.Truncated {
		return
	}
	if req.AuthenticatedData && resp.AuthenticatedData {
		return
	}
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		return
	}
	for _, section := range [3][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeHTTPS && match(sig.Hdr.Name) {
				return
			}
		}
	}
	flattenSharedTarget(req, resp, match)

	editBinding := func(rr dns.RR) bool {
		record, ok := rr.(*dns.HTTPS)
		if !ok || record.Priority == 0 || !match(record.Hdr.Name) {
			return false
		}
		// Clients must not use a service binding without a mandatory parameter.
		omit := mandatoryECH(record)
		if removeECH(record) || omit {
			resp.AuthenticatedData = false
		}
		return omit
	}
	resp.Answer = slices.DeleteFunc(resp.Answer, editBinding)
	resp.Extra = slices.DeleteFunc(resp.Extra, editBinding)
}

// flattenSharedTarget handles a question in the rules whose answer follows a
// CNAME chain to an owner outside them, such as a CDN name shared by unrelated
// sites. Editing that owner's records would let a client cache reuse a
// downgraded HTTPS record for every site behind the CDN. Exposing the CNAME
// would let a caching resolver ask the shared owner directly for HTTPS and
// bypass this policy. The chain and the target records are therefore replaced
// by copies owned by the question, for every query type, with the shortest
// lifetime in the chain; an explicit CNAME question receives an empty answer.
// Replies for other names, including the target, stay
// unchanged. It runs on the reply after TTL aging, so the positive expiry of
// the original chain has already been enforced. Signed answers, CNAME cycles
// and incomplete chains are left as they are.
func flattenSharedTarget(req, resp *dns.Msg, match func(string) bool) {
	question := req.Question[0]
	cnames := make(map[string]*dns.CNAME)
	for _, rr := range resp.Answer {
		switch record := rr.(type) {
		case *dns.CNAME:
			if owner := normalizeName(record.Hdr.Name); cnames[owner] == nil {
				cnames[owner] = record
			}
		case *dns.RRSIG:
			return
		}
	}
	for _, rr := range resp.Ns {
		// A signed authority section cannot be retained for a new owner.
		if _, ok := rr.(*dns.RRSIG); ok {
			return
		}
	}
	current := normalizeName(question.Name)
	var ttl uint32
	hops := 0
	for ; hops <= len(cnames); hops++ {
		cname := cnames[current]
		if cname == nil {
			break
		}
		if hops == 0 || cname.Hdr.Ttl < ttl {
			ttl = cname.Hdr.Ttl
		}
		current = normalizeName(cname.Target)
	}
	if hops == 0 || hops > len(cnames) || match(dns.Fqdn(current)) {
		return
	}
	answer := []dns.RR{}
	found := false
	for _, rr := range resp.Answer {
		header := rr.Header()
		if header.Rrtype != question.Qtype || normalizeName(header.Name) != current {
			continue
		}
		found = true
		copied := dns.Copy(rr)
		var binding *dns.SVCB
		switch record := copied.(type) {
		case *dns.HTTPS:
			if record.Priority != 0 && mandatoryECH(record) {
				continue
			}
			if record.Priority != 0 {
				removeECH(record)
			}
			binding = &record.SVCB
		case *dns.SVCB:
			binding = record
		}
		if zoneBound(header.Rrtype) {
			continue
		}
		// In ServiceMode "." names the record owner; keep the endpoint and
		// parameters the client would have reached through the chain.
		if binding != nil && binding.Priority != 0 && binding.Target == "." {
			binding.Target = header.Name
		}
		copied.Header().Name = question.Name
		copied.Header().Ttl = min(header.Ttl, ttl)
		answer = append(answer, copied)
	}
	switch {
	case question.Qtype == dns.TypeCNAME, question.Qtype == dns.TypeANY:
		// The synthesized view of the alias has no CNAME. ANY gets a minimal
		// empty answer, so it publishes neither the CNAME nor
		// records that bypass the address checks of their own questions.
		// Without authority, which belongs to the target's zone, a cache
		// cannot keep these answers either.
		resp.Ns = nil
	case found && len(answer) == 0:
		// Every terminal record was omitted. The target zone's authority
		// would make the empty answer look like a referral.
		resp.Ns = nil
	case !found && !scopeNegativeAuthority(resp, question.Name, ttl):
		// Without a terminal RRset or an SOA, the upstream returned an
		// incomplete chain that the client must still be able to follow.
		return
	}
	resp.Answer = answer
	resp.AuthenticatedData = false
}

// scopeNegativeAuthority adapts a NODATA reply whose negative answer now
// applies to the alias itself. An SOA whose zone contains the question keeps
// its RDATA, and only its TTL is capped at the shortest CNAME lifetime: the
// negative lifetime is the lesser of that TTL and MINIMUM. An SOA of another
// zone gives no negative authority for the question, so the authority section
// keeps only records of zones that contain the question, and it is emptied
// when no such SOA remains: the reply is then neither cached nor mistaken for
// a referral. It reports false, leaving the reply unchanged, when no SOA proves
// NODATA.
func scopeNegativeAuthority(resp *dns.Msg, question string, ttl uint32) bool {
	if !slices.ContainsFunc(resp.Ns, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA }) {
		return false
	}
	applicable := false
	resp.Ns = slices.DeleteFunc(resp.Ns, func(rr dns.RR) bool {
		header := rr.Header()
		if !dns.IsSubDomain(header.Name, question) {
			return true
		}
		applicable = applicable || header.Rrtype == dns.TypeSOA
		header.Ttl = min(header.Ttl, ttl)
		return false
	})
	if !applicable {
		resp.Ns = nil
	}
	return true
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
