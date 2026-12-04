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
// lifetime in the chain. Replies for other names, including the target, stay
// unchanged. Signed answers and CNAME cycles are left as they are.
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
	for _, rr := range resp.Answer {
		header := rr.Header()
		if header.Rrtype != question.Qtype || normalizeName(header.Name) != current {
			continue
		}
		copied := dns.Copy(rr)
		if binding, ok := copied.(*dns.HTTPS); ok && binding.Priority != 0 {
			if mandatoryECH(binding) {
				continue
			}
			removeECH(binding)
			// In ServiceMode "." names the record owner; keep the endpoint
			// the client would have reached through the chain.
			if binding.Target == "." {
				binding.Target = header.Name
			}
		}
		copied.Header().Name = question.Name
		copied.Header().Ttl = min(header.Ttl, ttl)
		answer = append(answer, copied)
	}
	resp.Answer = answer
	resp.AuthenticatedData = false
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
