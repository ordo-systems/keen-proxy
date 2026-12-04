package dnsfront

import (
	"slices"

	"github.com/miekg/dns"
)

// stripECH edits matching service bindings in a device HTTPS reply, including
// alias targets supplied in Additional. The queried name alone does not grant
// permission to rewrite a different owner: a CNAME target outside the rules is
// only replaced by a binding owned by the question, never edited in place.
// DNSSEC clients and AliasMode records are untouched.
func stripECH(req, resp *dns.Msg, match func(string) bool) {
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
	flattenSharedTarget(req.Question[0].Name, resp, match)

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
// CNAME chain to an HTTPS owner outside them, such as a CDN name shared by
// unrelated sites. Editing that owner's RRset would let a client cache reuse
// the downgraded record for every site behind the CDN, so the chain and the
// target bindings are replaced by copies owned by the question. The target
// record itself never reaches the client, and replies for other names,
// including the target, stay unchanged. A chain with an unsigned answer is
// required; signed links, AliasMode targets, and targets without ECH are left
// as they are.
func flattenSharedTarget(question string, resp *dns.Msg, match func(string) bool) {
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
	current := normalizeName(question)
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
	var targets []*dns.HTTPS
	hasECH := false
	for _, rr := range resp.Answer {
		record, ok := rr.(*dns.HTTPS)
		if !ok || normalizeName(record.Hdr.Name) != current {
			continue
		}
		if record.Priority == 0 {
			return
		}
		hasECH = hasECH || slices.ContainsFunc(record.Value, func(value dns.SVCBKeyValue) bool {
			return value.Key() == dns.SVCB_ECHCONFIG
		})
		targets = append(targets, record)
	}
	if !hasECH {
		return
	}
	answer := make([]dns.RR, 0, len(targets))
	for _, target := range targets {
		if mandatoryECH(target) {
			continue
		}
		binding := dns.Copy(target).(*dns.HTTPS)
		binding.Hdr.Name = question
		binding.Hdr.Ttl = min(binding.Hdr.Ttl, ttl)
		// TargetName "." would name the CNAME target; the question still
		// resolves to the same addresses through its own alias.
		removeECH(binding)
		answer = append(answer, binding)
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
