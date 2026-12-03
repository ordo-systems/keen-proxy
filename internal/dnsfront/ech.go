package dnsfront

import (
	"slices"

	"github.com/miekg/dns"
)

// stripECH edits matching service bindings in a device HTTPS reply, including
// alias targets supplied in Additional. The queried name alone does not grant
// permission to rewrite a different owner. DNSSEC clients and AliasMode records are untouched.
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

	editBinding := func(rr dns.RR) bool {
		record, ok := rr.(*dns.HTTPS)
		if !ok || record.Priority == 0 || !match(record.Hdr.Name) {
			return false
		}
		for _, value := range record.Value {
			if mandatory, ok := value.(*dns.SVCBMandatory); ok && slices.Contains(mandatory.Code, dns.SVCB_ECHCONFIG) {
				// Clients must not use a service binding without a mandatory parameter.
				resp.AuthenticatedData = false
				return true
			}
		}
		before := len(record.Value)
		record.Value = slices.DeleteFunc(record.Value, func(value dns.SVCBKeyValue) bool {
			return value.Key() == dns.SVCB_ECHCONFIG
		})
		if len(record.Value) != before {
			resp.AuthenticatedData = false
		}
		return false
	}
	resp.Answer = slices.DeleteFunc(resp.Answer, editBinding)
	resp.Extra = slices.DeleteFunc(resp.Extra, editBinding)
}
