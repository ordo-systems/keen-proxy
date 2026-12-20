package daemon

import (
	"net/netip"
	"slices"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/domaincache"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// observeDomain records a matched device answer at its upstream receipt time
// and preserves the existing publication deadline for short-lived addresses.
func (d *Daemon) observeDomain(name string, m *dns.Msg, receivedAt time.Time) domaincache.Publication {
	pub := d.domains.ObserveAtState(name, m, "observed", receivedAt)
	now := time.Now()
	if pub.Revision > d.domainPublished.Load() && publicationUrgent(m, receivedAt, pub, now) {
		d.requestDomainPublication(pub.Deadline)
	}
	if shortTTL(m, receivedAt, now) {
		d.wakeDomains()
	}
	return pub
}

// observeDomainReply is called under DNS admission, so it only touches the
// cache, immutable policy, and lock-free engine generation. Disk publication
// and the listener's bounded wait happen outside admission.
func (d *Daemon) observeDomainReply(name string, m *dns.Msg, receivedAt time.Time) dnsfront.AnswerRoute {
	matcher := d.domainFallback.Load()
	if matcher == nil {
		return dnsfront.AnswerRoute{}
	}
	var tags []string
	for tag := range matcher.Tags(name) {
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		return dnsfront.AnswerRoute{}
	}
	generation := d.eng.Generation()
	pub := d.observeDomain(name, m, receivedAt)
	addresses, cacheable, overLimit := domaincache.RouteAddresses(name, m, receivedAt, time.Now())
	if overLimit {
		return dnsfront.AnswerRoute{Check: func() bool { return false }}
	}
	if len(addresses) == 0 {
		return dnsfront.AnswerRoute{}
	}
	route := dnsfront.AnswerRoute{Check: func() bool {
		return d.domainReplyRoutesReady(generation, tags, addresses)
	}}
	if cacheable {
		route.Publish = func() {
			if pub.Revision > d.domainPublished.Load() && d.domainFirstQueued.CompareAndSwap(false, true) {
				d.requestDomainPublication(time.Time{})
			}
		}
	}
	return route
}

// domainReplyRoutesReady requires every terminal address in every matched set
// without switching away from the core captured at observation.
func (d *Daemon) domainReplyRoutesReady(generation engine.Generation, tags []string, addresses []netip.Addr) bool {
	for _, tag := range tags {
		set := d.eng.RuleSetAt(generation, tag)
		if set == nil {
			return false
		}
		// A generated fallback set is exactly one ip_cidr rule.
		ipSets := set.ExtractIPSet()
		if len(ipSets) != 1 {
			return false
		}
		for _, ip := range addresses {
			if !ipSets[0].Contains(ip) {
				return false
			}
		}
	}
	return d.eng.Generation() == generation
}

// publicationUrgent reports whether a visible change needs a write before the
// next ordinary scan: either an address it just made visible expires within the
// short-lifetime window, or the answer itself has little life left.
func publicationUrgent(m *dns.Msg, receivedAt time.Time, pub domaincache.Publication, now time.Time) bool {
	if !pub.Deadline.IsZero() && !pub.Deadline.After(now.Add(domainShortLifetime)) {
		return true
	}
	return shortTTL(m, receivedAt, now)
}

// shortTTL reports an answer whose original TTL is already short, or whose
// remaining lifetime from the wire receipt is shorter than one scheduler scan.
// The second check uses the receipt, so a long original TTL delayed behind
// route journaling or the observer still counts as short and wakes the
// publisher before the address expires. The original clause also covers clock
// skew between a test's cache clock and the wall clock.
func shortTTL(m *dns.Msg, receivedAt, now time.Time) bool {
	if m == nil {
		return false
	}
	for _, rr := range m.Answer {
		var ttl uint32
		switch rr := rr.(type) {
		case *dns.A:
			ttl = rr.Hdr.Ttl
		case *dns.CNAME:
			ttl = rr.Hdr.Ttl
		default:
			continue
		}
		if ttl == 0 {
			continue
		}
		if ttl <= 2 {
			return true
		}
		if !receivedAt.Add(time.Duration(ttl) * time.Second).After(now.Add(domainShortLifetime)) {
			return true
		}
	}
	return false
}

// wakeDomains asks the scheduler to re-evaluate without waiting for its next scan.
func (d *Daemon) wakeDomains() {
	select {
	case d.domainWake <- struct{}{}:
	default:
	}
}

// requestDomainPublication asks the scheduler to rewrite changed rule sets and
// carries the earliest expiry that makes the write urgent. The one-slot channel
// wakes the loop; the deadline is merged under domainUrgentMu so a burst cannot
// drop an earlier window. The scheduler bypasses its coalescing floor only when
// that deadline falls inside the pause.
func (d *Daemon) requestDomainPublication(deadline time.Time) {
	if !deadline.IsZero() {
		d.domainUrgentMu.Lock()
		if d.domainUrgentAt.IsZero() || deadline.Before(d.domainUrgentAt) {
			d.domainUrgentAt = deadline
		}
		d.domainUrgentMu.Unlock()
	}
	select {
	case d.domainUrgent <- struct{}{}:
	default:
	}
}
