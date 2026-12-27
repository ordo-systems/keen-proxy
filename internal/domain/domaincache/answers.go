package domaincache

import (
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Observe records an answer received now.
func (c *Cache) Observe(name string, m *dns.Msg, source string) {
	c.ObserveAt(name, m, source, c.now())
}

// ObserveAt retains only the question's A/CNAME chain, bounded by 32 IPs and
// the shortest chain TTL. TTLs expire from receivedAt, so a reply delayed
// behind a lock cannot be granted a fresh lifetime, and addresses already
// expired at commit are not published. Client-observed addresses stay routable
// until their own expiry when a later answer no longer repeats them. Only
// device observations advance ObservedAt. The returned revision identifies the
// resulting routable IP projection; lifetime-only refreshes do not advance it.
func (c *Cache) ObserveAt(name string, m *dns.Msg, source string, receivedAt time.Time) uint64 {
	return c.ObserveAtState(name, m, source, receivedAt).Revision
}

// ObserveAtState is ObserveAt plus the earliest expiry of an address this
// answer made newly visible, so a caller can publish it before that window
// closes. A live observation or explicit refresh takes priority over a
// promised background slot.
func (c *Cache) ObserveAtState(name string, m *dns.Msg, source string, receivedAt time.Time) Publication {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return Publication{}
	}
	name = Normalize(name)
	if name == "" {
		return Publication{}
	}
	r := answerRecord(name, m, source, receivedAt, c.now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; !ok {
		c.admitPriorityLocked(name, c.now())
	}
	if r.Error != "" {
		return Publication{Revision: c.setErrorLocked(r)}
	}
	return c.observeLocked(r)
}

// answerTerminal follows only the chain of the question, regardless of record
// order. ttl is the shortest link lifetime, or unlimited without a chain.
func answerTerminal(name string, m *dns.Msg) (string, uint32, bool) {
	current := name
	chain := ^uint32(0)
	var cnames map[string]*dns.CNAME
	for _, rr := range m.Answer {
		cn, ok := rr.(*dns.CNAME)
		if !ok || cn.Hdr.Class != dns.ClassINET {
			continue
		}
		if cnames == nil {
			cnames = make(map[string]*dns.CNAME)
		}
		owner := Normalize(cn.Hdr.Name)
		if _, ok := cnames[owner]; !ok {
			cnames[owner] = cn
		}
	}
	for range len(cnames) + 1 { // one visit per owner, plus the terminal lookup
		cn := cnames[current]
		if cn == nil {
			return current, chain, true
		}
		next := Normalize(cn.Target)
		chain = min(chain, cn.Hdr.Ttl)
		if next == "" {
			return current, chain, true
		}
		current = next
	}
	return current, chain, false
}

// RouteAddresses returns all distinct terminal IPv4s, including transaction-only
// addresses that cannot populate the cache. Over-limit replies cannot be held
// for publication. cacheable reports whether any address can still be added.
func RouteAddresses(name string, m *dns.Msg, receivedAt, now time.Time) (addresses []netip.Addr, cacheable, overLimit bool) {
	owner, chain, terminal := answerTerminal(Normalize(name), m)
	if !terminal {
		return nil, false, false // the reply TTL check rejects cyclic A answers
	}
	for _, rr := range m.Answer {
		ip, life := answerIPv4(rr, owner, chain)
		if !ip.IsValid() {
			continue
		}
		if !slices.Contains(addresses, ip) {
			if len(addresses) == maxAddresses {
				return nil, false, true
			}
			addresses = append(addresses, ip)
		}
		cacheable = cacheable || life != 0 && receivedAt.Add(life).After(now)
	}
	return addresses, cacheable, false
}

// AnswerHasAddresses reports whether m contains at least one cacheable IPv4
// answer for name under the same CNAME-chain, owner, and non-zero TTL rules
// used by Observe and CommitAttempt.
func AnswerHasAddresses(name string, m *dns.Msg) bool {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return false
	}
	r := answerRecord(Normalize(name), m, "resolved", time.Time{}, time.Time{})
	return r.Error == "" && r.HadAddresses
}

// answerRecord parses one successful reply into a detached attempt record. A
// zero-TTL link or terminal A stays transaction-only and is never cached.
func answerRecord(name string, m *dns.Msg, source string, receivedAt, now time.Time) Record {
	r := Record{Name: name, Source: source, CheckedAt: receivedAt, AttemptedAt: receivedAt, Addresses: []Address{}}
	current, chain, terminal := answerTerminal(name, m)
	if !terminal {
		r.Error = "CNAME chain is cyclic"
		return r
	}
	seen := map[string]bool{}
	fresh := make([]Address, 0, maxAddresses)
	for _, rr := range m.Answer {
		ip, life := answerIPv4(rr, current, chain)
		if !ip.IsValid() || life == 0 {
			continue
		}
		text := ip.String()
		if seen[text] {
			continue
		}
		seen[text] = true
		expires := receivedAt.Add(life)
		if len(fresh) >= maxAddresses {
			r.Limited = r.Limited || expires.After(now)
			continue
		}
		recordAnswerTiming(&r, expires, life)
		if !expires.After(now) {
			continue
		}
		address := Address{IP: text, ExpiresAt: expires}
		if source == "observed" {
			address.observedUntil = expires
		}
		fresh = append(fresh, address)
	}
	r.Addresses = fresh
	r.HadAddresses = len(seen) != 0
	return r
}

// answerIPv4 extracts the terminal owner's IPv4 record and lifetime. Invalid
// input yields the zero address; a valid IPv4 keeps a zero lifetime.
func answerIPv4(rr dns.RR, owner string, chain uint32) (netip.Addr, time.Duration) {
	a, ok := rr.(*dns.A)
	if !ok || a.Hdr.Class != dns.ClassINET || Normalize(a.Hdr.Name) != owner {
		return netip.Addr{}, 0
	}
	v4 := a.A.To4()
	if v4 == nil {
		return netip.Addr{}, 0
	}
	return netip.AddrFrom4([4]byte(v4)), time.Duration(min(a.Hdr.Ttl, chain)) * time.Second
}

// recordAnswerTiming keeps the earliest expiry and renewal from eligible
// records below the cap, even when an address has already expired at commit.
func recordAnswerTiming(r *Record, expires time.Time, life time.Duration) {
	if r.AnswerExpiresAt.IsZero() || expires.Before(r.AnswerExpiresAt) {
		r.AnswerExpiresAt = expires
	}
	renew := expires.Add(-min(5*time.Second, life/2))
	if r.RenewAt.IsZero() || renew.Before(r.RenewAt) {
		r.RenewAt = renew
	}
}

// observeLocked merges a parsed answer into the current record; the caller
// holds mu and has already admitted a new name.
func (c *Cache) observeLocked(r Record) Publication {
	existing := c.records[r.Name]
	late := r.CheckedAt.Before(existing.CheckedAt)
	observed := r.Source == "observed"
	if late && !observed {
		return Publication{Revision: c.revision}
	}
	now := c.now()
	changed, promotedAt := pruneRecord(&existing, now)
	if changed {
		c.revision++
	}
	c.recordPromotionsLocked(promotedAt)
	preserved := appendLiveObservations(nil, existing.Addresses, now)
	// Client addresses stranded in the reserve keep their original horizon so
	// successive fresh answers cannot crowd them out before a slot opens.
	preserved = appendLiveObservations(preserved, existing.overflow, now)
	before := existing.Addresses
	if late {
		return c.putAnswer(mergeLateObservation(existing, r, preserved, now), before)
	}
	// A later failure wins attempt status, but does not invalidate a
	// successful answer that arrived before it.
	switch {
	case r.CheckedAt.Before(existing.AttemptedAt):
		r.AttemptedAt = existing.AttemptedAt
		r.Error = existing.Error
		r.ConsecutiveFailures = existing.ConsecutiveFailures
	case r.HadAddresses:
		r.ConsecutiveFailures = 0
	default:
		r.ConsecutiveFailures = saturateFailureCount(existing.ConsecutiveFailures)
	}
	var limited bool
	r.Addresses, r.overflow, limited = mergeAnswers(preserved, r.Addresses)
	r.Limited = r.Limited || limited
	if observed {
		r.ObservedAt = r.CheckedAt
	} else {
		r.ObservedAt = existing.ObservedAt
	}
	_, promotedAt = pruneRecord(&r, now)
	c.recordPromotionsLocked(promotedAt)
	return c.putAnswer(r, before)
}

// appendLiveObservations retains an address only for its client-observed
// horizon, which a later service refresh may not extend.
func appendLiveObservations(dst, addresses []Address, now time.Time) []Address {
	for _, a := range addresses {
		if a.observedUntil.After(now) {
			dst = append(dst, Address{IP: a.IP, ExpiresAt: a.observedUntil, observedUntil: a.observedUntil})
		}
	}
	return dst
}

// mergeLateObservation keeps the latest answer's metadata while admitting
// addresses the client received before that answer was committed.
func mergeLateObservation(existing, incoming Record, preserved []Address, now time.Time) Record {
	for _, a := range incoming.Addresses {
		if a.ExpiresAt.After(now) {
			preserved = append(preserved, a)
		}
	}
	latest := existing.Addresses
	if len(existing.overflow) != 0 {
		latest = slices.Concat(latest, existing.overflow)
	}
	var limited bool
	existing.Addresses, existing.overflow, limited = mergeAnswers(preserved, latest)
	existing.Limited = existing.Limited || incoming.Limited || limited
	if incoming.CheckedAt.After(existing.ObservedAt) {
		existing.ObservedAt = incoming.CheckedAt
	}
	return existing
}

// CommitAttempt stores the outcome of one background lookup admitted by res.
// Success, an empty answer, and a failure share this single admission path:
// a known name merges without taking capacity, an unknown name consumes its
// promised slot or victim, and a promise that a live observation already
// consumed is dropped instead of evicting again. The returned deadline is the
// earliest expiry of an address this answer made newly visible.
func (c *Cache) CommitAttempt(res Reservation, m *dns.Msg, errText string, receivedAt time.Time) (Publication, bool) {
	name := res.Name
	if name == "" {
		return Publication{}, false
	}
	r := c.resolvedAttemptRecord(name, m, errText, receivedAt)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; ok {
		if p, ok := c.reservations[name]; ok && p.id == res.id {
			c.dropReservationLocked(p)
		}
	} else if !c.consumeReservationLocked(res, c.now()) {
		return Publication{Revision: c.revision}, false
	}
	if r.Error != "" {
		return Publication{Revision: c.setErrorLocked(r)}, true
	}
	return c.observeLocked(r), true
}

// resolvedAttemptRecord prepares a background result before taking the cache
// lock. An explicit diagnostic overrides the Rcode of a non-success reply.
func (c *Cache) resolvedAttemptRecord(name string, m *dns.Msg, errText string, receivedAt time.Time) Record {
	if m != nil {
		if m.Rcode == dns.RcodeSuccess {
			return answerRecord(name, m, "resolved", receivedAt, c.now())
		}
		if errText == "" {
			errText = dns.RcodeToString[m.Rcode]
		}
	}
	return Record{Name: name, Source: "resolved", AttemptedAt: receivedAt, Error: errText, Addresses: []Address{}}
}

// putAnswer records the address change before releasing the cache lock and
// reports the earliest expiry among addresses that just became visible.
func (c *Cache) putAnswer(r Record, before []Address) Publication {
	deadline := newVisibilityDeadline(before, r.Addresses)
	if membershipChanged(before, r.Addresses) {
		c.revision++
	}
	c.put(r)
	return Publication{Revision: c.revision, Deadline: deadline}
}

// newVisibilityDeadline is the earliest expiry among addresses present after
// an answer but absent before it. The bounded address list makes the direct
// scan cheaper than allocating a set on every DNS answer.
func newVisibilityDeadline(before, after []Address) time.Time {
	var at time.Time
	for _, a := range after {
		seen := false
		for _, b := range before {
			if b.IP == a.IP {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		if at.IsZero() || a.ExpiresAt.Before(at) {
			at = a.ExpiresAt
		}
	}
	return at
}

// membershipChanged reports whether the published routable IPv4 set differs,
// ignoring lifetime-only changes for the same IPs.
func membershipChanged(before, after []Address) bool {
	return !slices.EqualFunc(before, after, func(a, b Address) bool { return a.IP == b.IP })
}

// mergeAnswers unions live client addresses with the latest answer, keeping the
// longer rendered expiry and client horizon per IP. Preserved entries fill the
// routing union before the answer, and entries beyond the bound share a
// 32-entry reserve with preserved entries first, so a stranded client address
// outranks replaceable current-answer spill. Duplicate IPs collapse before the
// split, including two reserve-only copies. Overflow is capped and only the
// live observed reserve plus the current answer is passed in, so resolved spill
// is replaced by the next answer instead of accumulating.
func mergeAnswers(preserved, fresh []Address) (out, overflow []Address, limited bool) {
	byIP := make(map[string]Address, len(preserved)+len(fresh))
	order := make([]string, 0, len(preserved)+len(fresh))
	for _, entries := range [][]Address{preserved, fresh} {
		for _, a := range entries {
			old, ok := byIP[a.IP]
			if !ok {
				order = append(order, a.IP)
				byIP[a.IP] = a
				continue
			}
			if a.ExpiresAt.After(old.ExpiresAt) {
				old.ExpiresAt = a.ExpiresAt
			}
			if a.observedUntil.After(old.observedUntil) {
				old.observedUntil = a.observedUntil
			}
			byIP[a.IP] = old
		}
	}
	out = make([]Address, 0, min(len(order), maxAddresses))
	for _, ip := range order {
		a := byIP[ip]
		if len(out) < maxAddresses {
			out = append(out, a)
			continue
		}
		if len(overflow) < maxAddresses {
			overflow = append(overflow, a)
		}
	}
	limited = len(order) > len(out)
	slices.SortFunc(out, compareAddressIP)
	return out, overflow, limited
}

func compareAddressIP(a, b Address) int { return strings.Compare(a.IP, b.IP) }

// SetError records a failed attempt while retaining still-valid answers.
func (c *Cache) SetError(name, message string) {
	c.SetErrorAt(name, message, c.now())
}

// SetErrorAt records a failed lookup unless a newer result has already landed.
// A failure for an unknown name takes the same priority admission as a live
// observation, because an explicitly requested attempt is still an attempt.
func (c *Cache) SetErrorAt(name, message string, receivedAt time.Time) {
	name = Normalize(name)
	if name == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; !ok {
		c.admitPriorityLocked(name, c.now())
	}
	c.setErrorLocked(Record{Name: name, Error: message, AttemptedAt: receivedAt})
}

// setErrorLocked applies a failed attempt; the caller holds mu and has made
// room for a new name.
func (c *Cache) setErrorLocked(a Record) uint64 {
	name := a.Name
	r := c.records[name]
	if a.AttemptedAt.Before(r.AttemptedAt) {
		return c.revision
	}
	r.Name = name
	r.Error = a.Error
	r.AttemptedAt = a.AttemptedAt
	r.ConsecutiveFailures = saturateFailureCount(r.ConsecutiveFailures)
	if r.Addresses == nil {
		r.Addresses = []Address{}
	}
	c.put(r)
	return c.revision
}

func saturateFailureCount(n int) int {
	if n < math.MaxInt {
		return n + 1
	}
	return math.MaxInt
}

// ResetBackoff clears consecutive failure counters across cached records so a
// configuration or resolver change retries previously failing domains at the
// floor interval without disturbing attempt timestamps or published revisions.
func (c *Cache) ResetBackoff() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for name, r := range c.records {
		if r.ConsecutiveFailures == 0 {
			continue
		}
		r.ConsecutiveFailures = 0
		c.records[name] = r
	}
}
