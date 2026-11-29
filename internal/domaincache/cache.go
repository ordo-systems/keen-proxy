// Package domaincache stores bounded, expiring DNS observations. It never
// decides which groups participate in routing; that remains the compiler's job.
package domaincache

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const maxAddresses = 32

// MaxRecords bounds the number of names the cache retains; the oldest attempt
// is evicted when a new name arrives at the limit.
const MaxRecords = 4096

// Address stores one IPv4 answer and its effective chain TTL expiration.
type Address struct {
	IP        string    `json:"ip"`
	ExpiresAt time.Time `json:"expires_at"`
	// observedUntil is the original client-observed expiry and the horizon for
	// preserving the IP across answers that no longer repeat it. ExpiresAt may
	// extend past it only while a current answer repeats the same IP.
	observedUntil time.Time
}

// Record keeps successful answers, latest attempt status, and device-observation time.
type Record struct {
	ObservedAt  time.Time `json:"observed_at"`
	Name        string    `json:"name"`
	Addresses   []Address `json:"addresses"`
	CheckedAt   time.Time `json:"checked_at"`
	AttemptedAt time.Time `json:"attempted_at"`
	Error       string    `json:"error,omitempty"`
	Source      string    `json:"source"`
	Limited     bool      `json:"limited,omitempty"`
	// HadAddresses describes the last successful answer even after pruning.
	// It is serialized only once a successful answer is known, so explicit
	// false distinguishes an empty answer from a name that never resolved.
	HadAddresses bool `json:"-"`
	// RenewAt is when the latest nonempty answer should be refreshed: its
	// earliest expiry minus min(5s, TTL/2). Preserved client addresses are
	// excluded so an old address cannot drive a tight refresh loop, while
	// Addresses remains the routing union. Routing ignores this field.
	RenewAt time.Time `json:"-"`
	// AnswerExpiresAt is the earliest expiry in the latest answer, not in the routing union.
	AnswerExpiresAt time.Time `json:"-"`
	// overflow keeps addresses the routing union dropped at the address bound.
	// Live client-observed entries come first and survive fresh answers until
	// a slot opens; current-answer entries after them are replaced by the next
	// answer. pruneLocked fills freed slots from here while they remain live,
	// so a healthy answer stays routable without another resolver query. It is
	// never serialized and never exceeds maxAddresses.
	overflow []Address
}

// MarshalJSON emits had_addresses for known successful answers, including an
// explicit false for an empty one, and omits it for names never resolved.
func (r Record) MarshalJSON() ([]byte, error) {
	type plain Record
	out := struct {
		plain
		HadAddresses *bool `json:"had_addresses,omitempty"`
	}{plain: plain(r)}
	if !r.CheckedAt.IsZero() {
		had := r.HadAddresses
		out.HadAddresses = &had
	}
	return json.Marshal(out)
}

// Cache synchronizes a bounded set of DNS observations using an injected clock.
type Cache struct {
	mu       sync.Mutex
	now      func() time.Time
	records  map[string]Record
	limited  bool
	revision uint64 // advances under mu whenever the routable IP projection changes
}

// New creates an empty cache whose expiration decisions use now.
func New(now func() time.Time) *Cache { return &Cache{now: now, records: map[string]Record{}} }

// Normalize trims whitespace and one trailing dot, then lowercases the DNS name.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// put replaces a record and evicts the oldest attempt at the name limit; the caller holds mu.
func (c *Cache) put(r Record) {
	if _, ok := c.records[r.Name]; !ok && len(c.records) >= MaxRecords {
		var oldest string
		var when time.Time
		for name, v := range c.records {
			if oldest == "" || v.AttemptedAt.Before(when) {
				oldest = name
				when = v.AttemptedAt
			}
		}
		if len(c.records[oldest].Addresses) != 0 {
			c.revision++
		}
		delete(c.records, oldest)
		c.limited = true
	}
	c.records[r.Name] = r
}

// Observe records an answer received now.
func (c *Cache) Observe(name string, m *dns.Msg, source string) {
	c.ObserveAt(name, m, source, c.now())
}

// ObserveAt retains only the question's A/CNAME chain, bounded by 32 IPs and
// the shortest TTL. TTLs expire from receivedAt, so a reply delayed behind a
// lock cannot be granted a fresh lifetime, and addresses already expired at
// commit are not published. Client-observed addresses stay routable until
// their own expiry when a later answer no longer repeats them. Only device
// observations advance ObservedAt. The returned revision identifies the
// resulting routable IP projection; lifetime-only refreshes do not advance it.
func (c *Cache) ObserveAt(name string, m *dns.Msg, source string, receivedAt time.Time) uint64 {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return 0
	}
	name = Normalize(name)
	if name == "" {
		return 0
	}
	now := c.now()
	r := Record{Name: name, Source: source, CheckedAt: receivedAt, AttemptedAt: receivedAt, Addresses: []Address{}}
	// Follow only the answer chain belonging to the question, regardless of RR order.
	current := name
	ttl := uint32(^uint32(0))
	seen := map[string]bool{}
	terminal := false
	for steps := 0; steps < 16 && !seen[current]; steps++ {
		seen[current] = true
		next := ""
		for _, rr := range m.Answer {
			if cn, ok := rr.(*dns.CNAME); ok && Normalize(cn.Hdr.Name) == current {
				next = Normalize(cn.Target)
				ttl = min(ttl, cn.Hdr.Ttl)
				break
			}
		}
		if next == "" {
			terminal = true
			break
		}
		current = next
	}
	if !terminal {
		c.SetErrorAt(name, "CNAME chain is cyclic or too long", receivedAt)
		return 0
	}
	unique := map[string]bool{}
	fresh := make([]Address, 0, maxAddresses)
	hadAnswer := false
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok || Normalize(a.Hdr.Name) != current {
			continue
		}
		life := min(ttl, a.Hdr.Ttl)
		ip := a.A.To4()
		if life == 0 || ip == nil {
			continue
		}
		text := ip.String()
		if unique[text] {
			continue
		}
		unique[text] = true
		hadAnswer = true
		expires := receivedAt.Add(time.Duration(life) * time.Second)
		if len(fresh) >= maxAddresses {
			r.Limited = r.Limited || expires.After(now)
			continue
		}
		if r.AnswerExpiresAt.IsZero() || expires.Before(r.AnswerExpiresAt) {
			r.AnswerExpiresAt = expires
		}
		renew := expires.Add(-min(5*time.Second, time.Duration(life)*time.Second/2))
		if r.RenewAt.IsZero() || renew.Before(r.RenewAt) {
			r.RenewAt = renew
		}
		if !expires.After(now) {
			continue
		}
		address := Address{IP: text, ExpiresAt: expires}
		if source == "observed" {
			address.observedUntil = expires
		}
		fresh = append(fresh, address)
	}
	r.HadAddresses = hadAnswer
	c.mu.Lock()
	defer c.mu.Unlock()
	existing := c.records[name]
	late := receivedAt.Before(existing.CheckedAt)
	if late && source != "observed" {
		return c.revision
	}
	now = c.now()
	if pruneRecord(&existing, now) {
		c.revision++
	}
	preserved := []Address{}
	for _, a := range existing.Addresses {
		if a.observedUntil.After(now) {
			preserved = append(preserved, Address{IP: a.IP, ExpiresAt: a.observedUntil, observedUntil: a.observedUntil})
		}
	}
	// Client addresses stranded in the reserve keep their original horizon so
	// successive fresh answers cannot crowd them out before a slot opens.
	for _, a := range existing.overflow {
		if a.observedUntil.After(now) {
			preserved = append(preserved, Address{IP: a.IP, ExpiresAt: a.observedUntil, observedUntil: a.observedUntil})
		}
	}
	before := existing.Addresses
	if late {
		// The client received these addresses even though another lookup
		// committed a newer answer first. Keep that answer's metadata.
		for _, a := range fresh {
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
		existing.Limited = existing.Limited || r.Limited || limited
		if receivedAt.After(existing.ObservedAt) {
			existing.ObservedAt = receivedAt
		}
		return c.putAnswer(existing, before)
	}
	// A later failure wins attempt status, but does not invalidate a
	// successful answer that arrived before it.
	if receivedAt.Before(existing.AttemptedAt) {
		r.AttemptedAt = existing.AttemptedAt
		r.Error = existing.Error
	}
	var limited bool
	r.Addresses, r.overflow, limited = mergeAnswers(preserved, fresh)
	r.Limited = r.Limited || limited
	if source == "observed" {
		r.ObservedAt = receivedAt
	} else {
		r.ObservedAt = existing.ObservedAt
	}
	pruneRecord(&r, now)
	return c.putAnswer(r, before)
}

// putAnswer records the address change before releasing the cache lock.
func (c *Cache) putAnswer(r Record, before []Address) uint64 {
	if membershipChanged(before, r.Addresses) {
		c.revision++
	}
	c.put(r)
	return c.revision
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
func (c *Cache) SetErrorAt(name, message string, receivedAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	name = Normalize(name)
	r := c.records[name]
	if receivedAt.Before(r.AttemptedAt) {
		return
	}
	r.Name = name
	r.Error = message
	r.AttemptedAt = receivedAt
	if r.Addresses == nil {
		r.Addresses = []Address{}
	}
	c.put(r)
}

// pruneRecord drops expired addresses and fills slots from the latest answer.
// The published and overflow slices are disjoint.
func pruneRecord(r *Record, now time.Time) bool {
	live := r.Addresses[:0]
	for _, a := range r.Addresses {
		if a.ExpiresAt.After(now) {
			live = append(live, a)
		}
	}
	pruned := len(live)
	kept := r.overflow[:0]
	for _, a := range r.overflow {
		if !a.ExpiresAt.After(now) {
			continue
		}
		if len(live) < maxAddresses {
			live = append(live, a)
		} else {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 {
		kept = nil
	}
	if len(live) != pruned {
		slices.SortFunc(live, compareAddressIP)
	}
	changed := pruned != len(r.Addresses) || len(live) != pruned
	r.Addresses = live
	r.overflow = kept
	return changed
}

func (c *Cache) pruneLocked() {
	now := c.now()
	for name, r := range c.records {
		if pruneRecord(&r, now) {
			c.revision++
		}
		c.records[name] = r
	}
}

// Prune removes expired addresses while retaining name and attempt history.
func (c *Cache) Prune() { c.mu.Lock(); defer c.mu.Unlock(); c.pruneLocked() }

// Limited reports whether name-capacity eviction has occurred.
func (c *Cache) Limited() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.limited }

// Size reports the number of retained names, including names any caller-side
// filter would omit from Snapshot results.
func (c *Cache) Size() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.records) }

// Retain drops records for which keep returns false. The predicate can protect
// names with unexpired client addresses, including ones still in reserve.
// It runs under the cache lock and must not call back into the cache.
func (c *Cache) Retain(keep func(name string, observedAt time.Time, liveClient bool) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for name, r := range c.records {
		if !keep(name, r.ObservedAt, liveClientAddress(r.Addresses, now) || liveClientAddress(r.overflow, now)) {
			if len(r.Addresses) != 0 {
				c.revision++
			}
			delete(c.records, name)
		}
	}
}

func liveClientAddress(addresses []Address, now time.Time) bool {
	for _, a := range addresses {
		if a.observedUntil.After(now) {
			return true
		}
	}
	return false
}

// Snapshot returns detached, sorted records with expired addresses removed; no names means all.
func (c *Cache) Snapshot(names []string) []Record {
	records, _ := c.SnapshotWithRevision(names)
	return records
}

// SnapshotWithRevision pairs the pruned records with their routable IP revision.
func (c *Cache) SnapshotWithRevision(names []string) ([]Record, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked()
	out := []Record{}
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[Normalize(n)] = true
	}
	for name, r := range c.records {
		if len(names) > 0 && !wanted[name] {
			continue
		}
		r.Addresses = append([]Address{}, r.Addresses...)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, c.revision
}
