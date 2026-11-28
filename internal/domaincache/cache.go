// Package domaincache stores bounded, expiring DNS observations. It never
// decides which groups participate in routing; that remains the compiler's job.
package domaincache

import (
	"encoding/json"
	"github.com/miekg/dns"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxAddresses = 32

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
	mu      sync.Mutex
	now     func() time.Time
	records map[string]Record
	limited bool
}

// New creates an empty cache whose expiration decisions use now.
func New(now func() time.Time) *Cache { return &Cache{now: now, records: map[string]Record{}} }

// Normalize trims whitespace and one trailing dot, then lowercases the DNS name.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// put replaces a record and evicts the oldest attempt at the name limit; the caller holds mu.
func (c *Cache) put(r Record) {
	if _, ok := c.records[r.Name]; !ok && len(c.records) >= 4096 {
		var oldest string
		var when time.Time
		for name, v := range c.records {
			if oldest == "" || v.AttemptedAt.Before(when) {
				oldest = name
				when = v.AttemptedAt
			}
		}
		delete(c.records, oldest)
		c.limited = true
	}
	c.records[r.Name] = r
}

// Observe retains only the question's A/CNAME chain, bounded by 32 IPs and the shortest TTL.
// Client-observed addresses stay routable until their own expiry when a later
// answer no longer repeats them. Only device observations advance ObservedAt.
func (c *Cache) Observe(name string, m *dns.Msg, source string) {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return
	}
	name = Normalize(name)
	if name == "" {
		return
	}
	now := c.now()
	r := Record{Name: name, Source: source, CheckedAt: now, AttemptedAt: now, Addresses: []Address{}}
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
		c.SetError(name, "CNAME chain is cyclic or too long")
		return
	}
	unique := map[string]bool{}
	fresh := make([]Address, 0, maxAddresses)
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok || Normalize(a.Hdr.Name) != current {
			continue
		}
		life := min(ttl, a.Hdr.Ttl)
		ip := a.A.To4()
		if life == 0 || ip == nil || unique[ip.String()] {
			continue
		}
		unique[ip.String()] = true
		if len(fresh) >= maxAddresses {
			r.Limited = true
			continue
		}
		expires := now.Add(time.Duration(life) * time.Second)
		address := Address{IP: ip.String(), ExpiresAt: expires}
		if source == "observed" {
			address.observedUntil = expires
		}
		fresh = append(fresh, address)
		if r.AnswerExpiresAt.IsZero() || expires.Before(r.AnswerExpiresAt) {
			r.AnswerExpiresAt = expires
		}
		renew := expires.Add(-min(5*time.Second, time.Duration(life)*time.Second/2))
		if r.RenewAt.IsZero() || renew.Before(r.RenewAt) {
			r.RenewAt = renew
		}
	}
	r.HadAddresses = len(fresh) > 0
	c.mu.Lock()
	defer c.mu.Unlock()
	existing := c.records[name]
	preserved := []Address{}
	for _, a := range existing.Addresses {
		if a.observedUntil.After(now) {
			preserved = append(preserved, Address{IP: a.IP, ExpiresAt: a.observedUntil, observedUntil: a.observedUntil})
		}
	}
	var truncated bool
	r.Addresses, truncated = mergeAnswers(preserved, fresh)
	r.Limited = r.Limited || truncated
	if source == "observed" {
		r.ObservedAt = now
	} else {
		r.ObservedAt = existing.ObservedAt
	}
	c.put(r)
}

// mergeAnswers unions live client addresses with the latest answer, keeping the
// longer rendered expiry and client horizon per IP and prioritizing preserved
// entries when the address bound truncates the result.
func mergeAnswers(preserved, fresh []Address) ([]Address, bool) {
	byIP := make(map[string]Address, len(preserved)+len(fresh))
	order := make([]string, 0, len(preserved)+len(fresh))
	truncated := false
	for _, group := range [][]Address{preserved, fresh} {
		for _, a := range group {
			old, ok := byIP[a.IP]
			if !ok {
				if len(order) >= maxAddresses {
					truncated = true
					continue
				}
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
	out := make([]Address, 0, len(order))
	for _, ip := range order {
		out = append(out, byIP[ip])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, truncated
}

// SetError records a failed attempt while retaining still-valid answers.
func (c *Cache) SetError(name, message string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	name = Normalize(name)
	r := c.records[name]
	r.Name = name
	r.Error = message
	r.AttemptedAt = c.now()
	if r.Addresses == nil {
		r.Addresses = []Address{}
	}
	c.put(r)
}
func (c *Cache) pruneLocked() {
	now := c.now()
	for name, r := range c.records {
		live := make([]Address, 0, len(r.Addresses))
		for _, a := range r.Addresses {
			if a.ExpiresAt.After(now) {
				live = append(live, a)
			}
		}
		r.Addresses = live
		c.records[name] = r
	}
}

// Prune removes expired addresses while retaining name and attempt history.
func (c *Cache) Prune() { c.mu.Lock(); defer c.mu.Unlock(); c.pruneLocked() }

// Limited reports whether name-capacity eviction has occurred.
func (c *Cache) Limited() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.limited }

// Snapshot returns detached, sorted records with expired addresses removed; no names means all.
func (c *Cache) Snapshot(names []string) []Record {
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
	return out
}
