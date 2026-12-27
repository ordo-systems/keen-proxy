// Package domaincache stores bounded, expiring DNS observations. It never
// decides which groups participate in routing; that remains the compiler's job.
package domaincache

import (
	"encoding/json"
	"strings"
	"sync"
	"time"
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
	// ConsecutiveFailures counts consecutive failed or empty answers for
	// scheduler retry backoff. It resets to zero when an answer carries at
	// least one address.
	ConsecutiveFailures int `json:"-"`
	// overflow keeps addresses the routing union dropped at the address bound.
	// Live client-observed entries come first and survive fresh answers until
	// a slot opens; current-answer entries after them are replaced by the next
	// answer. pruneLocked fills freed slots from here while they remain live,
	// so a healthy answer stays routable without another resolver query. It is
	// never serialized and never exceeds maxAddresses.
	overflow []Address
	// OpeningAt is the earliest expiry of a published address that would free
	// a slot for a still-live reserve address. It is computed on snapshot and
	// lets the scheduler publish the reserve before either address expires.
	OpeningAt time.Time `json:"-"`
	// OpeningUntil is the last instant a reserve address justified by
	// OpeningAt is still live. An opening write may be coalesced only while it
	// remains before this deadline.
	OpeningUntil time.Time `json:"-"`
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

// Reservation promises cache capacity for one background lookup. A positive
// reservation must be committed or released; the zero id means the name was
// already known and needs no capacity.
type Reservation struct {
	Name   string
	id     uint64
	victim string // record promised to this reservation when every slot was taken
}

// TakesSlot reports whether the reservation consumes capacity for an unknown name.
func (r Reservation) TakesSlot() bool { return r.id != 0 }

// reservation is the cache-side half of a Reservation.
type reservation struct {
	id     uint64
	name   string
	victim string // empty when a free slot is reserved
}

// Cache synchronizes a bounded set of DNS observations using an injected clock.
type Cache struct {
	mu       sync.Mutex
	now      func() time.Time
	records  map[string]Record
	limited  bool
	revision uint64 // advances under mu whenever the routable IP projection changes

	// reservations bound in-flight background lookups: records plus reserved
	// free slots never exceed MaxRecords, and one victim is promised to at most
	// one lookup. A live observation or explicit refresh takes priority and
	// revokes the promise it consumes.
	reservations map[string]*reservation
	victims      map[string]uint64 // victim name -> reservation id
	freeSlots    int
	nextID       uint64
	// promotions counts reserve addresses that expiry moved into the visible
	// set, one sequence number per promoting snapshot. It is a publication
	// signal separate from ordinary membership changes: the scheduler must
	// write these before either address expires, but an unrelated successful
	// answer must not force a full rule rebuild.
	promotions uint64
	// promotionLog records the earliest expiry for each unacknowledged
	// promotion batch. The daemon acknowledges a sequence after a successful
	// write so a status read cannot consume the deadline.
	promotionLog []promotion
	acknowledged uint64
	// nextExpiry is a lower bound on the earliest ExpiresAt across all
	// Addresses and overflow entries in records when nextExpiryKnown is true.
	// hasExpiring distinguishes an empty address set from a zero timestamp.
	nextExpiry      time.Time
	hasExpiring     bool
	nextExpiryKnown bool
}

// promotion is one batch of reserve addresses made visible by expiry.
type promotion struct {
	seq uint64
	at  time.Time // earliest expiry that needs publication
}

// Publication describes the visible IP change produced by one answer.
type Publication struct {
	Revision uint64
	// Deadline is the earliest expiry of an address this answer made newly
	// visible. It is zero when no address became visible, for example on a
	// failure or a lifetime-only refresh.
	Deadline time.Time
}

// New creates an empty cache whose expiration decisions use now.
func New(now func() time.Time) *Cache {
	return &Cache{now: now, records: map[string]Record{}, reservations: map[string]*reservation{}, victims: map[string]uint64{}}
}

// Normalize trims whitespace and one trailing dot, then lowercases the DNS name.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
