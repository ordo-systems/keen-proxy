package domaincache

import (
	"slices"
	"sort"
	"time"
)

// pruneRecord drops expired addresses and fills slots from the latest answer.
// The published and overflow slices are disjoint. promoted is the earliest
// expiry among reserve addresses that moved into the visible set; zero means
// nothing was promoted. Such an address needs publication before it expires.
func pruneRecord(r *Record, now time.Time) (changed bool, promoted time.Time) {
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
			promoted = earlierDeadline(promoted, a.ExpiresAt)
		} else {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 {
		kept = nil
	}
	added := len(live) != pruned
	if added {
		slices.SortFunc(live, compareAddressIP)
	}
	changed = pruned != len(r.Addresses) || added
	r.Addresses = live
	r.overflow = kept
	return changed, promoted
}

func (c *Cache) pruneLocked(now time.Time) {
	if c.nextExpiryKnown && (!c.hasExpiring || now.Before(c.nextExpiry)) {
		return
	}
	var promoted time.Time
	c.nextExpiry = time.Time{}
	c.hasExpiring = false
	for name, r := range c.records {
		changed, at := pruneRecord(&r, now)
		if changed {
			c.revision++
		}
		if !at.IsZero() && (promoted.IsZero() || at.Before(promoted)) {
			promoted = at
		}
		c.noteRecordExpiryLocked(r)
		c.records[name] = r
	}
	c.nextExpiryKnown = true
	c.recordPromotionsLocked(promoted)
}

func (c *Cache) noteRecordExpiryLocked(r Record) {
	for _, a := range r.Addresses {
		if !c.hasExpiring || a.ExpiresAt.Before(c.nextExpiry) {
			c.nextExpiry = a.ExpiresAt
			c.hasExpiring = true
		}
	}
	for _, a := range r.overflow {
		if !c.hasExpiring || a.ExpiresAt.Before(c.nextExpiry) {
			c.nextExpiry = a.ExpiresAt
			c.hasExpiring = true
		}
	}
}

// recordPromotionsLocked remembers one unacknowledged promotion batch. The
// daemon acknowledges the sequence after a successful write, so an external
// snapshot cannot consume the publication deadline.
func (c *Cache) recordPromotionsLocked(at time.Time) {
	if at.IsZero() {
		return
	}
	c.promotions++
	c.promotionLog = append(c.promotionLog, promotion{seq: c.promotions, at: at})
	if len(c.promotionLog) > 64 {
		merged := c.promotionLog[0]
		for _, p := range c.promotionLog[1:33] {
			if p.at.Before(merged.at) {
				merged.at = p.at
			}
			merged.seq = p.seq
		}
		c.promotionLog = append([]promotion{merged}, c.promotionLog[33:]...)
	}
}

// AcknowledgePromotions drops deadlines for promotions written by the rule
// files. It is called after a successful write or an equal fingerprint; a
// failed write must not acknowledge them.
func (c *Cache) AcknowledgePromotions(seq uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if seq <= c.acknowledged {
		return
	}
	c.acknowledged = seq
	live := c.promotionLog[:0]
	for _, p := range c.promotionLog {
		if p.seq > seq {
			live = append(live, p)
		}
	}
	if len(live) == 0 {
		c.promotionLog = nil
		return
	}
	c.promotionLog = live
}

// Prune removes expired addresses while retaining name and attempt history.
func (c *Cache) Prune() { c.mu.Lock(); defer c.mu.Unlock(); c.pruneLocked(c.now()) }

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
			c.removeRecordLocked(name)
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

// Projection is a pruned cache view with its routable revision and the
// publication deadlines for reserve promotions.
type Projection struct {
	Records    []Record
	Revision   uint64
	Promotions uint64
	// PromotionDeadline is the earliest expiry among promoted addresses whose
	// sequence the daemon has not acknowledged yet.
	PromotionDeadline time.Time
}

// SnapshotWithRevision pairs the pruned records with their routable IP revision.
// Each record also reports when its next visible expiry could publish a live
// reserve address, so the caller can publish before either side expires.
func (c *Cache) SnapshotWithRevision(names []string) ([]Record, uint64) {
	p := c.Projection(names)
	return p.Records, p.Revision
}

// Projection returns the pruned records and the publication counters observed
// under one lock.
func (c *Cache) Projection(names []string) Projection {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.pruneLocked(now)
	out := []Record{}
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[Normalize(n)] = true
	}
	var promotionDeadline time.Time
	for _, p := range c.promotionLog {
		if promotionDeadline.IsZero() || p.at.Before(promotionDeadline) {
			promotionDeadline = p.at
		}
	}
	for name, r := range c.records {
		if len(names) > 0 && !wanted[name] {
			continue
		}
		r.Addresses = append([]Address{}, r.Addresses...)
		r.OpeningAt, r.OpeningUntil = recordOpening(r, now)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return Projection{Records: out, Revision: c.revision, Promotions: c.promotions, PromotionDeadline: promotionDeadline}
}

// Deadlines reports when publication work is next due without carrying the
// records, so an idle scheduler can decide whether to act without copying and
// sorting the cache. OpeningAt and OpeningUntil mirror the nearest Projection
// opening window; PromotionDeadline is the earliest unacknowledged reserve
// promotion.
type Deadlines struct {
	PromotionDeadline time.Time
	OpeningAt         time.Time
	OpeningUntil      time.Time
}

// PublicationState prunes expired addresses and returns the current routable
// revision and reserve-promotion sequence without copying or sorting records.
func (c *Cache) PublicationState() (revision, promotions uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(c.now())
	return c.revision, c.promotions
}

// ScheduleEntry carries the per-record scheduling metadata needed by the
// background refresh scheduler without copying address slices or sorting records.
type ScheduleEntry struct {
	ObservedAt          time.Time
	AttemptedAt         time.Time
	Error               string
	HadAddresses        bool
	RenewAt             time.Time
	AnswerExpiresAt     time.Time
	ConsecutiveFailures int
}

// ScheduleEntry extracts the scheduling metadata from a full Record.
func (r Record) ScheduleEntry() ScheduleEntry {
	return ScheduleEntry{
		ObservedAt:          r.ObservedAt,
		AttemptedAt:         r.AttemptedAt,
		Error:               r.Error,
		HadAddresses:        r.HadAddresses,
		RenewAt:             r.RenewAt,
		AnswerExpiresAt:     r.AnswerExpiresAt,
		ConsecutiveFailures: r.ConsecutiveFailures,
	}
}

// ScheduleMetadata returns scheduling metadata and publication deadlines for
// records accepted by match under one lock. A nil match accepts every name.
// Records and address slices are never copied, and match must not call back
// into the cache.
func (c *Cache) ScheduleMetadata(match func(name string) bool) (map[string]ScheduleEntry, Deadlines) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.pruneLocked(now)
	var deadlines Deadlines
	for _, p := range c.promotionLog {
		deadlines.PromotionDeadline = earlierDeadline(deadlines.PromotionDeadline, p.at)
	}
	entries := make(map[string]ScheduleEntry, len(c.records))
	for name, r := range c.records {
		if match != nil && !match(name) {
			continue
		}
		entries[name] = r.ScheduleEntry()
		at, until := recordOpening(r, now)
		if at.IsZero() {
			continue
		}
		deadlines.OpeningAt = earlierDeadline(deadlines.OpeningAt, at)
		deadlines.OpeningUntil = earlierDeadline(deadlines.OpeningUntil, until)
	}
	return entries, deadlines
}

// DeadlineMetadata reads Deadlines for names accepted by match under one lock
// and prunes expired addresses, so a promotion that just became visible is
// reported even when no caller builds a full projection. A nil match accepts
// every name. Records and address slices are never copied, and match must not
// call back into the cache.
func (c *Cache) DeadlineMetadata(match func(name string) bool) Deadlines {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.pruneLocked(now)
	var out Deadlines
	for _, p := range c.promotionLog {
		out.PromotionDeadline = earlierDeadline(out.PromotionDeadline, p.at)
	}
	for name, r := range c.records {
		if match != nil && !match(name) {
			continue
		}
		at, until := recordOpening(r, now)
		if at.IsZero() {
			continue
		}
		out.OpeningAt = earlierDeadline(out.OpeningAt, at)
		out.OpeningUntil = earlierDeadline(out.OpeningUntil, until)
	}
	return out
}

// earlierDeadline keeps the earliest deadline, treating zero current as unset.
// The candidate is a known deadline.
func earlierDeadline(current, candidate time.Time) time.Time {
	if current.IsZero() || candidate.Before(current) {
		return candidate
	}
	return current
}

// recordOpening reports the earliest expiry of a published address that frees
// a slot while some reserve address is still live, plus the earliest expiry
// among reserve entries that could be promoted at that opening. A reserve
// expiring at the same time or earlier is not publishable at that opening, and
// a later opening cannot help it either, so only the nearest expiry needs
// checking. The second value bounds how long the write may be coalesced: every
// reserve that can be promoted at the opening lives at least until it.
func recordOpening(r Record, now time.Time) (at, until time.Time) {
	at = firstReserveOpening(r.Addresses, r.overflow, now)
	if at.IsZero() {
		return time.Time{}, time.Time{}
	}
	for _, a := range r.overflow {
		if a.ExpiresAt.After(at) && (until.IsZero() || a.ExpiresAt.Before(until)) {
			until = a.ExpiresAt
		}
	}
	if until.IsZero() {
		return time.Time{}, time.Time{}
	}
	return at, until
}

// firstReserveOpening finds the earliest visible expiry strictly before at
// least one live reserve expiry.
func firstReserveOpening(visible, reserve []Address, now time.Time) time.Time {
	var last time.Time
	for _, a := range reserve {
		if a.ExpiresAt.After(now) && a.ExpiresAt.After(last) {
			last = a.ExpiresAt
		}
	}
	if last.IsZero() {
		return time.Time{}
	}
	var at time.Time
	for _, a := range visible {
		if a.ExpiresAt.After(now) && a.ExpiresAt.Before(last) && (at.IsZero() || a.ExpiresAt.Before(at)) {
			at = a.ExpiresAt
		}
	}
	return at
}
