package domaincache

import "time"

// put replaces a record. Callers admit a new name before storing it; the
// defensive branches keep the name bound if one ever skips admission.
func (c *Cache) put(r Record) {
	if _, ok := c.records[r.Name]; !ok {
		for len(c.records)+c.freeSlots >= MaxRecords && c.freeSlots > 0 {
			if !c.dropOldestFreeLocked() {
				break
			}
		}
		if len(c.records) >= MaxRecords {
			if oldest := c.oldestAttemptLocked(); oldest != "" {
				c.evictLocked(oldest)
			}
		}
	}
	c.records[r.Name] = r
	if c.nextExpiryKnown {
		c.noteRecordExpiryLocked(r)
	}
}

// Reserve admits one background lookup. A known name needs no capacity. An
// unknown name claims an unreserved free slot, or, when every slot is taken and
// allowEviction is set, promises one deterministic victim that no live client
// observation protects. A name is never promised twice.
func (c *Cache) Reserve(name string, allowEviction bool) (Reservation, bool) {
	name = Normalize(name)
	if name == "" {
		return Reservation{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.records[name]; ok {
		return Reservation{Name: name}, true
	}
	if _, ok := c.reservations[name]; ok {
		return Reservation{}, false
	}
	if len(c.records)+c.freeSlots < MaxRecords {
		p := c.newReservationLocked(name, "")
		c.freeSlots++
		return Reservation{Name: name, id: p.id}, true
	}
	if !allowEviction {
		return Reservation{}, false
	}
	victim := c.pickVictimLocked(c.now(), 0)
	if victim == "" {
		return Reservation{}, false
	}
	p := c.newReservationLocked(name, victim)
	c.victims[victim] = p.id
	return Reservation{Name: name, id: p.id, victim: victim}, true
}

// Release returns an unused promise. It is a no-op when the reservation was
// already consumed, revoked, or belongs to an older generation.
func (c *Cache) Release(res Reservation) {
	if res.Name == "" || res.id == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.reservations[res.Name]
	if !ok || p.id != res.id {
		return
	}
	c.dropReservationLocked(p)
}

// HasCapacity reports whether a new name can be stored without eviction.
func (c *Cache) HasCapacity() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.records)+c.freeSlots < MaxRecords
}

func (c *Cache) newReservationLocked(name, victim string) *reservation {
	c.nextID++
	p := &reservation{id: c.nextID, name: name, victim: victim}
	c.reservations[name] = p
	return p
}

// dropReservationLocked forgets a promise without touching records.
func (c *Cache) dropReservationLocked(p *reservation) {
	delete(c.reservations, p.name)
	if p.victim == "" {
		c.freeSlots--
		return
	}
	if c.victims[p.victim] == p.id {
		delete(c.victims, p.victim)
	}
}

func (c *Cache) dropOldestFreeLocked() bool {
	var oldest *reservation
	for _, p := range c.reservations {
		if p.victim == "" && (oldest == nil || p.id < oldest.id) {
			oldest = p
		}
	}
	if oldest == nil {
		return false
	}
	c.dropReservationLocked(oldest)
	return true
}

// consumeReservationLocked turns a promise into room for one new record. A
// slot that opened while the query was in flight is used before evicting the
// promised victim; a victim that became protected or disappeared is replaced
// by another eligible record; if none remains the promise is dropped and the
// attempt is refused.
func (c *Cache) consumeReservationLocked(res Reservation, now time.Time) bool {
	if res.id == 0 {
		return false
	}
	p, ok := c.reservations[res.Name]
	if !ok || p.id != res.id {
		return false
	}
	if p.victim == "" {
		delete(c.reservations, p.name)
		c.freeSlots--
		return true
	}
	// Retain or a priority insert may have opened an unreserved slot after the
	// probe started. Keep the promised victim and use that slot instead.
	if len(c.records)+c.freeSlots < MaxRecords {
		delete(c.victims, p.victim)
		delete(c.reservations, p.name)
		return true
	}
	victim := p.victim
	if !c.evictableLocked(victim, now, p.id) {
		victim = c.pickVictimLocked(now, p.id)
		if victim == "" {
			c.dropReservationLocked(p)
			return false
		}
	}
	if c.victims[p.victim] == p.id {
		delete(c.victims, p.victim)
	}
	delete(c.reservations, p.name)
	c.limited = true
	c.removeRecordLocked(victim)
	return true
}

// evictableLocked reports whether a background probe may replace name: the
// record must still exist, carry no live client address in either half, and
// not be promised to another reservation.
func (c *Cache) evictableLocked(name string, now time.Time, allowID uint64) bool {
	r, ok := c.records[name]
	if !ok {
		return false
	}
	if id := c.victims[name]; id != 0 && id != allowID {
		return false
	}
	return !liveClientAddress(r.Addresses, now) && !liveClientAddress(r.overflow, now)
}

// pickVictimLocked chooses the oldest eligible attempt deterministically by
// (AttemptedAt, name), skipping live client routes and promised records.
func (c *Cache) pickVictimLocked(now time.Time, allowID uint64) string {
	best := ""
	var bestAt time.Time
	for name, r := range c.records {
		if id := c.victims[name]; id != 0 && id != allowID {
			continue
		}
		if liveClientAddress(r.Addresses, now) || liveClientAddress(r.overflow, now) {
			continue
		}
		if best == "" || r.AttemptedAt.Before(bestAt) || (r.AttemptedAt.Equal(bestAt) && name < best) {
			best, bestAt = name, r.AttemptedAt
		}
	}
	return best
}

// admitPriorityLocked makes room for a live observation or explicit refresh.
// At the record limit, pickForcedVictimLocked chooses which record to displace.
func (c *Cache) admitPriorityLocked(name string, now time.Time) {
	if p, ok := c.reservations[name]; ok {
		c.dropReservationLocked(p)
	}
	if _, ok := c.records[name]; ok {
		return
	}
	for len(c.records)+c.freeSlots >= MaxRecords && c.freeSlots > 0 {
		if !c.dropOldestFreeLocked() {
			break
		}
	}
	if len(c.records) < MaxRecords {
		return
	}
	if victim := c.pickForcedVictimLocked(now); victim != "" {
		c.evictLocked(victim)
	}
}

// pickForcedVictimLocked returns the best record to drop when an insert cannot
// be refused. It orders: unpromised and unprotected, promised but unprotected
// (revoking the background promise), unpromised protected, then any. A live
// client route is displaced only when no non-protected record exists.
func (c *Cache) pickForcedVictimLocked(now time.Time) string {
	best := ""
	var bestAt time.Time
	var bestRank int
	for name, r := range c.records {
		protected := liveClientAddress(r.Addresses, now) || liveClientAddress(r.overflow, now)
		rank := forcedVictimRank(protected, c.victims[name] != 0)
		at := r.AttemptedAt
		if best == "" || rank < bestRank ||
			(rank == bestRank && (at.Before(bestAt) || (at.Equal(bestAt) && name < best))) {
			best, bestAt, bestRank = name, at, rank
		}
	}
	return best
}

// forcedVictimRank orders live client protection ahead of a background promise.
func forcedVictimRank(protected, promised bool) int {
	rank := 0
	if protected {
		rank = 2
	}
	if promised {
		rank++
	}
	return rank
}

func (c *Cache) oldestAttemptLocked() string {
	best := ""
	var bestAt time.Time
	for name, r := range c.records {
		if best == "" || r.AttemptedAt.Before(bestAt) || (r.AttemptedAt.Equal(bestAt) && name < best) {
			best, bestAt = name, r.AttemptedAt
		}
	}
	return best
}

// evictLocked drops a record for capacity and revokes the promise it backed.
func (c *Cache) evictLocked(name string) {
	if _, ok := c.records[name]; !ok {
		return
	}
	c.removeRecordLocked(name)
	c.limited = true
}

// removeRecordLocked drops a record and revokes any reservation that promised
// it, so a late background result cannot evict a second record.
func (c *Cache) removeRecordLocked(name string) {
	r, ok := c.records[name]
	if !ok {
		return
	}
	if len(r.Addresses) != 0 {
		c.revision++
	}
	delete(c.records, name)
	if len(c.records) == 0 {
		c.nextExpiry = time.Time{}
		c.hasExpiring = false
		c.nextExpiryKnown = true
	}
	id, promised := c.victims[name]
	if !promised {
		return
	}
	delete(c.victims, name)
	for rn, p := range c.reservations {
		if p.id == id {
			delete(c.reservations, rn)
			break
		}
	}
}
