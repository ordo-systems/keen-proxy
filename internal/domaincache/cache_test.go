package domaincache

import (
	"encoding/json"
	"fmt"
	"github.com/miekg/dns"
	"sync"
	"testing"
	"time"
)

func answer(lines ...string) *dns.Msg {
	m := new(dns.Msg)
	for _, s := range lines {
		r, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		m.Answer = append(m.Answer, r)
	}
	return m
}

func TestObserveCNAMEExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	c.Observe("www.example.com", answer("www.example.com. 10 IN CNAME cdn.example.net.", "cdn.example.net. 60 IN A 203.0.113.1", "unrelated.test. 90 IN A 203.0.113.2"), "observed")
	r := c.Snapshot(nil)
	if len(r) != 1 || len(r[0].Addresses) != 1 || r[0].Addresses[0].IP != "203.0.113.1" || !r[0].Addresses[0].ExpiresAt.Equal(now.Add(10*time.Second)) {
		t.Fatalf("%+v", r)
	}
	c.SetError("www.example.com", "timeout")
	now = now.Add(11 * time.Second)
	if r = c.Snapshot(nil); len(r[0].Addresses) != 0 || !r[0].HadAddresses || r[0].Error != "timeout" {
		t.Fatalf("%+v", r)
	}
}

func TestZeroTTLAndRefresh(t *testing.T) {
	c := New(time.Now)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.1"), "manual")
	c.Observe("example.com", answer("example.com. 0 IN A 203.0.113.2"), "manual")
	if r := c.Snapshot(nil)[0]; len(r.Addresses) != 0 || r.HadAddresses {
		t.Fatalf("zero-TTL answer reported usable addresses: %+v", r)
	}
}

func TestLimitsAndEviction(t *testing.T) {
	c := New(time.Now)
	m := answer()
	for i := 1; i < 40; i++ {
		r, _ := dns.NewRR(fmt.Sprintf("example.com. 60 IN A 203.0.113.%d", i))
		m.Answer = append(m.Answer, r)
	}
	c.Observe("example.com", m, "manual")
	if len(c.Snapshot(nil)[0].Addresses) != 32 || !c.Snapshot(nil)[0].Limited {
		t.Fatal("address limit")
	}
	for i := range MaxRecords + 4 {
		c.SetError(fmt.Sprintf("%d.example.com", i), "timeout")
	}
	if len(c.Snapshot(nil)) != MaxRecords || c.Size() != MaxRecords || !c.Limited() {
		t.Fatal("name limit")
	}
}

func TestObserveConcurrent(t *testing.T) {
	c := New(time.Now)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.1"), "observed")
				c.Snapshot(nil)
				c.Prune()
			}
		}()
	}
	wg.Wait()
}

func TestCNAMECycleIsNotAnAddress(t *testing.T) {
	c := New(time.Now)
	c.Observe("a.test", answer("a.test. 60 IN CNAME b.test.", "b.test. 60 IN CNAME a.test.", "a.test. 60 IN A 203.0.113.1"), "observed")
	if len(c.Snapshot(nil)[0].Addresses) != 0 {
		t.Fatal("cyclic answer learned an IP")
	}
}

func TestServiceRefreshDoesNotCountAsObservation(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	m := answer("example.com. 60 IN A 203.0.113.1")
	c.Observe("example.com", m, "observed")
	observed := now
	now = now.Add(time.Minute)
	c.Observe("example.com", m, "resolved")
	r := c.Snapshot(nil)[0]
	if !r.ObservedAt.Equal(observed) || !r.CheckedAt.Equal(now) {
		t.Fatal(r)
	}
}

func addressExpiry(r Record, ip string) (time.Time, bool) {
	for _, a := range r.Addresses {
		if a.IP == ip {
			return a.ExpiresAt, true
		}
	}
	return time.Time{}, false
}

func TestRefreshPreservesClientAddressUntilExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.10"), "resolved")
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != 2 {
		t.Fatalf("refresh dropped a live client address: %+v", r)
	}
	if exp, ok := addressExpiry(r, "203.0.113.9"); !ok || !exp.Equal(time.Unix(1004, 0)) {
		t.Fatalf("client address expiry changed: %+v", r)
	}
	if exp, ok := addressExpiry(r, "203.0.113.10"); !ok || !exp.Equal(time.Unix(1006, 0)) {
		t.Fatalf("fresh address expiry wrong: %+v", r)
	}
	if !r.RenewAt.Equal(time.Unix(1004, 0)) {
		t.Fatalf("renewal should follow the latest answer: %+v", r)
	}
	now = time.Unix(1004, 0)
	r = c.Snapshot(nil)[0]
	if _, ok := addressExpiry(r, "203.0.113.9"); ok {
		t.Fatalf("client address outlived its original TTL: %+v", r)
	}
	if _, ok := addressExpiry(r, "203.0.113.10"); !ok {
		t.Fatalf("fresh address dropped early: %+v", r)
	}
}

func TestRepeatedServiceAnswerDoesNotExtendClientPreservation(t *testing.T) {
	now := time.Unix(8000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 58 IN A 203.0.113.9"), "resolved")
	if exp, _ := addressExpiry(c.Snapshot(nil)[0], "203.0.113.9"); !exp.Equal(time.Unix(8060, 0)) {
		t.Fatalf("current answer should render its own expiry, got %v", exp)
	}
	now = now.Add(time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.10"), "resolved")
	r := c.Snapshot(nil)[0]
	if exp, ok := addressExpiry(r, "203.0.113.9"); !ok || !exp.Equal(time.Unix(8004, 0)) {
		t.Fatalf("preserved client address kept an extended expiry: %+v", r)
	}
	now = time.Unix(8004, 0)
	if _, ok := addressExpiry(c.Snapshot(nil)[0], "203.0.113.9"); ok {
		t.Fatal("client address outlived its original observation")
	}
}

func TestClientAnswerPreservesLiveClientAddress(t *testing.T) {
	now := time.Unix(9000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.10"), "observed")
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != 2 {
		t.Fatalf("client observation dropped a live client address: %+v", r)
	}
	if exp, _ := addressExpiry(r, "203.0.113.9"); !exp.Equal(time.Unix(9004, 0)) {
		t.Fatalf("client address expiry changed: %v", exp)
	}
	now = time.Unix(9004, 0)
	if _, ok := addressExpiry(c.Snapshot(nil)[0], "203.0.113.9"); ok {
		t.Fatal("client address outlived its original observation")
	}
}

func TestEmptyRefreshRetainsClientAddress(t *testing.T) {
	now := time.Unix(2000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 8 IN A 203.0.113.9"), "observed")
	now = now.Add(3 * time.Second)
	c.Observe("example.com", answer(), "resolved")
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != 1 || r.HadAddresses || !r.RenewAt.IsZero() {
		t.Fatalf("empty answer state: %+v", r)
	}
	if exp, ok := addressExpiry(r, "203.0.113.9"); !ok || !exp.Equal(time.Unix(2008, 0)) {
		t.Fatalf("client address not retained: %+v", r)
	}
	c.SetError("example.com", "timeout")
	r = c.Snapshot(nil)[0]
	if len(r.Addresses) != 1 || r.Error != "timeout" || r.HadAddresses {
		t.Fatalf("error dropped the retained address: %+v", r)
	}
	now = time.Unix(2008, 0)
	if len(c.Snapshot(nil)[0].Addresses) != 0 {
		t.Fatal("retained address outlived its original TTL")
	}
}

func TestRenewAtIgnoresPreservedAddress(t *testing.T) {
	now := time.Unix(4000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 300 IN A 203.0.113.10"), "resolved")
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != 2 {
		t.Fatalf("union missing: %+v", r)
	}
	if want := now.Add(295 * time.Second); !r.RenewAt.Equal(want) {
		t.Fatalf("preserved address drove renewal: want %v got %v", want, r.RenewAt)
	}
}

func TestRenewAtUsesShortestMixedTTL(t *testing.T) {
	now := time.Unix(5000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.1", "example.com. 300 IN A 203.0.113.2"), "observed")
	if got, want := c.Snapshot(nil)[0].RenewAt, now.Add(2*time.Second); !got.Equal(want) {
		t.Fatalf("want %v got %v", want, got)
	}
}

func TestUnionBoundKeepsClientAddresses(t *testing.T) {
	now := time.Unix(6000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.1", "example.com. 60 IN A 203.0.113.2"), "observed")
	m := answer()
	for i := 10; i < 41; i++ {
		r, _ := dns.NewRR(fmt.Sprintf("example.com. 60 IN A 203.0.113.%d", i))
		m.Answer = append(m.Answer, r)
	}
	now = now.Add(time.Second)
	c.Observe("example.com", m, "resolved")
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != maxAddresses || !r.Limited {
		t.Fatalf("union bound not enforced: %d %v", len(r.Addresses), r.Limited)
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if _, ok := addressExpiry(r, ip); !ok {
			t.Fatalf("client address %s lost to the bound: %+v", ip, r)
		}
	}
}

func TestObserveAtCommitUsesReceiptExpiry(t *testing.T) {
	received := time.Unix(10000, 0)
	now := received
	c := New(func() time.Time { return now })
	now = received.Add(2 * time.Second)
	c.ObserveAt("example.com", answer("example.com. 4 IN A 203.0.113.1"), "resolved", received)
	r := c.Snapshot(nil)[0]
	if exp, ok := addressExpiry(r, "203.0.113.1"); !ok || !exp.Equal(received.Add(4*time.Second)) {
		t.Fatalf("expiry did not start at receipt: %+v", r)
	}
	if !r.RenewAt.Equal(received.Add(2 * time.Second)) {
		t.Fatalf("renewal did not start at receipt: %v", r.RenewAt)
	}
}

func TestObserveAtDropsReplyExpiredBeforeCommit(t *testing.T) {
	received := time.Unix(11000, 0)
	now := received
	c := New(func() time.Time { return now })
	now = received.Add(2 * time.Second)
	c.ObserveAt("example.com", answer("example.com. 1 IN A 203.0.113.1"), "observed", received)
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != 0 {
		t.Fatalf("expired reply was published: %+v", r)
	}
	if !r.HadAddresses || !r.RenewAt.Equal(received.Add(500*time.Millisecond)) || !r.AnswerExpiresAt.Equal(received.Add(time.Second)) {
		t.Fatalf("expired reply metadata lost: %+v", r)
	}
}

func TestLateResultDoesNotReplaceNewerAnswer(t *testing.T) {
	older := time.Unix(12000, 0)
	newer := older.Add(2 * time.Second)
	c := New(func() time.Time { return newer })
	c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.2"), "resolved", newer)
	c.ObserveAt("example.com", answer("example.com. 1 IN A 203.0.113.1"), "resolved", older)
	c.SetErrorAt("example.com", "timeout", older.Add(time.Second))
	r := c.Snapshot(nil)[0]
	if r.Error != "" || !r.AttemptedAt.Equal(newer) || len(r.Addresses) != 1 || r.Addresses[0].IP != "203.0.113.2" {
		t.Fatalf("late result replaced the newer answer: %+v", r)
	}
}

func TestLateClientObservationRetainsAddressWithoutReplacingNewerAnswer(t *testing.T) {
	older := time.Unix(12500, 0)
	newer := older.Add(2 * time.Second)
	c := New(func() time.Time { return newer })
	c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.2"), "resolved", newer)
	c.ObserveAt("example.com", answer("example.com. 10 IN A 203.0.113.1"), "observed", older)
	r := c.Snapshot(nil)[0]
	expiry, ok := addressExpiry(r, "203.0.113.1")
	if len(r.Addresses) != 2 || !ok || !expiry.Equal(older.Add(10*time.Second)) ||
		!r.ObservedAt.Equal(older) || !r.CheckedAt.Equal(newer) || !r.RenewAt.Equal(newer.Add(25*time.Second)) {
		t.Fatalf("late client observation lost an address or replaced newer metadata: %+v", r)
	}
}

func TestLateSuccessRetainsAddressAlongsideNewerError(t *testing.T) {
	received := time.Unix(13000, 0)
	failedAt := received.Add(time.Second)
	c := New(func() time.Time { return failedAt })
	c.SetErrorAt("example.com", "timeout", failedAt)
	c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.2"), "resolved", received)
	r := c.Snapshot(nil)[0]
	expiry, ok := addressExpiry(r, "203.0.113.2")
	if r.Error != "timeout" || !r.AttemptedAt.Equal(failedAt) || !r.CheckedAt.Equal(received) ||
		!ok || !expiry.Equal(received.Add(30*time.Second)) {
		t.Fatalf("out-of-order result lost the live address or latest attempt: %+v", r)
	}
}

func TestDiscardedAddressDoesNotDriveRenewal(t *testing.T) {
	now := time.Unix(14000, 0)
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses+1)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("example.com. 300 IN A 198.51.100.%d", i))
	}
	lines = append(lines, "example.com. 1 IN A 203.0.113.1")
	c.Observe("example.com", answer(lines...), "resolved")
	r := c.Snapshot(nil)[0]
	if !r.Limited || len(r.Addresses) != maxAddresses || !r.RenewAt.Equal(now.Add(295*time.Second)) {
		t.Fatalf("address outside the cap affected the renewal: %+v", r)
	}
}

func TestNewAnswerKeepsClientAddressFromFreedOverflowSlot(t *testing.T) {
	now := time.Unix(15000, 0)
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("example.com. 4 IN A 198.51.100.%d", i))
	}
	c.Observe("example.com", answer(lines...), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 30 IN A 203.0.113.1"), "observed")
	wantExpiry := now.Add(30 * time.Second)
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.2"), "resolved")
	r := c.Snapshot(nil)[0]
	if expiry, ok := addressExpiry(r, "203.0.113.1"); !ok || !expiry.Equal(wantExpiry) {
		t.Fatalf("new answer lost the client address from the freed slot: %+v", r)
	}
}

func TestLatestAnswerFillsSlotsAfterPreservedExpiry(t *testing.T) {
	start := time.Unix(20000, 0)
	now := start
	c := New(func() time.Time { return now })
	full := answer()
	for i := 1; i <= maxAddresses; i++ {
		rr, err := dns.NewRR(fmt.Sprintf("example.com. 4 IN A 198.51.100.%d", i))
		if err != nil {
			t.Fatal(err)
		}
		full.Answer = append(full.Answer, rr)
	}
	c.ObserveAt("example.com", full, "observed", start)
	now = start.Add(2 * time.Second)
	c.ObserveAt("example.com", answer("example.com. 300 IN A 203.0.113.1"), "resolved", now)
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != maxAddresses || !r.Limited {
		t.Fatalf("preserved set did not fill the bound: %+v", r)
	}
	if _, ok := addressExpiry(r, "203.0.113.1"); ok {
		t.Fatalf("new answer exceeded the routing bound: %+v", r)
	}
	if exp, _ := addressExpiry(r, "198.51.100.1"); !exp.Equal(start.Add(4 * time.Second)) {
		t.Fatalf("client expiry moved: %v", exp)
	}
	now = start.Add(4 * time.Second)
	r = c.Snapshot(nil)[0]
	if len(r.Addresses) != 1 {
		t.Fatalf("freed slots not filled from the latest answer: %+v", r)
	}
	if !r.HadAddresses || !r.RenewAt.Equal(start.Add(297*time.Second)) {
		t.Fatalf("current-answer metadata lost: %+v", r)
	}
	if exp, ok := addressExpiry(r, "203.0.113.1"); !ok || !exp.Equal(start.Add(302*time.Second)) {
		t.Fatalf("backed address expiry wrong: %+v", r)
	}
	now = start.Add(302 * time.Second)
	if len(c.Snapshot(nil)[0].Addresses) != 0 {
		t.Fatal("backed address outlived its answer")
	}
}

func TestJSONDistinguishesEmptyFromNeverResolved(t *testing.T) {
	now := time.Unix(7000, 0)
	c := New(func() time.Time { return now })
	c.SetError("never.test", "timeout")
	c.Observe("empty.test", answer(), "observed")
	c.Observe("full.test", answer("full.test. 60 IN A 203.0.113.1"), "observed")
	for _, r := range c.Snapshot(nil) {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["renew_at"]; ok {
			t.Fatalf("RenewAt leaked into JSON: %s", raw)
		}
		had, ok := fields["had_addresses"]
		switch r.Name {
		case "never.test":
			if ok {
				t.Fatalf("never-resolved name claimed an answer: %s", raw)
			}
		case "empty.test":
			if !ok || string(had) != "false" {
				t.Fatalf("empty answer not explicit: %s", raw)
			}
		case "full.test":
			if !ok || string(had) != "true" {
				t.Fatalf("nonempty answer missing: %s", raw)
			}
		}
	}
}

func recordIPCount(r Record, ip string) int {
	n := 0
	for _, a := range r.Addresses {
		if a.IP == ip {
			n++
		}
	}
	for _, a := range r.overflow {
		if a.IP == ip {
			n++
		}
	}
	return n
}

func overflowAddress(r Record, ip string) (Address, bool) {
	for _, a := range r.overflow {
		if a.IP == ip {
			return a, true
		}
	}
	return Address{}, false
}

// A successful refresh landing before any stale slot expires must not discard
// a client address held in the reserve. The client horizon also must not be
// extended by a resolved answer that happens to repeat the same IP.
func TestRefreshBeforeSlotOpensKeepsClientOverflow(t *testing.T) {
	start := time.Unix(30000, 0)
	now := start
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("example.com. 4 IN A 198.51.100.%d", i))
	}
	revision := c.ObserveAt("example.com", answer(lines...), "observed", start)
	now = start.Add(time.Second)
	if c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.1"), "observed", now) != revision {
		t.Fatal("a reserve-only address counted as a routable membership change")
	}
	r := c.Snapshot(nil)[0]
	if a, ok := overflowAddress(r, "203.0.113.1"); !ok || !a.ExpiresAt.Equal(start.Add(31*time.Second)) {
		t.Fatalf("client observation missing from the reserve: %+v", r)
	}

	now = start.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.1", "example.com. 60 IN A 203.0.113.2"), "resolved")
	r = c.Snapshot(nil)[0]
	if len(r.Addresses) != maxAddresses || len(r.overflow) > maxAddresses {
		t.Fatalf("reserve bound broken: %d published, %d reserved", len(r.Addresses), len(r.overflow))
	}
	a, ok := overflowAddress(r, "203.0.113.1")
	if !ok || !a.ExpiresAt.Equal(start.Add(62*time.Second)) || !a.observedUntil.Equal(start.Add(31*time.Second)) {
		t.Fatalf("repeated current answer did not keep the client horizon distinct: %+v", r)
	}
	if recordIPCount(r, "203.0.113.1") != 1 {
		t.Fatalf("client IP duplicated across published and reserve: %+v", r)
	}

	now = start.Add(3 * time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.3"), "resolved")
	r = c.Snapshot(nil)[0]
	if a, ok = overflowAddress(r, "203.0.113.1"); !ok || !a.ExpiresAt.Equal(start.Add(31*time.Second)) {
		t.Fatalf("client address lost its original horizon after the answer stopped repeating it: %+v", r)
	}
	if recordIPCount(r, "203.0.113.2") != 0 {
		t.Fatalf("superseded resolved spill survived a fresh answer: %+v", r)
	}

	now = start.Add(4 * time.Second)
	c.Retain(func(_ string, _ time.Time, liveClient bool) bool { return liveClient })
	records := c.Snapshot(nil)
	if len(records) != 1 {
		t.Fatalf("retention dropped a live client address still in reserve: %+v", records)
	}
	r = records[0]
	expiry, ok := addressExpiry(r, "203.0.113.1")
	if !ok || !expiry.Equal(start.Add(31*time.Second)) {
		t.Fatalf("client address was not promoted when slots opened: %+v", r)
	}
	if _, ok := addressExpiry(r, "203.0.113.3"); !ok {
		t.Fatalf("current answer lost its promoted slot: %+v", r)
	}
}

// The observed reserve outranks replaceable current-answer spill in the shared
// 32-entry reserve, and duplicates collapse before the split.
func TestReservePrioritizesObservedOverflow(t *testing.T) {
	start := time.Unix(40000, 0)
	now := start
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("example.com. 100 IN A 198.51.100.%d", i))
	}
	c.Observe("example.com", answer(lines...), "observed")
	client := []string{}
	for i := 1; i <= 5; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		client = append(client, ip)
		now = start.Add(time.Duration(i) * time.Second)
		c.Observe("example.com", answer(fmt.Sprintf("example.com. 200 IN A %s", ip)), "observed")
	}
	now = start.Add(6 * time.Second)
	m := answer()
	for i := 1; i <= maxAddresses; i++ {
		rr, err := dns.NewRR(fmt.Sprintf("example.com. 100 IN A 192.0.2.%d", i))
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	c.Observe("example.com", m, "resolved")
	r := c.Snapshot(nil)[0]
	if len(r.Addresses) != maxAddresses || len(r.overflow) != maxAddresses || !r.Limited {
		t.Fatalf("reserve bound not enforced: %d published, %d reserved, limited=%v", len(r.Addresses), len(r.overflow), r.Limited)
	}
	for i, ip := range client {
		if recordIPCount(r, ip) != 1 {
			t.Fatalf("observed overflow %s lost or duplicated: %+v", ip, r)
		}
		if r.overflow[i].IP != ip {
			t.Fatalf("observed reserve order changed: %+v", r.overflow)
		}
	}
	if recordIPCount(r, "192.0.2.27") != 1 {
		t.Fatalf("resolved spill did not fill the remaining reserve: %+v", r)
	}
	if recordIPCount(r, "192.0.2.28") != 0 {
		t.Fatalf("resolved spill exceeded the shared reserve: %+v", r)
	}
}

// A late client observation must merge with the reserve, keep the longer client
// horizon, and never duplicate an IP that already sits there.
func TestLateObservationKeepsOverflowHorizonWithoutDuplicate(t *testing.T) {
	start := time.Unix(45000, 0)
	now := start
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("example.com. 4 IN A 198.51.100.%d", i))
	}
	c.Observe("example.com", answer(lines...), "observed")
	now = start.Add(time.Second)
	c.Observe("example.com", answer("example.com. 30 IN A 203.0.113.1"), "observed")
	now = start.Add(2 * time.Second)
	revision := c.ObserveAt("example.com", answer("example.com. 60 IN A 203.0.113.2"), "resolved", now)
	if c.ObserveAt("example.com", answer("example.com. 10 IN A 203.0.113.1"), "observed", start.Add(500*time.Millisecond)) != revision {
		t.Fatal("late observation of an already reserved IP advanced the routing revision")
	}
	r := c.Snapshot(nil)[0]
	if recordIPCount(r, "203.0.113.1") != 1 {
		t.Fatalf("late observation duplicated the reserved IP: %+v", r)
	}
	a, ok := overflowAddress(r, "203.0.113.1")
	if !ok || !a.observedUntil.Equal(start.Add(31*time.Second)) || !a.ExpiresAt.Equal(start.Add(31*time.Second)) {
		t.Fatalf("late answer shortened or replaced the client horizon: %+v", r)
	}
	if !r.ObservedAt.Equal(start.Add(time.Second)) {
		t.Fatalf("late observation moved ObservedAt backwards: %+v", r)
	}
	now = start.Add(4 * time.Second)
	r = c.Snapshot(nil)[0]
	if expiry, ok := addressExpiry(r, "203.0.113.1"); !ok || !expiry.Equal(start.Add(31*time.Second)) {
		t.Fatalf("late client address was not promoted with its horizon: %+v", r)
	}
	if expiry, ok := addressExpiry(r, "203.0.113.2"); !ok || !expiry.Equal(start.Add(62*time.Second)) {
		t.Fatalf("current answer was not promoted: %+v", r)
	}
}

func TestAddressRevisionTracksMembershipAcrossObservationAndPrune(t *testing.T) {
	now := time.Unix(50000, 0)
	c := New(func() time.Time { return now })
	reply := answer("example.com. 4 IN A 203.0.113.1")
	first := c.ObserveAt("example.com", reply, "resolved", now)
	records, published := c.SnapshotWithRevision(nil)
	if first == 0 || first != published || len(records) != 1 || len(records[0].Addresses) != 1 {
		t.Fatalf("initial snapshot disagrees with observation revision: %v, %d, %d", records, first, published)
	}
	now = now.Add(time.Second)
	if same := c.ObserveAt("example.com", reply, "resolved", now); same != first {
		t.Fatal("same-IP lifetime refresh advanced the routing revision")
	}
	now = now.Add(4 * time.Second)
	records, expired := c.SnapshotWithRevision(nil)
	if expired <= first || len(records) != 1 || len(records[0].Addresses) != 0 {
		t.Fatalf("expired addresses did not advance the routing revision: %v, %d", records, expired)
	}
	if added := c.ObserveAt("example.com", reply, "resolved", now); added <= expired {
		t.Fatal("replacement after expiry did not advance the routing revision")
	}
}

func TestRetainDropsOnlyRejectedRecords(t *testing.T) {
	c := New(time.Now)
	c.Observe("Keep.Example.", answer("keep.example. 60 IN A 203.0.113.1"), "observed")
	c.Observe("child.example", answer("child.example. 60 IN A 203.0.113.2"), "observed")
	c.SetError("stale.example", "timeout")
	cutoff := time.Now().Add(-time.Minute)
	c.Retain(func(name string, observedAt time.Time, _ bool) bool {
		return name == "keep.example" || observedAt.After(cutoff)
	})
	if c.Size() != 2 {
		t.Fatalf("retained %d records", c.Size())
	}
	records := c.Snapshot(nil)
	if len(records) != 2 || records[0].Name != "child.example" || records[1].Name != "keep.example" {
		t.Fatalf("wrong records survived: %+v", records)
	}
	if len(records[0].Addresses) != 1 || records[0].Addresses[0].IP != "203.0.113.2" ||
		len(records[1].Addresses) != 1 || records[1].Addresses[0].IP != "203.0.113.1" {
		t.Fatalf("addresses lost by retention: %+v", records)
	}
	c.Retain(func(string, time.Time, bool) bool { return false })
	if c.Size() != 0 {
		t.Fatalf("rejected set retained %d records", c.Size())
	}
}
