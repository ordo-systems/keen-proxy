package domaincache

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.Len(t, r, 1, "%+v", r)
	require.Len(t, r[0].Addresses, 1, "%+v", r)
	require.Equal(t, "203.0.113.1", r[0].Addresses[0].IP, "%+v", r)
	require.True(t, r[0].Addresses[0].ExpiresAt.Equal(now.Add(10*time.Second)), "%+v", r)
	c.SetError("www.example.com", "timeout")
	now = now.Add(11 * time.Second)
	r = c.Snapshot(nil)
	require.Empty(t, r[0].Addresses, "%+v", r)
	require.True(t, r[0].HadAddresses, "%+v", r)
	require.Equal(t, "timeout", r[0].Error, "%+v", r)
}

func TestObserveLongCNAMEChainUsesLateLinkTTL(t *testing.T) {
	const hops = 17
	now := time.Unix(1000, 0)
	lines := make([]string, 0, hops+1)
	for i := range hops {
		ttl := 30
		if i == hops-1 {
			ttl = 4
		}
		lines = append(lines, fmt.Sprintf("c%d.example.com. %d IN CNAME c%d.example.com.", i, ttl, i+1))
	}
	lines = append(lines, "c17.example.com. 60 IN A 203.0.113.1")
	for _, source := range []string{"observed", "resolved"} {
		t.Run(source, func(t *testing.T) {
			c := New(func() time.Time { return now })
			c.Observe("c0.example.com", answer(lines...), source)
			records := c.Snapshot(nil)
			require.Len(t, records, 1, "live alias did not produce a fallback address: %+v", records)
			require.Empty(t, records[0].Error, "live alias did not produce a fallback address: %+v", records)
			require.Len(t, records[0].Addresses, 1, "live alias did not produce a fallback address: %+v", records)
			a := records[0].Addresses[0]
			require.Equal(t, "203.0.113.1", a.IP, "fallback address did not honor the last CNAME TTL: %+v", a)
			require.True(t, a.ExpiresAt.Equal(now.Add(4*time.Second)), "fallback address did not honor the last CNAME TTL: %+v", a)
		})
	}
}

func TestZeroTTLAndRefresh(t *testing.T) {
	c := New(time.Now)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.1"), "manual")
	c.Observe("example.com", answer("example.com. 0 IN A 203.0.113.2"), "manual")
	r := c.Snapshot(nil)[0]
	require.Empty(t, r.Addresses, "zero-TTL answer reported usable addresses: %+v", r)
	require.False(t, r.HadAddresses, "zero-TTL answer reported usable addresses: %+v", r)
}

func TestLimitsAndEviction(t *testing.T) {
	c := New(time.Now)
	m := answer()
	for i := 1; i < 40; i++ {
		r, _ := dns.NewRR(fmt.Sprintf("example.com. 60 IN A 203.0.113.%d", i))
		m.Answer = append(m.Answer, r)
	}
	c.Observe("example.com", m, "manual")
	snap := c.Snapshot(nil)
	require.Len(t, snap[0].Addresses, 32, "address limit")
	require.True(t, snap[0].Limited, "address limit")
	for i := range MaxRecords + 4 {
		c.SetError(fmt.Sprintf("%d.example.com", i), "timeout")
	}
	require.Len(t, c.Snapshot(nil), MaxRecords, "name limit")
	require.Equal(t, MaxRecords, c.Size(), "name limit")
	require.True(t, c.Limited(), "name limit")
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
	require.Empty(t, c.Snapshot(nil)[0].Addresses, "cyclic answer learned an IP")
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
	require.True(t, r.ObservedAt.Equal(observed), "%+v", r)
	require.True(t, r.CheckedAt.Equal(now), "%+v", r)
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
	require.Len(t, r.Addresses, 2, "refresh dropped a live client address: %+v", r)
	exp, ok := addressExpiry(r, "203.0.113.9")
	require.True(t, ok, "client address missing: %+v", r)
	require.True(t, exp.Equal(time.Unix(1004, 0)), "client address expiry changed: %+v", r)
	exp, ok = addressExpiry(r, "203.0.113.10")
	require.True(t, ok, "fresh address missing: %+v", r)
	require.True(t, exp.Equal(time.Unix(1006, 0)), "fresh address expiry wrong: %+v", r)
	require.True(t, r.RenewAt.Equal(time.Unix(1004, 0)), "renewal should follow the latest answer: %+v", r)
	now = time.Unix(1004, 0)
	r = c.Snapshot(nil)[0]
	_, ok = addressExpiry(r, "203.0.113.9")
	require.False(t, ok, "client address outlived its original TTL: %+v", r)
	_, ok = addressExpiry(r, "203.0.113.10")
	require.True(t, ok, "fresh address dropped early: %+v", r)
}

func TestRepeatedServiceAnswerDoesNotExtendClientPreservation(t *testing.T) {
	now := time.Unix(8000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 58 IN A 203.0.113.9"), "resolved")
	exp, _ := addressExpiry(c.Snapshot(nil)[0], "203.0.113.9")
	require.True(t, exp.Equal(time.Unix(8060, 0)), "current answer should render its own expiry, got %v", exp)
	now = now.Add(time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.10"), "resolved")
	r := c.Snapshot(nil)[0]
	exp, ok := addressExpiry(r, "203.0.113.9")
	require.True(t, ok, "preserved client address missing: %+v", r)
	require.True(t, exp.Equal(time.Unix(8004, 0)), "preserved client address kept an extended expiry: %+v", r)
	now = time.Unix(8004, 0)
	_, ok = addressExpiry(c.Snapshot(nil)[0], "203.0.113.9")
	require.False(t, ok, "client address outlived its original observation")
}

func TestClientAnswerPreservesLiveClientAddress(t *testing.T) {
	now := time.Unix(9000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.10"), "observed")
	r := c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, 2, "client observation dropped a live client address: %+v", r)
	exp, _ := addressExpiry(r, "203.0.113.9")
	require.True(t, exp.Equal(time.Unix(9004, 0)), "client address expiry changed: %v", exp)
	now = time.Unix(9004, 0)
	_, ok := addressExpiry(c.Snapshot(nil)[0], "203.0.113.9")
	require.False(t, ok, "client address outlived its original observation")
}

func TestEmptyRefreshRetainsClientAddress(t *testing.T) {
	now := time.Unix(2000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 8 IN A 203.0.113.9"), "observed")
	now = now.Add(3 * time.Second)
	c.Observe("example.com", answer(), "resolved")
	r := c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, 1, "empty answer state: %+v", r)
	require.False(t, r.HadAddresses, "empty answer state: %+v", r)
	require.True(t, r.RenewAt.IsZero(), "empty answer state: %+v", r)
	exp, ok := addressExpiry(r, "203.0.113.9")
	require.True(t, ok, "client address not retained: %+v", r)
	require.True(t, exp.Equal(time.Unix(2008, 0)), "client address not retained: %+v", r)
	c.SetError("example.com", "timeout")
	r = c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, 1, "error dropped the retained address: %+v", r)
	require.Equal(t, "timeout", r.Error, "error dropped the retained address: %+v", r)
	require.False(t, r.HadAddresses, "error dropped the retained address: %+v", r)
	now = time.Unix(2008, 0)
	require.Empty(t, c.Snapshot(nil)[0].Addresses, "retained address outlived its original TTL")
}

func TestRenewAtIgnoresPreservedAddress(t *testing.T) {
	now := time.Unix(4000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.9"), "observed")
	now = now.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 300 IN A 203.0.113.10"), "resolved")
	r := c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, 2, "union missing: %+v", r)
	want := now.Add(295 * time.Second)
	require.True(t, r.RenewAt.Equal(want), "preserved address drove renewal: want %v got %v", want, r.RenewAt)
}

func TestRenewAtUsesShortestMixedTTL(t *testing.T) {
	now := time.Unix(5000, 0)
	c := New(func() time.Time { return now })
	c.Observe("example.com", answer("example.com. 4 IN A 203.0.113.1", "example.com. 300 IN A 203.0.113.2"), "observed")
	got, want := c.Snapshot(nil)[0].RenewAt, now.Add(2*time.Second)
	require.True(t, got.Equal(want), "want %v got %v", want, got)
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
	require.Len(t, r.Addresses, maxAddresses, "union bound not enforced: %d %v", len(r.Addresses), r.Limited)
	require.True(t, r.Limited, "union bound not enforced: %d %v", len(r.Addresses), r.Limited)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		_, ok := addressExpiry(r, ip)
		require.True(t, ok, "client address %s lost to the bound: %+v", ip, r)
	}
}

func TestObserveAtCommitUsesReceiptExpiry(t *testing.T) {
	received := time.Unix(10000, 0)
	now := received
	c := New(func() time.Time { return now })
	now = received.Add(2 * time.Second)
	c.ObserveAt("example.com", answer("example.com. 4 IN A 203.0.113.1"), "resolved", received)
	r := c.Snapshot(nil)[0]
	exp, ok := addressExpiry(r, "203.0.113.1")
	require.True(t, ok, "expiry did not start at receipt: %+v", r)
	require.True(t, exp.Equal(received.Add(4*time.Second)), "expiry did not start at receipt: %+v", r)
	require.True(t, r.RenewAt.Equal(received.Add(2*time.Second)), "renewal did not start at receipt: %v", r.RenewAt)
}

func TestObserveAtDropsReplyExpiredBeforeCommit(t *testing.T) {
	received := time.Unix(11000, 0)
	now := received
	c := New(func() time.Time { return now })
	now = received.Add(2 * time.Second)
	c.ObserveAt("example.com", answer("example.com. 1 IN A 203.0.113.1"), "observed", received)
	r := c.Snapshot(nil)[0]
	require.Empty(t, r.Addresses, "expired reply was published: %+v", r)
	require.True(t, r.HadAddresses, "expired reply metadata lost: %+v", r)
	require.True(t, r.RenewAt.Equal(received.Add(500*time.Millisecond)), "expired reply metadata lost: %+v", r)
	require.True(t, r.AnswerExpiresAt.Equal(received.Add(time.Second)), "expired reply metadata lost: %+v", r)
}

func TestLateResultDoesNotReplaceNewerAnswer(t *testing.T) {
	older := time.Unix(12000, 0)
	newer := older.Add(2 * time.Second)
	c := New(func() time.Time { return newer })
	c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.2"), "resolved", newer)
	c.ObserveAt("example.com", answer("example.com. 1 IN A 203.0.113.1"), "resolved", older)
	c.SetErrorAt("example.com", "timeout", older.Add(time.Second))
	r := c.Snapshot(nil)[0]
	require.Empty(t, r.Error, "late result replaced the newer answer: %+v", r)
	require.True(t, r.AttemptedAt.Equal(newer), "late result replaced the newer answer: %+v", r)
	require.Len(t, r.Addresses, 1, "late result replaced the newer answer: %+v", r)
	require.Equal(t, "203.0.113.2", r.Addresses[0].IP, "late result replaced the newer answer: %+v", r)
}

func TestLateClientObservationRetainsAddressWithoutReplacingNewerAnswer(t *testing.T) {
	older := time.Unix(12500, 0)
	newer := older.Add(2 * time.Second)
	c := New(func() time.Time { return newer })
	c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.2"), "resolved", newer)
	c.ObserveAt("example.com", answer("example.com. 10 IN A 203.0.113.1"), "observed", older)
	r := c.Snapshot(nil)[0]
	expiry, ok := addressExpiry(r, "203.0.113.1")
	require.Len(t, r.Addresses, 2, "late client observation lost an address: %+v", r)
	require.True(t, ok, "late client observation lost an address: %+v", r)
	require.True(t, expiry.Equal(older.Add(10*time.Second)), "late client observation expiry wrong: %+v", r)
	require.True(t, r.ObservedAt.Equal(older), "late client observation ObservedAt wrong: %+v", r)
	require.True(t, r.CheckedAt.Equal(newer), "late client observation CheckedAt wrong: %+v", r)
	require.True(t, r.RenewAt.Equal(newer.Add(25*time.Second)), "late client observation RenewAt wrong: %+v", r)
}

func TestLateSuccessRetainsAddressAlongsideNewerError(t *testing.T) {
	received := time.Unix(13000, 0)
	failedAt := received.Add(time.Second)
	c := New(func() time.Time { return failedAt })
	c.SetErrorAt("example.com", "timeout", failedAt)
	c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.2"), "resolved", received)
	r := c.Snapshot(nil)[0]
	expiry, ok := addressExpiry(r, "203.0.113.2")
	require.Equal(t, "timeout", r.Error, "out-of-order result lost latest error: %+v", r)
	require.True(t, r.AttemptedAt.Equal(failedAt), "out-of-order result lost AttemptedAt: %+v", r)
	require.True(t, r.CheckedAt.Equal(received), "out-of-order result lost CheckedAt: %+v", r)
	require.True(t, ok, "out-of-order result lost live address: %+v", r)
	require.True(t, expiry.Equal(received.Add(30*time.Second)), "out-of-order result expiry wrong: %+v", r)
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
	require.True(t, r.Limited, "address outside the cap affected the renewal: %+v", r)
	require.Len(t, r.Addresses, maxAddresses, "address outside the cap affected the renewal: %+v", r)
	require.True(t, r.RenewAt.Equal(now.Add(295*time.Second)), "address outside the cap affected the renewal: %+v", r)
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
	expiry, ok := addressExpiry(r, "203.0.113.1")
	require.True(t, ok, "new answer lost the client address from the freed slot: %+v", r)
	require.True(t, expiry.Equal(wantExpiry), "new answer lost the client address from the freed slot: %+v", r)
}

func TestLatestAnswerFillsSlotsAfterPreservedExpiry(t *testing.T) {
	start := time.Unix(20000, 0)
	now := start
	c := New(func() time.Time { return now })
	full := answer()
	for i := 1; i <= maxAddresses; i++ {
		rr, err := dns.NewRR(fmt.Sprintf("example.com. 4 IN A 198.51.100.%d", i))
		require.NoError(t, err)
		full.Answer = append(full.Answer, rr)
	}
	c.ObserveAt("example.com", full, "observed", start)
	now = start.Add(2 * time.Second)
	c.ObserveAt("example.com", answer("example.com. 300 IN A 203.0.113.1"), "resolved", now)
	r := c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, maxAddresses, "preserved set did not fill the bound: %+v", r)
	require.True(t, r.Limited, "preserved set did not fill the bound: %+v", r)
	_, ok := addressExpiry(r, "203.0.113.1")
	require.False(t, ok, "new answer exceeded the routing bound: %+v", r)
	exp, _ := addressExpiry(r, "198.51.100.1")
	require.True(t, exp.Equal(start.Add(4*time.Second)), "client expiry moved: %v", exp)
	now = start.Add(4 * time.Second)
	r = c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, 1, "freed slots not filled from the latest answer: %+v", r)
	require.True(t, r.HadAddresses, "current-answer metadata lost: %+v", r)
	require.True(t, r.RenewAt.Equal(start.Add(297*time.Second)), "current-answer metadata lost: %+v", r)
	exp, ok = addressExpiry(r, "203.0.113.1")
	require.True(t, ok, "backed address missing: %+v", r)
	require.True(t, exp.Equal(start.Add(302*time.Second)), "backed address expiry wrong: %+v", r)
	now = start.Add(302 * time.Second)
	require.Empty(t, c.Snapshot(nil)[0].Addresses, "backed address outlived its answer")
}

func TestJSONDistinguishesEmptyFromNeverResolved(t *testing.T) {
	now := time.Unix(7000, 0)
	c := New(func() time.Time { return now })
	c.SetError("never.test", "timeout")
	c.Observe("empty.test", answer(), "observed")
	c.Observe("full.test", answer("full.test. 60 IN A 203.0.113.1"), "observed")
	for _, r := range c.Snapshot(nil) {
		raw, err := json.Marshal(r)
		require.NoError(t, err)
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &fields))
		require.NotContains(t, fields, "renew_at", "RenewAt leaked into JSON: %s", raw)
		had, ok := fields["had_addresses"]
		switch r.Name {
		case "never.test":
			require.False(t, ok, "never-resolved name claimed an answer: %s", raw)
		case "empty.test":
			require.True(t, ok, "empty answer not explicit: %s", raw)
			require.Equal(t, "false", string(had), "empty answer not explicit: %s", raw)
		case "full.test":
			require.True(t, ok, "nonempty answer missing: %s", raw)
			require.Equal(t, "true", string(had), "nonempty answer missing: %s", raw)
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
	require.Equal(t, revision, c.ObserveAt("example.com", answer("example.com. 30 IN A 203.0.113.1"), "observed", now), "a reserve-only address counted as a routable membership change")
	r := c.Snapshot(nil)[0]
	a, ok := overflowAddress(r, "203.0.113.1")
	require.True(t, ok, "client observation missing from the reserve: %+v", r)
	require.True(t, a.ExpiresAt.Equal(start.Add(31*time.Second)), "client observation missing from the reserve: %+v", r)

	now = start.Add(2 * time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.1", "example.com. 60 IN A 203.0.113.2"), "resolved")
	r = c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, maxAddresses, "reserve bound broken: %d published, %d reserved", len(r.Addresses), len(r.overflow))
	require.LessOrEqual(t, len(r.overflow), maxAddresses, "reserve bound broken: %d published, %d reserved", len(r.Addresses), len(r.overflow))
	a, ok = overflowAddress(r, "203.0.113.1")
	require.True(t, ok, "repeated current answer lost reserved IP: %+v", r)
	require.True(t, a.ExpiresAt.Equal(start.Add(62*time.Second)), "repeated current answer expiry wrong: %+v", r)
	require.True(t, a.observedUntil.Equal(start.Add(31*time.Second)), "repeated current answer did not keep the client horizon distinct: %+v", r)
	require.Equal(t, 1, recordIPCount(r, "203.0.113.1"), "client IP duplicated across published and reserve: %+v", r)

	now = start.Add(3 * time.Second)
	c.Observe("example.com", answer("example.com. 60 IN A 203.0.113.3"), "resolved")
	r = c.Snapshot(nil)[0]
	a, ok = overflowAddress(r, "203.0.113.1")
	require.True(t, ok, "client address missing from reserve: %+v", r)
	require.True(t, a.ExpiresAt.Equal(start.Add(31*time.Second)), "client address lost its original horizon after the answer stopped repeating it: %+v", r)
	require.Zero(t, recordIPCount(r, "203.0.113.2"), "superseded resolved spill survived a fresh answer: %+v", r)

	now = start.Add(4 * time.Second)
	c.Retain(func(_ string, _ time.Time, liveClient bool) bool { return liveClient })
	records := c.Snapshot(nil)
	require.Len(t, records, 1, "retention dropped a live client address still in reserve: %+v", records)
	r = records[0]
	expiry, ok := addressExpiry(r, "203.0.113.1")
	require.True(t, ok, "client address was not promoted when slots opened: %+v", r)
	require.True(t, expiry.Equal(start.Add(31*time.Second)), "client address was not promoted when slots opened: %+v", r)
	_, ok = addressExpiry(r, "203.0.113.3")
	require.True(t, ok, "current answer lost its promoted slot: %+v", r)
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
		require.NoError(t, err)
		m.Answer = append(m.Answer, rr)
	}
	c.Observe("example.com", m, "resolved")
	r := c.Snapshot(nil)[0]
	require.Len(t, r.Addresses, maxAddresses, "reserve bound not enforced: %d published, %d reserved, limited=%v", len(r.Addresses), len(r.overflow), r.Limited)
	require.Len(t, r.overflow, maxAddresses, "reserve bound not enforced: %d published, %d reserved, limited=%v", len(r.Addresses), len(r.overflow), r.Limited)
	require.True(t, r.Limited, "reserve bound not enforced: %d published, %d reserved, limited=%v", len(r.Addresses), len(r.overflow), r.Limited)
	for i, ip := range client {
		require.Equal(t, 1, recordIPCount(r, ip), "observed overflow %s lost or duplicated: %+v", ip, r)
		require.Equal(t, ip, r.overflow[i].IP, "observed reserve order changed: %+v", r.overflow)
	}
	require.Equal(t, 1, recordIPCount(r, "192.0.2.27"), "resolved spill did not fill the remaining reserve: %+v", r)
	require.Zero(t, recordIPCount(r, "192.0.2.28"), "resolved spill exceeded the shared reserve: %+v", r)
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
	require.Equal(t, revision, c.ObserveAt("example.com", answer("example.com. 10 IN A 203.0.113.1"), "observed", start.Add(500*time.Millisecond)), "late observation of an already reserved IP advanced the routing revision")
	r := c.Snapshot(nil)[0]
	require.Equal(t, 1, recordIPCount(r, "203.0.113.1"), "late observation duplicated the reserved IP: %+v", r)
	a, ok := overflowAddress(r, "203.0.113.1")
	require.True(t, ok, "late answer lost reserved IP: %+v", r)
	require.True(t, a.observedUntil.Equal(start.Add(31*time.Second)), "late answer shortened or replaced the client horizon: %+v", r)
	require.True(t, a.ExpiresAt.Equal(start.Add(31*time.Second)), "late answer shortened or replaced the client horizon: %+v", r)
	require.True(t, r.ObservedAt.Equal(start.Add(time.Second)), "late observation moved ObservedAt backwards: %+v", r)
	now = start.Add(4 * time.Second)
	r = c.Snapshot(nil)[0]
	expiry, ok := addressExpiry(r, "203.0.113.1")
	require.True(t, ok, "late client address was not promoted with its horizon: %+v", r)
	require.True(t, expiry.Equal(start.Add(31*time.Second)), "late client address was not promoted with its horizon: %+v", r)
	expiry, ok = addressExpiry(r, "203.0.113.2")
	require.True(t, ok, "current answer was not promoted: %+v", r)
	require.True(t, expiry.Equal(start.Add(62*time.Second)), "current answer was not promoted: %+v", r)
}

func TestAnswerHasAddresses(t *testing.T) {
	require.False(t, AnswerHasAddresses("example.com", nil))
	require.True(t, AnswerHasAddresses("example.com", answer("example.com. 60 IN A 203.0.113.1")))
	require.True(t, AnswerHasAddresses("example.com", answer("example.com. 60 IN CNAME target.example.", "target.example. 30 IN A 203.0.113.2")))
	require.False(t, AnswerHasAddresses("example.com", answer("example.com. 0 IN A 203.0.113.1")), "zero-TTL A must be rejected")
	require.False(t, AnswerHasAddresses("example.com", answer("example.com. 0 IN CNAME target.example.", "target.example. 30 IN A 203.0.113.2")), "zero-TTL CNAME must be rejected")
	require.False(t, AnswerHasAddresses("example.com", answer("other.example. 60 IN A 203.0.113.1")), "owner mismatch must be rejected")
	require.False(t, AnswerHasAddresses("example.com", answer("example.com. 60 IN CNAME loop.example.", "loop.example. 60 IN CNAME example.com.", "example.com. 60 IN A 203.0.113.1")), "cyclic CNAME must be rejected")
	servfail := answer("example.com. 60 IN A 203.0.113.1")
	servfail.Rcode = dns.RcodeServerFailure
	require.False(t, AnswerHasAddresses("example.com", servfail), "non-success Rcode must be rejected")
}

func TestLateObservationKeepsSingletonResolvedOverflow(t *testing.T) {
	start := time.Unix(60000, 0)
	now := start
	c := New(func() time.Time { return now })
	const name, reservedIP = "singleton.test", "203.0.113.200"
	lines := []string{"singleton.test. 5 IN A 198.51.100.1"}
	for i := 2; i <= 32; i++ {
		lines = append(lines, fmt.Sprintf("singleton.test. 60 IN A 198.51.100.%d", i))
	}
	c.Observe(name, answer(lines...), "observed")
	now = start.Add(time.Second)
	c.Observe(name, answer("singleton.test. 30 IN A "+reservedIP), "resolved")

	before := c.Snapshot([]string{name})
	require.Len(t, before, 1, "client addresses did not fill the visible slots: %+v", before)
	require.Len(t, before[0].Addresses, 32, "client addresses did not fill the visible slots: %+v", before)
	_, visible := addressExpiry(before[0], reservedIP)
	require.False(t, visible, "the resolved address was visible before a slot opened")

	now = start.Add(2 * time.Second)
	// This client reply arrived before the resolved answer but is committed later.
	c.ObserveAt(name, answer("singleton.test. 60 IN A 198.51.100.2"), "observed", start.Add(500*time.Millisecond))
	now = start.Add(5 * time.Second)
	after := c.Snapshot([]string{name})
	require.Len(t, after, 1, "the record disappeared when its first address expired: %+v", after)
	expiry, visible := addressExpiry(after[0], reservedIP)
	require.True(t, visible, "resolved address after a slot opened not visible")
	require.True(t, expiry.Equal(start.Add(31*time.Second)), "resolved address after a slot opened: expiry=%v; want original expiry %v", expiry, start.Add(31*time.Second))
}

func TestAddressRevisionTracksMembershipAcrossObservationAndPrune(t *testing.T) {
	now := time.Unix(50000, 0)
	c := New(func() time.Time { return now })
	reply := answer("example.com. 4 IN A 203.0.113.1")
	first := c.ObserveAt("example.com", reply, "resolved", now)
	records, published := c.SnapshotWithRevision(nil)
	require.NotZero(t, first, "initial snapshot disagrees with observation revision: %v, %d, %d", records, first, published)
	require.Equal(t, first, published, "initial snapshot disagrees with observation revision: %v, %d, %d", records, first, published)
	require.Len(t, records, 1, "initial snapshot disagrees with observation revision: %v, %d, %d", records, first, published)
	require.Len(t, records[0].Addresses, 1, "initial snapshot disagrees with observation revision: %v, %d, %d", records, first, published)
	now = now.Add(time.Second)
	require.Equal(t, first, c.ObserveAt("example.com", reply, "resolved", now), "same-IP lifetime refresh advanced the routing revision")
	now = now.Add(4 * time.Second)
	records, expired := c.SnapshotWithRevision(nil)
	require.Greater(t, expired, first, "expired addresses did not advance the routing revision: %v, %d", records, expired)
	require.Len(t, records, 1, "expired addresses did not advance the routing revision: %v, %d", records, expired)
	require.Empty(t, records[0].Addresses, "expired addresses did not advance the routing revision: %v, %d", records, expired)
	require.Greater(t, c.ObserveAt("example.com", reply, "resolved", now), expired, "replacement after expiry did not advance the routing revision")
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
	require.Equal(t, 2, c.Size(), "retained records")
	records := c.Snapshot(nil)
	require.Len(t, records, 2, "wrong records survived: %+v", records)
	require.Equal(t, "child.example", records[0].Name, "wrong records survived: %+v", records)
	require.Equal(t, "keep.example", records[1].Name, "wrong records survived: %+v", records)
	require.Len(t, records[0].Addresses, 1, "addresses lost by retention: %+v", records)
	require.Equal(t, "203.0.113.2", records[0].Addresses[0].IP, "addresses lost by retention: %+v", records)
	require.Len(t, records[1].Addresses, 1, "addresses lost by retention: %+v", records)
	require.Equal(t, "203.0.113.1", records[1].Addresses[0].IP, "addresses lost by retention: %+v", records)
	c.Retain(func(string, time.Time, bool) bool { return false })
	require.Zero(t, c.Size(), "rejected set retained records")
}

func fillResolved(c *Cache, n int) {
	for i := range n {
		name := fmt.Sprintf("n%05d.test", i)
		c.Observe(name, answer(fmt.Sprintf("%s. 300 IN A 203.0.113.1", name)), "resolved")
	}
}

func recordNamed(records []Record, name string) (Record, bool) {
	for _, r := range records {
		if r.Name == name {
			return r, true
		}
	}
	return Record{}, false
}

// Reservations bound records plus promised free slots and never hand one
// normalized name two promises.
func TestReserveBoundsFreeSlots(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords-1)
	first, ok := c.Reserve("new-one.test", false)
	require.True(t, ok, "missing free-slot reservation")
	require.True(t, first.TakesSlot(), "missing free-slot reservation")
	_, ok = c.Reserve("new-one.test", false)
	require.False(t, ok, "one name received two reservations")
	_, ok = c.Reserve("new-two.test", false)
	require.False(t, ok, "reserved capacity exceeded MaxRecords")
	require.False(t, c.HasCapacity(), "a reserved free slot must count against capacity")
	c.Release(first)
	require.True(t, c.HasCapacity(), "released slot did not restore capacity")
	_, ok = c.Reserve("new-two.test", false)
	require.True(t, ok, "released slot was not reusable")
	require.Equal(t, MaxRecords-1, c.Size(), "reservations changed the record count")
}

// A probe promises one deterministically chosen record and never a route that
// a live client answer still protects.
func TestReservePromisesOneVictimAndSkipsProtected(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords-1)
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("full.test. 100 IN A 198.51.100.%d", i))
	}
	c.ObserveAt("full.test", answer(lines...), "observed", now)
	require.Equal(t, MaxRecords, c.Size(), "cache size")
	first, ok := c.Reserve("probe-one.test", true)
	require.True(t, ok, "probe reservation missing")
	require.Equal(t, "n00000.test", first.victim, "protected route or order changed")
	second, ok := c.Reserve("probe-two.test", true)
	require.True(t, ok, "second probe reservation missing")
	require.Equal(t, "n00001.test", second.victim, "a victim was promised twice")
	require.NotEqual(t, first.victim, second.victim, "two probes promised the same victim")
}

// Client protection is checked in both halves of a record, including an entry
// held in the reserve.
func TestVictimSkipsReserveOnlyProtection(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	c.records["reserve.test"] = Record{
		Name:        "reserve.test",
		Addresses:   []Address{{IP: "203.0.113.1", ExpiresAt: now.Add(time.Second)}},
		overflow:    []Address{{IP: "203.0.113.2", ExpiresAt: now.Add(time.Minute), observedUntil: now.Add(time.Minute)}},
		AttemptedAt: now,
	}
	require.False(t, c.evictableLocked("reserve.test", now, 0), "background probe accepted a route protected only in reserve")
}

// A victim that a live observation protects after dispatch is replaced at
// commit by the next eligible record; the protected route survives.
func TestCommitRepicksVictimProtectedInFlight(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords)
	res, ok := c.Reserve("probe.test", true)
	require.True(t, ok, "reservation = %+v", res)
	require.Equal(t, "n00000.test", res.victim, "reservation = %+v", res)
	now = now.Add(time.Second)
	c.ObserveAt("n00000.test", answer("n00000.test. 60 IN A 203.0.113.9"), "observed", now)
	now = now.Add(time.Second)
	_, stored := c.CommitAttempt(res, answer("probe.test. 300 IN A 203.0.113.50"), "", now)
	require.True(t, stored, "commit refused despite another eligible victim")
	require.Equal(t, MaxRecords, c.Size(), "cache size")
	records := c.Snapshot(nil)
	r, ok := recordNamed(records, "n00000.test")
	require.True(t, ok, "protected victim was evicted")
	_, ok = addressExpiry(r, "203.0.113.9")
	require.True(t, ok, "protected victim lost its address: %+v", r)
	_, ok = recordNamed(records, "probe.test")
	require.True(t, ok, "admitted probe missing")
	_, ok = recordNamed(records, "n00001.test")
	require.False(t, ok, "commit did not replace the newly protected victim")
}

// With every record protected by a live client address, a background insert is
// refused instead of evicting a routable client route.
func TestCommitRefusesWhenEveryVictimProtected(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords)
	res, ok := c.Reserve("probe.test", true)
	require.True(t, ok, "probe reservation missing")
	for i := range MaxRecords {
		name := fmt.Sprintf("n%05d.test", i)
		c.ObserveAt(name, answer(fmt.Sprintf("%s. 60 IN A 203.0.113.9", name)), "observed", now)
	}
	_, stored := c.CommitAttempt(res, answer("probe.test. 60 IN A 203.0.113.50"), "", now)
	require.False(t, stored, "background insert evicted a protected route")
	require.Equal(t, MaxRecords, c.Size(), "cache size")
	_, ok = recordNamed(c.Snapshot(nil), "probe.test")
	require.False(t, ok, "refused probe was stored")
}

// A live observation takes a promised free slot explicitly; the late
// background result then merges instead of evicting a second record.
func TestObservationConsumesReservedSlotWithoutSecondEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords-1)
	res, ok := c.Reserve("race.test", false)
	require.True(t, ok, "free-slot reservation missing")
	c.ObserveAt("race.test", answer("race.test. 60 IN A 203.0.113.9"), "observed", now)
	require.Equal(t, MaxRecords, c.Size(), "cache size after observation")
	require.Empty(t, c.reservations, "observation left a promise behind")
	require.Zero(t, c.freeSlots, "observation left a free slot behind")
	now = now.Add(time.Second)
	_, stored := c.CommitAttempt(res, answer("race.test. 300 IN A 203.0.113.10"), "", now)
	require.True(t, stored, "late result for an observed name was dropped")
	require.Equal(t, MaxRecords, c.Size(), "late commit changed the record count")
	records := c.Snapshot(nil)
	_, ok = recordNamed(records, "n00000.test")
	require.True(t, ok, "late commit evicted a second record")
	r, _ := recordNamed(records, "race.test")
	_, ok = addressExpiry(r, "203.0.113.10")
	require.True(t, ok, "late answer not merged: %+v", r)
}

// A stale release cannot drop a reservation created after a generation change.
func TestStaleReservationCannotReleaseNewGeneration(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	first, ok := c.Reserve("generation.test", false)
	require.True(t, ok, "first reservation missing")
	c.Release(first)
	second, ok := c.Reserve("generation.test", false)
	require.True(t, ok, "second reservation missing")
	c.Release(first)
	p := c.reservations["generation.test"]
	require.NotNil(t, p, "stale release dropped the newer reservation")
	require.Equal(t, second.id, p.id, "stale release dropped the newer reservation")
	_, stored := c.CommitAttempt(second, answer("generation.test. 60 IN A 203.0.113.1"), "", now)
	require.True(t, stored, "current reservation could not commit")
}

// The opening deadline is the nearest visible expiry that frees a slot while a
// reserve address is still live; a reserve that dies first creates no deadline.
func TestSlotOpeningReportsReservePublication(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("open.test. 4 IN A 198.51.100.%d", i))
	}
	c.ObserveAt("open.test", answer(lines...), "observed", now)
	r := c.Snapshot(nil)[0]
	require.True(t, r.OpeningAt.IsZero(), "empty reserve reported an opening at %v until %v", r.OpeningAt, r.OpeningUntil)
	require.True(t, r.OpeningUntil.IsZero(), "empty reserve reported an opening at %v until %v", r.OpeningAt, r.OpeningUntil)
	// The reserve expires one second before the first visible slot opens.
	c.ObserveAt("open.test", answer("open.test. 2 IN A 203.0.113.1"), "resolved", now.Add(time.Second))
	r = c.Snapshot(nil)[0]
	require.True(t, r.OpeningAt.IsZero(), "reserve expiring before the slot reported an opening at %v until %v", r.OpeningAt, r.OpeningUntil)
	require.True(t, r.OpeningUntil.IsZero(), "reserve expiring before the slot reported an opening at %v until %v", r.OpeningAt, r.OpeningUntil)
	// The reserve expires exactly with the slot: still not publishable.
	c.ObserveAt("open.test", answer("open.test. 3 IN A 203.0.113.2"), "resolved", now.Add(time.Second))
	r = c.Snapshot(nil)[0]
	require.True(t, r.OpeningAt.IsZero(), "reserve expiring with the slot reported an opening at %v until %v", r.OpeningAt, r.OpeningUntil)
	require.True(t, r.OpeningUntil.IsZero(), "reserve expiring with the slot reported an opening at %v until %v", r.OpeningAt, r.OpeningUntil)
	// The reserve outlives the slot opening.
	c.ObserveAt("open.test", answer("open.test. 4 IN A 203.0.113.3"), "resolved", now.Add(time.Second))
	r = c.Snapshot(nil)[0]
	require.True(t, r.OpeningAt.Equal(now.Add(4*time.Second)), "opening = %v until %v, want %v until %v", r.OpeningAt, r.OpeningUntil, now.Add(4*time.Second), now.Add(5*time.Second))
	require.True(t, r.OpeningUntil.Equal(now.Add(5*time.Second)), "opening = %v until %v, want %v until %v", r.OpeningAt, r.OpeningUntil, now.Add(4*time.Second), now.Add(5*time.Second))

	// If the clock crosses the expiry during a snapshot, the view must either
	// contain the promoted address or keep the deadline that will promote it.
	opens := now.Add(4 * time.Second)
	now = opens.Add(-time.Nanosecond)
	c.now = func() time.Time {
		at := now
		now = opens
		return at
	}
	view := c.Projection(nil)
	r = view.Records[0]
	_, shown := addressExpiry(r, "203.0.113.3")
	require.True(t, shown || r.OpeningAt.Equal(opens), "reserve promotion was neither visible nor scheduled: %+v", r)
}

// A live observation of the promised name revokes the victim promise
// explicitly; the late background result merges without a second eviction.
func TestObservationRevokesVictimPromise(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords)
	res, ok := c.Reserve("probe.test", true)
	require.True(t, ok, "probe reservation = %+v", res)
	require.NotEmpty(t, res.victim, "probe reservation = %+v", res)
	c.ObserveAt("probe.test", answer("probe.test. 60 IN A 203.0.113.9"), "observed", now)
	require.Equal(t, MaxRecords, c.Size(), "cache size after observation")
	require.Empty(t, c.reservations, "observation left the promise behind")
	require.Empty(t, c.victims, "observation left the victim behind")
	before := c.Snapshot(nil)
	now = now.Add(time.Second)
	_, stored := c.CommitAttempt(res, answer("probe.test. 300 IN A 203.0.113.10"), "", now)
	require.True(t, stored, "late result for an observed name was dropped")
	after := c.Snapshot(nil)
	require.Len(t, after, len(before), "late commit changed the record set")
	require.Equal(t, MaxRecords, c.Size(), "late commit changed the record set")
	r, _ := recordNamed(after, "probe.test")
	require.Len(t, r.Addresses, 2, "late answer was not merged with the observation: %+v", r)
}

// A failed background attempt shares the same admission path as a success: it
// consumes the promised victim and is stored as an error record.
func TestCommitErrorUsesAdmission(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords)
	res, ok := c.Reserve("probe.test", true)
	require.True(t, ok, "reservation = %+v", res)
	require.Equal(t, "n00000.test", res.victim, "reservation = %+v", res)
	_, stored := c.CommitAttempt(res, nil, "DNS: timeout", now)
	require.True(t, stored, "error attempt was not admitted")
	require.Equal(t, MaxRecords, c.Size(), "cache size")
	records := c.Snapshot(nil)
	r, ok := recordNamed(records, "probe.test")
	require.True(t, ok, "error record missing")
	require.Equal(t, "DNS: timeout", r.Error, "error record = %+v", r)
	require.Empty(t, r.Addresses, "error record = %+v", r)
	_, ok = recordNamed(records, "n00000.test")
	require.False(t, ok, "promised victim survived the error commit")
	require.True(t, c.Limited(), "background eviction was not reported in the cache status")
}

// A zero-TTL CNAME is transaction-only: the answer may reach the client, but
// the association from the queried alias is not admitted. A zero-TTL terminal
// A stays uncacheable on its own TTL.
func TestZeroCNAMEPositiveAddress(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	pub := c.ObserveAtState("www.example.com", answer(
		"www.example.com. 0 IN CNAME cdn.example.net.",
		"cdn.example.net. 30 IN A 203.0.113.1",
	), "observed", now)
	r, ok := recordNamed(c.Snapshot(nil), "www.example.com")
	require.True(t, ok, "zero-TTL CNAME record missing")
	require.Empty(t, r.Addresses, "zero-TTL CNAME installed an alias route: %+v", r)
	require.False(t, r.HadAddresses, "zero-TTL CNAME installed an alias route: %+v", r)
	require.True(t, pub.Deadline.IsZero(), "zero-TTL CNAME installed an alias route (deadline %v)", pub.Deadline)
	c.Observe("mixed.example.net", answer(
		"mixed.example.net. 30 IN CNAME mid.example.net.",
		"mid.example.net. 0 IN CNAME target.example.net.",
		"target.example.net. 30 IN A 203.0.113.3",
	), "observed")
	r, ok = recordNamed(c.Snapshot(nil), "mixed.example.net")
	require.True(t, ok, "zero-TTL link later in the chain record missing")
	require.Empty(t, r.Addresses, "zero-TTL link later in the chain installed an alias route: %+v", r)
	require.False(t, r.HadAddresses, "zero-TTL link later in the chain installed an alias route: %+v", r)
	c.Observe("zero.example.net", answer(
		"zero.example.net. 30 IN CNAME cdn2.example.net.",
		"cdn2.example.net. 0 IN A 203.0.113.2",
	), "observed")
	r, ok = recordNamed(c.Snapshot(nil), "zero.example.net")
	require.True(t, ok, "zero-TTL terminal A record missing")
	require.Empty(t, r.Addresses, "zero-TTL terminal A was cached: %+v", r)
	require.False(t, r.HadAddresses, "zero-TTL terminal A was cached: %+v", r)
}

// A zero-TTL CNAME answer must not extend an earlier independent client
// observation of the alias, and it must not evict it either.
func TestZeroCNAMEPreservesOlderObservation(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	c.ObserveAt("www.example.com", answer("www.example.com. 10 IN A 203.0.113.1"), "observed", now)
	now = now.Add(2 * time.Second)
	c.ObserveAt("www.example.com", answer(
		"www.example.com. 0 IN CNAME cdn.example.net.",
		"cdn.example.net. 300 IN A 203.0.113.1",
	), "observed", now)
	r, ok := recordNamed(c.Snapshot(nil), "www.example.com")
	require.True(t, ok, "older independent client route was lost: %+v", r)
	require.Len(t, r.Addresses, 1, "older independent client route was lost: %+v", r)
	require.Equal(t, "203.0.113.1", r.Addresses[0].IP, "older independent client route was lost: %+v", r)
	exp, ok := addressExpiry(r, "203.0.113.1")
	require.True(t, ok, "older independent client route expiry missing")
	require.True(t, exp.Equal(time.Unix(1010, 0)), "zero-TTL CNAME extended or shortened the old horizon: %v", exp)
	c.ObserveAt("www.example.com", answer("www.example.com. 20 IN A 203.0.113.1"), "observed", now)
	r, _ = recordNamed(c.Snapshot(nil), "www.example.com")
	exp, _ = addressExpiry(r, "203.0.113.1")
	require.True(t, exp.Equal(time.Unix(1022, 0)), "positive answer did not extend the route: %v", exp)
}

// Promotion deadlines stay pending until the daemon acknowledges a write.
func TestPromotionDeadlineUntilAcknowledged(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("open.test. 4 IN A 198.51.100.%d", i))
	}
	c.ObserveAt("open.test", answer(lines...), "observed", now)
	c.ObserveAt("open.test", answer("open.test. 4 IN A 203.0.113.9"), "observed", now.Add(time.Second))
	now = now.Add(4 * time.Second)
	p := c.Projection(nil)
	require.Equal(t, uint64(1), p.Promotions, "projection = %+v", p)
	require.True(t, p.PromotionDeadline.Equal(time.Unix(1005, 0)), "projection = %+v, want one promotion due at %v", p, time.Unix(1005, 0))
	c.AcknowledgePromotions(p.Promotions)
	p = c.Projection(nil)
	require.True(t, p.PromotionDeadline.IsZero(), "acknowledged projection still carries a deadline: %+v", p)
	require.Equal(t, uint64(1), p.Promotions, "acknowledged projection = %+v", p)
}

// Deadline metadata reports the same opening window as a filtered projection
// without carrying records, and it reports a promotion that pruning makes
// visible without building a projection.
func TestDeadlineMetadataReportsOpeningAndPromotion(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fill := func(name string, ttl uint32) *dns.Msg {
		lines := make([]string, 0, maxAddresses)
		for i := 1; i <= maxAddresses; i++ {
			lines = append(lines, fmt.Sprintf("%s. %d IN A 198.51.100.%d", name, ttl, i))
		}
		return answer(lines...)
	}
	c.ObserveAt("open.test", fill("open.test", 5), "observed", now)
	now = now.Add(2 * time.Second)
	c.ObserveAt("open.test", answer("open.test. 4 IN A 203.0.113.9"), "observed", now)
	c.ObserveAt("other.test", fill("other.test", 1), "observed", now)
	c.ObserveAt("other.test", answer("other.test. 10 IN A 203.0.113.10"), "observed", now)
	p := c.Projection([]string{"open.test"})
	require.Len(t, p.Records, 1, "projection = %+v", p)
	d := c.DeadlineMetadata(func(name string) bool { return name == "open.test" })
	require.True(t, d.OpeningAt.Equal(p.Records[0].OpeningAt), "deadlines = %v..%v, projection = %v..%v", d.OpeningAt, d.OpeningUntil, p.Records[0].OpeningAt, p.Records[0].OpeningUntil)
	require.True(t, d.OpeningUntil.Equal(p.Records[0].OpeningUntil), "deadlines = %v..%v, projection = %v..%v", d.OpeningAt, d.OpeningUntil, p.Records[0].OpeningAt, p.Records[0].OpeningUntil)
	require.True(t, d.OpeningAt.Equal(time.Unix(1005, 0)), "filtered opening = %v..%v, want %v..%v", d.OpeningAt, d.OpeningUntil, time.Unix(1005, 0), time.Unix(1006, 0))
	require.True(t, d.OpeningUntil.Equal(time.Unix(1006, 0)), "filtered opening = %v..%v, want %v..%v", d.OpeningAt, d.OpeningUntil, time.Unix(1005, 0), time.Unix(1006, 0))
	now = time.Unix(1005, 0)
	d = c.DeadlineMetadata(func(name string) bool { return name == "open.test" })
	require.True(t, d.PromotionDeadline.Equal(time.Unix(1006, 0)), "promotion deadline = %v, want %v", d.PromotionDeadline, time.Unix(1006, 0))
}

// One promised unprotected record is taken before any protected client route.
func TestPriorityObservationKeepsProtectedRoutes(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords)
	for i := 1; i < MaxRecords; i++ {
		name := fmt.Sprintf("n%05d.test", i)
		c.ObserveAt(name, answer(fmt.Sprintf("%s. 60 IN A 203.0.113.9", name)), "observed", now)
	}
	res, ok := c.Reserve("probe.test", true)
	require.True(t, ok, "reservation = %+v", res)
	require.Equal(t, "n00000.test", res.victim, "reservation = %+v", res)
	c.ObserveAt("newclient.test", answer("newclient.test. 60 IN A 203.0.113.10"), "observed", now)
	records := c.Snapshot(nil)
	_, ok = recordNamed(records, "n00000.test")
	require.False(t, ok, "priority insert evicted the unprotected promised record only after using protected routes")
	for _, name := range []string{"n00001.test", "n04095.test"} {
		_, ok := recordNamed(records, name)
		require.True(t, ok, "priority insert evicted protected route %s", name)
	}
	_, ok = recordNamed(records, "newclient.test")
	require.True(t, ok, "priority insert missing")
	_, stored := c.CommitAttempt(res, answer("probe.test. 60 IN A 203.0.113.50"), "", now)
	require.False(t, stored, "revoked probe committed")
	require.Equal(t, MaxRecords, c.Size(), "cache size")
}

// A slot opened after dispatch is used instead of the promised victim.
func TestProbeCommitUsesFreedCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	fillResolved(c, MaxRecords)
	res, ok := c.Reserve("probe.test", true)
	require.True(t, ok, "reservation = %+v", res)
	require.Equal(t, "n00000.test", res.victim, "reservation = %+v", res)
	c.Retain(func(name string, _ time.Time, _ bool) bool { return name != "n01000.test" })
	require.Equal(t, MaxRecords-1, c.Size(), "cache size after retention")
	c.ObserveAt("n00000.test", answer("n00000.test. 60 IN A 203.0.113.9"), "observed", now)
	pub, stored := c.CommitAttempt(res, answer("probe.test. 300 IN A 203.0.113.50"), "", now)
	require.True(t, stored, "commit refused while a free slot was available")
	require.True(t, pub.Deadline.Equal(now.Add(300*time.Second)), "publication deadline = %v, want the new address expiry", pub.Deadline)
	records := c.Snapshot(nil)
	r, ok := recordNamed(records, "n00000.test")
	require.True(t, ok, "protected promised victim did not survive")
	require.Len(t, r.Addresses, 1, "protected promised victim did not survive: %+v", r)
	_, ok = recordNamed(records, "probe.test")
	require.True(t, ok, "admitted probe missing")
	_, ok = recordNamed(records, "n01000.test")
	require.False(t, ok, "retained-away record returned")
	require.Equal(t, MaxRecords, c.Size(), "cache size")
	require.False(t, c.Limited(), "using freed capacity reported a capacity eviction")
}

func TestConsecutiveFailuresTrackingAndJSONOmission(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })

	c.SetErrorAt("backoff.test", "DNS: SERVFAIL", now)
	require.Equal(t, 1, c.Snapshot(nil)[0].ConsecutiveFailures)

	// Older error must not increment consecutive failures.
	c.SetErrorAt("backoff.test", "DNS: stale", now.Add(-time.Second))
	require.Equal(t, 1, c.Snapshot(nil)[0].ConsecutiveFailures)

	now = now.Add(time.Second)
	c.SetErrorAt("backoff.test", "DNS: SERVFAIL", now)
	require.Equal(t, 2, c.Snapshot(nil)[0].ConsecutiveFailures)

	// Empty answers also increment consecutive failures.
	now = now.Add(time.Second)
	c.ObserveAt("backoff.test", answer(), "resolved", now)
	require.Equal(t, 3, c.Snapshot(nil)[0].ConsecutiveFailures)

	now = now.Add(time.Second)
	c.ObserveAt("backoff.test", answer(), "resolved", now)
	rec := c.Snapshot(nil)[0]
	require.Equal(t, 4, rec.ConsecutiveFailures)

	// ConsecutiveFailures must never leak into the API JSON payload.
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "consecutive_failures")
	require.NotContains(t, string(raw), "ConsecutiveFailures")

	// ScheduleMetadata mirrors ConsecutiveFailures without copying addresses.
	meta, _ := c.ScheduleMetadata(nil)
	require.Equal(t, 4, meta["backoff.test"].ConsecutiveFailures)

	// Older positive answer behind a newer failure preserves failure count.
	c.ObserveAt("backoff.test", answer("backoff.test. 60 IN A 203.0.113.1"), "observed", now.Add(-2*time.Second))
	require.Equal(t, 4, c.Snapshot(nil)[0].ConsecutiveFailures)

	// Newer positive answer resets consecutive failures to zero.
	now = now.Add(time.Second)
	c.ObserveAt("backoff.test", answer("backoff.test. 60 IN A 203.0.113.2"), "resolved", now)
	require.Zero(t, c.Snapshot(nil)[0].ConsecutiveFailures)
	meta, _ = c.ScheduleMetadata(nil)
	require.Zero(t, meta["backoff.test"].ConsecutiveFailures)
}

func TestConsecutiveFailuresSaturationAndResetBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })

	c.SetErrorAt("sat.test", "DNS: SERVFAIL", now)
	c.mu.Lock()
	r := c.records["sat.test"]
	r.ConsecutiveFailures = math.MaxInt
	c.records["sat.test"] = r
	c.mu.Unlock()

	// Further errors and empty answers must saturate at math.MaxInt, never overflow.
	now = now.Add(time.Second)
	c.SetErrorAt("sat.test", "DNS: SERVFAIL", now)
	require.Equal(t, math.MaxInt, c.Snapshot(nil)[0].ConsecutiveFailures)

	now = now.Add(time.Second)
	c.ObserveAt("sat.test", answer(), "resolved", now)
	require.Equal(t, math.MaxInt, c.Snapshot(nil)[0].ConsecutiveFailures)

	// ResetBackoff zeroes ConsecutiveFailures without changing AttemptedAt or revision.
	c.ObserveAt("ok.test", answer("ok.test. 60 IN A 203.0.113.1"), "resolved", now)
	revBefore, _ := c.PublicationState()
	attemptedBefore := c.records["sat.test"].AttemptedAt

	c.ResetBackoff()

	revAfter, _ := c.PublicationState()
	require.Equal(t, revBefore, revAfter, "ResetBackoff must not advance revision")
	meta, _ := c.ScheduleMetadata(nil)
	require.Zero(t, meta["sat.test"].ConsecutiveFailures)
	require.True(t, meta["sat.test"].AttemptedAt.Equal(attemptedBefore), "ResetBackoff must preserve AttemptedAt")
	require.Zero(t, meta["ok.test"].ConsecutiveFailures)
}

func TestNextExpiryPruning(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })

	// Empty cache: PublicationState initializes nextExpiryKnown with hasExpiring=false.
	rev0, prom0 := c.PublicationState()
	require.Zero(t, rev0)
	require.Zero(t, prom0)

	// Add a 60s record.
	c.ObserveAt("long.test", answer("long.test. 60 IN A 203.0.113.1"), "resolved", now)
	rev1, _ := c.PublicationState()
	require.Greater(t, rev1, rev0)

	// Add a 10s record: must lower nextExpiry so it prunes at +10s.
	c.ObserveAt("short.test", answer("short.test. 10 IN A 203.0.113.2"), "resolved", now)
	rev2, _ := c.PublicationState()
	require.Greater(t, rev2, rev1)

	// Before expiry (+9s): nothing pruned, revision unchanged.
	now = time.Unix(1009, 0)
	revUnexpired, _ := c.PublicationState()
	require.Equal(t, rev2, revUnexpired)

	// Exact expiry (+10s): short.test pruned, long.test kept.
	now = time.Unix(1010, 0)
	revPruned, _ := c.PublicationState()
	require.Greater(t, revPruned, rev2)
	rShort, ok := recordNamed(c.Snapshot(nil), "short.test")
	require.True(t, ok)
	require.Empty(t, rShort.Addresses)
	rLong, ok := recordNamed(c.Snapshot(nil), "long.test")
	require.True(t, ok)
	require.Len(t, rLong.Addresses, 1)

	// Removing all records resets expiry state; later additions still prune accurately.
	c.Retain(func(string, time.Time, bool) bool { return false })
	require.Zero(t, c.Size())
	c.ObserveAt("after-clear.test", answer("after-clear.test. 5 IN A 203.0.113.3"), "resolved", now)
	revAfterClear, _ := c.PublicationState()
	now = now.Add(5 * time.Second)
	revAfterClearExpired, _ := c.PublicationState()
	require.Greater(t, revAfterClearExpired, revAfterClear)
	require.Empty(t, c.Snapshot(nil)[0].Addresses)

	// Reserve promotion: visible expiry at +4s promotes reserve expiring at +6s,
	// and the promoted reserve itself prunes at +6s.
	lines := make([]string, 0, maxAddresses)
	for i := 1; i <= maxAddresses; i++ {
		lines = append(lines, fmt.Sprintf("reserve.test. 4 IN A 198.51.100.%d", i))
	}
	c.ObserveAt("reserve.test", answer(lines...), "observed", now)
	c.ObserveAt("reserve.test", answer("reserve.test. 5 IN A 203.0.113.99"), "observed", now.Add(time.Second))
	revBeforeOpen, promBeforeOpen := c.PublicationState()
	now = now.Add(4 * time.Second)
	revOpen, promOpen := c.PublicationState()
	require.Greater(t, revOpen, revBeforeOpen)
	require.Greater(t, promOpen, promBeforeOpen)
	rRes, _ := recordNamed(c.Snapshot(nil), "reserve.test")
	_, promotedVisible := addressExpiry(rRes, "203.0.113.99")
	require.True(t, promotedVisible, "reserve address was not promoted at slot opening")

	// Promoted address expires 2 seconds later.
	now = now.Add(2 * time.Second)
	revReserveExpired, _ := c.PublicationState()
	require.Greater(t, revReserveExpired, revOpen)
	rRes, _ = recordNamed(c.Snapshot(nil), "reserve.test")
	require.Empty(t, rRes.Addresses, "promoted reserve address was not pruned at its own expiry")
}

func TestProbeCommitKeepsOtherReservedSlot(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(func() time.Time { return now })
	c.SetErrorAt("oldest.test", "timeout", now.Add(-time.Second))
	fillResolved(c, MaxRecords-1)

	first, ok := c.Reserve("eviction.test", true)
	require.True(t, ok, "eviction-backed reservation refused")
	c.Retain(func(name string, _ time.Time, _ bool) bool { return name != "n01000.test" })
	second, ok := c.Reserve("free.test", false)
	require.True(t, ok, "reservation for the freed slot refused")
	_, stored := c.CommitAttempt(first, answer("eviction.test. 30 IN A 203.0.113.2"), "", now)
	require.True(t, stored, "eviction-backed reply was not stored")
	assert.Empty(t, c.Snapshot([]string{"oldest.test"}), "eviction-backed reply used a slot already reserved by another lookup")
	_, stored = c.CommitAttempt(second, answer("free.test. 30 IN A 203.0.113.3"), "", now)
	require.True(t, stored, "the other lookup could not publish to its reserved slot")
}
