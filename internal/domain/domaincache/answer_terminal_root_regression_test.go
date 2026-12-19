package domaincache

import (
	"testing"
	"time"
)

func TestAnswerTerminalStopsAtRootTarget(t *testing.T) {
	now := time.Unix(70000, 0).UTC()
	const name = "alias.test"
	m := answer("alias.test. 4 IN CNAME .", ". 30 IN A 192.0.2.44")

	owner, ttl, terminal := answerTerminal(name, m)
	if owner != "alias.test" || ttl != 4 || !terminal {
		t.Errorf("root target terminal = (%q, %d, %t), want (\"alias.test\", 4, true)", owner, ttl, terminal)
	}

	addresses, cacheable, overLimit := RouteAddresses(name, m, now, now)
	if len(addresses) != 0 || cacheable || overLimit {
		t.Errorf("root target must not route the root owner's address: got %v, cacheable=%t, over limit=%t", addresses, cacheable, overLimit)
	}

	c := New(func() time.Time { return now })
	c.ObserveAt(name, m, "observed", now)
	records := c.Snapshot(nil)
	if len(records) != 1 {
		t.Fatalf("snapshot = %+v, want one empty successful answer", records)
	}
	if got := records[0]; got.Error != "" || len(got.Addresses) != 0 {
		t.Errorf("root target must be an empty successful answer: error=%q, addresses=%v", got.Error, got.Addresses)
	}
}
