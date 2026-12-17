package domaincache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestScheduledAttemptOutcomeRegression(t *testing.T) {
	const name = "scheduled.test"
	at := time.Unix(1000, 0)
	now := at.Add(3 * time.Second)
	expires := time.Unix(1007, 0)
	positive := answer("scheduled.test. 7 IN A 192.0.2.4")
	cyclic := answer("scheduled.test. 30 IN CNAME scheduled.test.")
	nxdomain := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}
	unknown := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: 255}}
	for _, tt := range []struct {
		name        string
		msg         *dns.Msg
		errText     string
		wantError   string
		wantSource  string
		wantChecked time.Time
		wantPub     Publication
	}{
		{
			name: "success_ignores_diagnostic", msg: positive, errText: "old diagnostic",
			wantSource: "resolved", wantChecked: at, wantPub: Publication{Revision: 1, Deadline: expires},
		},
		{name: "empty_success", msg: answer(), wantSource: "resolved", wantChecked: at},
		{name: "cyclic_answer", msg: cyclic, wantError: "CNAME chain is cyclic"},
		{name: "rcode_fallback", msg: nxdomain, wantError: "NXDOMAIN"},
		{name: "explicit_failure", msg: nxdomain, errText: "lookup refused", wantError: "lookup refused"},
		{name: "transport_failure", errText: "lookup timed out", wantError: "lookup timed out"},
		{name: "nil_without_diagnostic", wantSource: "resolved"},
		{name: "unknown_rcode", msg: unknown, wantSource: "resolved"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := New(func() time.Time { return now })
			res, ok := c.Reserve(name, false)
			if !ok || !res.TakesSlot() {
				t.Fatal("new name did not receive a free-slot promise")
			}
			pub, stored := c.CommitAttempt(res, tt.msg, tt.errText, at)
			if !stored || pub != tt.wantPub {
				t.Fatalf("commit = %+v, %v; want %+v, true", pub, stored, tt.wantPub)
			}
			records, revision := c.SnapshotWithRevision(nil)
			if len(records) != 1 || revision != tt.wantPub.Revision {
				t.Fatalf("snapshot = %+v, revision %d", records, revision)
			}
			r := records[0]
			if r.Name != name || r.Error != tt.wantError || r.Source != tt.wantSource ||
				!r.AttemptedAt.Equal(at) || !r.CheckedAt.Equal(tt.wantChecked) || !r.ObservedAt.IsZero() {
				t.Fatalf("attempt metadata = %+v; want error %q, source %q, checked %v, attempted %v, no observation",
					r, tt.wantError, tt.wantSource, tt.wantChecked, at)
			}
			wantAddress := !tt.wantPub.Deadline.IsZero()
			if r.HadAddresses != wantAddress {
				t.Fatalf("HadAddresses = %v; want %v", r.HadAddresses, wantAddress)
			}
			if wantAddress {
				if len(r.Addresses) != 1 || r.Addresses[0].IP != "192.0.2.4" || !r.Addresses[0].ExpiresAt.Equal(expires) {
					t.Fatalf("visible addresses = %+v; want 192.0.2.4 until %v", r.Addresses, expires)
				}
			} else if len(r.Addresses) != 0 {
				t.Fatalf("non-address outcome published %+v", r.Addresses)
			}
		})
	}

	t.Run("empty_reservation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		c.Observe("known.test", answer("known.test. 60 IN A 192.0.2.10"), "observed")
		if pub, stored := c.CommitAttempt(Reservation{}, positive, "", at); stored || pub != (Publication{}) {
			t.Fatalf("empty reservation = %+v, %v; want zero publication and refusal", pub, stored)
		}
		records, revision := c.SnapshotWithRevision(nil)
		if len(records) != 1 || records[0].Name != "known.test" || revision != 1 {
			t.Fatalf("empty reservation changed snapshot to %+v, revision %d", records, revision)
		}
	})

	t.Run("stale_reservation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		c.Observe("known.test", answer("known.test. 60 IN A 192.0.2.10"), "observed")
		old, ok := c.Reserve(name, false)
		if !ok {
			t.Fatal("initial slot promise missing")
		}
		c.Release(old)
		current, ok := c.Reserve(name, false)
		if !ok {
			t.Fatal("replacement slot promise missing")
		}
		if pub, stored := c.CommitAttempt(old, positive, "", at); stored || pub != (Publication{Revision: 1}) {
			t.Fatalf("stale commit = %+v, %v; want current revision and refusal", pub, stored)
		}
		if c.Size() != 1 {
			t.Fatalf("stale result changed cache size to %d", c.Size())
		}
		if pub, stored := c.CommitAttempt(current, positive, "", at); !stored || pub != (Publication{Revision: 2, Deadline: expires}) {
			t.Fatalf("replacement commit = %+v, %v; want revision 2 and deadline %v", pub, stored, expires)
		}
	})

	t.Run("concurrent_observation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		res, ok := c.Reserve(name, false)
		if !ok {
			t.Fatal("slot promise missing")
		}
		observed := answer("scheduled.test. 30 IN A 192.0.2.8")
		start := make(chan struct{})
		done := make(chan struct{}, 2)
		var pub Publication
		var stored bool
		go func() {
			<-start
			pub, stored = c.CommitAttempt(res, positive, "", at)
			done <- struct{}{}
		}()
		go func() {
			<-start
			c.ObserveAt(name, observed, "observed", at.Add(-time.Second))
			done <- struct{}{}
		}()
		close(start)
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		for range 2 {
			select {
			case <-done:
			case <-timeout.C:
				t.Fatal("commit and observation did not finish")
			}
		}
		if !stored || (pub.Revision != 1 && pub.Revision != 2) || !pub.Deadline.Equal(expires) {
			t.Fatalf("concurrent commit = %+v, %v; want a publication until %v", pub, stored, expires)
		}
		records, revision := c.SnapshotWithRevision(nil)
		if len(records) != 1 || revision != 2 {
			t.Fatalf("snapshot = %+v, revision %d; want one name at revision 2", records, revision)
		}
		r := records[0]
		seenUntil, seen := addressExpiry(r, "192.0.2.8")
		resolvedUntil, resolved := addressExpiry(r, "192.0.2.4")
		if len(r.Addresses) != 2 || !seen || !seenUntil.Equal(time.Unix(1029, 0)) ||
			!resolved || !resolvedUntil.Equal(expires) || !r.ObservedAt.Equal(at.Add(-time.Second)) {
			t.Fatalf("concurrent results did not preserve both lifetimes and the client observation: %+v", r)
		}
	})
}
