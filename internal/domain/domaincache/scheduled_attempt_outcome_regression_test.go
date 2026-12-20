package domaincache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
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
			require.True(t, ok, "new name did not receive a free-slot promise")
			require.True(t, res.TakesSlot(), "new name did not receive a free-slot promise")
			pub, stored := c.CommitAttempt(res, tt.msg, tt.errText, at)
			require.True(t, stored, "commit = %+v, %v", pub, stored)
			require.Equal(t, tt.wantPub, pub, "commit publication")
			records, revision := c.SnapshotWithRevision(nil)
			require.Len(t, records, 1, "snapshot = %+v, revision %d", records, revision)
			require.Equal(t, tt.wantPub.Revision, revision, "snapshot revision")
			r := records[0]
			require.Equal(t, name, r.Name, "attempt metadata = %+v", r)
			require.Equal(t, tt.wantError, r.Error, "attempt metadata = %+v", r)
			require.Equal(t, tt.wantSource, r.Source, "attempt metadata = %+v", r)
			require.True(t, r.AttemptedAt.Equal(at), "attempt metadata = %+v, want attempted %v", r, at)
			require.True(t, r.CheckedAt.Equal(tt.wantChecked), "attempt metadata = %+v, want checked %v", r, tt.wantChecked)
			require.True(t, r.ObservedAt.IsZero(), "attempt metadata = %+v, want no observation", r)
			wantAddress := !tt.wantPub.Deadline.IsZero()
			require.Equal(t, wantAddress, r.HadAddresses, "HadAddresses")
			if wantAddress {
				require.Len(t, r.Addresses, 1, "visible addresses = %+v", r.Addresses)
				require.Equal(t, "192.0.2.4", r.Addresses[0].IP, "visible addresses = %+v", r.Addresses)
				require.True(t, r.Addresses[0].ExpiresAt.Equal(expires), "visible addresses = %+v; want expiry %v", r.Addresses, expires)
			} else {
				require.Empty(t, r.Addresses, "non-address outcome published %+v", r.Addresses)
			}
		})
	}

	t.Run("empty_reservation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		c.Observe("known.test", answer("known.test. 60 IN A 192.0.2.10"), "observed")
		pub, stored := c.CommitAttempt(Reservation{}, positive, "", at)
		require.False(t, stored, "empty reservation = %+v, %v; want refusal", pub, stored)
		require.Equal(t, Publication{}, pub, "empty reservation = %+v, %v; want zero publication", pub, stored)
		records, revision := c.SnapshotWithRevision(nil)
		require.Len(t, records, 1, "empty reservation changed snapshot to %+v, revision %d", records, revision)
		require.Equal(t, "known.test", records[0].Name, "empty reservation changed snapshot to %+v", records)
		require.Equal(t, uint64(1), revision, "empty reservation changed revision")
	})

	t.Run("stale_reservation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		c.Observe("known.test", answer("known.test. 60 IN A 192.0.2.10"), "observed")
		old, ok := c.Reserve(name, false)
		require.True(t, ok, "initial slot promise missing")
		c.Release(old)
		current, ok := c.Reserve(name, false)
		require.True(t, ok, "replacement slot promise missing")
		pub, stored := c.CommitAttempt(old, positive, "", at)
		require.False(t, stored, "stale commit = %+v, %v; want refusal", pub, stored)
		require.Equal(t, Publication{Revision: 1}, pub, "stale commit = %+v, %v; want current revision", pub, stored)
		require.Equal(t, 1, c.Size(), "stale result changed cache size")
		pub, stored = c.CommitAttempt(current, positive, "", at)
		require.True(t, stored, "replacement commit = %+v, %v", pub, stored)
		require.Equal(t, Publication{Revision: 2, Deadline: expires}, pub, "replacement commit")
	})

	t.Run("concurrent_observation", func(t *testing.T) {
		c := New(func() time.Time { return now })
		res, ok := c.Reserve(name, false)
		require.True(t, ok, "slot promise missing")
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
				require.FailNow(t, "commit and observation did not finish")
			}
		}
		require.True(t, stored, "concurrent commit = %+v, %v", pub, stored)
		require.Contains(t, []uint64{1, 2}, pub.Revision, "concurrent commit = %+v, %v", pub, stored)
		require.True(t, pub.Deadline.Equal(expires), "concurrent commit = %+v, %v; want deadline %v", pub, stored, expires)
		records, revision := c.SnapshotWithRevision(nil)
		require.Len(t, records, 1, "snapshot = %+v, revision %d", records, revision)
		require.Equal(t, uint64(2), revision, "snapshot = %+v, revision %d", records, revision)
		r := records[0]
		seenUntil, seen := addressExpiry(r, "192.0.2.8")
		resolvedUntil, resolved := addressExpiry(r, "192.0.2.4")
		require.Len(t, r.Addresses, 2, "concurrent results did not preserve both lifetimes: %+v", r)
		require.True(t, seen, "concurrent results lost observed IP: %+v", r)
		require.True(t, seenUntil.Equal(time.Unix(1029, 0)), "concurrent results changed observed expiry: %+v", r)
		require.True(t, resolved, "concurrent results lost resolved IP: %+v", r)
		require.True(t, resolvedUntil.Equal(expires), "concurrent results changed resolved expiry: %+v", r)
		require.True(t, r.ObservedAt.Equal(at.Add(-time.Second)), "concurrent results lost ObservedAt: %+v", r)
	})
}
