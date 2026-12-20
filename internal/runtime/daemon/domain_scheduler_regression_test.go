package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomainSchedulerUrgentWriteRespectsRetryFloor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sets")
	require.NoError(t, os.Mkdir(dir, 0o700))
	synctest.Test(t, func(t *testing.T) {
		const name, oldIP, newIP = "floor.test", "203.0.113.1", "203.0.113.2"
		d := New(Options{RuleSetDir: dir})
		cfg := &model.Config{Groups: []model.Group{{Name: "floor", Target: "direct", Entries: []string{name}}}}
		d.live.Store(cfg)
		d.cfg = cfg
		for range cap(d.domainSlots) {
			d.domainSlots <- struct{}{}
		}
		d.domains.Observe(name, dnsAnswer(name+".", 300, oldIP), "observed")

		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			d.runDomains(ctx)
		}()
		defer func() { cancel(); <-stopped }()
		synctest.Wait()
		file := filepath.Join(dir, compile.DomainTag(cfg.Groups[0])+".json")
		ruleSet := func() string {
			t.Helper()
			raw, err := os.ReadFile(file)
			require.NoError(t, err)
			return string(raw)
		}
		require.Contains(t, ruleSet(), oldIP, "initial write missed %s", oldIP)
		parked := dir + ".parked"
		require.NoError(t, os.Rename(dir, parked))
		require.NoError(t, os.WriteFile(dir, nil, 0o600))

		// An expiry inside the ordinary coalescing interval may force an
		// immediate attempt, even with no resolver slot available.
		time.Sleep(50 * time.Millisecond)
		d.domains.Observe(name, dnsAnswer(name+".", 300, newIP), "observed")
		d.requestDomainPublication(time.Now().Add(25 * time.Millisecond))
		synctest.Wait()
		require.NotEmpty(t, d.Domains().Error, "urgent deadline did not trigger an immediate write attempt")
		require.NoError(t, os.Remove(dir))
		require.NoError(t, os.Rename(parked, dir))

		// The same kind of urgent request must not bypass a failed-write floor.
		d.requestDomainPublication(time.Now().Add(25 * time.Millisecond))
		synctest.Wait()
		time.Sleep(124 * time.Millisecond)
		synctest.Wait()
		require.NotContains(t, ruleSet(), newIP, "urgent request retried before the 125 ms failed-write floor")
		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Contains(t, ruleSet(), newIP, "retry at the failed-write floor missed %s", newIP)
		require.Empty(t, d.Domains().Error, "successful retry did not clear the write error")
	})
}

func TestDomainSchedulerReissuesCanceledLookupInNewGeneration(t *testing.T) {
	const name = "turnover.test"
	listen := func() net.PacketConn {
		t.Helper()
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	awaitQuery := func(upstream string, conn net.PacketConn) {
		t.Helper()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
		var wire [512]byte
		n, _, err := conn.ReadFrom(wire[:])
		require.NoError(t, err, "%s upstream did not receive a lookup for %s", upstream, name)
		var q dns.Msg
		require.NoError(t, q.Unpack(wire[:n]))
		require.Len(t, q.Question, 1, "unexpected scheduler query: %+v", q.Question)
		require.Equal(t, name+".", q.Question[0].Name, "unexpected scheduler query: %+v", q.Question)
		require.Equal(t, uint16(dns.TypeA), q.Question[0].Qtype, "unexpected scheduler query: %+v", q.Question)
	}
	d := New(Options{RuleSetDir: t.TempDir()})
	install := func(conn net.PacketConn) {
		cfg := &model.Config{Groups: []model.Group{{Name: "turnover", Target: "direct", Entries: []string{name}}}}
		cfg.DNS.Upstreams = []string{"udp://" + conn.LocalAddr().String()}
		d.mu.Lock()
		d.cfg = cfg
		d.live.Store(cfg)
		d.resetDomainGeneration()
		d.mu.Unlock()
		d.wakeDomains()
	}
	old, current := listen(), listen()
	install(old)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		d.runDomains(ctx)
	}()
	t.Cleanup(func() {
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			assert.Fail(t, "scheduler failed to stop")
		}
	})

	// Do not reply: the new generation must cancel and free the old same-name
	// attempt, then query its own upstream without waiting for a wire timeout.
	awaitQuery("old", old)
	install(current)
	awaitQuery("current", current)
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "scheduler did not stop with a DNS query pending")
	}
	require.Empty(t, d.Domains().Records, "canceled lookups stored cache records")
	require.Empty(t, d.domainSlots, "scheduler shutdown leaked resolver slots")
	res, ok := d.domains.Reserve(name, false)
	require.True(t, ok, "scheduler shutdown leaked the name reservation")
	d.domains.Release(res)
}
