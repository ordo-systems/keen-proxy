package fakeip

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/sagernet/bbolt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "fakeip.db"))
	require.Equal(t, "198.18.0.0/15", Prefix.String(), "Prefix")
	addr := createTestAddress(t, s, "Example.COM.")
	require.Equal(t, addr, createTestAddress(t, s, "example.com"), "same DNS name got different addresses")
	require.True(t, addr.Is4(), "invalid FakeIP address: %s", addr)
	require.True(t, s.Contains(addr), "invalid FakeIP address: %s", addr)
	require.True(t, Prefix.Contains(addr), "invalid FakeIP address: %s", addr)
	got, ok := s.Lookup(addr)
	require.True(t, ok, "Lookup(%s)", addr)
	require.Equal(t, "example.com", got, "Lookup(%s)", addr)
	mapped := netip.AddrFrom16(addr.As16())
	got, ok = s.Lookup(mapped)
	require.True(t, ok, "Lookup(%s)", mapped)
	require.Equal(t, "example.com", got, "Lookup(%s)", mapped)
	for _, ip := range []netip.Addr{{}, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.20.0.0"), netip.MustParseAddr("198.19.255.254")} {
		got, ok := s.Lookup(ip)
		assert.False(t, ok, "unassigned Lookup(%s)", ip)
		assert.Empty(t, got, "unassigned Lookup(%s)", ip)
	}
	require.False(t, s.Contains(netip.MustParseAddr("198.20.0.0")), "Contains must identify the pool, not just assigned addresses")
	require.True(t, s.Contains(netip.MustParseAddr("198.19.255.254")), "Contains must identify the pool, not just assigned addresses")
	for _, invalid := range []string{"", ".", "too..many.dots"} {
		got, err := s.Provision([]string{invalid})
		require.Error(t, err, "Provision(%q)", invalid)
		require.Empty(t, got, "Provision(%q)", invalid)
	}
	require.NoError(t, s.Close())
	_, err := s.Provision([]string{"example.com"})
	require.Error(t, err, "Provision succeeded after Close")
	got, ok = s.Lookup(addr)
	require.False(t, ok, "Lookup after Close")
	require.Empty(t, got, "Lookup after Close")
}

func TestStoreCommittedBeforeClose(t *testing.T) {
	if path := os.Getenv("KEENPROXY_TEST_UNCLOSED_FAKEIP"); path != "" {
		s, err := Open(path)
		require.NoError(t, err)
		addr := createTestAddress(t, s, "before.example")
		fmt.Println(addr)
		os.Exit(0) // Simulate process exit without the store's cleanup.
	}
	path := filepath.Join(t.TempDir(), "fakeip.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreCommittedBeforeClose$")
	cmd.Env = append(os.Environ(), "KEENPROXY_TEST_UNCLOSED_FAKEIP="+path)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "child process:\n%s", output)
	var rawAddr string
	_, err = fmt.Sscan(string(output), &rawAddr)
	require.NoError(t, err, "read child allocation:\n%s", output)
	addr, err := netip.ParseAddr(rawAddr)
	require.NoError(t, err, "parse child allocation:\n%s", output)
	s := openTestStore(t, path)
	domain, ok := s.Lookup(addr)
	require.True(t, ok, "Lookup after restart")
	require.Equal(t, "before.example", domain, "Lookup after restart")
	require.Equal(t, addr, createTestAddress(t, s, "before.example"), "Create after restart")
	require.NotEqual(t, addr, createTestAddress(t, s, "after.example"), "address reused after restart")
}

func TestStoreExhaustionSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.db")
	pool := netip.MustParsePrefix("198.18.0.0/30")
	s, err := open(path, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	first := createTestAddress(t, s, "first.example")
	second := createTestAddress(t, s, "second.example")
	require.NotEqual(t, first, second, "unexpected assignments: %s and %s", first, second)
	require.Equal(t, pool.Addr().Next(), first, "unexpected assignments: %s and %s", first, second)
	require.Equal(t, first.Next(), second, "unexpected assignments: %s and %s", first, second)
	checkExhausted := func(s *Store) {
		t.Helper()
		addrs, err := s.Provision([]string{"third.example"})
		require.ErrorIs(t, err, ErrExhausted, "Provision with exhausted pool")
		require.Empty(t, addrs, "Provision with exhausted pool")
		for domain, want := range map[string]netip.Addr{"first.example": first, "second.example": second} {
			require.Equal(t, want, createTestAddress(t, s, domain), "provisioned %q", domain)
			got, ok := s.Lookup(want)
			require.True(t, ok, "Lookup(%s)", want)
			require.Equal(t, domain, got, "Lookup(%s)", want)
		}
	}
	checkExhausted(s)
	require.NoError(t, s.Close())
	reopened, err := open(path, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	checkExhausted(reopened)
}

func TestStoreConcurrentBijection(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "fakeip.db"))
	const workers = 32
	var wg sync.WaitGroup
	start := make(chan struct{})
	addrs := make([]netip.Addr, workers)
	same := make([]netip.Addr, workers)
	for i := range workers {
		wg.Go(func() {
			<-start
			result, err := s.Provision([]string{"shared.example"})
			if !assert.NoError(t, err, "Provision(shared.example)") {
				return
			}
			domain := fmt.Sprintf("name-%d.example", i)
			same[i] = result["shared.example"]
			result, err = s.Provision([]string{domain})
			if !assert.NoError(t, err, "Provision(%q)", domain) {
				return
			}
			addr := result[domain]
			addrs[i] = addr
			got, ok := s.Lookup(addr)
			assert.True(t, ok, "Lookup(%s)", addr)
			assert.Equal(t, domain, got, "Lookup(%s)", addr)
		})
	}
	close(start)
	wg.Wait()
	seen := map[netip.Addr]bool{same[0]: true}
	for i, addr := range addrs {
		assert.False(t, seen[addr], "worker %d got duplicate independent address %s", i, addr)
		assert.True(t, addr.IsValid(), "worker %d got invalid independent address %s", i, addr)
		seen[addr] = true
		assert.Equal(t, same[0], same[i], "worker %d shared address", i)
		assert.True(t, same[i].IsValid(), "worker %d got invalid shared address %s", i, same[i])
	}
}

func TestStoreOpenProtectsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.db")
	s := openTestStore(t, path)
	info, err := os.Stat(path)
	require.NoError(t, err)
	mode := info.Mode().Perm()
	assert.Zero(t, mode&^0o600, "database permissions too broad: %o", mode)
	second, err := Open(path)
	if second != nil {
		_ = second.Close()
	}
	require.Error(t, err, "second writer acquired the database lock")
	require.NoError(t, s.Close())
	require.NoError(t, os.Chmod(path, 0o644))
	second, err = Open(path)
	if second != nil {
		_ = second.Close()
	}
	require.Error(t, err, "Open accepted a database readable by other users")
}

func openTestStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, s.Close())
	})
	return s
}

func createTestAddress(t *testing.T, s *Store, domain string) netip.Addr {
	t.Helper()
	addrs, err := s.Provision([]string{domain})
	require.NoError(t, err)
	for _, addr := range addrs {
		return addr
	}
	require.FailNow(t, "missing provisioned name")
	return netip.Addr{}
}

func TestStoreLifetimeCapAndAtomicProvision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.db")
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	names := make([]string, MaxMappings-1)
	for i := range names {
		names[len(names)-i-1] = fmt.Sprintf("name-%04d.example", i)
	}
	got, err := s.Provision(append(names, "NAME-0000.EXAMPLE."))
	first := Prefix.Addr().Next()
	require.NoError(t, err)
	require.Len(t, got, MaxMappings-1)
	require.Equal(t, first, got["name-0000.example"])
	require.Equal(t, first.Next(), got["name-0001.example"])

	final := netip.MustParseAddr("198.18.16.0")
	got, err = s.Provision([]string{"last.example", "too-many.example"})
	require.ErrorIs(t, err, ErrExhausted, "over-capacity batch")
	require.Empty(t, got, "over-capacity batch")
	name, ok := s.Lookup(final)
	require.False(t, ok, "partial batch assigned final address to %q", name)
	require.Equal(t, final, createTestAddress(t, s, "fits.example"), "last free address")

	// Simulate an existing v1 database that allocated past the product cap.
	historical := final.Next().As4()
	domain := []byte("historical.example")
	err = s.db.Update(func(tx *bbolt.Tx) error {
		if err := tx.Bucket(byDomain).Put(domain, historical[:]); err != nil {
			return err
		}
		return tx.Bucket(byAddr).Put(historical[:], domain)
	})
	require.NoError(t, err)
	require.NoError(t, s.Close())
	s = nil
	reopened := openTestStore(t, path)
	require.Equal(t, final.Next(), createTestAddress(t, reopened, string(domain)), "existing assignment over the cap changed")
	name, ok = reopened.Lookup(final.Next())
	require.True(t, ok, "historical reverse mapping lost")
	require.Equal(t, string(domain), name, "historical reverse mapping lost")
	_, err = reopened.Provision([]string{"new.example"})
	require.ErrorIs(t, err, ErrExhausted, "expected legacy over-capacity store to reject new names")
}
