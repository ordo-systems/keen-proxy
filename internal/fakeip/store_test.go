package fakeip

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestStore(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "fakeip.db"))
	if got := Prefix.String(); got != "198.18.0.0/15" {
		t.Fatalf("Prefix = %s", got)
	}
	addr := createTestAddress(t, s, "Example.COM.")
	if got := createTestAddress(t, s, "example.com"); got != addr {
		t.Fatalf("same DNS name got %s and %s", addr, got)
	}
	if !addr.Is4() || !s.Contains(addr) || !Prefix.Contains(addr) {
		t.Fatalf("invalid FakeIP address: %s", addr)
	}
	if got, ok := s.Lookup(addr); !ok || got != "example.com" {
		t.Fatalf("Lookup(%s) = %q, %t", addr, got, ok)
	}
	mapped := netip.AddrFrom16(addr.As16())
	if got, ok := s.Lookup(mapped); !ok || got != "example.com" {
		t.Fatalf("Lookup(%s) = %q, %t", mapped, got, ok)
	}
	for _, ip := range []netip.Addr{{}, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.20.0.0"), netip.MustParseAddr("198.19.255.254")} {
		if got, ok := s.Lookup(ip); ok || got != "" {
			t.Errorf("unassigned Lookup(%s) = %q, %t", ip, got, ok)
		}
	}
	if s.Contains(netip.MustParseAddr("198.20.0.0")) || !s.Contains(netip.MustParseAddr("198.19.255.254")) {
		t.Fatal("Contains must identify the pool, not just assigned addresses")
	}
	if got, err := s.Create("example.com", true); err == nil || got.IsValid() {
		t.Fatalf("IPv6 Create = %s, %v", got, err)
	}
	for _, invalid := range []string{"", ".", "too..many.dots"} {
		if got, err := s.Create(invalid, false); err == nil || got.IsValid() {
			t.Fatalf("Create(%q) = %s, %v", invalid, got, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Create("example.com", false); err == nil || got.IsValid() {
		t.Fatalf("Create after Close = %s, %v", got, err)
	}
	if got, ok := s.Lookup(addr); ok || got != "" {
		t.Fatalf("Lookup after Close = %q, %t", got, ok)
	}
}

func TestStoreCommittedBeforeClose(t *testing.T) {
	if path := os.Getenv("KEENPROXY_TEST_UNCLOSED_FAKEIP"); path != "" {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		addr := createTestAddress(t, s, "before.example")
		fmt.Println(addr)
		os.Exit(0) // Simulate process exit without the store's cleanup.
	}
	path := filepath.Join(t.TempDir(), "fakeip.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreCommittedBeforeClose$")
	cmd.Env = append(os.Environ(), "KEENPROXY_TEST_UNCLOSED_FAKEIP="+path)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, output)
	}
	var rawAddr string
	if _, err := fmt.Sscan(string(output), &rawAddr); err != nil {
		t.Fatalf("read child allocation: %v\n%s", err, output)
	}
	addr, err := netip.ParseAddr(rawAddr)
	if err != nil {
		t.Fatalf("parse child allocation: %v\n%s", err, output)
	}
	s := openTestStore(t, path)
	if domain, ok := s.Lookup(addr); !ok || domain != "before.example" {
		t.Fatalf("Lookup after restart = %q, %t", domain, ok)
	}
	if got := createTestAddress(t, s, "before.example"); got != addr {
		t.Fatalf("Create after restart = %s, want %s", got, addr)
	}
	if got := createTestAddress(t, s, "after.example"); got == addr {
		t.Fatalf("address reused after restart: %s", got)
	}
}

func TestStoreExhaustionSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.db")
	pool := netip.MustParsePrefix("198.18.0.0/30")
	s, err := open(path, pool)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	first := createTestAddress(t, s, "first.example")
	second := createTestAddress(t, s, "second.example")
	if first == second || first != pool.Addr().Next() || second != first.Next() {
		t.Fatalf("unexpected assignments: %s and %s", first, second)
	}
	checkExhausted := func(s *Store) {
		t.Helper()
		if addr, err := s.Create("third.example", false); !errors.Is(err, ErrExhausted) || addr.IsValid() {
			t.Fatalf("Create with exhausted pool = %s, %v", addr, err)
		}
		for domain, want := range map[string]netip.Addr{"first.example": first, "second.example": second} {
			if got := createTestAddress(t, s, domain); got != want {
				t.Fatalf("Create(%q) = %s, want %s", domain, got, want)
			}
			if got, ok := s.Lookup(want); !ok || got != domain {
				t.Fatalf("Lookup(%s) = %q, %t", want, got, ok)
			}
		}
	}
	checkExhausted(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := open(path, pool)
	if err != nil {
		t.Fatal(err)
	}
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
			var err error
			same[i], err = s.Create("shared.example", false)
			if err != nil {
				t.Errorf("Create(shared.example): %v", err)
				return
			}
			domain := fmt.Sprintf("name-%d.example", i)
			addr, err := s.Create(domain, false)
			if err != nil {
				t.Errorf("Create(%q): %v", domain, err)
				return
			}
			addrs[i] = addr
			if got, ok := s.Lookup(addr); !ok || got != domain {
				t.Errorf("Lookup(%s) = %q, %t, want %q", addr, got, ok, domain)
			}
		})
	}
	close(start)
	wg.Wait()
	seen := map[netip.Addr]bool{same[0]: true}
	for i, addr := range addrs {
		if seen[addr] || !addr.IsValid() {
			t.Errorf("worker %d got duplicate or invalid independent address %s", i, addr)
		}
		seen[addr] = true
		if same[i] != same[0] || !same[i].IsValid() {
			t.Errorf("worker %d got shared address %s, want %s", i, same[i], same[0])
		}
	}
}

func TestStoreOpenProtectsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.db")
	s := openTestStore(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&^0o600 != 0 {
		t.Errorf("database permissions too broad: %o", mode)
	}
	if second, err := Open(path); err == nil {
		_ = second.Close()
		t.Fatal("second writer acquired the database lock")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if second, err := Open(path); err == nil {
		_ = second.Close()
		t.Fatal("Open accepted a database readable by other users")
	}
}

func openTestStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func createTestAddress(t *testing.T, s *Store, domain string) netip.Addr {
	t.Helper()
	addr, err := s.Create(domain, false)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}
