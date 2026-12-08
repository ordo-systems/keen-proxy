// Package fakeip persists IPv4 aliases used to recover DNS names when routing.
package fakeip

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/bbolt"
)

// Prefix is the fixed FakeIP pool. Callers must not change it.
var Prefix = netip.MustParsePrefix("198.18.0.0/15")

// ErrExhausted means all usable addresses have been permanently assigned.
var ErrExhausted = errors.New("FakeIP address pool exhausted")

var (
	byDomain = []byte("fakeip-domain-v1")
	byAddr   = []byte("fakeip-address-v1")
)

// Store is an append-only bijection backed by a single bbolt database.
// Its methods are safe for concurrent use.
type Store struct {
	db     *bbolt.DB
	prefix netip.Prefix
}

// Open opens or initializes a private database at path. A file lock held by
// another writer results in an error rather than an indefinite wait.
func Open(path string) (*Store, error) {
	return open(path, Prefix)
}

func open(path string, prefix netip.Prefix) (*Store, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second, OpenFile: openPrivateFile})
	if err != nil {
		return nil, fmt.Errorf("open FakeIP database: %w", err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		domains, addresses := tx.Bucket(byDomain), tx.Bucket(byAddr)
		if domains != nil && addresses != nil {
			return nil
		}
		if domains != nil || addresses != nil {
			return errors.New("incomplete FakeIP database indexes")
		}
		if _, err := tx.CreateBucket(byDomain); err != nil {
			return err
		}
		_, err := tx.CreateBucket(byAddr)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize FakeIP database: %w", err)
	}
	if err := syncDatabaseDir(path); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sync FakeIP database directory: %w", err)
	}
	return &Store{db: db, prefix: prefix}, nil
}

// Persist the directory entry as well as bbolt's file contents.
func syncDatabaseDir(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(resolved))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func openPrivateFile(path string, flags int, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flags, mode)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&^mode != 0) {
		err = errors.New("FakeIP database must be a regular file accessible only to its owner")
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Close releases the database lock. All successful allocations are already committed.
func (s *Store) Close() error {
	return s.db.Close()
}

// Contains reports whether addr belongs to the pool, even if not assigned.
func (s *Store) Contains(addr netip.Addr) bool {
	return s.prefix.Contains(addr.Unmap())
}

// Lookup returns the canonical name for an assigned address. Unassigned
// addresses and unavailable database reads return false.
func (s *Store) Lookup(addr netip.Addr) (string, bool) {
	if !s.Contains(addr) {
		return "", false
	}
	key := addr.Unmap().As4()
	var domain string
	err := s.db.View(func(tx *bbolt.Tx) error {
		domain = string(tx.Bucket(byAddr).Get(key[:]))
		return nil
	})
	return domain, err == nil && domain != ""
}

// Create returns an existing alias or commits a new IPv4 assignment before
// returning it. No address is removed or reused by the store.
func (s *Store) Create(domain string, isIPv6 bool) (netip.Addr, error) {
	if isIPv6 {
		return netip.Addr{}, errors.New("IPv6 FakeIP addresses are not supported")
	}
	// DNS presentation escapes may occupy up to four bytes per wire octet.
	if len(domain) > 4*255 || domain == "." {
		return netip.Addr{}, errors.New("invalid FakeIP domain name")
	}
	if _, ok := dns.IsDomainName(domain); !ok {
		return netip.Addr{}, errors.New("invalid FakeIP domain name")
	}
	name := []byte(strings.TrimSuffix(dns.CanonicalName(domain), "."))
	var addr netip.Addr
	// Existing aliases need no write or sync. Recheck under the write lock
	// in case a concurrent caller allocated this name after the read.
	if err := s.db.View(func(tx *bbolt.Tx) error {
		var err error
		addr, err = readAddress(tx.Bucket(byDomain).Get(name))
		return err
	}); err != nil || addr.IsValid() {
		return addr, err
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		domains := tx.Bucket(byDomain)
		var err error
		addr, err = readAddress(domains.Get(name))
		if err != nil || addr.IsValid() {
			return err
		}
		addresses := tx.Bucket(byAddr)
		// Network-byte-order keys sort by address. Derive the new address
		// from the highest committed key rather than a separate counter.
		lastKey, _ := addresses.Cursor().Last()
		last, err := readAddress(lastKey)
		if err != nil {
			return err
		}
		if !last.IsValid() {
			last = s.prefix.Addr()
		}
		addr = last.Next()
		// Leave the network and broadcast addresses unassigned.
		if !s.prefix.Contains(addr.Next()) {
			return ErrExhausted
		}
		key := addr.As4()
		if err := domains.Put(name, key[:]); err != nil {
			return err
		}
		return addresses.Put(key[:], name)
	})
	if err != nil {
		return netip.Addr{}, err
	}
	return addr, nil
}

func readAddress(raw []byte) (netip.Addr, error) {
	switch len(raw) {
	case 0:
		return netip.Addr{}, nil
	case 4:
		return netip.AddrFrom4([4]byte(raw)), nil
	default:
		return netip.Addr{}, errors.New("invalid address in FakeIP database")
	}
}
