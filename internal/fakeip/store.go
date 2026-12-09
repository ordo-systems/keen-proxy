// Package fakeip persists IPv4 aliases used to recover DNS names when routing.
package fakeip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/bbolt"
)

// Prefix is the fixed FakeIP pool. Callers must not change it.
var Prefix = netip.MustParsePrefix("198.18.0.0/15")

// MaxMappings limits lifetime allocations, not the routing prefix. Old
// databases may contain more entries; their mappings are never reclaimed.
const MaxMappings = 4096

// ErrExhausted means the requested new names would exceed lifetime capacity.
var ErrExhausted = fmt.Errorf("FakeIP address book capacity exceeded (%d lifetime names); remove unassigned names from FakeIP groups or turn off FakeIP for those groups, then reapply", MaxMappings)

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
	var initialized bool
	err = db.View(func(tx *bbolt.Tx) error {
		domains, addresses := tx.Bucket(byDomain), tx.Bucket(byAddr)
		if (domains == nil) != (addresses == nil) {
			return errors.New("incomplete FakeIP database indexes")
		}
		initialized = domains != nil
		return nil
	})
	if err == nil && !initialized {
		err = db.Update(func(tx *bbolt.Tx) error {
			if _, err := tx.CreateBucket(byDomain); err != nil {
				return err
			}
			_, err := tx.CreateBucket(byAddr)
			return err
		})
	}
	if err != nil {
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

// CheckCapacity checks a candidate without reserving any durable assignments.
func (s *Store) CheckCapacity(domains []string) error {
	_, _, err := s.inspect(domains)
	return err
}

func (s *Store) inspect(domains []string) (map[string]netip.Addr, []string, error) {
	selected := make(map[string]netip.Addr, len(domains))
	for _, domain := range domains {
		name := strings.TrimSuffix(dns.CanonicalName(domain), ".")
		if _, ok := dns.IsDomainName(domain); !ok || name == "" || len(name) > 253 {
			return nil, nil, errors.New("invalid FakeIP domain name")
		}
		selected[name] = netip.Addr{}
	}
	var missing []string
	err := s.db.View(func(tx *bbolt.Tx) error {
		domains := tx.Bucket(byDomain)
		for name := range selected {
			addr, err := readAddress(domains.Get([]byte(name)))
			if err != nil {
				return err
			}
			if addr.IsValid() {
				selected[name] = addr
			} else {
				missing = append(missing, name)
			}
		}
		if len(missing) != 0 {
			_, count, err := s.watermark(tx.Bucket(byAddr))
			if err != nil {
				return err
			}
			// Leave the network and broadcast addresses unassigned.
			slots := uint64(1) << (32 - s.prefix.Bits())
			limit := min(MaxMappings, max(slots, 2)-2)
			if uint64(count)+uint64(len(missing)) > limit {
				return ErrExhausted
			}
		}
		return nil
	})
	return selected, missing, err
}

// Provision commits all missing names in one transaction, or none if the
// batch does not fit. The returned map contains only this generation's names.
func (s *Store) Provision(domains []string) (map[string]netip.Addr, error) {
	selected, missing, err := s.inspect(domains)
	if err != nil {
		return nil, err
	}
	if len(missing) == 0 {
		return selected, nil
	}
	slices.Sort(missing)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		domains := tx.Bucket(byDomain)
		addresses := tx.Bucket(byAddr)
		last, count, err := s.watermark(addresses)
		if err != nil {
			return err
		}
		for _, name := range missing {
			// A concurrent provision could have admitted this name after View.
			addr, err := readAddress(domains.Get([]byte(name)))
			if err != nil {
				return err
			}
			if !addr.IsValid() {
				addr = last.Next()
				if count >= MaxMappings || !s.prefix.Contains(addr.Next()) {
					return ErrExhausted
				}
				key := addr.As4()
				if err := domains.Put([]byte(name), key[:]); err != nil {
					return err
				}
				if err := addresses.Put(key[:], []byte(name)); err != nil {
					return err
				}
				count++
				last = addr
			}
			selected[name] = addr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return selected, nil
}

// Both old and new stores allocate consecutively after the network address.
func (s *Store) watermark(addresses *bbolt.Bucket) (netip.Addr, uint32, error) {
	key, _ := addresses.Cursor().Last()
	last, err := readAddress(key)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if !last.IsValid() {
		return s.prefix.Addr(), 0, nil
	}
	count := binary.BigEndian.Uint32(last.AsSlice()) - binary.BigEndian.Uint32(s.prefix.Addr().AsSlice())
	return last, count, nil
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
