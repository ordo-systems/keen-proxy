// Package geoip maps IP addresses to countries for routing rules and connection flags.
//
// Several MMDB country databases may be configured; Set answers lookups in
// priority order. Built-in sources are listed in Builtins, and Store keeps
// downloaded copies fresh. Any MMDB with country.iso_code is supported.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// record decodes only the country ISO field needed from an MMDB result.
type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// DB wraps an open country MMDB and exposes its build metadata.
type DB struct {
	r     *maxminddb.Reader
	Built time.Time
	Type  string

	// treeChecked records that CheckTree accepted this immutable database, so
	// later traversals skip re-walking the search tree.
	treeChecked atomic.Bool
}

// Open maps a country database; callers must close it when no longer needed.
func Open(path string) (*DB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return &DB{r: r, Built: time.Unix(int64(r.Metadata.BuildEpoch), 0), Type: r.Metadata.DatabaseType}, nil
}

// Close releases the underlying MMDB reader.
func (db *DB) Close() error { return db.r.Close() }

// Country returns the uppercase ISO country code, or an empty string.
func (db *DB) Country(ip netip.Addr) string {
	var rec record
	if err := db.r.Lookup(ip.Unmap()).Decode(&rec); err != nil {
		return ""
	}
	return strings.ToUpper(rec.Country.ISOCode)
}

// ErrInvalidTree reports an MMDB whose search tree failed traversal validation,
// including ErrTooManyNetworks and malformed search-tree errors.
var ErrInvalidTree = errors.New("IP database search tree is invalid")

// ErrTooManyNetworks reports an MMDB whose search tree yields more path endings
// than a valid tree with its node count can hold.
var ErrTooManyNetworks error = treeValidationError{msg: "IP database search tree holds more networks than its node count allows"}

type treeValidationError struct{ msg string }

func (e treeValidationError) Error() string { return e.msg }
func (e treeValidationError) Unwrap() error { return ErrInvalidTree }

// ErrDatabaseTooLarge reports an MMDB whose search tree or prefix extraction
// exceeds the absolute limits below. Like other tree errors it wraps
// ErrInvalidTree, so the database is rejected instead of exhausting memory.
var ErrDatabaseTooLarge error = treeValidationError{msg: "IP database exceeds the supported network or prefix count"}

// Absolute limits keep a well-formed but oversized database from exhausting
// router memory; the relative CheckTree budget only stops shared nodes. The
// largest measured supported databases (GeoLite2-Country, DB-IP Country Lite,
// Loyalsoldier, ip-location-db, runetfreedom) reach 1.57M nodes, 3.42M leaves
// including IPv4 aliases, and 1.39M prefixes when every country is extracted
// (446k for the largest single country). The limits leave about 2x headroom
// for nodes and leaves and 1.4x for all countries at once. City-level
// databases (GeoLite2-City: 5.8M nodes, 5.5M prefixes, about 1 GiB to
// extract) exceed them and are not supported. Tests lower these values.
var (
	maxTreeNodes  uint   = 3_000_000 // Metadata.NodeCount, checked before traversal
	maxTreeLeaves uint64 = 8_000_000 // CheckTree leaves, including aliases and empty networks
	maxPrefixes          = 2_000_000 // prefixes collected from one database, or returned by one call
)

// prefixBudget counts prefixes against maxPrefixes for one database
// traversal or one extraction result.
type prefixBudget int

func (b *prefixBudget) take(n int) error {
	if *b += prefixBudget(n); int(*b) > maxPrefixes {
		return ErrDatabaseTooLarge
	}
	return nil
}

// CheckTree bounds the work of every later traversal by counting each search-tree
// leaf, including networks without data and IPv4 aliases in IPv6 databases,
// whose skipped iterations Networks does not report. A tree of N nodes has
// N+1 leaves; aliases revisit the IPv4 subtree from ::ffff:0:0/96, 2001::/32
// and 2002::/16, so a valid database stays within 4*(N+1). A tree whose nodes
// share children unfolds into up to 2^128 networks and fails within that limit.
// Trees above maxTreeNodes or maxTreeLeaves fail with ErrDatabaseTooLarge.
// Any non-cancellation traversal error is wrapped with ErrInvalidTree.
//
// A database is immutable after Open, so a successful validation is remembered
// and repeated calls return without walking the tree again.
func (db *DB) CheckTree(ctx context.Context) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if db.treeChecked.Load() {
		return nil
	}
	if db.r.Metadata.NodeCount > maxTreeNodes {
		return ErrDatabaseTooLarge
	}
	limit := 4 * (uint64(db.r.Metadata.NodeCount) + 1)
	var n uint64
	for res := range db.r.Networks(maxminddb.IncludeAliasedNetworks(), maxminddb.IncludeNetworksWithoutData()) {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err := res.Err(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidTree, err)
		}
		if n++; n > limit {
			return ErrTooManyNetworks
		}
		if n > maxTreeLeaves {
			return ErrDatabaseTooLarge
		}
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	db.treeChecked.Store(true)
	return nil
}

// networks calls fn for every network whose country is in want, in address
// order, and known, when set, for every network that has a country code. It
// stops with ErrDatabaseTooLarge once more than maxPrefixes networks match want.
func (db *DB) networks(want map[string]bool, fn func(p netip.Prefix, cc string), known func(netip.Prefix)) error {
	if err := db.CheckTree(context.Background()); err != nil {
		return err
	}
	var collected prefixBudget
	for res := range db.r.Networks() {
		var rec record
		if err := res.Decode(&rec); err != nil {
			return err
		}
		cc := strings.ToUpper(rec.Country.ISOCode)
		if cc == "" {
			continue
		}
		if known != nil {
			known(res.Prefix())
		}
		if !want[cc] {
			continue
		}
		if err := collected.take(1); err != nil {
			return err
		}
		fn(res.Prefix(), cc)
	}
	return nil
}

// Prefixes collects the requested countries' subnets in one database traversal.
func (db *DB) Prefixes(codes []string) (map[string][]netip.Prefix, error) {
	out := map[string][]netip.Prefix{}
	err := db.networks(wanted(codes), func(p netip.Prefix, cc string) {
		out[cc] = append(out[cc], p)
	}, nil)
	if err != nil {
		return nil, err
	}
	for cc := range out {
		sort.Slice(out[cc], func(i, j int) bool { return out[cc][i].Addr().Less(out[cc][j].Addr()) })
	}
	return out, nil
}

// hasCountries reports whether any of the first non-empty networks carries
// country.iso_code, rejecting MMDBs such as ASN databases that would match no
// country. Empty networks are yielded so cancellation is checked promptly even
// across large empty subtrees, without counting them toward the sample limit.
func (db *DB) hasCountries(ctx context.Context) (bool, error) {
	if ctx.Err() != nil {
		return false, context.Cause(ctx)
	}
	n := 0
	for res := range db.r.Networks(maxminddb.IncludeNetworksWithoutData()) {
		if ctx.Err() != nil {
			return false, context.Cause(ctx)
		}
		if !res.Found() {
			continue
		}
		var rec record
		if res.Decode(&rec) == nil && rec.Country.ISOCode != "" {
			return true, nil
		}
		if n++; n > 100_000 {
			break
		}
	}
	return false, context.Cause(ctx)
}

func wanted(codes []string) map[string]bool {
	want := map[string]bool{}
	for _, c := range codes {
		want[strings.ToUpper(c)] = true
	}
	return want
}

// Flag converts an ISO country code to a flag emoji (RU → 🇷🇺).
func Flag(cc string) string {
	if len(cc) != 2 {
		return ""
	}
	cc = strings.ToUpper(cc)
	return string(rune(0x1F1E6+int(cc[0]-'A'))) + string(rune(0x1F1E6+int(cc[1]-'A')))
}
