package geoip

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/stretchr/testify/require"
)

// Child values of a search-tree fixture node besides node indexes.
const (
	toEmpty = -1 // the no-data marker
	toData  = -2 // the only data record, country RU
)

// mmdbFixture encodes a database with 24-bit search-tree records, the given
// nodes, and one country record. Nodes may share children, which no writer
// produces but the format can express.
func mmdbFixture(ipVersion uint16, nodes [][2]int) []byte {
	count := uint32(len(nodes))
	var b bytes.Buffer
	for _, node := range nodes {
		for _, child := range node {
			ptr := uint32(child)
			switch child {
			case toEmpty:
				ptr = count
			case toData:
				ptr = count + 16
			}
			b.Write([]byte{byte(ptr >> 16), byte(ptr >> 8), byte(ptr)})
		}
	}
	str := func(s string) { b.WriteByte(0x40 | byte(len(s))); b.WriteString(s) }
	u16 := func(v uint16) { b.Write([]byte{0xA2, byte(v >> 8), byte(v)}) }
	b.Write(make([]byte, 16))
	b.WriteByte(0xE1)
	str("country")
	b.WriteByte(0xE1)
	str("iso_code")
	str("RU")
	b.WriteString("\xAB\xCD\xEFMaxMind.com")
	b.WriteByte(0xE9)
	str("node_count")
	b.WriteByte(0xC4)
	b.Write(binary.BigEndian.AppendUint32(nil, count))
	str("record_size")
	u16(24)
	str("ip_version")
	u16(ipVersion)
	str("database_type")
	str("fixture")
	str("languages")
	b.Write([]byte{0x00, 0x04})
	str("binary_format_major_version")
	u16(2)
	str("binary_format_minor_version")
	u16(0)
	str("build_epoch")
	b.Write([]byte{0x08, 0x02})
	b.Write(binary.BigEndian.AppendUint64(nil, 1))
	str("description")
	b.WriteByte(0xE0)
	return b.Bytes()
}

// chain returns n nodes numbered from first; each points both children at the
// next one, and the last has the given children.
func chain(first, n int, last [2]int) [][2]int {
	nodes := make([][2]int, n)
	for i := range nodes[:n-1] {
		nodes[i] = [2]int{first + i + 1, first + i + 1}
	}
	nodes[n-1] = last
	return nodes
}

// ipv6AliasSharedTree builds an IPv6 MMDB whose canonical IPv4 subtree at ::/96
// has 256 leaves (8 shared nodes) and whose 2002::/16 IPv4 alias points four
// times into that same canonical IPv4 subtree (1024 aliased leaves).
// Without IncludeAliasedNetworks(), traversal skips 2002::/16 and stays within
// the 4*(NodeCount+1) budget; with IncludeAliasedNetworks(), CheckTree exceeds
// the budget and rejects the database.
func ipv6AliasSharedTree() []byte {
	// 0..95: 96-bit zero spine leading to the canonical IPv4 subtree at ::/96.
	// 96..103: 8-level shared canonical IPv4 subtree (256 leaves).
	// 104..116: remaining 13 bits of 2002::/16 (bits 3..15; bits 0..2 are 0,0,1).
	// 117..118: 2-level shared multiplier pointing 4 paths to ipv4Root (96).
	const (
		ipv4Root  = 96
		aliasTail = 104
		aliasMult = 117
	)
	nodes := make([][2]int, 119)
	for i := range 96 {
		next := i + 1
		if i == 95 {
			next = ipv4Root
		}
		nodes[i] = [2]int{next, toEmpty}
	}
	// Bit 2 of 2002::/16 (0010 0000 0000 0010) is 1; branch right to the alias.
	nodes[2][1] = aliasTail
	copy(nodes[ipv4Root:], chain(ipv4Root, 8, [2]int{toData, toData}))
	const prefix uint16 = 0x2002
	for i := 3; i < 16; i++ {
		idx := aliasTail + (i - 3)
		next := idx + 1
		if i == 15 {
			next = aliasMult
		}
		if (prefix>>(15-i))&1 == 0 {
			nodes[idx] = [2]int{next, toEmpty}
		} else {
			nodes[idx] = [2]int{toEmpty, next}
		}
	}
	copy(nodes[aliasMult:], chain(aliasMult, 2, [2]int{ipv4Root, ipv4Root}))
	return mmdbFixture(6, nodes)
}

// sharedTrees are small, finite databases whose search trees share nodes so
// their leaf count exceeds 4*(NodeCount+1) while remaining small enough to
// finish in milliseconds even if the guard regresses.
var sharedTrees = []struct {
	name string
	raw  []byte
}{
	{"country in every network", mmdbFixture(4, chain(0, 12, [2]int{toData, toData}))},
	{"empty networks before a country", mmdbFixture(4, append([][2]int{{1, toData}}, chain(1, 11, [2]int{toEmpty, toEmpty})...))},
	{"IPv4 subtree aliased from 2002::/16", ipv6AliasSharedTree()},
}

func TestIPv6AliasFixtureExercisesIncludeAliasedNetworks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alias.mmdb")
	require.NoError(t, os.WriteFile(path, ipv6AliasSharedTree(), 0o600))
	db, err := Open(path)
	require.NoError(t, err, "fixture must open like a valid database")
	defer db.Close()

	limit := 4 * (uint64(db.r.Metadata.NodeCount) + 1)
	var withoutAliases, withAliases uint64
	for res := range db.r.Networks(maxminddb.IncludeNetworksWithoutData()) {
		require.NoError(t, res.Err(), "unexpected traversal error without aliases")
		withoutAliases++
	}
	for res := range db.r.Networks(maxminddb.IncludeAliasedNetworks(), maxminddb.IncludeNetworksWithoutData()) {
		require.NoError(t, res.Err(), "unexpected traversal error with aliases")
		withAliases++
	}
	require.LessOrEqual(t, withoutAliases, limit, "precondition failed: withoutAliases exceeds limit")
	require.Greater(t, withAliases, limit, "precondition failed: withAliases does not exceed limit")
	err = db.CheckTree(t.Context())
	require.ErrorIs(t, err, ErrTooManyNetworks)
	require.ErrorIs(t, err, ErrInvalidTree)
}

func TestCheckTreeWrapsMalformedTraversalError(t *testing.T) {
	// Node 0 points left to an out-of-bounds record offset (above node_count+16+dataLen)
	// so Open succeeds but Networks yields a non-budget InvalidDatabaseError.
	path := filepath.Join(t.TempDir(), "corrupt.mmdb")
	require.NoError(t, os.WriteFile(path, mmdbFixture(4, [][2]int{{10_000, toData}}), 0o600))
	db, err := Open(path)
	require.NoError(t, err, "fixture must open before traversal")
	defer db.Close()
	err = db.CheckTree(t.Context())
	require.ErrorIs(t, err, ErrInvalidTree)
	require.NotErrorIs(t, err, ErrTooManyNetworks)
}

func TestCheckTreeCachesSuccessfulValidation(t *testing.T) {
	db := openFixture(t, mmdbFixture(4, bfsTree(15)))
	require.NoError(t, db.CheckTree(t.Context()), "first CheckTree")
	// Any re-walk would now fail at the node-count check, so passing proves the
	// second call reused the remembered result instead of walking the tree.
	setLimits(t, 0, 0, maxPrefixes)
	require.NoError(t, db.CheckTree(t.Context()), "second CheckTree: want cached success")
}

func TestPrefixesRejectsSharedSearchTree(t *testing.T) {
	for _, tc := range sharedTrees {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dag.mmdb")
			require.NoError(t, os.WriteFile(path, tc.raw, 0o600))
			db, err := Open(path)
			require.NoError(t, err, "fixture must open like a valid database")
			defer db.Close()
			_, err = db.Prefixes([]string{"RU"})
			require.ErrorIs(t, err, ErrTooManyNetworks)
		})
	}
}

func TestUpdateRejectsSharedSearchTree(t *testing.T) {
	good := filepath.Join(t.TempDir(), "good.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(good, map[string]string{"10.0.0.0/8": "RU"}))
	files := map[string][]byte{}
	files["/good.mmdb"], _ = os.ReadFile(good)
	for i, tc := range sharedTrees {
		files["/dag"+string(rune('0'+i))+".mmdb"] = tc.raw
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(files[r.URL.Path])
	}))
	defer srv.Close()
	for i, tc := range sharedTrees {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore(t.TempDir())
			store.Client = srv.Client()
			_, err := store.Update(t.Context(), "db", URLSource{URL: srv.URL + "/good.mmdb"}, UpdateOptions{})
			require.NoError(t, err)
			src := URLSource{URL: srv.URL + "/dag" + string(rune('0'+i)) + ".mmdb"}
			changed, err := store.Update(t.Context(), "db", src, UpdateOptions{})
			require.False(t, changed)
			require.ErrorIs(t, err, ErrTooManyNetworks)
			got, err := os.ReadFile(store.Path("db"))
			require.NoError(t, err)
			require.Equal(t, files["/good.mmdb"], got, "previous database was not kept")
		})
	}
}

func TestUpdateCanceledBeforeTreeValidation(t *testing.T) {
	goodPath := filepath.Join(t.TempDir(), "good.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(goodPath, map[string]string{"10.0.0.0/8": "RU"}))
	goodRaw, err := os.ReadFile(goodPath)
	require.NoError(t, err)
	nextNets := make(map[string]string, 64)
	for i := range 64 {
		nextNets[fmt.Sprintf("10.1.%d.0/24", i)] = "DE"
	}
	nextPath := filepath.Join(t.TempDir(), "next.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(nextPath, nextNets))
	nextRaw, err := os.ReadFile(nextPath)
	require.NoError(t, err)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.mmdb":
			w.Write(goodRaw)
		case "/next.mmdb":
			w.Write(nextRaw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := NewStore(t.TempDir())
	store.Client = srv.Client()
	_, err = store.Update(t.Context(), "db", URLSource{URL: srv.URL + "/good.mmdb"}, UpdateOptions{})
	require.NoError(t, err)

	// A canceled context must stop the update before it walks the tree or
	// replaces the installed database.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	require.True(t, store.TryLock(), "initial store reservation failed")
	changed, err := func() (bool, error) {
		defer store.Unlock()
		return store.Update(ctx, "db", URLSource{URL: srv.URL + "/next.mmdb"}, UpdateOptions{})
	}()
	require.False(t, changed)
	require.ErrorIs(t, err, context.Canceled)
	got, err := os.ReadFile(store.Path("db"))
	require.NoError(t, err)
	require.Equal(t, goodRaw, got, "previous database was not preserved byte-for-byte")
	_, err = os.Stat(store.Path("db") + ".tmp")
	require.ErrorIs(t, err, os.ErrNotExist, "canceled update staged a replacement file")

	// Reservation was released and a new update attempt can now succeed.
	require.True(t, store.TryLock(), "store reservation was not released after cancellation")
	defer store.Unlock()
	changed, err = store.Update(t.Context(), "db", URLSource{URL: srv.URL + "/next.mmdb"}, UpdateOptions{})
	require.NoError(t, err)
	require.True(t, changed)
	got, err = os.ReadFile(store.Path("db"))
	require.NoError(t, err)
	require.Equal(t, nextRaw, got, "follow-up database was not installed")
}

func TestHasCountriesCanceledContext(t *testing.T) {
	// Build a valid complete binary tree of depth 6 (63 nodes, 64 leaves) whose
	// first 63 leaves are empty and only the last leaf holds a country record.
	// A canceled probe must stop before examining any of them.
	const depth = 6
	const internal = (1 << depth) - 1 // 63 nodes
	nodes := make([][2]int, internal)
	for i := range internal {
		left, right := 2*i+1, 2*i+2
		if left >= internal {
			left = toEmpty
		}
		if right >= internal {
			right = toEmpty
		}
		nodes[i] = [2]int{left, right}
	}
	nodes[internal-1][1] = toData

	db := openFixture(t, mmdbFixture(4, nodes))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ok, err := db.hasCountries(ctx)
	require.False(t, ok)
	require.ErrorIs(t, err, context.Canceled)
}

// bfsTree returns n nodes of a valid search tree without shared nodes: node i
// points at nodes 2i+1 and 2i+2 while they exist, and every other child is a
// RU record. The tree has n+1 RU leaves; n = 2^d-1 makes it complete.
func bfsTree(n int) [][2]int {
	nodes := make([][2]int, n)
	for i := range nodes {
		for c := range 2 {
			if child := 2*i + 1 + c; child < n {
				nodes[i][c] = child
			} else {
				nodes[i][c] = toData
			}
		}
	}
	return nodes
}

// openFixture writes raw to a temporary file and opens it as a database.
func openFixture(t *testing.T, raw []byte) *DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.mmdb")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	db, err := Open(path)
	require.NoError(t, err, "fixture must open like a valid database")
	t.Cleanup(func() { db.Close() })
	return db
}

// setLimits lowers the absolute database limits for one test.
func setLimits(t *testing.T, nodes uint, leaves uint64, prefixes int) {
	t.Helper()
	oldNodes, oldLeaves, oldPrefixes := maxTreeNodes, maxTreeLeaves, maxPrefixes
	maxTreeNodes, maxTreeLeaves, maxPrefixes = nodes, leaves, prefixes
	t.Cleanup(func() { maxTreeNodes, maxTreeLeaves, maxPrefixes = oldNodes, oldLeaves, oldPrefixes })
}

func TestOversizedTreeRejected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nodes int
	}{
		{"one node above the node limit", int(maxTreeNodes) + 1},
		{"complete depth-22 IPv4 tree of one country", 1<<22 - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openFixture(t, mmdbFixture(4, bfsTree(tc.nodes)))
			err := db.CheckTree(t.Context())
			require.ErrorIs(t, err, ErrDatabaseTooLarge)
			require.ErrorIs(t, err, ErrInvalidTree)
			_, err = db.Prefixes([]string{"RU"})
			require.ErrorIs(t, err, ErrDatabaseTooLarge)
		})
	}
}

func TestCheckTreeLeafLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		leaves  uint64
		wantErr bool
	}{
		{"at the limit", 201, false},
		{"above the limit", 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setLimits(t, maxTreeNodes, tc.leaves, maxPrefixes)
			db := openFixture(t, mmdbFixture(4, bfsTree(200)))
			err := db.CheckTree(t.Context())
			if tc.wantErr {
				require.ErrorIs(t, err, ErrDatabaseTooLarge)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestPrefixLimit(t *testing.T) {
	tree := mmdbFixture(4, bfsTree(15)) // 16 RU networks
	ru := []string{"RU"}
	dir := t.TempDir()
	whole := filepath.Join(dir, "whole.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(whole, map[string]string{"10.0.0.0/8": "RU"}))
	holes := map[string]string{}
	for i := range 8 {
		holes[fmt.Sprintf("10.%d.0.1/32", i*16)] = "DE"
	}
	holed := filepath.Join(dir, "holes.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(holed, holes))
	open := func(t *testing.T, path string) *DB {
		t.Helper()
		db, err := Open(path)
		require.NoError(t, err)
		return db
	}
	type extract func(t *testing.T) (map[string][]netip.Prefix, error)
	twoTrees := func(t *testing.T) *Set {
		return NewSet(Member{"a", openFixture(t, tree)}, Member{"b", openFixture(t, tree)})
	}
	cases := []struct {
		name string
		need int // the smallest limit that admits the extraction
		want int // prefixes returned within the limit
		run  extract
	}{
		{"database", 16, 16, func(t *testing.T) (map[string][]netip.Prefix, error) {
			return openFixture(t, tree).Prefixes(ru)
		}},
		{"priority set", 16, 1, func(t *testing.T) (map[string][]netip.Prefix, error) {
			return twoTrees(t).Prefixes(ru)
		}},
		{"category union", 16, 1, func(t *testing.T) (map[string][]netip.Prefix, error) {
			return twoTrees(t).Union(ru)
		}},
		{"priority set with holes split by a higher database", 161, 161, func(t *testing.T) (map[string][]netip.Prefix, error) {
			s := NewSet(Member{"holes", open(t, holed)}, Member{"whole", open(t, whole)})
			t.Cleanup(s.Close)
			return s.Prefixes(ru)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name+" within the limit", func(t *testing.T) {
			setLimits(t, maxTreeNodes, maxTreeLeaves, tc.need)
			got, err := tc.run(t)
			require.NoError(t, err)
			require.Len(t, got["RU"], tc.want)
		})
		t.Run(tc.name+" above the limit", func(t *testing.T) {
			setLimits(t, maxTreeNodes, maxTreeLeaves, tc.need-1)
			_, err := tc.run(t)
			require.ErrorIs(t, err, ErrDatabaseTooLarge)
			require.ErrorIs(t, err, ErrInvalidTree)
		})
	}
}

func TestUpdateRejectsOversizedTree(t *testing.T) {
	good := filepath.Join(t.TempDir(), "good.mmdb")
	require.NoError(t, geoiptest.WriteTestDB(good, map[string]string{"10.0.0.0/8": "RU"}))
	files := map[string][]byte{}
	files["/good.mmdb"], _ = os.ReadFile(good)
	limit := openFixture(t, files["/good.mmdb"]).r.Metadata.NodeCount
	setLimits(t, limit, maxTreeLeaves, maxPrefixes)
	files["/big.mmdb"] = mmdbFixture(4, bfsTree(int(limit)+1))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(files[r.URL.Path])
	}))
	defer srv.Close()
	store := NewStore(t.TempDir())
	store.Client = srv.Client()
	_, err := store.Update(t.Context(), "db", URLSource{URL: srv.URL + "/good.mmdb"}, UpdateOptions{})
	require.NoError(t, err)
	changed, err := store.Update(t.Context(), "db", URLSource{URL: srv.URL + "/big.mmdb"}, UpdateOptions{})
	require.False(t, changed)
	require.ErrorIs(t, err, ErrDatabaseTooLarge)
	got, err := os.ReadFile(store.Path("db"))
	require.NoError(t, err)
	require.Equal(t, files["/good.mmdb"], got, "previous database was not kept")
}
