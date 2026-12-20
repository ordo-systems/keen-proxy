package demo

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDemoDomainsOmitsUnappliedCachedRecords(t *testing.T) {
	d := newDemoRefreshFixture()
	// A name can retain a cached answer after its group is removed.
	demoResolve(d.domainCache, []string{"retired.test", "cdn.applied.test"})

	got := d.Domains().Records
	require.Len(t, got, 1, "visible records = %+v, want only cdn.applied.test", got)
	require.Equal(t, "cdn.applied.test", got[0].Name, "visible records")

	saved := d.domainCache.Snapshot([]string{"retired.test"})
	require.Len(t, saved, 1, "retired record was missing from the backing cache: %+v", saved)
	require.Equal(t, "retired.test", saved[0].Name, "retired record was missing from the backing cache")
}
