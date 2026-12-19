package demo

import "testing"

func TestDemoDomainsOmitsUnappliedCachedRecords(t *testing.T) {
	d := newDemoRefreshFixture()
	// A name can retain a cached answer after its group is removed.
	demoResolve(d.domainCache, []string{"retired.test", "cdn.applied.test"})

	got := d.Domains().Records
	if len(got) != 1 || got[0].Name != "cdn.applied.test" {
		t.Fatalf("visible records = %+v, want only cdn.applied.test", got)
	}
	if saved := d.domainCache.Snapshot([]string{"retired.test"}); len(saved) != 1 || saved[0].Name != "retired.test" {
		t.Fatalf("retired record was missing from the backing cache: %+v", saved)
	}
}
