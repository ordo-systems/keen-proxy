package compile

import (
	"reflect"
	"slices"
	"testing"
)

func TestBoundClientMembershipRejectsSingleConflict(t *testing.T) {
	const conflict = "198.51.100.11/32"
	sources := []string{conflict, "198.51.100.22/32"}
	classes := []clientSourceClass{{
		tag: "clients-source-one", base: "clients-split", sources: sources,
	}}
	d := &directRouting{}
	got := d.boundClientMembers(classes, nil, nil, []string{conflict})
	want := map[string][]string{"clients-source-one": {"198.51.100.22/32"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("single-conflict quarantine membership = %v, want %v", got, want)
	}
	got["clients-source-one"][0] = "198.51.100.99/32"
	if !slices.Equal(sources, []string{"198.51.100.11/32", "198.51.100.22/32"}) {
		t.Errorf("quarantine membership changed input: %v", sources)
	}
}
