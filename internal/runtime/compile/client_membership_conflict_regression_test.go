package compile

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	require.Equal(t, want, got, "single-conflict quarantine membership")
	got["clients-source-one"][0] = "198.51.100.99/32"
	assert.Equal(t, []string{"198.51.100.11/32", "198.51.100.22/32"}, sources, "quarantine membership changed input")
}
