package domaincache

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnswerTerminalStopsAtRootTarget(t *testing.T) {
	now := time.Unix(70000, 0).UTC()
	const name = "alias.test"
	m := answer("alias.test. 4 IN CNAME .", ". 30 IN A 192.0.2.44")

	owner, ttl, terminal := answerTerminal(name, m)
	assert.Equal(t, "alias.test", owner, "root target terminal owner")
	assert.Equal(t, uint32(4), ttl, "root target terminal ttl")
	assert.True(t, terminal, "root target terminal")

	addresses, cacheable, overLimit := RouteAddresses(name, m, now, now)
	assert.Empty(t, addresses, "root target must not route the root owner's address")
	assert.False(t, cacheable, "root target must not be cacheable")
	assert.False(t, overLimit, "root target must not be over limit")

	c := New(func() time.Time { return now })
	c.ObserveAt(name, m, "observed", now)
	records := c.Snapshot(nil)
	require.Len(t, records, 1, "snapshot = %+v, want one empty successful answer", records)
	got := records[0]
	assert.Empty(t, got.Error, "root target must be an empty successful answer")
	assert.Empty(t, got.Addresses, "root target must be an empty successful answer")
}
