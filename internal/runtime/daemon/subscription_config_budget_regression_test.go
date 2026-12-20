package daemon

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubscriptionConfigBudgetRejectsBeforeActivation(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	before := d.Config()
	next := before.Clone()
	// This saved legacy link provides a pre-engine stop even if the budget check regresses.
	next.Connections[0].Link = "trojan://placeholder@example.invalid:443?synthetic-marker=%zz"
	// Each '<' occupies six bytes in the configuration JSON.
	next.Groups = []model.Group{{Name: strings.Repeat("<", MaxConfigJSONBytes/6+1), Target: model.TargetDirect, Disabled: true}}
	require.NoError(t, next.Validate(), "fixture must pass model validation")
	_, err := compile.ConnectionValidationConfig(next)
	require.Error(t, err, "fixture must stop at compilation if the size check does not reject it")

	d.mu.Lock()
	err = d.applySubscriptionConfigLocked(t.Context(), next, "feed", "periodic", true)
	d.mu.Unlock()
	const want = "invalid subscription revision: the refreshed list would make the configuration exceed 8388608 bytes; use a smaller feed or remove unused configuration and refresh again"
	assert.ErrorIs(t, err, errInvalidRevision)
	assert.EqualError(t, err, want)
	require.Equal(t, before, d.Config(), "oversized apply changed the applied configuration")
	require.False(t, d.Status(t.Context()).SavePending, "oversized apply scheduled a save")
}
