package daemon

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeSRSRuleCountPruningAtLimit(t *testing.T) {
	active := strings.Repeat("a", 64)
	d := &Daemon{
		cfg: &model.Config{NativeRuleSets: []model.NativeRuleSet{
			{ID: "active", Name: "Active", Digest: active},
		}},
		geoRuntime: geoRuntime{
			nativeSRSDir:        t.TempDir(),
			nativeSRSRuleCounts: nativeSRSPruneCache(2*model.MaxNativeRuleSets - 2),
		},
	}
	d.nativeSRSRuleCounts[active] = 2
	wantAtLimit := maps.Clone(d.nativeSRSRuleCounts)

	older, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "first.example", "second.example", "third.example"))
	require.NoError(t, err)
	wantAtLimit[older] = 3
	assert.Equal(t, wantAtLimit, d.nativeSRSRuleCounts, "staging at the limit changed cached counts")

	newest, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "newest.example"))
	require.NoError(t, err)
	assert.Equal(t, map[string]int{active: 2, newest: 1}, d.nativeSRSRuleCounts, "staging above the limit kept the wrong counts")
	// Evicting a staged count must not remove the binary from backup access.
	blob, err := d.OpenNativeSRS(older)
	require.NoError(t, err, "pruning a count removed its staged asset")
	require.NoError(t, blob.Close())
}

func TestNativeSRSRuleCountPruningAfterRejectedCandidate(t *testing.T) {
	active := strings.Repeat("a", 64)
	missing := strings.Repeat("b", 64)
	data := nativeSRSFixture(t, "draft.example", "another.example")
	valid := fmt.Sprintf("%x", sha256.Sum256(data))
	d := &Daemon{
		cfg: &model.Config{NativeRuleSets: []model.NativeRuleSet{
			{ID: "active", Name: "Active", Digest: active},
		}},
		interceptionRuntime: interceptionRuntime{planOn: true},
		geoRuntime: geoRuntime{
			nativeSRSDir:        t.TempDir(),
			nativeSRSRuleCounts: nativeSRSPruneCache(2 * model.MaxNativeRuleSets),
		},
	}
	d.nativeSRSRuleCounts[active] = 1
	d.nativeSRSRuleCounts[missing] = 0
	require.NoError(t, os.WriteFile(model.NativeRuleSetPath(d.nativeSRSDir, valid), data, 0o600))
	draft := &model.Config{NativeRuleSets: []model.NativeRuleSet{
		{ID: "valid", Name: "Valid", Digest: valid},
		{ID: "missing", Name: "Missing", Digest: missing},
	}}

	d.mu.Lock()
	err := d.checkNativeSRS(draft)
	d.mu.Unlock()
	require.ErrorIs(t, err, ErrNativeSRSMissing, "candidate with a missing asset")
	// The draft count is not exposed by status until activation. Check the
	// cache to distinguish retained counts from absent or zero-value entries.
	assert.Equal(t, map[string]int{active: 1, valid: 2}, d.nativeSRSRuleCounts, "candidate pruning kept the wrong counts")
	status := d.NativeSRSStatuses()
	if assert.Len(t, status, 1, "candidate pruning changed the active rule-count status: %+v", status) {
		assert.Equal(t, active, status[0].ActiveDigest, "candidate pruning changed the active rule-count status: %+v", status)
		assert.Equal(t, 1, status[0].ActiveRuleCount, "candidate pruning changed the active rule-count status: %+v", status)
	}
}

func nativeSRSPruneCache(unreferenced int) map[string]int {
	counts := make(map[string]int, unreferenced)
	for i := 1; i <= unreferenced; i++ {
		counts[fmt.Sprintf("%064x", i)] = i
	}
	return counts
}
