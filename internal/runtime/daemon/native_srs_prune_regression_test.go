package daemon

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if err != nil {
		t.Fatal(err)
	}
	wantAtLimit[older] = 3
	if !maps.Equal(d.nativeSRSRuleCounts, wantAtLimit) {
		t.Errorf("staging at the limit changed cached counts: got %d entries, want %d", len(d.nativeSRSRuleCounts), len(wantAtLimit))
	}

	newest, err := d.StageNativeSRS(t.Context(), nativeSRSFixture(t, "newest.example"))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{active: 2, newest: 1}; !maps.Equal(d.nativeSRSRuleCounts, want) {
		t.Errorf("staging above the limit kept the wrong counts: got %v, want %v", d.nativeSRSRuleCounts, want)
	}
	// Evicting a staged count must not remove the binary from backup access.
	blob, err := d.OpenNativeSRS(older)
	if err != nil {
		t.Fatalf("pruning a count removed its staged asset: %v", err)
	}
	if err := blob.Close(); err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(model.NativeRuleSetPath(d.nativeSRSDir, valid), data, 0o600); err != nil {
		t.Fatal(err)
	}
	draft := &model.Config{NativeRuleSets: []model.NativeRuleSet{
		{ID: "valid", Name: "Valid", Digest: valid},
		{ID: "missing", Name: "Missing", Digest: missing},
	}}

	d.mu.Lock()
	err := d.checkNativeSRS(draft)
	d.mu.Unlock()
	if !errors.Is(err, ErrNativeSRSMissing) {
		t.Fatalf("candidate with a missing asset returned %v, want ErrNativeSRSMissing", err)
	}
	// The draft count is not exposed by status until activation. Check the
	// cache to distinguish retained counts from absent or zero-value entries.
	if want := map[string]int{active: 1, valid: 2}; !maps.Equal(d.nativeSRSRuleCounts, want) {
		t.Errorf("candidate pruning kept the wrong counts: got %v, want %v", d.nativeSRSRuleCounts, want)
	}
	if status := d.NativeSRSStatuses(); len(status) != 1 || status[0].ActiveDigest != active || status[0].ActiveRuleCount != 1 {
		t.Errorf("candidate pruning changed the active rule-count status: %+v", status)
	}
}

func nativeSRSPruneCache(unreferenced int) map[string]int {
	counts := make(map[string]int, unreferenced)
	for i := 1; i <= unreferenced; i++ {
		counts[fmt.Sprintf("%064x", i)] = i
	}
	return counts
}
