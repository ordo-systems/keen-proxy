package daemon

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestSubscriptionConfigBudgetRejectsBeforeActivation(t *testing.T) {
	d := refreshBoundaryDaemon("https://example.invalid/feed")
	before := d.Config()
	next := before.Clone()
	// This saved legacy link provides a pre-engine stop even if the budget check regresses.
	next.Connections[0].Link = "trojan://placeholder@example.invalid:443?synthetic-marker=%zz"
	// Each '<' occupies six bytes in the configuration JSON.
	next.Groups = []model.Group{{Name: strings.Repeat("<", MaxConfigJSONBytes/6+1), Target: model.TargetDirect, Disabled: true}}
	if err := next.Validate(); err != nil {
		t.Fatalf("fixture must pass model validation: %v", err)
	}
	if _, err := compile.ConnectionValidationConfig(next); err == nil {
		t.Fatal("fixture must stop at compilation if the size check does not reject it")
	}

	d.mu.Lock()
	err := d.applySubscriptionConfigLocked(t.Context(), next, "feed", "periodic", true)
	d.mu.Unlock()
	const want = "invalid subscription revision: the refreshed list would make the configuration exceed 8388608 bytes; use a smaller feed or remove unused configuration and refresh again"
	if !errors.Is(err, errInvalidRevision) || err.Error() != want {
		t.Errorf("oversized apply = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(d.Config(), before) || d.Status(t.Context()).SavePending {
		t.Fatal("oversized apply changed the applied configuration or scheduled a save")
	}
}
