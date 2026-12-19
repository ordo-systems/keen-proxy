package compile

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestFakeIPFenceAndPoolConflictRequireActiveNames(t *testing.T) {
	cfg := &model.Config{
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Groups:    []model.Group{{Name: "Manual", Target: model.TargetDirect, FakeIP: true, Entries: []string{"example.test", "192.0.2.0/24"}}},
	}
	cfg.Defaults()
	in := Input{Config: cfg, RuleSetDir: t.TempDir()}
	out, err := Compile(in)
	if err != nil || !out.Plan.FakeIP {
		t.Fatalf("active group did not reserve the pool: %v", err)
	}
	cfg.InterceptionBypass = []model.InterceptionBypass{{
		Name: "Overlap", Enabled: true, Sources: []string{"192.168.7.10"},
		Destinations: []string{"198.18.25.0/24"}, Protocols: []string{"tcp"},
	}}
	if _, err := Compile(in); !errors.Is(err, ErrFakeIPPoolConflict) {
		t.Fatalf("active group accepted a bypass into the synthetic pool: %v", err)
	}
	cfg.InterceptionBypass = nil
	in.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("198.18.25.0/24")}
	if _, err := Compile(in); !errors.Is(err, ErrFakeIPPoolConflict) {
		t.Fatalf("active group accepted protected range overlap: %v", err)
	}
	cfg.Groups[0].DisabledEntries = []string{"example.test"}
	out, err = Compile(in)
	if err != nil || out.Plan.FakeIP {
		t.Fatalf("IP-only active entries reserved the pool: %v", err)
	}
}
