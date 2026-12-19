package daemon

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestPanelAccessConfigurationComparison(t *testing.T) {
	firstFingerprint, nextFingerprint := strings.Repeat("a", 64), strings.Repeat("b", 64)
	newConfig := func() *model.Config {
		return &model.Config{
			API: model.API{Listen: ":8086", NoTokenFrom: []string{"192.0.2.0/24"}},
			LAN: model.LAN{ConfirmedLANs: map[string]string{"test-lan": firstFingerprint}},
			Groups: []model.Group{{
				Name: "test-group", Target: model.TargetDirect, Entries: []string{"old.example.invalid"},
			}},
		}
	}

	for _, tc := range []struct {
		name string
		edit func(*model.Config)
		want error
	}{
		{"ordinary_routing_edit", func(c *model.Config) {
			c.Groups[0].Entries[0] = "new.example.invalid"
		}, nil},
		{"explicit_default_journal_level", func(c *model.Config) {
			c.System.LogLevel = "info"
		}, nil},
		{"change_journal_level", func(c *model.Config) {
			c.System.LogLevel = "silent"
		}, ErrPanelAccess},
		{"change_panel_listener", func(c *model.Config) {
			c.API.Listen = ":8087"
		}, ErrPanelAccess},
		{"add_lan_confirmation", func(c *model.Config) {
			c.LAN.ConfirmedLANs["new-test-lan"] = nextFingerprint
		}, ErrPanelAccess},
		{"change_lan_confirmation", func(c *model.Config) {
			c.LAN.ConfirmedLANs["test-lan"] = nextFingerprint
		}, ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, draft := newConfig(), newConfig()
			wantCurrent, wantDraft := newConfig(), newConfig()
			tc.edit(draft)
			tc.edit(wantDraft)

			if err := CheckPanelAccess(RestrictPanelAccess(t.Context()), current, draft); !errors.Is(err, tc.want) {
				t.Errorf("CheckPanelAccess() = %v, want %v", err, tc.want)
			}
			if !reflect.DeepEqual(current, wantCurrent) {
				t.Error("CheckPanelAccess changed the current configuration")
			}
			if !reflect.DeepEqual(draft, wantDraft) {
				t.Error("CheckPanelAccess changed the draft configuration")
			}
		})
	}
}
