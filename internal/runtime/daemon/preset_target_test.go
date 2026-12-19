package daemon

import (
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
)

func TestPresetPinAcrossRefresh(t *testing.T) {
	cfg, _ := members.Refresh(stageConfig(), "feed", parseServers(t, linkA, linkB))
	var id string
	for _, cn := range cfg.Connections {
		if cn.Link == linkA {
			id = cn.ID
		}
	}
	if id == "" {
		t.Fatal("missing initial member")
	}
	cfg.Groups = []model.Group{{Target: "feed", SubscriptionMember: id, Preset: &model.Preset{ID: "youtube", Version: "v1"}}}
	renamed := strings.Replace(linkA, "#A", "#NewName", 1)
	next, _ := members.Refresh(cfg, "feed", parseServers(t, linkB, renamed))
	if next.GroupTarget(&next.Groups[0]) != id {
		t.Fatal("rename or reorder lost the pin")
	}
	for _, cn := range next.Connections {
		if cn.ID == id && cn.Name != "NewName" {
			t.Fatalf("stale name: %s", cn.Name)
		}
	}
	replacement := strings.Replace(renamed, "a.example", "other.example", 1)
	next, _ = members.Refresh(next, "feed", parseServers(t, replacement, linkB))
	if next.Groups[0].SubscriptionMember != id || next.GroupTarget(&next.Groups[0]) != model.TargetBlock {
		t.Fatal("replacement with the same name must not inherit the pin")
	}
}
