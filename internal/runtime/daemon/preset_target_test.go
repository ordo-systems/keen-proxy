package daemon

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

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
	require.NotEmpty(t, id, "missing initial member")
	cfg.Groups = []model.Group{{Target: "feed", SubscriptionMember: id, Preset: &model.Preset{ID: "youtube", Version: "v1"}}}
	renamed := strings.Replace(linkA, "#A", "#NewName", 1)
	next, _ := members.Refresh(cfg, "feed", parseServers(t, linkB, renamed))
	require.Equal(t, id, next.GroupTarget(&next.Groups[0]), "rename or reorder lost the pin")
	for _, cn := range next.Connections {
		if cn.ID == id {
			require.Equal(t, "NewName", cn.Name, "stale name")
		}
	}
	replacement := strings.Replace(renamed, "a.example", "other.example", 1)
	next, _ = members.Refresh(next, "feed", parseServers(t, replacement, linkB))
	require.Equal(t, id, next.Groups[0].SubscriptionMember, "replacement with the same name must not inherit the pin")
	require.Equal(t, model.TargetBlock, next.GroupTarget(&next.Groups[0]), "replacement with the same name must not inherit the pin")
}
