package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestPanelAccessNativeRuleSetsViaApplyAPI(t *testing.T) {
	const (
		catalogURL = "https://catalog.example/geosite.dat"
		feedURL    = "https://lists.example/feed-a.srs"
	)
	s, d := nativeSRSTestServer(t)
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	d.cfg.GeoSiteURL = catalogURL

	digestA, err := d.StageNativeSRS(t.Context(), []byte("srs-a"))
	require.NoError(t, err)
	digestB, err := d.StageNativeSRS(t.Context(), []byte("srs-b"))
	require.NoError(t, err)
	digestRefreshed, err := d.StageNativeSRS(t.Context(), []byte("srs-a-refreshed"))
	require.NoError(t, err)

	feedA := model.NativeRuleSet{ID: "feed-a", Name: "Feed A", Digest: digestA, URL: feedURL}
	geoA := model.NativeRuleSet{ID: "geo-a", Name: "Geo A", Digest: digestA, URL: catalogURL, GeoSiteTags: "github"}
	d.cfg.NativeRuleSets = []model.NativeRuleSet{feedA, geoA}

	h := s.Handler()
	put := func(t *testing.T, cfg *model.Config, token string) *http.Response {
		t.Helper()
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		w := do(t, h, http.MethodPut, "/api/config", string(raw), token, lan)
		return w.Result()
	}

	assertRefused := func(t *testing.T, name string, mutate func(*model.Config)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			before := d.cfg.Clone()
			d.applied = nil
			draft := d.cfg.Clone()
			mutate(draft)
			raw, err := json.Marshal(draft)
			require.NoError(t, err)
			w := do(t, h, http.MethodPut, "/api/config", string(raw), "", lan)
			require.Equal(t, http.StatusForbidden, w.Code, "PUT body %s", w.Body)
			var refusal struct{ Error, Code string }
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &refusal), "unexpected refusal body: %s", w.Body)
			require.Equal(t, "panel_token_required", refusal.Code, "unexpected refusal body: %s", w.Body)
			require.Contains(t, refusal.Error, "panel token required", "unexpected refusal body: %s", w.Body)
			require.Nil(t, d.applied, "refused PUT altered committed state")
			require.Equal(t, before.GeoSiteURL, d.cfg.GeoSiteURL, "refused PUT altered committed state")
			require.Equal(t, before.NativeRuleSets, d.cfg.NativeRuleSets, "refused PUT altered committed state")
		})
	}

	assertRefused(t, "add new native SRS source without token", func(c *model.Config) {
		c.NativeRuleSets = append(c.NativeRuleSets, model.NativeRuleSet{
			ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/feed-b.srs",
		})
	})
	assertRefused(t, "retarget existing source URL without token", func(c *model.Config) {
		c.NativeRuleSets[0].URL = "https://lists.example/retargeted.srs"
	})
	assertRefused(t, "change GeoSite selection tags without token", func(c *model.Config) {
		c.NativeRuleSets[1].GeoSiteTags = "github,openai"
	})
	assertRefused(t, "change GeoSite catalog URL without token", func(c *model.Config) {
		c.GeoSiteURL = "https://mirror.example/geosite.dat"
		c.NativeRuleSets[1].URL = c.GeoSiteURL
	})

	t.Run("reorder unchanged sources without token", func(t *testing.T) {
		draft := d.cfg.Clone()
		draft.NativeRuleSets = []model.NativeRuleSet{geoA, feedA}
		resp := put(t, draft, "")
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "PUT reorder without token")
	})

	t.Run("digest change and normal routing edit without token", func(t *testing.T) {
		draft := d.cfg.Clone()
		for i := range draft.NativeRuleSets {
			if draft.NativeRuleSets[i].ID == "feed-a" {
				draft.NativeRuleSets[i].Digest = digestRefreshed
				draft.NativeRuleSets[i].Name = "Feed A updated"
			}
		}
		draft.Groups = append(draft.Groups, model.Group{
			Name: "Routed", Target: model.TargetDirect, NativeRuleSets: []string{"feed-a"},
		})
		resp := put(t, draft, "")
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "PUT routing edit without token")
		require.Len(t, d.cfg.Groups, 1, "routing edit not committed: %+v", d.cfg.Groups)
		require.Equal(t, "Routed", d.cfg.Groups[0].Name, "routing edit not committed: %+v", d.cfg.Groups)
	})

	t.Run("add new native SRS source with token", func(t *testing.T) {
		draft := d.cfg.Clone()
		draft.NativeRuleSets = append(draft.NativeRuleSets, model.NativeRuleSet{
			ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/feed-b.srs",
		})
		resp := put(t, draft, s.Token)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, "PUT add source with token")
		require.Len(t, d.cfg.NativeRuleSets, 3, "new source not committed: %+v", d.cfg.NativeRuleSets)
	})
}
