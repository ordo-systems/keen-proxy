package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
	if err != nil {
		t.Fatal(err)
	}
	digestB, err := d.StageNativeSRS(t.Context(), []byte("srs-b"))
	if err != nil {
		t.Fatal(err)
	}
	digestRefreshed, err := d.StageNativeSRS(t.Context(), []byte("srs-a-refreshed"))
	if err != nil {
		t.Fatal(err)
	}

	feedA := model.NativeRuleSet{ID: "feed-a", Name: "Feed A", Digest: digestA, URL: feedURL}
	geoA := model.NativeRuleSet{ID: "geo-a", Name: "Geo A", Digest: digestA, URL: catalogURL, GeoSiteTags: "github"}
	d.cfg.NativeRuleSets = []model.NativeRuleSet{feedA, geoA}

	h := s.Handler()
	put := func(cfg *model.Config, token string) *http.Response {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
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
			if err != nil {
				t.Fatal(err)
			}
			w := do(t, h, http.MethodPut, "/api/config", string(raw), "", lan)
			if w.Code != http.StatusForbidden {
				t.Fatalf("PUT = %d %s, want 403", w.Code, w.Body)
			}
			var refusal struct{ Error, Code string }
			if json.Unmarshal(w.Body.Bytes(), &refusal) != nil ||
				refusal.Code != "panel_token_required" || !strings.Contains(refusal.Error, "panel token required") {
				t.Fatalf("unexpected refusal body: %s", w.Body)
			}
			if d.applied != nil || d.cfg.GeoSiteURL != before.GeoSiteURL || !slices.Equal(d.cfg.NativeRuleSets, before.NativeRuleSets) {
				t.Fatalf("refused PUT altered committed state: applied=%v geosite=%q sources=%+v",
					d.applied != nil, d.cfg.GeoSiteURL, d.cfg.NativeRuleSets)
			}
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
		resp := put(draft, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT reorder without token = %d, want 200", resp.StatusCode)
		}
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
		resp := put(draft, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT routing edit without token = %d, want 200", resp.StatusCode)
		}
		if len(d.cfg.Groups) != 1 || d.cfg.Groups[0].Name != "Routed" {
			t.Fatalf("routing edit not committed: %+v", d.cfg.Groups)
		}
	})

	t.Run("add new native SRS source with token", func(t *testing.T) {
		draft := d.cfg.Clone()
		draft.NativeRuleSets = append(draft.NativeRuleSets, model.NativeRuleSet{
			ID: "feed-b", Name: "Feed B", Digest: digestB, URL: "https://lists.example/feed-b.srs",
		})
		resp := put(draft, s.Token)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT add source with token = %d, want 200", resp.StatusCode)
		}
		if len(d.cfg.NativeRuleSets) != 3 {
			t.Fatalf("new source not committed: %+v", d.cfg.NativeRuleSets)
		}
	})
}
