package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDemoStatusRegressionRouterTimezoneJSON(t *testing.T) {
	s := &Server{D: demo.New(&model.Config{}), Token: "test-token"}
	w := do(t, s.Handler(), http.MethodGet, "/api/status", "", s.Token, lan)
	var got struct {
		RouterTimezone         string `json:"router_timezone"`
		RouterUTCOffsetMinutes *int   `json:"router_utc_offset_minutes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || got.RouterTimezone != "UTC" || got.RouterUTCOffsetMinutes == nil || *got.RouterUTCOffsetMinutes != 0 {
		t.Fatalf("demo status router timezone = %+v (HTTP %d)", got, w.Code)
	}
}
