package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDemoStatusRegressionRouterTimezoneJSON(t *testing.T) {
	s := &Server{D: demo.New(&model.Config{}), Token: "test-token"}
	w := do(t, s.Handler(), http.MethodGet, "/api/status", "", s.Token, lan)
	var got struct {
		RouterTimezone         string `json:"router_timezone"`
		RouterUTCOffsetMinutes *int   `json:"router_utc_offset_minutes"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, http.StatusOK, w.Code, "demo status router timezone = %+v", got)
	require.Equal(t, "UTC", got.RouterTimezone, "demo status router timezone = %+v", got)
	require.NotNil(t, got.RouterUTCOffsetMinutes, "demo status router timezone = %+v", got)
	require.Zero(t, *got.RouterUTCOffsetMinutes, "demo status router timezone = %+v", got)
}
