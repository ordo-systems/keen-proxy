package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/resourceexchange"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

func TestNativeSRSErrorContractRegression(t *testing.T) {
	const wrapper = "synthetic backend detail"
	const diagnostic = daemon.NativeSRSDiagnostic("invalid native SRS format")
	for _, tc := range []struct {
		name        string
		err         error
		withGeoSite bool
		status      int
		message     string
	}{
		{"unknown_before_missing", errors.Join(daemon.ErrNativeSRSMissing, daemon.ErrNativeSRSUnknown), false,
			http.StatusNotFound, "native SRS URL source no longer exists"},
		{"missing_before_busy", errors.Join(daemon.ErrNativeSRSBusy, daemon.ErrNativeSRSMissing), false,
			http.StatusNotFound, "native SRS file is missing or damaged; upload or fetch it again"},
		{"busy_before_activation_blocked", errors.Join(daemon.ErrNativeSRSActivationBlocked, daemon.ErrNativeSRSBusy), false,
			http.StatusConflict, "another native SRS operation is in progress"},
		{"activation_blocked_before_starting", errors.Join(daemon.ErrConfigStarting, daemon.ErrNativeSRSActivationBlocked), false,
			http.StatusConflict, "native SRS activation requires completed startup recovery"},
		{"starting_before_deadline", errors.Join(context.DeadlineExceeded, daemon.ErrConfigStarting), false,
			http.StatusServiceUnavailable, "daemon is still starting"},
		{"deadline_before_diagnostic", errors.Join(diagnostic, context.DeadlineExceeded), false,
			http.StatusGatewayTimeout, "native SRS operation timed out"},
		{"diagnostic_before_geosite", diagnostic, true, http.StatusUnprocessableEntity, "invalid native SRS format"},
		{"geosite_diagnostic", nil, true, http.StatusUnprocessableEntity, `GeoSite category "absent": missing or ambiguous in the database`},
		{"opaque_error", errors.New("unclassified backend failure"), false, http.StatusInternalServerError, "could not stage native SRS file"},
		{"canceled_error", context.Canceled, false, http.StatusInternalServerError, "could not stage native SRS file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backendErr := tc.err
			if tc.withGeoSite {
				// GeoSiteList with one category (field 1) named "listed" (field 1).
				wire := strings.NewReader("\x0a\x08\x0a\x06listed")
				catalog, err := resourceexchange.ReadGeoSite(wire, wire.Size())
				if err != nil {
					t.Fatal(err)
				}
				_, err = catalog.Compile([]string{"absent"})
				var unavailable *resourceexchange.GeoSiteTagUnavailableError
				if !errors.As(err, &unavailable) {
					t.Fatalf("synthetic catalog did not produce the missing-category error: %v", err)
				}
				backendErr = errors.Join(err, backendErr)
			}

			backend := nativeSRSStageBackend{run: func(_ context.Context, _, _ string) (string, error) {
				return "", fmt.Errorf("%s: %w", wrapper, backendErr)
			}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/native-rule-sets/stage", strings.NewReader("synthetic bytes"))
			req.Header.Set("Content-Type", "application/octet-stream")
			rec := httptest.NewRecorder()
			new(Server).stageNativeSRS(backend, rec, req)
			assertNativeSRSStageResponse(t, rec, tc.status, tc.message)
		})
	}
}
