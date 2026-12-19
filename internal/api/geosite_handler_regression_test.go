package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
)

type geoSiteFixtureCall struct {
	mode, url string
	tags      []string
}

// Extend the native-SRS test double only with recorder-visible GeoSite calls.
type geoSiteFixtureBackend struct {
	nativeSRSStageBackend
	run func(context.Context, geoSiteFixtureCall) ([]string, string, error)
}

func (d geoSiteFixtureBackend) PreviewGeoSite(ctx context.Context, url string) ([]string, error) {
	tags, _, err := d.run(ctx, geoSiteFixtureCall{mode: "preview", url: url})
	return tags, err
}

func (d geoSiteFixtureBackend) StageGeoSite(ctx context.Context, url string, tags []string) (string, error) {
	_, digest, err := d.run(ctx, geoSiteFixtureCall{mode: "stage", url: url, tags: tags})
	return digest, err
}

const (
	geoSiteFixtureURL     = "https://catalog.example.invalid/geosite.dat"
	geoSiteFixturePreview = `{"tags":["alpha","zeta"]}`
)

func geoSiteFixtureRequest(ctx context.Context, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, nativeSRSPath+"/geosite", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func checkGeoSiteFixtureResponse(t *testing.T, w *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if got := strings.TrimSpace(w.Body.String()); w.Code != status || got != body {
		t.Errorf("GeoSite response = %d %s, want %d %s", w.Code, got, status, body)
	}
}

func TestGeoSiteHandlerContract(t *testing.T) {
	const preview = `{"url":"` + geoSiteFixtureURL + `"}`
	const staging = `{"url":"` + geoSiteFixtureURL + `","tags":["zeta","alpha"]}`
	opaque := errors.New("synthetic backend detail")
	for _, tt := range []struct {
		name, body, response string
		status               int
		unavailable          bool
		backendErr           error
		wantCall             geoSiteFixtureCall
	}{
		{name: "unsupported backend", body: preview, unavailable: true, status: http.StatusNotImplemented, response: `{"error":"GeoSite is unavailable"}`},
		{name: "malformed JSON", body: `{"url":`, status: http.StatusBadRequest, response: `{"error":"expected a JSON object with a GeoSite URL"}`},
		{name: "blank URL", body: `{"url":" \t "}`, status: http.StatusBadRequest, response: `{"error":"GeoSite URL is required"}`},
		{name: "preview", body: `{"url":" \t` + geoSiteFixtureURL + ` \n"}`, status: http.StatusOK, response: geoSiteFixturePreview,
			wantCall: geoSiteFixtureCall{mode: "preview", url: geoSiteFixtureURL}},
		{name: "preview error", body: preview, status: http.StatusInternalServerError, response: `{"error":"could not read GeoSite catalog"}`, backendErr: opaque,
			wantCall: geoSiteFixtureCall{mode: "preview", url: geoSiteFixtureURL}},
		{name: "stage", body: staging, status: http.StatusOK, response: `{"digest":"` + stageSRSDigest + `"}`,
			wantCall: geoSiteFixtureCall{mode: "stage", url: geoSiteFixtureURL, tags: []string{"zeta", "alpha"}}},
		{name: "empty selection is staging", body: `{"url":"` + geoSiteFixtureURL + `","tags":[]}`, status: http.StatusUnprocessableEntity,
			response: `{"error":"select between 1 and 32 GeoSite categories"}`, backendErr: daemon.NativeSRSDiagnostic("select between 1 and 32 GeoSite categories"),
			wantCall: geoSiteFixtureCall{mode: "stage", url: geoSiteFixtureURL, tags: []string{}}},
		{name: "stage error", body: staging, status: http.StatusInternalServerError, response: `{"error":"could not stage GeoSite categories"}`, backendErr: opaque,
			wantCall: geoSiteFixtureCall{mode: "stage", url: geoSiteFixtureURL, tags: []string{"zeta", "alpha"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []geoSiteFixtureCall
			var backendContext context.Context
			var backend nativeSRSDaemon = geoSiteFixtureBackend{run: func(ctx context.Context, call geoSiteFixtureCall) ([]string, string, error) {
				calls = append(calls, call)
				backendContext = ctx
				return []string{"alpha", "zeta"}, stageSRSDigest, tt.backendErr
			}}
			if tt.unavailable {
				backend = nativeSRSStageBackend{}
			}
			w := httptest.NewRecorder()
			(&Server{}).geoSite(backend, w, geoSiteFixtureRequest(t.Context(), tt.body))
			checkGeoSiteFixtureResponse(t, w, tt.status, tt.response)
			var expected []geoSiteFixtureCall
			if tt.wantCall.mode != "" {
				expected = []geoSiteFixtureCall{tt.wantCall}
			}
			if !reflect.DeepEqual(calls, expected) {
				t.Errorf("GeoSite backend calls = %+v, want %+v", calls, expected)
			}
			if len(expected) == 0 {
				return
			}
			if backendContext == nil {
				t.Fatal("expected a non-nil GeoSite backend context")
			}
			if err := backendContext.Err(); err != context.Canceled {
				t.Errorf("backend context after return = %v, want cancellation", err)
			}
		})
	}
}

func TestGeoSiteHandlerReleasesConversionGate(t *testing.T) {
	const preview = `{"url":"` + geoSiteFixtureURL + `"}`
	s := &Server{}
	calls := 0
	var backend geoSiteFixtureBackend
	backend.run = func(_ context.Context, _ geoSiteFixtureCall) ([]string, string, error) {
		calls++
		if calls == 1 {
			w := httptest.NewRecorder()
			// A second handler request while the first operation owns the gate
			// must be rejected without reaching another backend call.
			s.geoSite(backend, w, geoSiteFixtureRequest(t.Context(), preview))
			checkGeoSiteFixtureResponse(t, w, http.StatusServiceUnavailable, `{"error":"another file conversion is in progress"}`)
		}
		return []string{"alpha", "zeta"}, "", nil
	}
	for range 2 {
		w := httptest.NewRecorder()
		s.geoSite(backend, w, geoSiteFixtureRequest(t.Context(), preview))
		checkGeoSiteFixtureResponse(t, w, http.StatusOK, geoSiteFixturePreview)
	}
	if calls != 2 {
		t.Errorf("GeoSite backend calls = %d, want one per admitted request", calls)
	}
}

func TestGeoSiteHandlerReusesServerAfterConversionError(t *testing.T) {
	const request = `{"url":"` + geoSiteFixtureURL + `","tags":["alpha"]}`
	s := &Server{}
	calls := 0
	backend := geoSiteFixtureBackend{run: func(context.Context, geoSiteFixtureCall) ([]string, string, error) {
		calls++
		if calls == 1 {
			return nil, "", errors.New("synthetic conversion failed")
		}
		return nil, stageSRSDigest, nil
	}}

	failed := httptest.NewRecorder()
	s.geoSite(backend, failed, geoSiteFixtureRequest(t.Context(), request))
	checkGeoSiteFixtureResponse(t, failed, http.StatusInternalServerError, `{"error":"could not stage GeoSite categories"}`)

	succeeded := httptest.NewRecorder()
	s.geoSite(backend, succeeded, geoSiteFixtureRequest(t.Context(), request))
	checkGeoSiteFixtureResponse(t, succeeded, http.StatusOK, `{"digest":"`+stageSRSDigest+`"}`)
	if calls != 2 {
		t.Errorf("GeoSite backend calls = %d, want one for each sequential request", calls)
	}
}
