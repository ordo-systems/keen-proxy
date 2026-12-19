package daemon

import (
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestNativeSRSFetchRejectsBeforeDownload(t *testing.T) {
	// A relative path has no scheme or host and cannot start a download.
	const relativeURL = "fixture.srs"
	d := &Daemon{}
	if digest, err := d.FetchNativeSRS(t.Context(), relativeURL); digest != "" || !errors.Is(err, ErrConfigStarting) {
		t.Fatalf("fetch while starting = %q, %v; want no digest and ErrConfigStarting", digest, err)
	}

	d.cfg = &model.Config{}
	digest, err := d.FetchNativeSRS(t.Context(), relativeURL)
	var diagnostic NativeSRSDiagnostic
	const want = "native SRS URL must be an absolute HTTPS URL without credentials"
	if digest != "" || !errors.As(err, &diagnostic) || diagnostic.Error() != want {
		t.Fatalf("fetch with relative URL = %q, %T(%v); want no digest and diagnostic %q", digest, err, err, want)
	}
}
