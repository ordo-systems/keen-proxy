package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestNativeSRSFetchRejectsBeforeDownload(t *testing.T) {
	// A relative path has no scheme or host and cannot start a download.
	const relativeURL = "fixture.srs"
	d := &Daemon{}
	digest, err := d.FetchNativeSRS(t.Context(), relativeURL)
	require.Empty(t, digest, "fetch while starting")
	require.ErrorIs(t, err, ErrConfigStarting, "fetch while starting")

	d.cfg = &model.Config{}
	digest, err = d.FetchNativeSRS(t.Context(), relativeURL)
	var diagnostic NativeSRSDiagnostic
	const want = "native SRS URL must be an absolute HTTPS URL without credentials"
	require.Empty(t, digest, "fetch with relative URL")
	require.ErrorAs(t, err, &diagnostic, "fetch with relative URL")
	require.Equal(t, want, diagnostic.Error(), "fetch with relative URL")
}
