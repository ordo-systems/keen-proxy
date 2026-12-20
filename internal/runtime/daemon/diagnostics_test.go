package daemon

import (
	"context"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/require"
)

func TestDiagnosticsRejectUnknownDisabledAndStoppedProfiles(t *testing.T) {
	d := &Daemon{cfg: &model.Config{Connections: []model.Connection{
		{ID: "one", Name: "One", Type: model.ConnLink},
		{ID: "off", Name: "Off", Type: model.ConnLink, Disabled: true},
	}}}
	for _, id := range []string{"missing", "off", "one"} {
		_, err := d.DiagnosticChecks(context.Background(), id)
		require.ErrorIs(t, err, ErrDiagnosticConnection, "%s", id)
	}
}
