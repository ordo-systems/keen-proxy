package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestDiagnosticsRejectUnknownDisabledAndStoppedProfiles(t *testing.T) {
	d := &Daemon{cfg: &model.Config{Connections: []model.Connection{
		{ID: "one", Name: "One", Type: model.ConnLink},
		{ID: "off", Name: "Off", Type: model.ConnLink, Disabled: true},
	}}}
	for _, id := range []string{"missing", "off", "one"} {
		if _, err := d.DiagnosticChecks(context.Background(), id); !errors.Is(err, ErrDiagnosticConnection) {
			t.Fatalf("%s: %v", id, err)
		}
	}
}
