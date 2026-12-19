package daemon

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// PreviousConfig loads the validated snapshot saved before the latest persisted change.
func (d *Daemon) PreviousConfig() (*model.Config, error) {
	return configstore.Previous(d.opt.ConfigPath)
}
