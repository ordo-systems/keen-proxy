package daemon

import (
	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// PreviousConfig loads the validated snapshot saved before the latest persisted change.
func (d *Daemon) PreviousConfig() (*model.Config, error) {
	return configstore.Previous(d.opt.ConfigPath)
}
