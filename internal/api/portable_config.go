package api

import (
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/support"
)

const portableSchemaVersion = support.PortableSchemaVersion

func parseYAMLBackup(raw []byte) (*model.Config, error) {
	return support.ParseYAMLBackup(raw)
}
