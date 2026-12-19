package api

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/support"
)

const portableSchemaVersion = support.PortableSchemaVersion

func parseYAMLBackup(raw []byte) (*model.Config, error) {
	return support.ParseYAMLBackup(raw)
}
