package api

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/support"
)

func archiveAliases() support.Alias {
	return support.NewArchiveAliases()
}

func supportConfig(c *model.Config, alias func(kind, value string) string) any {
	return support.Config(c, alias)
}

func supportEntry(kind journal.Kind, e journal.Entry, alias support.Alias) journal.Entry {
	return support.Entry(kind, e, alias)
}
