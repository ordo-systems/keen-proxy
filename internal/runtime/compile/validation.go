package compile

import (
	"encoding/json"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// ConnectionValidationConfig contains the runtime connection graph and a local
// resolver, without listeners, routing policies, rule-set files or services.
func ConnectionValidationConfig(cfg *model.Config) ([]byte, error) {
	// Validate the transport that will run when a router carrier is enabled,
	// not the block outbound used while the carrier is disabled.
	profiles, err := connectionGraph(cfg, true)
	if err != nil {
		return nil, err
	}
	chains, tags := failover(cfg)
	subChains := subscriptions(cfg, tags)
	return json.Marshal(obj{
		"log":       obj{"disabled": true},
		"dns":       obj{"servers": []obj{{"type": "local", "tag": "validation-dns"}}},
		"route":     obj{"default_domain_resolver": "validation-dns"},
		"outbounds": connectionOutbounds(cfg, profiles, chains, subChains, tags), "endpoints": profiles.endpoints,
	})
}
