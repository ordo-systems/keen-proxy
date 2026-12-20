package api

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// validateEngineProfiles checks profile fields and constructs engine options without starting it.
// Returned errors deliberately omit raw parser details that may contain credentials.
func validateEngineProfiles(ctx context.Context, cfg *model.Config) error {
	if err := validateProfileFields(cfg); err != nil {
		return err
	}
	raw, err := compile.ConnectionValidationConfig(cfg)
	if err == nil {
		err = engine.Validate(ctx, raw)
	}
	// A rejected saved connection names only the connection and fields, so it is safe to show.
	if rejected := compile.RejectedSavedConnection(err); rejected != nil {
		return rejected
	}
	// Parser/constructor errors may contain passwords, UUIDs or keys.
	if err != nil {
		return errors.New("core rejected connection parameters: check type, required fields, and keys")
	}
	return nil
}

var profileUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

var serverProfileTypes = map[string]bool{"vless": true, "trojan": true, "shadowsocks": true, "hysteria2": true, "socks": true}
var passwordProfileTypes = map[string]bool{"trojan": true, "hysteria2": true, "shadowsocks": true}

func invalidProfileField(field string) error {
	return fmt.Errorf("invalid connection field format: %s", field)
}

func profileString(out map[string]any, key string) string {
	value, _ := out[key].(string)
	return value
}

// validateOutboundFields enforces required fields that permissive engine decoding may accept.
func validateOutboundFields(out map[string]any, feedMember bool) error {
	typ := profileString(out, "type")
	if serverProfileTypes[typ] {
		if profileString(out, "server") == "" {
			return invalidProfileField("server")
		}
		if !hasProfileServerPort(out, typ, feedMember) {
			return invalidProfileField("server_port")
		}
	}
	if typ == "vless" && !profileUUID.MatchString(profileString(out, "uuid")) {
		return invalidProfileField("uuid")
	}
	if passwordProfileTypes[typ] && profileString(out, "password") == "" {
		return invalidProfileField("password")
	}
	return nil
}

// hasProfileServerPort allows hopping ranges only when a Hysteria2 feed
// member omits server_port. The engine validates a non-null primary port.
func hasProfileServerPort(out map[string]any, typ string, feedMember bool) bool {
	if port, present := out["server_port"]; present {
		return port != nil
	}
	return feedMember && typ == "hysteria2" && subscription.ValidHysteriaServerPorts(out["server_ports"])
}

func validateProfileFields(cfg *model.Config) error {
	for _, connection := range cfg.Connections {
		if err := validateOutboundFields(connection.Outbound, connection.Subscription != ""); err != nil {
			return err
		}
	}
	return nil
}
