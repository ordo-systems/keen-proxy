// Package ruletags defines the shared sing-box rule-set tag conventions used
// when compiling routing rules and explaining matched rules in the journal.
package ruletags

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Rule-set tag prefixes and fixed tags shared between rule compilation and
// journal rule matching.
const (
	CountryTagPrefix       = "geoip-"
	CategoryTagPrefix      = "geocat-"
	NativeRuleSetTagPrefix = "native-srs-"
	DNSTagPrefix           = "dns-"
	DNSDigestSize          = 8

	GroupTagPrefix         = "group-"
	ClientOffTag           = "clients-off"
	ClientSplitTag         = "clients-split"
	ClientFullTagPrefix    = "clients-full-"
	ClientProfileTagPrefix = "clients-profile-"
)

// DomainTag changes with group content relevant to the legacy DNS IP fallback,
// not with binary route attachments or the group's position.
func DomainTag(g model.Group) string {
	g.NativeRuleSets = nil
	raw, _ := json.Marshal(g)
	sum := sha256.Sum256(raw)
	return DNSTagPrefix + hex.EncodeToString(sum[:DNSDigestSize])
}
