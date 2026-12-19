// Package members materializes parsed subscription servers as configured
// member connections while preserving unambiguous user intent.
package members

import (
	"crypto/rand"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
)

// Refresh materializes parsed servers as member connections on a cloned config
// and reports whether the refresh changed membership or settings.
// The config must contain the subscription identified by subID.
// The returned connections share raw outbound maps with the supplied servers.
// Full profiles and unambiguous 1.0 JSON projections retain user intent.
// A credential rotation can carry intent only when unambiguous. Engine restarts
// are decided later from the compiled input and the live-flow checks.
func Refresh(cfg *model.Config, subID string, servers []subscription.Server) (*model.Config, bool) {
	next := cfg.Clone()
	sub := next.SubscriptionByID(subID)
	backupIndex := make(map[string]int, len(sub.ManualBackups))
	for i, id := range sub.ManualBackups {
		backupIndex[id] = i
	}
	clear(sub.ManualBackups)
	// Only unambiguous matches may inherit a position in the manual order.
	remap := func(previousID, id string) {
		if sub.Selected == previousID {
			sub.Selected = id
		}
		if i, ok := backupIndex[previousID]; ok {
			sub.ManualBackups[i] = id
		}
	}

	index := refreshMemberIndex{
		old:          make(map[string]model.Connection),
		oldByProfile: make(map[[32]byte]string),
		used:         make(map[string]bool, len(next.Connections)),
		prefix:       subID + "-m-",
	}
	kept, insert := index.partition(next.Connections, sub, backupIndex)
	fresh := index.materialize(subID, servers, remap)
	finishRefreshedSelection(sub, fresh)
	// Choose the initial manual member in feed order, then store a stable
	// order so subsequent provider reshuffles do not restart the engine.
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].ID < fresh[j].ID })
	// slices.Insert sizes the result with an overflow check of its own.
	next.Connections = slices.Insert(kept, insert, fresh...)
	return next, !model.SameSubscription(*sub, *cfg.SubscriptionByID(subID)) || !sameRefreshedConnections(cfg.Connections, next.Connections)
}

// refreshMemberIndex tracks profile matches and reserves every existing ID,
// including standalone connections and members of other subscriptions.
type refreshMemberIndex struct {
	old                 map[string]model.Connection
	oldByProfile        map[[32]byte]string
	used                map[string]bool
	prefix              string
	hasIntent           bool
	hasLegacyJSONIntent bool
}

// partition leaves unrelated connections in their original order and locates
// the previous feed position (or the end for a new feed).
func (m *refreshMemberIndex) partition(conns []model.Connection, sub *model.Subscription, backupIndex map[string]int) ([]model.Connection, int) {
	kept := make([]model.Connection, 0, len(conns))
	insert := len(conns)
	for i, cn := range conns {
		m.used[cn.ID] = true
		if cn.Subscription != sub.ID {
			kept = append(kept, cn)
			continue
		}
		insert = min(insert, i)
		_, backup := backupIndex[cn.ID]
		m.indexOldMember(cn, sub.Selected, backup)
	}
	return kept, insert
}

func (m *refreshMemberIndex) indexOldMember(cn model.Connection, selected string, backup bool) {
	m.old[cn.ID] = cn
	key := (subscription.Server{Link: cn.Link, Outbound: cn.Outbound}).ProfileKey()
	if _, duplicate := m.oldByProfile[key]; duplicate {
		m.oldByProfile[key] = ""
	} else {
		m.oldByProfile[key] = cn.ID
	}
	if cn.Disabled || cn.ID == selected || backup {
		m.hasIntent = true
		if cn.Type == model.ConnSingBox && !strings.HasPrefix(cn.ID, m.prefix) {
			m.hasLegacyJSONIntent = true
		}
	}
}

// materialize keeps feed order until the initial manual selection is made.
func (m *refreshMemberIndex) materialize(subID string, servers []subscription.Server, remap func(string, string)) []model.Connection {
	var keys [][32]byte
	var legacyHandled map[string]bool
	if m.hasLegacyJSONIntent {
		keys, legacyHandled = matchLegacyJSONProfiles(m.old, m.oldByProfile, servers, m.prefix)
	}
	var rotated bool
	fresh := make([]model.Connection, 0, len(servers))
	exact := make([]bool, 0, len(servers))
	for i, s := range servers {
		var key [32]byte
		if keys != nil {
			key = keys[i]
		} else {
			key = s.ProfileKey()
		}
		previousID := m.oldByProfile[key]
		id := m.memberID(previousID)
		cn := refreshedConnection(s, subID, id)
		if prev, matched := m.old[previousID]; matched {
			cn.Disabled = prev.Disabled
			remap(previousID, id)
		} else {
			rotated = true
		}
		exact = append(exact, previousID != "")
		fresh = append(fresh, cn)
	}
	if rotated && m.hasIntent {
		carryRotationIntent(m.old, fresh, exact, legacyHandled, remap)
	}
	return fresh
}

// memberID reuses opaque IDs for exact matches. New persisted IDs must not
// reveal a fingerprint of credentials.
func (m *refreshMemberIndex) memberID(previousID string) string {
	if strings.HasPrefix(previousID, m.prefix) {
		return previousID
	}
	for {
		id := m.prefix + strings.ToLower(rand.Text())
		if !m.used[id] {
			m.used[id] = true
			return id
		}
	}
}

func refreshedConnection(s subscription.Server, subID, id string) model.Connection {
	cn := model.Connection{ID: id, Name: subscriptionServerName(s, id), Subscription: subID}
	if s.Link != "" {
		cn.Type, cn.Link = model.ConnLink, s.Link
	} else {
		cn.Type, cn.Outbound = model.ConnSingBox, s.Outbound
	}
	return cn
}

// finishRefreshedSelection discards unmatched backups without changing the
// remaining failover order and leaves a lost manual pin blocked.
func finishRefreshedSelection(sub *model.Subscription, fresh []model.Connection) {
	sub.ManualBackups = slices.DeleteFunc(sub.ManualBackups, func(id string) bool { return id == "" })
	if len(sub.ManualBackups) == 0 {
		sub.ManualBackups = nil
	}
	if sub.Mode != model.SubscriptionManual || sub.SelectionRequired {
		return
	}
	if sub.Selected == "" {
		if len(fresh) > 0 {
			// Only first materialization is allowed to make a manual choice.
			sub.Selected = fresh[0].ID
		}
		return
	}
	if !slices.ContainsFunc(fresh, func(cn model.Connection) bool { return cn.ID == sub.Selected }) {
		sub.Selected, sub.SelectionRequired = "", true
		sub.ManualBackups = nil
	}
}

// Profile changes get a new ID, so only membership and editable metadata
// matter when deciding whether to stage an apply.
func sameRefreshedConnections(a, b []model.Connection) bool {
	return slices.EqualFunc(a, b, func(a, b model.Connection) bool {
		return a.ID == b.ID && a.Name == b.Name && a.Disabled == b.Disabled && a.Subscription == b.Subscription
	})
}

func subscriptionServerName(s subscription.Server, fallback string) string {
	if s.Name != "" {
		return s.Name
	}
	if o, err := s.ParseOutbound(); err == nil {
		if host, _ := o["server"].(string); host != "" {
			return host
		}
	}
	return fallback
}

// matchLegacyJSONProfiles remaps legacy JSON match keys only when the old
// projection identifies one profile on each side, including profiles that did
// not gain options. An ambiguous legacy key must not fall through to credential
// rotation, nor may a successful match hand its intent to a second member.
func matchLegacyJSONProfiles(old map[string]model.Connection, oldByProfile map[[32]byte]string, servers []subscription.Server, prefix string) ([][32]byte, map[string]bool) {
	candidates := legacyJSONCandidates(old, oldByProfile, servers, prefix)
	if len(candidates) == 0 {
		return nil, nil
	}
	keys := make([][32]byte, len(servers))
	for i, s := range servers {
		key := s.ProfileKey()
		keys[i] = key
		if _, exists := candidates[key]; exists {
			candidates[key] = -1
		}
	}
	for _, cn := range old {
		s := subscription.Server{Link: cn.Link, Outbound: cn.Outbound}
		if key, added := s.LegacyJSONProfileKey(); added {
			if _, exists := candidates[key]; exists {
				candidates[key] = -1
			}
		}
	}
	handled := make(map[string]bool, len(candidates))
	for key, i := range candidates {
		id := oldByProfile[key]
		handled[id] = true
		delete(oldByProfile, key)
		if i >= 0 {
			oldByProfile[keys[i]] = id
		}
	}
	return keys, handled
}

// legacyJSONCandidates identifies old legacy members targeted by an expanded
// profile. A negative candidate records multiple such provider profiles.
func legacyJSONCandidates(old map[string]model.Connection, oldByProfile map[[32]byte]string, servers []subscription.Server, prefix string) map[[32]byte]int {
	candidates := make(map[[32]byte]int)
	for i, s := range servers {
		if key, added := s.LegacyJSONProfileKey(); added {
			id := oldByProfile[key]
			if id == "" || old[id].Type != model.ConnSingBox || strings.HasPrefix(id, prefix) {
				continue
			}
			if _, duplicate := candidates[key]; duplicate {
				candidates[key] = -1
			} else {
				candidates[key] = i
			}
		}
	}
	return candidates
}

// carryRotationIntent matches credentials changed on an otherwise identical
// profile, and only when that profile is unique on both sides. Stronger profile
// matches, including legacy projections, take precedence.
func carryRotationIntent(old map[string]model.Connection, fresh []model.Connection, exact []bool, legacyHandled map[string]bool, remap func(string, string)) {
	oldIDs := uniqueRotationIDs(old)
	newIndices := make(map[string]int, len(fresh))
	for i, cn := range fresh {
		if key := connectionRotationKey(cn); oldIDs[key] != "" {
			if _, duplicate := newIndices[key]; duplicate {
				newIndices[key] = -1
			} else {
				newIndices[key] = i
			}
		}
	}
	for key, i := range newIndices {
		if i < 0 || exact[i] || legacyHandled[oldIDs[key]] {
			continue
		}
		cn := &fresh[i]
		prev := old[oldIDs[key]]
		cn.Disabled = prev.Disabled
		remap(prev.ID, cn.ID)
	}
}

// uniqueRotationIDs records the old member ID for each unambiguous rotation
// key; an empty ID excludes duplicate keys.
func uniqueRotationIDs(old map[string]model.Connection) map[string]string {
	ids := make(map[string]string, len(old))
	for id, cn := range old {
		if key := connectionRotationKey(cn); key != "" {
			if _, duplicate := ids[key]; duplicate {
				ids[key] = ""
			} else {
				ids[key] = id
			}
		}
	}
	return ids
}

// connectionRotationKey keeps endpoint and transport identity without client
// credentials. Raw outbounds can be shared with the provider's parsed result.
func connectionRotationKey(cn model.Connection) string {
	s := subscription.Server{Link: cn.Link, Outbound: cn.Outbound}
	o, err := s.ParseOutbound()
	host, _ := o["server"].(string)
	if err != nil || host == "" || (o["server_port"] == nil && o["server_ports"] == nil) {
		return ""
	}
	identity := maps.Clone(o)
	for _, field := range [...]string{"tag", "uuid", "username", "password", "auth", "auth_str", "obfs_password"} {
		delete(identity, field)
	}
	if fields, ok := o["obfs"].(map[string]any); ok {
		if _, hasPassword := fields["password"]; hasPassword {
			fields = maps.Clone(fields)
			delete(fields, "password")
			identity["obfs"] = fields
		}
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return ""
	}
	return string(raw)
}
