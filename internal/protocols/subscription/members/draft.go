package members

import (
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// PrepareDraft removes old-source members from next before validation when a
// subscription URL changes. Persisting the replacement as an empty feed both
// blocks old credentials and schedules the first download after a restart.
// It mutates next (the owned draft) in place before validation, does not clone
// it, unlike Refresh; prev may be nil.
func PrepareDraft(prev, next *model.Config) {
	if prev == nil {
		return
	}
	var changed map[string]bool
	for i := range next.Subscriptions {
		s := &next.Subscriptions[i]
		old := prev.SubscriptionByID(s.ID)
		if old == nil {
			continue
		}
		sourceChanged := old.URL != s.URL
		prepareManualSubscriptionSelection(old, s, sourceChanged)
		if sourceChanged {
			s.ManualBackups = nil
			if changed == nil {
				changed = make(map[string]bool)
			}
			changed[s.ID] = true
		}
	}
	if len(changed) > 0 {
		next.Connections = slices.DeleteFunc(next.Connections, func(cn model.Connection) bool { return changed[cn.Subscription] })
	}
}

// prepareManualSubscriptionSelection keeps a lost manual choice blocked and
// invalidates pins when the feed's source changes.
func prepareManualSubscriptionSelection(old, s *model.Subscription, sourceChanged bool) {
	if s.Mode != model.SubscriptionManual {
		return
	}
	if sourceChanged && (s.Selected != "" || old.Selected != "") {
		s.Selected, s.SelectionRequired = "", true
		return
	}
	if s.Selected == "" && old.SelectionRequired {
		s.SelectionRequired = true
	}
}
