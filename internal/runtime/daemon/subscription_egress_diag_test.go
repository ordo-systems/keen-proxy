package daemon

import (
	"io"
	"log/slog"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
	"github.com/stretchr/testify/require"
)

func TestFetchSubscriptionLogsRedactedEgressDiagnosticToSystemJournal(t *testing.T) {
	journals := journal.NewSet("")
	d := &Daemon{
		log:      slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), journals[journal.System])),
		journals: journals,
	}

	_, _, err := d.FetchSubscription(t.Context(), "http://127.0.0.1:1/sub?token=supersecret", false, "", subscription.PublicOnly)
	require.EqualError(t, err, "subscription destination is not allowed")

	items := journals[journal.System].Find(journal.Query{Limit: 10}, nil).Entries
	require.NotEmpty(t, items, "expected a system journal entry for denied preview egress")
	msg := items[0].Message
	for _, want := range []string{"feed egress denied", "source=subscription_preview", "stage=local_literal_denied"} {
		require.Contains(t, msg, want)
	}
	for _, forbidden := range []string{"supersecret", "127.0.0.1"} {
		require.NotContains(t, msg, forbidden)
	}
}

func TestRefreshSubscriptionLogsRedactedEgressWithoutSensitiveID(t *testing.T) {
	journals := journal.NewSet("")
	sensitiveID := "https://private-id.example/secret-token-42"
	d := &Daemon{
		log:      slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), journals[journal.System])),
		journals: journals,
		cfg: &model.Config{
			Subscriptions: []model.Subscription{{
				ID:  sensitiveID,
				URL: "http://198.51.100.10:8080/sub?token=supersecret",
			}},
		},
	}
	d.mu.Lock()
	d.subStateLocked(sensitiveID)
	d.mu.Unlock()

	err := d.refreshSubscription(t.Context(), sensitiveID, "manual")
	require.EqualError(t, err, "subscription destination is not allowed")

	sysItems := journals[journal.System].Find(journal.Query{Limit: 10}, nil).Entries
	require.NotEmpty(t, sysItems, "expected a system journal entry for denied refresh egress")
	sysMsg := sysItems[0].Message
	for _, want := range []string{"feed egress denied", "source=subscription", "stage=local_literal_denied"} {
		require.Contains(t, sysMsg, want)
	}
	for _, forbidden := range []string{"supersecret", "198.51.100.10", sensitiveID, "secret-token-42"} {
		require.NotContains(t, sysMsg, forbidden)
	}

	auditItems := journals[journal.Audit].Find(journal.Query{Limit: 10}, nil).Entries
	require.NotEmpty(t, auditItems, "expected an audit journal entry for failed refresh")
	auditDetails := auditItems[0].Details
	require.Equal(t, "subscription destination is not allowed", auditDetails, "audit journal details want redacted destination error")
	for _, forbidden := range []string{"local_literal_denied", "supersecret", "198.51.100.10"} {
		require.NotContains(t, auditDetails, forbidden, "audit journal leaked diagnostic or secret details")
	}
}
