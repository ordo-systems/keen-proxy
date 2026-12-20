package daemon

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription"
)

func TestFetchSubscriptionLogsRedactedEgressDiagnosticToSystemJournal(t *testing.T) {
	journals := journal.NewSet("")
	d := &Daemon{
		log:      slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), journals[journal.System])),
		journals: journals,
	}

	_, _, err := d.FetchSubscription(t.Context(), "http://127.0.0.1:1/sub?token=supersecret", false, "", subscription.PublicOnly)
	if err == nil || err.Error() != "subscription destination is not allowed" {
		t.Fatalf("FetchSubscription error = %v, want subscription destination is not allowed", err)
	}

	items := journals[journal.System].Find(journal.Query{Limit: 10}, nil).Entries
	if len(items) == 0 {
		t.Fatal("expected a system journal entry for denied preview egress")
	}
	msg := items[0].Message
	for _, want := range []string{"feed egress denied", "source=subscription_preview", "stage=local_literal_denied"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("system journal entry missing %q: %q", want, msg)
		}
	}
	for _, forbidden := range []string{"supersecret", "127.0.0.1"} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("system journal entry leaked %q: %q", forbidden, msg)
		}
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
	if err == nil || err.Error() != "subscription destination is not allowed" {
		t.Fatalf("refreshSubscription error = %v, want subscription destination is not allowed", err)
	}

	sysItems := journals[journal.System].Find(journal.Query{Limit: 10}, nil).Entries
	if len(sysItems) == 0 {
		t.Fatal("expected a system journal entry for denied refresh egress")
	}
	sysMsg := sysItems[0].Message
	for _, want := range []string{"feed egress denied", "source=subscription", "stage=local_literal_denied"} {
		if !strings.Contains(sysMsg, want) {
			t.Fatalf("system journal entry missing %q: %q", want, sysMsg)
		}
	}
	for _, forbidden := range []string{"supersecret", "198.51.100.10", sensitiveID, "secret-token-42"} {
		if strings.Contains(sysMsg, forbidden) {
			t.Fatalf("system journal entry leaked %q: %q", forbidden, sysMsg)
		}
	}

	auditItems := journals[journal.Audit].Find(journal.Query{Limit: 10}, nil).Entries
	if len(auditItems) == 0 {
		t.Fatal("expected an audit journal entry for failed refresh")
	}
	auditDetails := auditItems[0].Details
	if auditDetails != "subscription destination is not allowed" {
		t.Fatalf("audit journal details = %q, want redacted destination error", auditDetails)
	}
	if strings.Contains(auditDetails, "local_literal_denied") || strings.Contains(auditDetails, "supersecret") || strings.Contains(auditDetails, "198.51.100.10") {
		t.Fatalf("audit journal leaked diagnostic or secret details: %q", auditDetails)
	}
}
