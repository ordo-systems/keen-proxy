package subscription

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFetchUserAgentHeader(t *testing.T) {
	headers := make(chan string, 16)
	var calls atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		headers <- r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(vlessLink))
	}))
	defer feed.Close()

	nextHeader := func(t *testing.T) string {
		t.Helper()
		select {
		case got := <-headers:
			return got
		default:
			t.Fatal("feed received no request")
			return ""
		}
	}
	fetch := func(t *testing.T, userAgent string) {
		t.Helper()
		if _, _, err := FetchWithUserAgent(context.Background(), feed.URL, "", userAgent, AllowLocalLiteral); err != nil {
			t.Fatalf("FetchWithUserAgent(%q): %v", userAgent, err)
		}
	}
	t.Run("default", func(t *testing.T) {
		if _, _, err := Fetch(context.Background(), feed.URL, "", AllowLocalLiteral); err != nil {
			t.Fatal(err)
		}
		if got := nextHeader(t); got != "KeenProxy" {
			t.Fatalf("default User-Agent = %q", got)
		}
	})
	for _, tc := range []struct{ name, input, want string }{
		{"custom", "ProviderClient/1.2", "ProviderClient/1.2"},
		{"trimmed", "  ProviderClient/1.2  ", "ProviderClient/1.2"},
		{"blank resets", "   ", "KeenProxy"},
		{"unicode", "\u041a\u043b\u0438\u0435\u043d\u0442/1.0", "\u041a\u043b\u0438\u0435\u043d\u0442/1.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetch(t, tc.input)
			if got := nextHeader(t); got != tc.want {
				t.Fatalf("User-Agent = %q, want %q", got, tc.want)
			}
		})
	}
	before := calls.Load()
	for i, userAgent := range []string{
		"Provider\tClient", "Provider\r\nX-Injected: yes", "Provider\nClient", "Provider\rClient",
		"\x00", "Provider\x7fClient", " secret-token\r\n",
	} {
		t.Run(fmt.Sprintf("reject %d", i), func(t *testing.T) {
			body, _, err := FetchWithUserAgent(context.Background(), feed.URL, "", userAgent, AllowLocalLiteral)
			if err == nil || body != nil || !strings.Contains(err.Error(), "control characters") ||
				!strings.Contains(err.Error(), "user_agent") {
				t.Fatalf("FetchWithUserAgent(%q) = %q, %v; want safe user_agent control-character error", userAgent, body, err)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "Provider") {
				t.Fatalf("error echoed the submitted User-Agent: %v", err)
			}
		})
	}
	if got := calls.Load(); got != before {
		t.Fatalf("invalid User-Agent contacted the feed: calls %d -> %d", before, got)
	}
}
