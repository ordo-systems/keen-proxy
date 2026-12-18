package filterlist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestFormatsAndLastGood(t *testing.T) {
	p, err := Parse(strings.NewReader("# test\n0.0.0.0 ads.test tracker.test\n||bad.test^\n@@||safe.bad.test^\nsite.test/path\n"))
	if err != nil || len(p.Domains) != 3 || len(p.Allow) != 1 || p.Skipped != 1 {
		t.Fatal(p, err)
	}
	bad := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bad {
			w.Write([]byte("OK\n"))
			return
		}
		w.Write([]byte("ads.test\nbad.test\n@@||safe.bad.test^\n"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	m := New(dir, srv.Client())
	cfg := model.Filters{Sources: []model.FilterSource{{ID: "test", URL: srv.URL, Enabled: true}}, Exceptions: []string{"except.bad.test"}}
	m.Configure(cfg)
	if err := m.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if m.Match("sub.ads.test.") == "" || m.Match("safe.bad.test") != "" || m.Match("except.bad.test") != "" {
		t.Fatal("match/exception")
	}
	bad = true
	if err := m.Refresh(context.Background(), false); err == nil {
		t.Fatal("bad update accepted")
	}
	if m.Match("ads.test") == "" {
		t.Fatal("last good lost")
	}
	restart := New(dir, srv.Client())
	restart.Configure(cfg)
	if restart.Match("ads.test") == "" {
		t.Fatal("snapshot lost at restart")
	}
	cfg.Sources[0].Enabled = false
	m.Configure(cfg)
	if m.Match("ads.test") != "" {
		t.Fatal("disabled list active")
	}
}

func TestCosmeticRuleDoesNotBlockWholeSite(t *testing.T) {
	p, err := Parse(strings.NewReader("ads.test\nexample.org##.sponsor\nexample.net#@#.ad\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Domains) != 1 || p.Skipped != 2 {
		t.Fatal(p)
	}
}

// TestParseFieldBoundariesAndReuse pins the 8-field scratch limit, 9-field
// fallback, mixed whitespace, malformed-prefix skip, and next-line reuse.
func TestParseFieldBoundariesAndReuse(t *testing.T) {
	input := "0.0.0.0\td1.test\u00a0d2.test\u2003d3.test d4.test d5.test d6.test d7.test\n" +
		"127.0.0.1 e1.test e2.test e3.test e4.test e5.test e6.test e7.test e8.test\n" +
		"bad-prefix skip.test\n" +
		"tail.test\n"
	p, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	const want = "d1.test d2.test d3.test d4.test d5.test d6.test d7.test " +
		"e1.test e2.test e3.test e4.test e5.test e6.test e7.test e8.test tail.test"
	if got := strings.Join(p.Domains, " "); got != want {
		t.Fatalf("domains = %q, want %q", got, want)
	}
	if len(p.Allow) != 0 || p.Skipped != 1 {
		t.Fatalf("allow = %v, skipped = %d, want [] and 1", p.Allow, p.Skipped)
	}
}
