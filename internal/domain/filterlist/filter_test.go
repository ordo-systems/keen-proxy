package filterlist

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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

func TestParseInlineComments(t *testing.T) {
	input := "ads.test # space comment\ntracker.test\t# tab comment\n@@||safe.test^ # allow comment\n"
	p, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Domains, " ") != "ads.test tracker.test" || strings.Join(p.Allow, " ") != "safe.test" || p.Skipped != 0 {
		t.Fatalf("Parse() = %#v", p)
	}
}

func TestParseMarkerSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, input, domains, allow string
		skipped                     int
	}{
		{
			"canonical markers",
			"ok.test\n" +
				"@@||safe.test^\n" +
				"block.test ##\n" +
				"block.test #@#\n" +
				"block.test #?#\n" +
				"block.test #$#\n" +
				"@@||allow.bad.test^ ##\n" +
				"@@||allow.bad.test^ #@#\n" +
				"@@||allow.bad.test^ #?#\n" +
				"@@||allow.bad.test^ #$#\n",
			"ok.test", "safe.test", 8,
		},
		{"late marker after inline-looking hash", "ok.test\nlate.test # comment ##\n", "ok.test", "", 1},
		{
			"late marker after prior bad hash",
			"ok.test\n" +
				"0.0.0.0 good.test bad#x # comment #@#\n",
			"ok.test", "", 1,
		},
		{"leading ignores do not skip", "ok.test\n#lead ##\n!lead #@#\n[lead #?#]\n", "ok.test", "", 0},
		{"separated and split markers", "ok.test\nseparated.test #?# .ad\nsplit.test #? #\n", "ok.test split.test", "", 1},
		{"nbsp is not inline whitespace", "ok.test\nascii.test # note\ntab.test\t# note\nunicode.test\u00a0# note\n", "ascii.test ok.test tab.test", "", 1},
		{"first hash only on hosts line", "ok.test\n0.0.0.0 host.test bad#x # trailing.test\n", "host.test ok.test trailing.test", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse(strings.NewReader(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(p.Domains, " "); got != tc.domains {
				t.Fatalf("domains = %q, want %q", got, tc.domains)
			}
			if got := strings.Join(p.Allow, " "); got != tc.allow {
				t.Fatalf("allow = %q, want %q", got, tc.allow)
			}
			if p.Skipped != tc.skipped {
				t.Fatalf("skipped = %d, want %d", p.Skipped, tc.skipped)
			}
		})
	}
}

func TestParseRuleLimit(t *testing.T) {
	block := strings.Repeat("a.test\n", MaxRules-2)
	allow := strings.Repeat("@@||allow.test^\n", 2)
	atLimit := block + allow
	p, err := Parse(strings.NewReader(atLimit))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Domains) != 1 || p.Domains[0] != "a.test" || len(p.Allow) != 1 || p.Allow[0] != "allow.test" || p.Skipped != 0 {
		t.Fatalf("at MaxRules: domains=%d allow=%d skipped=%d", len(p.Domains), len(p.Allow), p.Skipped)
	}
	p, err = Parse(io.MultiReader(strings.NewReader(atLimit), strings.NewReader("a.test\n")))
	if err == nil || err.Error() != "at most 200000 rules" {
		t.Fatalf("over MaxRules error = %v", err)
	}
	if len(p.Domains) != 0 || len(p.Allow) != 0 || p.Skipped != 0 {
		t.Fatalf("over MaxRules returned partial result: domains=%d allow=%d skipped=%d", len(p.Domains), len(p.Allow), p.Skipped)
	}
}

func TestParseByteLimit(t *testing.T) {
	chunk := "#" + strings.Repeat("x", 4094) + "\n"
	stream := func(n int64) io.Reader {
		readers := make([]io.Reader, 0, MaxBytes/len(chunk)+2)
		readers = append(readers, strings.NewReader("ads.test\n"))
		for i := 0; i < MaxBytes+1; i += len(chunk) {
			readers = append(readers, strings.NewReader(chunk))
		}
		return io.LimitReader(io.MultiReader(readers...), n)
	}
	p, err := Parse(stream(MaxBytes))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Domains) != 1 || p.Domains[0] != "ads.test" || len(p.Allow) != 0 || p.Skipped != 0 {
		t.Fatalf("at MaxBytes: domains=%d allow=%d skipped=%d", len(p.Domains), len(p.Allow), p.Skipped)
	}
	p, err = Parse(stream(MaxBytes + 1))
	if err == nil || err.Error() != "list exceeds 8 MiB" {
		t.Fatalf("over MaxBytes error = %v", err)
	}
	if len(p.Domains) != 0 || len(p.Allow) != 0 || p.Skipped != 0 {
		t.Fatalf("over MaxBytes returned partial result: domains=%d allow=%d skipped=%d", len(p.Domains), len(p.Allow), p.Skipped)
	}
}

func TestParseLateReadError(t *testing.T) {
	readErr := errors.New("late read failure")
	input := "ads.test\nbad-prefix skip.test\n@@||allowed.test^\n"
	p, err := Parse(io.MultiReader(strings.NewReader(input), iotest.ErrReader(readErr)))
	if !errors.Is(err, readErr) {
		t.Fatalf("err = %v, want %v", err, readErr)
	}
	if len(p.Domains) != 0 || len(p.Allow) != 0 || p.Skipped != 0 {
		t.Fatalf("returned partial result: %#v", p)
	}
}
