package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRunnerBoundsAndFailures(t *testing.T) {
	runner := NewRunner(2)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "http" {
			return nil, errors.New("private-password must never reach UI")
		}
		size := 65536
		if r.URL.Host != "speed.cloudflare.com" {
			size = 0
		}
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", size))),
			Header:     make(http.Header),
		}, nil
	})}
	results := runner.RunChecks(context.Background(), client)
	if len(results) != 3 || results[0].OK || !results[1].OK || !results[2].OK || results[2].Bytes != 65536 {
		t.Fatalf("unexpected results: %+v", results)
	}
	if strings.Contains(results[0].Error, "private-password") {
		t.Fatal("secret in diagnostic error")
	}
	if results[1].Error != "" || results[2].Error != "" {
		t.Fatal("successful diagnostic contains an error")
	}
}

func TestRunnerShortDownloadHTTPFailureAndNoRedirect(t *testing.T) {
	runner := NewRunner(2)
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("error")), Header: make(http.Header)}, nil
	})}
	for _, r := range runner.RunChecks(context.Background(), client) {
		if r.OK || r.Error != "HTTP 503" {
			t.Fatalf("HTTP 503 accepted or misreported: %+v", r)
		}
	}

	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("short")), Header: make(http.Header)}, nil
	})
	if runner.RunChecks(context.Background(), client)[2].OK {
		t.Fatal("short download accepted")
	}

	redirects := 0
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		redirects++
		return &http.Response{
			StatusCode: 302,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     http.Header{"Location": []string{"https://example.test/next"}},
		}, nil
	})
	results := runner.RunChecks(context.Background(), client)
	if redirects != len(results) {
		t.Fatalf("redirects followed: got %d requests, want %d", redirects, len(results))
	}
	for _, r := range results {
		if r.OK || r.Error != "HTTP 302" {
			t.Fatalf("redirect accepted or misreported: %+v", r)
		}
	}
}

func TestRunnerCancellation(t *testing.T) {
	runner := NewRunner(2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, r.Context().Err()
	})}
	for _, r := range runner.RunChecks(ctx, client) {
		if r.OK || r.Error != "check cancelled" {
			t.Fatalf("cancelled check result: %+v", r)
		}
	}
}

func TestDialerAndCancellation(t *testing.T) {
	var profileContext context.Context
	client, peer := net.Pipe()
	defer peer.Close()
	dial := Dialer(context.Background(), func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
		profileContext = ctx
		if network != "tcp" || target.Port != 443 || target.Addr.String() != "127.0.0.1" {
			t.Fatalf("wrong profile destination: %s %v", network, target)
		}
		return client, nil
	})
	conn, err := dial(context.Background(), "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if profileContext.Err() != context.Canceled {
		t.Fatal("profile dial context leaked")
	}

	var failedCtx context.Context
	failDial := Dialer(context.Background(), func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		failedCtx = ctx
		return nil, errors.New("dial failed")
	})
	if _, err := failDial(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("expected dial failure")
	}
	if failedCtx.Err() != context.Canceled {
		t.Fatal("failed dial context leaked")
	}

	for _, address := range []string{"invalid", "127.0.0.1:bad"} {
		if _, err := dial(context.Background(), "tcp", address); err == nil {
			t.Fatalf("accepted %q", address)
		}
	}
}

func TestRunnerSlotLimitingAndCancellation(t *testing.T) {
	runner := NewRunner(1)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if release, err := runner.Acquire(cancelled); err != context.Canceled || release != nil {
		t.Fatalf("cancelled check acquired a slot: release=%v err=%v", release != nil, err)
	}

	release1, err := runner.Acquire(context.Background())
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer waitCancel()
	if release2, err := runner.Acquire(waitCtx); !errors.Is(err, context.DeadlineExceeded) || release2 != nil {
		t.Fatalf("second acquire while saturated: release=%v err=%v", release2 != nil, err)
	}

	// Releasing twice must be idempotent and leave capacity at 1.
	release1()
	release1()

	release3, err := runner.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire after release failed: %v", err)
	}
	release3()
}

func TestRunnerRunLifecycle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/transfer" {
			_, _ = w.Write([]byte("0123456789"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	runner := &Runner{
		slots:   make(chan struct{}, 1),
		timeout: 2 * time.Second,
		checks: []Check{
			{Kind: "http", URL: srv.URL + "/ok", Bytes: 0},
			{Kind: "transfer", URL: srv.URL + "/transfer", Bytes: 10},
		},
	}

	// Missing outbound returns ErrConnection.
	report, err := runner.Run(context.Background(), "missing", func() (context.Context, ProfileDial, bool) {
		return nil, nil, false
	})
	if !errors.Is(err, ErrConnection) || report.Connection != "missing" {
		t.Fatalf("missing outbound: report=%+v err=%v", report, err)
	}

	// Cancelled context fails before invoking lookup.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	lookupCalled := false
	_, err = runner.Run(cancelled, "one", func() (context.Context, ProfileDial, bool) {
		lookupCalled = true
		return context.Background(), nil, true
	})
	if !errors.Is(err, context.Canceled) || lookupCalled {
		t.Fatalf("cancelled run: err=%v lookupCalled=%v", err, lookupCalled)
	}

	// Successful run executes all probes through the profile dialer.
	var dialed int
	report, err = runner.Run(context.Background(), "one", func() (context.Context, ProfileDial, bool) {
		return context.Background(), func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
			dialed++
			return (&net.Dialer{}).DialContext(ctx, network, target.String())
		}, true
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if report.Connection != "one" || len(report.Results) != 2 || !report.Results[0].OK || !report.Results[1].OK || report.Results[1].Bytes != 10 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if dialed != 2 {
		t.Fatalf("expected 2 profile dials, got %d", dialed)
	}
}

func TestEvaluateResponseBoundaries(t *testing.T) {
	for _, status := range []int{199, 200, 299, 300} {
		r := &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("status response"))}
		count, _, err := evaluateResponse(r, 0)
		if count != 0 || (err == nil) != (status >= 200 && status < 300) {
			t.Fatalf("status %d: %v", status, err)
		}
	}
	for _, size := range []int{0, 1, 65535, 65536, 65537, 70000} {
		r := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", size)))}
		count, _, err := evaluateResponse(r, 65536)
		if (err == nil) != (size == 65536) || count > 65537 {
			t.Fatalf("size %d: count %d, %v", size, count, err)
		}
	}
}

func TestNetworkErrorsAreSanitized(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if networkError(ctx) != "check cancelled" {
		t.Fatal("cancellation lost")
	}
	ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if networkError(ctx) != "check timed out" {
		t.Fatal("deadline lost")
	}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("secret")
	})}
	r := runCheck(context.Background(), client, Check{Kind: "https", URL: "https://example.test"}, DefaultTimeout)
	if r.OK || r.Error != "network, DNS or TLS check failed" {
		t.Fatalf("unsafe result: %+v", r)
	}
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	r = runCheck(context.Background(), client, Check{Kind: "https", URL: "https://example.test"}, DefaultTimeout)
	if r.OK || r.Error != "HTTP 503" {
		t.Fatalf("HTTP status lost: %+v", r)
	}
}

func TestReportJSONContract(t *testing.T) {
	checked := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	report := Report{
		Connection: "vpn-1",
		Demo:       true,
		Results: []Result{
			{Kind: "transfer", OK: true, Checked: checked, Latency: 42, Bytes: 65536},
			{Kind: "http", OK: false, Checked: checked, Latency: 10, Error: "HTTP 503"},
		},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if decoded["connection"] != "vpn-1" || decoded["demo"] != true {
		t.Fatalf("unexpected report fields: %v", decoded)
	}
	results, ok := decoded["results"].([]any)
	if !ok || len(results) != 2 {
		t.Fatalf("unexpected results field: %v", decoded["results"])
	}
	first := results[0].(map[string]any)
	if first["kind"] != "transfer" || first["ok"] != true || first["latency_ms"] != float64(42) || first["bytes"] != float64(65536) {
		t.Fatalf("unexpected first result JSON: %v", first)
	}
	if _, hasErr := first["error"]; hasErr {
		t.Fatalf("empty error should be omitted: %v", first)
	}
	second := results[1].(map[string]any)
	if second["error"] != "HTTP 503" {
		t.Fatalf("unexpected second result JSON: %v", second)
	}
	if _, hasBytes := second["bytes"]; hasBytes {
		t.Fatalf("zero bytes should be omitted: %v", second)
	}
}

func TestDefaultChecksReturnsCopy(t *testing.T) {
	a := DefaultChecks()
	if len(a) != 3 {
		t.Fatalf("expected 3 default checks, got %d", len(a))
	}
	a[0].Kind = "mutated"
	b := DefaultChecks()
	if b[0].Kind != "http" {
		t.Fatalf("DefaultChecks returned shared backing slice: %+v", b)
	}
}
