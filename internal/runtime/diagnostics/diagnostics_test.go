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
	"github.com/stretchr/testify/require"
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
	require.Len(t, results, 3)
	require.False(t, results[0].OK, "unexpected results: %+v", results)
	require.True(t, results[1].OK, "unexpected results: %+v", results)
	require.True(t, results[2].OK, "unexpected results: %+v", results)
	require.Equal(t, int64(65536), results[2].Bytes, "unexpected results: %+v", results)
	require.NotContains(t, results[0].Error, "private-password", "secret in diagnostic error")
	require.Empty(t, results[1].Error, "successful diagnostic contains an error")
	require.Empty(t, results[2].Error, "successful diagnostic contains an error")
}

func TestRunnerShortDownloadHTTPFailureAndNoRedirect(t *testing.T) {
	runner := NewRunner(2)
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("error")), Header: make(http.Header)}, nil
	})}
	for _, r := range runner.RunChecks(context.Background(), client) {
		require.False(t, r.OK, "HTTP 503 accepted or misreported: %+v", r)
		require.Equal(t, "HTTP 503", r.Error, "HTTP 503 accepted or misreported: %+v", r)
	}

	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("short")), Header: make(http.Header)}, nil
	})
	require.False(t, runner.RunChecks(context.Background(), client)[2].OK, "short download accepted")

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
	require.Equal(t, len(results), redirects, "redirects followed")
	for _, r := range results {
		require.False(t, r.OK, "redirect accepted or misreported: %+v", r)
		require.Equal(t, "HTTP 302", r.Error, "redirect accepted or misreported: %+v", r)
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
		require.False(t, r.OK, "cancelled check result: %+v", r)
		require.Equal(t, "check cancelled", r.Error, "cancelled check result: %+v", r)
	}
}

func TestDialerAndCancellation(t *testing.T) {
	var profileContext context.Context
	client, peer := net.Pipe()
	defer peer.Close()
	dial := Dialer(context.Background(), func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
		profileContext = ctx
		require.Equal(t, "tcp", network, "wrong profile destination: %s %v", network, target)
		require.Equal(t, uint16(443), target.Port, "wrong profile destination: %s %v", network, target)
		require.Equal(t, "127.0.0.1", target.Addr.String(), "wrong profile destination: %s %v", network, target)
		return client, nil
	})
	conn, err := dial(context.Background(), "tcp", "127.0.0.1:443")
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Equal(t, context.Canceled, profileContext.Err(), "profile dial context leaked")

	var failedCtx context.Context
	failDial := Dialer(context.Background(), func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		failedCtx = ctx
		return nil, errors.New("dial failed")
	})
	_, err = failDial(context.Background(), "tcp", "127.0.0.1:443")
	require.Error(t, err, "expected dial failure")
	require.Equal(t, context.Canceled, failedCtx.Err(), "failed dial context leaked")

	for _, address := range []string{"invalid", "127.0.0.1:bad"} {
		_, err := dial(context.Background(), "tcp", address)
		require.Error(t, err, "accepted %q", address)
	}
}

func TestRunnerSlotLimitingAndCancellation(t *testing.T) {
	runner := NewRunner(1)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	release, err := runner.Acquire(cancelled)
	require.Equal(t, context.Canceled, err, "cancelled check acquired a slot")
	require.Nil(t, release, "cancelled check acquired a slot")

	release1, err := runner.Acquire(context.Background())
	require.NoError(t, err, "first acquire failed")

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer waitCancel()
	release2, err := runner.Acquire(waitCtx)
	require.ErrorIs(t, err, context.DeadlineExceeded, "second acquire while saturated")
	require.Nil(t, release2, "second acquire while saturated")

	// Releasing twice must be idempotent and leave capacity at 1.
	release1()
	release1()

	release3, err := runner.Acquire(context.Background())
	require.NoError(t, err, "acquire after release failed")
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
	require.ErrorIs(t, err, ErrConnection, "missing outbound: report=%+v", report)
	require.Equal(t, "missing", report.Connection)

	// Cancelled context fails before invoking lookup.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	lookupCalled := false
	_, err = runner.Run(cancelled, "one", func() (context.Context, ProfileDial, bool) {
		lookupCalled = true
		return context.Background(), nil, true
	})
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, lookupCalled, "cancelled run invoked lookup")

	// Successful run executes all probes through the profile dialer.
	var dialed int
	report, err = runner.Run(context.Background(), "one", func() (context.Context, ProfileDial, bool) {
		return context.Background(), func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
			dialed++
			return (&net.Dialer{}).DialContext(ctx, network, target.String())
		}, true
	})
	require.NoError(t, err, "run failed")
	require.Equal(t, "one", report.Connection)
	require.Len(t, report.Results, 2)
	require.True(t, report.Results[0].OK, "unexpected report: %+v", report)
	require.True(t, report.Results[1].OK, "unexpected report: %+v", report)
	require.Equal(t, int64(10), report.Results[1].Bytes, "unexpected report: %+v", report)
	require.Equal(t, 2, dialed, "expected 2 profile dials")
}

func TestEvaluateResponseBoundaries(t *testing.T) {
	for _, status := range []int{199, 200, 299, 300} {
		r := &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("status response"))}
		count, _, err := evaluateResponse(r, 0)
		require.Equal(t, int64(0), count, "status %d", status)
		if status >= 200 && status < 300 {
			require.NoError(t, err, "status %d", status)
		} else {
			require.Error(t, err, "status %d", status)
		}
	}
	for _, size := range []int{0, 1, 65535, 65536, 65537, 70000} {
		r := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", size)))}
		count, _, err := evaluateResponse(r, 65536)
		if size == 65536 {
			require.NoError(t, err, "size %d: count %d", size, count)
		} else {
			require.Error(t, err, "size %d: count %d", size, count)
		}
		require.LessOrEqual(t, count, int64(65537), "size %d", size)
	}
}

func TestNetworkErrorsAreSanitized(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Equal(t, "check cancelled", networkError(ctx), "cancellation lost")
	ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	require.Equal(t, "check timed out", networkError(ctx), "deadline lost")
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("secret")
	})}
	r := runCheck(context.Background(), client, Check{Kind: "https", URL: "https://example.test"}, DefaultTimeout)
	require.False(t, r.OK, "unsafe result: %+v", r)
	require.Equal(t, "network, DNS or TLS check failed", r.Error, "unsafe result: %+v", r)
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	r = runCheck(context.Background(), client, Check{Kind: "https", URL: "https://example.test"}, DefaultTimeout)
	require.False(t, r.OK, "HTTP status lost: %+v", r)
	require.Equal(t, "HTTP 503", r.Error, "HTTP status lost: %+v", r)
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
	require.NoError(t, err, "marshal report")
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded), "unmarshal report")
	require.Equal(t, "vpn-1", decoded["connection"], "unexpected report fields: %v", decoded)
	require.Equal(t, true, decoded["demo"], "unexpected report fields: %v", decoded)
	results, ok := decoded["results"].([]any)
	require.True(t, ok, "unexpected results field: %v", decoded["results"])
	require.Len(t, results, 2, "unexpected results field: %v", decoded["results"])
	first := results[0].(map[string]any)
	require.Equal(t, "transfer", first["kind"], "unexpected first result JSON: %v", first)
	require.Equal(t, true, first["ok"], "unexpected first result JSON: %v", first)
	require.Equal(t, float64(42), first["latency_ms"], "unexpected first result JSON: %v", first)
	require.Equal(t, float64(65536), first["bytes"], "unexpected first result JSON: %v", first)
	require.NotContains(t, first, "error", "empty error should be omitted")
	second := results[1].(map[string]any)
	require.Equal(t, "HTTP 503", second["error"], "unexpected second result JSON: %v", second)
	require.NotContains(t, second, "bytes", "zero bytes should be omitted")
}

func TestDefaultChecksReturnsCopy(t *testing.T) {
	a := DefaultChecks()
	require.Len(t, a, 3, "expected 3 default checks")
	a[0].Kind = "mutated"
	b := DefaultChecks()
	require.Equal(t, "http", b[0].Kind, "DefaultChecks returned shared backing slice: %+v", b)
}
