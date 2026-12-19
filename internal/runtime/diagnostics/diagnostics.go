package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// DefaultConcurrency bounds how many diagnostic reports can run at once.
const DefaultConcurrency = 2

// DefaultTimeout bounds each individual HTTP/HTTPS/transfer probe.
const DefaultTimeout = 8 * time.Second

// ErrConnection means the requested profile is absent from applied runtime state.
var ErrConnection = errors.New("connection is not applied")

// Result reports one connectivity or transfer check with elapsed milliseconds.
type Result struct {
	Kind    string    `json:"kind"`
	OK      bool      `json:"ok"`
	Checked time.Time `json:"checked"`
	Latency int64     `json:"latency_ms"`
	Bytes   int64     `json:"bytes,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// Report groups checks performed through one applied connection profile.
type Report struct {
	Connection string   `json:"connection"`
	Results    []Result `json:"results"`
	Demo       bool     `json:"demo,omitempty"`
}

// Check specifies a probe URL and optional exact transfer length.
type Check struct {
	Kind  string
	URL   string
	Bytes int64
}

// ProfileDial opens a connection through one specific applied engine outbound.
type ProfileDial func(context.Context, string, M.Socksaddr) (net.Conn, error)

var defaultChecks = []Check{
	{Kind: "http", URL: "http://connectivitycheck.gstatic.com/generate_204", Bytes: 0},
	{Kind: "https", URL: "https://www.gstatic.com/generate_204", Bytes: 0},
	{Kind: "transfer", URL: "https://speed.cloudflare.com/__down?bytes=65536", Bytes: 65536},
}

// DefaultChecks returns a copy of the built-in connectivity and transfer probes.
func DefaultChecks() []Check {
	out := make([]Check, len(defaultChecks))
	copy(out, defaultChecks)
	return out
}

// Runner executes bounded connectivity diagnostic reports through profile dialers.
type Runner struct {
	slots   chan struct{}
	timeout time.Duration
	checks  []Check
}

// NewRunner returns a Runner with bounded concurrency, DefaultTimeout, and DefaultChecks.
// Non-positive maxConcurrent falls back to DefaultConcurrency.
func NewRunner(maxConcurrent int) *Runner {
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultConcurrency
	}
	return &Runner{
		slots:   make(chan struct{}, maxConcurrent),
		timeout: DefaultTimeout,
		checks:  DefaultChecks(),
	}
}

func (r *Runner) effectiveTimeout() time.Duration {
	if r != nil && r.timeout > 0 {
		return r.timeout
	}
	return DefaultTimeout
}

func (r *Runner) effectiveChecks() []Check {
	if r != nil && len(r.checks) > 0 {
		return r.checks
	}
	return defaultChecks
}

// Acquire bounds concurrent reports and returns an idempotent release function.
func (r *Runner) Acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || r.slots == nil {
		return func() {}, nil
	}
	select {
	case r.slots <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-r.slots }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Run acquires a diagnostic slot, resolves the applied profile outbound via lookup,
// and executes all configured checks through that specific profile dialer.
func (r *Runner) Run(ctx context.Context, id string, lookup func() (context.Context, ProfileDial, bool)) (Report, error) {
	report := Report{Connection: id}
	release, err := r.Acquire(ctx)
	if err != nil {
		return report, err
	}
	defer release()
	if lookup == nil {
		return report, ErrConnection
	}
	engineContext, dial, ok := lookup()
	if !ok || dial == nil {
		return report, ErrConnection
	}
	timeout := r.effectiveTimeout()
	transport := &http.Transport{
		DialContext:           Dialer(engineContext, dial),
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
		TLSHandshakeTimeout:   timeout,
		DisableCompression:    true,
	}
	defer transport.CloseIdleConnections()
	report.Results = r.RunChecks(ctx, &http.Client{Transport: transport, Timeout: timeout})
	return report, nil
}

// RunChecks runs probes sequentially with redirects disabled.
func (r *Runner) RunChecks(ctx context.Context, original *http.Client) []Result {
	client := *original
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	checks := r.effectiveChecks()
	timeout := r.effectiveTimeout()
	results := make([]Result, 0, len(checks))
	for _, check := range checks {
		results = append(results, runCheck(ctx, &client, check, timeout))
	}
	return results
}

// resolveTarget resolves an HTTP destination through the local IPv4 resolver.
func resolveTarget(ctx context.Context, address string) (M.Socksaddr, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return M.Socksaddr{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return M.Socksaddr{}, err
	}
	// Control-plane DNS is explicit; these checks do not certify DNS leakage.
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return M.Socksaddr{}, errors.New("diagnostic DNS lookup failed")
	}
	return M.SocksaddrFrom(ips[0].Unmap(), uint16(port)), nil
}

// Dialer combines engine services with request cancellation and releases
// context resources when the connection closes.
func Dialer(engineContext context.Context, dial ProfileDial) func(context.Context, string, string) (net.Conn, error) {
	return func(requestContext context.Context, network, address string) (net.Conn, error) {
		target, err := resolveTarget(requestContext, address)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(engineContext)
		stop := context.AfterFunc(requestContext, cancel)
		cleanup := func() { stop(); cancel() }
		conn, err := dial(ctx, network, target)
		if err != nil {
			cleanup()
			return nil, err
		}
		return &diagnosticConn{Conn: conn, cleanup: cleanup}, nil
	}
}

func requestCheck(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(request)
}

// evaluateResponse requires a successful HTTP status and, for transfers, an
// exact bounded byte count. It always closes the response body.
func evaluateResponse(response *http.Response, want int64) (int64, string, error) {
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		reason := fmt.Sprintf("HTTP %d", response.StatusCode)
		return 0, reason, errors.New(reason)
	}
	if want == 0 {
		return 0, "", nil
	}
	count, err := io.Copy(io.Discard, io.LimitReader(response.Body, want+1))
	if err == nil && count != want {
		return count, "unexpected response length", errors.New("unexpected response length")
	}
	return count, "", err
}

func networkError(ctx context.Context) string {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return "check timed out"
	case context.Canceled:
		return "check cancelled"
	default:
		return "network, DNS or TLS check failed"
	}
}

// runCheck enforces one probe deadline and returns sanitized failure details.
func runCheck(ctx context.Context, client *http.Client, check Check, timeout time.Duration) Result {
	result := Result{Kind: check.Kind, Checked: time.Now()}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	response, err := requestCheck(ctx, client, check.URL)
	if err == nil {
		result.Bytes, result.Error, err = evaluateResponse(response, check.Bytes)
	}
	result.Latency = time.Since(start).Milliseconds()
	result.OK = err == nil
	// Never expose raw engine errors: they may contain profile credentials.
	if err != nil && result.Error == "" {
		result.Error = networkError(ctx)
	}
	return result
}

// diagnosticConn couples a transport connection to its request-context cleanup.
type diagnosticConn struct {
	net.Conn
	cleanup func()
}

// Close releases the socket and detaches the request cancellation callback.
func (c *diagnosticConn) Close() error { defer c.cleanup(); return c.Conn.Close() }
