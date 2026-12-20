package subscription

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/idna"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

// MaxBodyBytes bounds a subscription download.
const MaxBodyBytes = 8 << 20

const defaultFeedUserAgent = "KeenProxy"

// DestinationPolicy determines whether a feed may use the exact local IP
// literal and port written in its original URL.
type DestinationPolicy uint8

const (
	PublicOnly DestinationPolicy = iota
	AllowLocalLiteral
)

// maxFeedRedirects bounds the redirect chain one feed download may follow.
const maxFeedRedirects = 5

const feedTimeout = 30 * time.Second

var (
	errFeedDestination = errors.New("subscription destination is not allowed")
	errNativeSRSHTML   = errors.New("native SRS download returned HTML; use a raw HTTPS URL for the .srs file")
	sharedIPv4         = netip.MustParsePrefix("100.64.0.0/10")
)

func newFeedClient(origin *url.URL, policy DestinationPolicy) *http.Client {
	return newFeedClientWithLAN(origin, policy, nil)
}

func newFeedClientWithLAN(origin *url.URL, policy DestinationPolicy, lan []string) *http.Client {
	return newFeedClientWithDialer(origin, policy, publicFeedDialer(lan))
}

func newFeedClientWithDialer(origin *url.URL, policy DestinationPolicy, publicDialer net.Dialer) *http.Client {
	public := newFeedTransport(netip.AddrPort{}, publicDialer)
	var transport http.RoundTripper = public
	if policy == AllowLocalLiteral {
		if endpoint := LocalLiteralEndpoint(origin); endpoint.IsValid() {
			transport = &localFeedTransport{origin: origin, local: newFeedTransport(endpoint, net.Dialer{}), public: public}
		}
	}
	return &http.Client{Transport: transport, CheckRedirect: checkFeedRedirect}
}

func publicFeedDialer(lan []string) net.Dialer {
	return net.Dialer{
		ControlContext: func(ctx context.Context, _, address string, raw syscall.RawConn) error {
			return bindFeedEgress(ctx, address, lan, raw)
		},
	}
}

func bindFeedEgress(ctx context.Context, address string, lan []string, raw syscall.RawConn) error {
	err := publicip.BindEgressAddress(ctx, address, lan, raw)
	if errors.Is(err, publicip.ErrEgressNotAllowed) {
		return wrapDestinationError(errFeedDestination.Error(), err)
	}
	return err
}

// destinationError carries redacted user-facing error text alongside
// non-sensitive egress rejection metadata for the system journal.
type destinationError struct {
	msg      string
	stage    string
	resolved int
	allowed  int
	egress   *publicip.EgressError
}

func (e *destinationError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return errFeedDestination.Error()
}

func (e *destinationError) Unwrap() []error {
	var errs []error
	if e.msg == "" || e.msg == errFeedDestination.Error() {
		errs = append(errs, errFeedDestination)
	}
	if e.egress != nil {
		errs = append(errs, e.egress)
	}
	return errs
}

func wrapDestinationError(msg string, err error) error {
	var destErr *destinationError
	if errors.As(err, &destErr) && destErr != nil {
		return &destinationError{
			msg:      msg,
			stage:    destErr.stage,
			resolved: destErr.resolved,
			allowed:  destErr.allowed,
			egress:   destErr.egress,
		}
	}
	var egressErr *publicip.EgressError
	if errors.As(err, &egressErr) && egressErr != nil {
		return &destinationError{msg: msg, egress: egressErr}
	}
	if msg == errFeedDestination.Error() {
		return errFeedDestination
	}
	return errors.New(msg)
}

// DestinationDiagnostic returns safe slog key/value pairs describing why a feed
// destination was rejected, without exposing URLs, tokens, or IP addresses.
func DestinationDiagnostic(err error) ([]any, bool) {
	if attrs, ok := publicip.DiagnosticAttrs(err); ok {
		return attrs, true
	}
	var destErr *destinationError
	if !errors.As(err, &destErr) || destErr == nil || destErr.stage == "" {
		return nil, false
	}
	attrs := []any{"stage", destErr.stage}
	if destErr.stage == "dns_filtered" || destErr.stage == "dns_empty" {
		attrs = append(attrs, "resolved", destErr.resolved, "allowed", destErr.allowed)
	}
	return attrs, true
}

// Keep the local socket exception and its connection pool confined to the
// exact configured origin, before the HTTP transport normalizes the host.
type localFeedTransport struct {
	origin        *url.URL
	local, public *http.Transport
}

func (t *localFeedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if sameFeedOrigin(req.URL, t.origin) {
		return t.local.RoundTrip(req)
	}
	return t.public.RoundTrip(req)
}

func (t *localFeedTransport) CloseIdleConnections() {
	t.local.CloseIdleConnections()
	t.public.CloseIdleConnections()
}

func sameFeedOrigin(a, b *url.URL) bool { return a.Scheme == b.Scheme && a.Host == b.Host }

// LocalLiteralEndpoint returns the exact local endpoint in an HTTP(S) feed
// URL, or an invalid address and port if no local exception is available.
func LocalLiteralEndpoint(origin *url.URL) netip.AddrPort {
	ip, err := netip.ParseAddr(origin.Hostname())
	if err != nil || !localFeedIP(ip.Unmap()) {
		return netip.AddrPort{}
	}
	port := origin.Port()
	if port == "" {
		port = "80"
		if origin.Scheme == "https" {
			port = "443"
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip, uint16(n))
}

func localFeedIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || sharedIPv4.Contains(ip)
}

func newFeedTransport(local netip.AddrPort, dialer net.Dialer) *http.Transport {
	// Never use an environment proxy or share connections across fetch policies.
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The transport can outlive the request deadline while dialing.
			ctx, cancel := context.WithTimeout(ctx, feedTimeout)
			defer cancel()
			return dialFeed(ctx, network, address, local, net.DefaultResolver.LookupNetIP, dialer.DialContext)
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

func dialFeed(ctx context.Context, network, address string, local netip.AddrPort,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicip.Allowed(ip) {
			n, err := strconv.ParseUint(port, 10, 16)
			addr := ip.Unmap()
			if err != nil || !localFeedIP(addr) || n == 0 || uint16(n) != local.Port() ||
				addr != local.Addr().Unmap() || ip.Zone() != local.Addr().Zone() {
				return nil, &destinationError{msg: errFeedDestination.Error(), stage: "local_literal_denied"}
			}
		}
		return dial(ctx, network, net.JoinHostPort(ip.String(), port))
	}

	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	resolved := len(ips)
	ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool {
		return !publicip.Allowed(ip)
	})
	if len(ips) == 0 {
		stage := "dns_empty"
		if resolved > 0 {
			stage = "dns_filtered"
		}
		return nil, &destinationError{msg: errFeedDestination.Error(), stage: stage, resolved: resolved}
	}
	deadline, hasDeadline := ctx.Deadline()
	var dialErr error = errFeedDestination
	for i, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dialCtx := ctx
		var cancel context.CancelFunc
		if remaining := len(ips) - i; hasDeadline && remaining > 1 {
			// Leave time for the remaining eligible addresses if this one stalls.
			now := time.Now()
			dialCtx, cancel = context.WithDeadline(ctx, now.Add(deadline.Sub(now)/time.Duration(remaining)))
		}
		// Keep the original HTTP host and TLS name, but do not resolve again when dialing.
		conn, err := dial(dialCtx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		dialErr = err
	}
	return nil, dialErr
}

// checkFeedRedirect keeps provider tokens away from unconfigured origins.
// Tokens live in the feed URL path and query, and Go derives Referer from the full
// previous URL, so a cross-host redirect would hand the token to a server the
// operator never configured. Referer is stripped on every hop, credentials
// stay at the original origin, and an HTTPS feed cannot downgrade to HTTP.
func checkFeedRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxFeedRedirects {
		return fmt.Errorf("stopped after %d redirects", maxFeedRedirects)
	}
	original := via[0].URL
	previous := via[len(via)-1].URL
	if previous.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("subscription redirect cannot downgrade HTTPS")
	}
	req.Header.Del("Referer")
	if !sameFeedOrigin(req.URL, original) {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.URL.User = nil
	}
	if req.Header.Get("X-Hwid") != "" && hwidOrigin(req.URL) != hwidOrigin(original) {
		req.Header.Del("X-Hwid")
	}
	return nil
}

// hwidOrigin is shared by ID derivation and redirect admission. Unlike the
// transport's local-address exception, it equates explicit default ports.
func hwidOrigin(u *url.URL) string {
	host, port := u.Hostname(), u.Port()
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = ip.String() // Preserve the case of any IPv6 zone.
	} else if !strings.Contains(host, ":") {
		if strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) {
			// Match net/http's IDNA lookup; Unicode case folding alone is unsafe.
			if ascii, err := idna.Lookup.ToASCII(host); err == nil {
				host = strings.ToLower(ascii)
			}
		} else {
			host = strings.ToLower(host)
		}
	}
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	} else if n, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(n, 10)
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port)
}

// feedHWID derives a stable 128-bit identifier without exposing the secret.
func feedHWID(secret string, u *url.URL) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("keenproxy:subscription-hwid:v1\x00"))
	mac.Write([]byte(hwidOrigin(u)))
	var digest [sha256.Size]byte
	return hex.EncodeToString(mac.Sum(digest[:0])[:16])
}

// Fetch downloads a subscription body and its traffic accounting header.
// The destination policy and redirect checks constrain every hop, and the
// response is size-bounded. Errors are safe categories: raw transport error
// text can embed the feed URL or a provider-controlled Location header, and
// these errors reach the status API and the audit journal.
func Fetch(ctx context.Context, rawURL, installationSecret string, policy DestinationPolicy) ([]byte, *Userinfo, error) {
	return FetchWithUserAgent(ctx, rawURL, installationSecret, "", policy)
}

// FetchWithUserAgent behaves like Fetch and sends userAgent instead of the
// default KeenProxy header when non-empty. Surrounding ASCII spaces are trimmed
// and control characters are rejected before the request is built.
func FetchWithUserAgent(ctx context.Context, rawURL, installationSecret, userAgent string, policy DestinationPolicy) ([]byte, *Userinfo, error) {
	return FetchWithLAN(ctx, rawURL, installationSecret, userAgent, policy, nil)
}

// FetchWithLAN behaves like FetchWithUserAgent and also excludes the given LAN
// interfaces from public egress route admission on Linux.
func FetchWithLAN(ctx context.Context, rawURL, installationSecret, userAgent string, policy DestinationPolicy, lan []string) ([]byte, *Userinfo, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, nil, fmt.Errorf("subscription URL must be http:// or https://")
	}
	client := newFeedClientWithLAN(u, policy, lan)
	defer client.CloseIdleConnections()
	return fetchWithClient(ctx, rawURL, u, installationSecret, userAgent, client)
}

func fetchWithClient(ctx context.Context, rawURL string, u *url.URL, installationSecret, userAgent string, client *http.Client) ([]byte, *Userinfo, error) {
	userAgent, err := model.NormalizeSubscriptionUserAgent(userAgent)
	if err != nil {
		return nil, nil, fmt.Errorf("subscription: %w", err)
	}
	if userAgent == "" {
		userAgent = defaultFeedUserAgent
	}
	ctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("subscription URL is invalid")
	}
	// Some providers gate feeds on a client User-Agent.
	req.Header.Set("User-Agent", userAgent)
	if installationSecret != "" {
		req.Header.Set("X-Hwid", feedHWID(installationSecret, u))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fetchError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("subscription download: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, nil, fetchError(err)
	}
	if len(body) > MaxBodyBytes {
		return nil, nil, fmt.Errorf("subscription response exceeds %d bytes", MaxBodyBytes)
	}
	return body, ParseUserinfo(resp.Header.Get("subscription-userinfo")), nil
}

// FetchNativeSRS downloads raw rule-set bytes from public HTTPS endpoints only.
func FetchNativeSRS(ctx context.Context, rawURL string, maxBytes int64, lan []string) ([]byte, error) {
	client := nativeAssetClient(lan)
	defer client.CloseIdleConnections()
	return fetchNativeSRS(ctx, rawURL, maxBytes, client)
}

// DownloadGeoSite streams the database through the same public HTTPS policy as SRS.
func DownloadGeoSite(ctx context.Context, rawURL string, maxBytes int64, lan []string, dst io.Writer) error {
	client := nativeAssetClient(lan)
	defer client.CloseIdleConnections()
	return readNativeAsset(ctx, rawURL, maxBytes, "GeoSite", client, func(src io.Reader) error {
		_, err := io.Copy(dst, src)
		return err
	})
}

func nativeAssetClient(lan []string) *http.Client {
	return &http.Client{Transport: newFeedTransport(netip.AddrPort{}, publicFeedDialer(lan))}
}

func fetchNativeSRS(ctx context.Context, rawURL string, maxBytes int64, client *http.Client) ([]byte, error) {
	var body []byte
	err := readNativeAsset(ctx, rawURL, maxBytes, "native SRS", client, func(src io.Reader) error {
		var err error
		body, err = io.ReadAll(src)
		return err
	})
	if err != nil {
		return nil, err
	}
	if http.DetectContentType(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})) == "text/html; charset=utf-8" {
		return nil, errNativeSRSHTML
	}
	return body, nil
}

func readNativeAsset(ctx context.Context, rawURL string, maxBytes int64, source string, client *http.Client, consume func(io.Reader) error) error {
	if maxBytes <= 0 {
		return fmt.Errorf("%s download requires a positive byte limit", source)
	}
	ctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil || !validNativeSRSURL(req.URL) {
		return fmt.Errorf("%s URL must be an absolute HTTPS URL without credentials", source)
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !validNativeSRSURL(req.URL) {
			return fmt.Errorf("%s redirect requires HTTPS without credentials", source)
		}
		return checkFeedRedirect(req, via)
	}
	resp, err := client.Do(req)
	if err != nil {
		return downloadError(err, source)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s download: HTTP %d", source, resp.StatusCode)
	}
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if media == "text/html" || media == "application/xhtml+xml" {
		if source == "native SRS" {
			return errNativeSRSHTML
		}
		return errors.New("GeoSite download returned HTML; use the direct HTTPS link to geosite.dat")
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("%s response exceeds %d bytes", source, maxBytes)
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxBytes}
	if err := consume(limited); err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return fmt.Errorf("%s download storage is full", source)
		}
		return downloadError(err, source)
	}
	if limited.N == 0 {
		// Probe one byte without growing the caller's limit or retaining the excess.
		var extra [1]byte
		if _, err := io.ReadFull(resp.Body, extra[:]); err == nil {
			return fmt.Errorf("%s response exceeds %d bytes", source, maxBytes)
		} else if err != io.EOF {
			return downloadError(err, source)
		}
	}
	return nil
}

func validNativeSRSURL(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func fetchError(err error) error {
	return downloadError(err, "subscription")
}

// downloadError keeps timeout and cancellation distinguishable without
// echoing URLs, tokens or redirect targets. Raw error text is never returned.
func downloadError(err error, source string) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New(source + " download timed out")
	case errors.Is(err, context.Canceled):
		return errors.New(source + " download canceled")
	case errors.Is(err, errFeedDestination), errors.Is(err, publicip.ErrEgressNotAllowed):
		msg := errFeedDestination.Error()
		if source != "subscription" {
			msg = source + " destination is not allowed"
		}
		return wrapDestinationError(msg, err)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ue.Err
		var dnsErr *net.DNSError
		if errors.As(inner, &dnsErr) {
			return errors.New(source + " host could not be resolved")
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(inner, &certErr) {
			return errors.New(source + " TLS certificate is not trusted")
		}
		var opErr *net.OpError
		if errors.As(inner, &opErr) {
			if opErr.Timeout() {
				return errors.New(source + " download timed out")
			}
			return errors.New(source + " connection failed")
		}
		text := inner.Error()
		switch {
		case strings.Contains(text, "failed to parse Location header"):
			return errors.New(source + " redirect was invalid")
		case strings.Contains(text, "stopped after"), strings.Contains(text, "redirect"):
			return errors.New(source + " redirect failed")
		case strings.Contains(text, "x509"), strings.Contains(text, "tls:"), strings.Contains(text, "certificate"):
			return errors.New(source + " TLS handshake failed")
		}
	}
	return errors.New(source + " download failed")
}
