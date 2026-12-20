package subscription

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/platform/publicip"
)

// Provider tokens live in the feed URL; a redirect must not hand them to
// another host through Referer, and the chain stays bounded.
func TestFetchRedirectStripsReferer(t *testing.T) {
	var sawReferer string
	var sawHWID string
	var initialHWID string
	var hops int
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sub" {
			hops++
			initialHWID = r.Header.Get("X-Hwid")
			http.Redirect(w, r, "/feed", http.StatusFound)
			return
		}
		sawReferer = r.Header.Get("Referer")
		sawHWID = r.Header.Get("X-Hwid")
		w.Write([]byte(vlessLink))
	}))
	defer feed.Close()

	body, _, err := Fetch(context.Background(), feed.URL+"/sub?token=secret", "test-device", AllowLocalLiteral)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) == 0 {
		t.Fatal("redirected feed body lost")
	}
	if hops != 1 {
		t.Fatalf("redirect not followed once: %d", hops)
	}
	if initialHWID == "" || sawHWID != initialHWID {
		t.Error("same-origin redirect did not retain the original installation ID")
	}
	if sawReferer != "" {
		t.Errorf("Referer leaked the feed URL to the redirect target: %q", sawReferer)
	}
}

func TestFeedRedirectDoesNotReachAnotherLocalService(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer feed.Close()
	if _, _, err := Fetch(t.Context(), feed.URL, "", AllowLocalLiteral); !errors.Is(err, errFeedDestination) {
		t.Fatalf("redirect to a different local service was not denied: %v", err)
	}
}

func TestFeedRedirectDoesNotDowngradeHTTPS(t *testing.T) {
	cleartext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer cleartext.Close()
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, cleartext.URL, http.StatusFound)
	}))
	defer feed.Close()
	client := feed.Client()
	client.CheckRedirect = checkFeedRedirect
	resp, err := client.Get(feed.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("HTTPS feed followed a cleartext redirect")
	}
	if got := fetchError(err).Error(); got != "subscription redirect failed" {
		t.Fatalf("downgrade error category: %s", got)
	}
}

func TestFeedRedirectNeverRestoresOriginalCredentialsAtAnotherOrigin(t *testing.T) {
	original := httptest.NewRequest(http.MethodGet, "https://example.org/feed", nil)
	firstHop := httptest.NewRequest(http.MethodGet, "https://cdn.example.org/feed", nil)
	secondHop := httptest.NewRequest(http.MethodGet, "https://test:secret@cdn.example.org/list", nil)
	secondHop.Header.Set("Authorization", "Bearer test-token")
	secondHop.Header.Set("Cookie", "session=test-token")
	secondHop.Header.Set("X-Hwid", "test-device")
	if err := checkFeedRedirect(secondHop, []*http.Request{original, firstHop}); err != nil {
		t.Fatal(err)
	}
	if secondHop.Header.Get("Authorization") != "" || secondHop.Header.Get("Cookie") != "" || secondHop.Header.Get("X-Hwid") != "" || secondHop.URL.User != nil {
		t.Fatal("redirect away from the feed origin retained credentials")
	}
}

func TestFeedRedirectHWIDOrigin(t *testing.T) {
	for _, tc := range []struct {
		source, target, want string
	}{
		{"https://feed.example/sub", "https://FEED.example:443/list", "test-device"},
		{"https://feed.example/sub", "https://feed.example:0443/list", "test-device"},
		{"https://b\u00fccher.example/sub", "https://xn--bcher-kva.example/list", "test-device"},
		{"https://feed.example/sub", "https://feed.example:8443/list", ""},
		{"https://feed.example/sub", "https://cdn.feed.example/list", ""},
		{"https://\u03c3.example/sub", "https://\u03c2.example/list", ""},
	} {
		original := httptest.NewRequest(http.MethodGet, tc.source, nil)
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		req.Header.Set("X-Hwid", "test-device")
		if err := checkFeedRedirect(req, []*http.Request{original}); err != nil {
			t.Fatal(err)
		}
		if got := req.Header.Get("X-Hwid"); got != tc.want {
			t.Errorf("redirect to %s: HWID = %q, want %q", tc.target, got, tc.want)
		}
	}
}

func TestFeedHWIDUsesOnlyCanonicalOriginAndSecret(t *testing.T) {
	const secret = "subscription identity test key"
	first := httptest.NewRequest(http.MethodGet, "https://feed.example/sub?token=first", nil).URL
	hwid := feedHWID(secret, first)
	t.Run("same origin", func(t *testing.T) {
		rotated := httptest.NewRequest(http.MethodGet, "https://FEED.example:0443/other?token=second", nil).URL
		if feedHWID(secret, rotated) != hwid {
			t.Fatal("URL changes on the same origin changed HWID")
		}
	})
	t.Run("internationalized host", func(t *testing.T) {
		unicode := httptest.NewRequest(http.MethodGet, "https://b\u00fccher.example/sub", nil).URL
		punycode := httptest.NewRequest(http.MethodGet, "https://xn--bcher-kva.example/sub", nil).URL
		if feedHWID(secret, unicode) != feedHWID(secret, punycode) {
			t.Fatal("IDNA spelling changed HWID")
		}
	})
	for _, origin := range []string{"http://feed.example", "https://feed.example:8443", "https://other.example"} {
		dest := httptest.NewRequest(http.MethodGet, origin, nil).URL
		if feedHWID(secret, dest) == hwid {
			t.Errorf("different origin %s has the same HWID", origin)
		}
	}
	if feedHWID("other installation", first) == hwid {
		t.Fatal("different installation has the same HWID")
	}
}

func TestParseDoesNotAcceptPartialLinkListOnLongLine(t *testing.T) {
	if servers, err := Parse([]byte(vlessLink + "\n" + strings.Repeat("x", 1<<20))); err == nil || len(servers) != 0 {
		t.Fatalf("overlong line must reject the partial list: got %d servers, err=%v", len(servers), err)
	}
}

func TestFetchRedirectLimit(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, server.URL+"/next", http.StatusFound)
	}))
	defer server.Close()
	_, _, err := Fetch(context.Background(), server.URL+"/sub", "", AllowLocalLiteral)
	if err == nil {
		t.Fatal("endless redirect chain accepted")
	}
	if strings.Contains(err.Error(), server.URL) {
		t.Errorf("error echoes the feed URL: %v", err)
	}
}

// A malformed provider Location must not reach the status API or the journal:
// the raw parse error embeds the full redirect URL with its token.
func TestFetchMalformedRedirectErrorIsSafe(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/invalid-%zz?token=supersecret")
		w.WriteHeader(http.StatusFound)
	}))
	defer feed.Close()
	_, _, err := Fetch(context.Background(), feed.URL+"/sub?token=supersecret", "", AllowLocalLiteral)
	if err == nil {
		t.Fatal("malformed redirect accepted")
	}
	if got := err.Error(); got != "subscription redirect was invalid" {
		t.Fatalf("unexpected redirect error category: %s", got)
	}
	for _, leak := range []string{"supersecret", "other.example", "token="} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

func TestFetchHTTPErrorIsSafe(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer feed.Close()
	_, _, err := Fetch(context.Background(), feed.URL+"/sub?token=supersecret", "", AllowLocalLiteral)
	if err == nil {
		t.Fatal("HTTP 403 accepted")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Errorf("error leaks the token: %v", err)
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("status lost: %v", err)
	}
}

func TestFetchResponseSizeLimit(t *testing.T) {
	for name, size := range map[string]int{"at limit": MaxBodyBytes, "over limit": MaxBodyBytes + 1} {
		t.Run(name, func(t *testing.T) {
			feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				var chunk [32 << 10]byte
				for remaining := size; remaining > 0; {
					n, err := w.Write(chunk[:min(remaining, len(chunk))])
					if err != nil {
						return
					}
					remaining -= n
				}
			}))
			defer feed.Close()
			body, _, err := Fetch(t.Context(), feed.URL, "", AllowLocalLiteral)
			if size <= MaxBodyBytes {
				if err != nil || len(body) != size {
					t.Fatalf("got %d bytes, error %v; want %d bytes", len(body), err, size)
				}
			} else if err == nil || !strings.Contains(err.Error(), "response exceeds") || len(body) != 0 {
				t.Fatalf("oversized feed returned %d bytes and error %v", len(body), err)
			}
		})
	}
}

func TestPublicFeedIP(t *testing.T) {
	for _, tc := range []struct {
		ip     string
		public bool
	}{
		{"8.8.8.8", true},
		{"2606:4700::1111", true},
		{"::ffff:8.8.8.8", true},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"10.0.0.1", false},
		{"100.64.0.1", false},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"172.16.0.1", false},
		{"192.0.2.1", false},
		{"192.168.0.1", false},
		{"198.18.0.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"64:ff9b::c000:201", false},
		{"2001:db8::1", false},
		{"2002:c000:201::1", false},
		{"fd00::1", false},
		{"fe80::1%eth0", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			if got := publicip.Allowed(netip.MustParseAddr(tc.ip)); got != tc.public {
				t.Fatalf("public = %v, want %v", got, tc.public)
			}
		})
	}
}

func TestDialFeedResolvesOnceAndDialsOnlyCheckedIPs(t *testing.T) {
	refused := errors.New("dial refused")
	for _, tc := range []struct {
		name      string
		host      string
		origin    netip.AddrPort
		resolved  []netip.Addr
		wantDials []string
		wantErr   error
	}{
		{
			name: "mixed answers", host: "feed.example",
			resolved:  []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700::1111")},
			wantDials: []string{"8.8.8.8:443", "[2606:4700::1111]:443"}, wantErr: refused,
		},
		{
			name: "localhost is not a literal", host: "localhost",
			resolved: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
			wantErr:  errFeedDestination,
		},
		{
			name: "local exception does not carry over to a hostname", host: "feed.example",
			origin:   netip.MustParseAddrPort("10.0.0.1:443"),
			resolved: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			wantErr:  errFeedDestination,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
				lookups++
				if network != "ip" || host != tc.host {
					t.Fatalf("lookup(%q, %q), want ip, %s", network, host, tc.host)
				}
				return tc.resolved, nil
			}
			dials := 0
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" || dials >= len(tc.wantDials) || address != tc.wantDials[dials] {
					t.Fatalf("unexpected dial #%d: %s %s", dials, network, address)
				}
				dials++
				return nil, refused
			}
			_, err := dialFeed(t.Context(), "tcp", net.JoinHostPort(tc.host, "443"), tc.origin, lookup, dial)
			if !errors.Is(err, tc.wantErr) || lookups != 1 || dials != len(tc.wantDials) {
				t.Fatalf("error = %v, lookups = %d, dials = %d; want %v, 1, %d", err, lookups, dials, tc.wantErr, len(tc.wantDials))
			}
		})
	}
}

func TestDialFeedTriesNextAddressAfterAttemptDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		deadline, _ := ctx.Deadline()
		firstDeadline := deadline.Add(-20 * time.Millisecond)
		lookup := func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("8.8.8.8"),
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("2606:4700::1111"),
			}, nil
		}
		wantConn, peer := net.Pipe()
		defer wantConn.Close()
		defer peer.Close()
		dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
			gotDeadline, ok := ctx.Deadline()
			switch addr {
			case "8.8.8.8:443":
				if !ok || !gotDeadline.Equal(firstDeadline) {
					t.Fatalf("first dial deadline = %v, want %v", gotDeadline, firstDeadline)
				}
				<-ctx.Done()
				return nil, ctx.Err()
			case "[2606:4700::1111]:443":
				if !ok || !gotDeadline.Equal(deadline) || ctx.Err() != nil || time.Until(gotDeadline) != 20*time.Millisecond {
					t.Fatalf("fallback deadline = %v, err = %v, remaining = %v", gotDeadline, ctx.Err(), time.Until(gotDeadline))
				}
				return wantConn, nil
			default:
				t.Fatalf("unexpected dial address: %s", addr)
				return nil, nil
			}
		}
		conn, err := dialFeed(ctx, "tcp", "feed.example:443", netip.AddrPort{}, lookup, dial)
		if err != nil || conn != wantConn {
			t.Fatalf("fallback failed: conn = %v, err = %v", conn, err)
		}
	})
}

func TestDialFeedLiteralLocalException(t *testing.T) {
	for _, tc := range []struct {
		origin, target, port string
		allowed              bool
	}{
		{"127.0.0.1", "127.0.0.1", "443", true},
		{"127.0.0.1", "127.0.0.1", "80", false},
		{"127.0.0.1", "::ffff:127.0.0.1", "443", true},
		{"127.0.0.1", "127.0.0.2", "443", false},
		{"8.8.8.8", "10.0.0.1", "443", false},
		{"10.0.0.1", "100.64.0.1", "443", false},
		{"10.0.0.1", "8.8.8.8", "443", true},
		{"100.64.0.1", "100.64.0.1", "443", true},
		{"0.0.0.0", "0.0.0.0", "443", false},
		{"fe80::1%eth0", "fe80::1%eth0", "443", true},
		{"fe80::1%eth0", "fe80::1%eth1", "443", false},
	} {
		t.Run(tc.origin+"/"+net.JoinHostPort(tc.target, tc.port), func(t *testing.T) {
			target := net.JoinHostPort(tc.target, tc.port)
			lookup := func(context.Context, string, string) ([]netip.Addr, error) {
				t.Fatal("resolved a literal IP")
				return nil, nil
			}
			dialed := false
			dial := func(_ context.Context, _, address string) (net.Conn, error) {
				if address != target {
					t.Fatalf("dial address = %s, want %s", address, target)
				}
				dialed = true
				return nil, nil
			}
			_, err := dialFeed(t.Context(), "tcp", target, netip.MustParseAddrPort(net.JoinHostPort(tc.origin, "443")), lookup, dial)
			if dialed != tc.allowed || (tc.allowed && err != nil) || (!tc.allowed && !errors.Is(err, errFeedDestination)) {
				t.Fatalf("dialed = %v, error = %v, want allowed = %v", dialed, err, tc.allowed)
			}
		})
	}
}

func TestFeedTransportIsIsolatedAndDoesNotProxy(t *testing.T) {
	origin := &url.URL{Scheme: "http", Host: "127.0.0.1"}
	local := newFeedClient(origin, AllowLocalLiteral).Transport.(*localFeedTransport)
	public := newFeedClient(origin, PublicOnly).Transport.(*http.Transport)
	if local.local == local.public || local.public == public {
		t.Fatal("different feed policies share a connection pool")
	}
	for _, transport := range []*http.Transport{local.local, local.public, public} {
		if transport.Proxy != nil {
			t.Fatal("a proxy could bypass checked dialing")
		}
	}
}

func TestFetchDestinationErrorIsSafe(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "http://feed.example/sub?token=secret", Err: errFeedDestination}
	if got := fetchError(err).Error(); got != "subscription destination is not allowed" {
		t.Fatalf("unexpected destination failure category: %s", got)
	}
	egressErr := &url.Error{Op: "Get", URL: "http://feed.example/sub?token=secret", Err: publicip.ErrEgressNotAllowed}
	if got := fetchError(egressErr).Error(); got != "subscription destination is not allowed" {
		t.Fatalf("unexpected egress failure category: %s", got)
	}

	detailed := &url.Error{
		Op:  "Get",
		URL: "https://feed.example/sub?token=supersecret",
		Err: &publicip.EgressError{Stage: "outside_peers", Family: "ipv4", Device: "ppp0"},
	}
	safe := fetchError(detailed)
	if got := safe.Error(); got != "subscription destination is not allowed" {
		t.Fatalf("fetchError(detailed) = %q, want redacted destination error", got)
	}
	if !errors.Is(safe, errFeedDestination) {
		t.Fatalf("errors.Is(safe, errFeedDestination) = false")
	}
	if !errors.Is(safe, publicip.ErrEgressNotAllowed) {
		t.Fatalf("errors.Is(safe, publicip.ErrEgressNotAllowed) = false")
	}
	attrs, ok := DestinationDiagnostic(safe)
	if !ok {
		t.Fatal("DestinationDiagnostic(safe) = false, want true")
	}
	rendered := fmt.Sprint(attrs)
	for _, want := range []string{"stage", "outside_peers", "family", "ipv4", "device", "ppp0"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("DestinationDiagnostic = %v, missing %q", attrs, want)
		}
	}
	if strings.Contains(rendered, "supersecret") || strings.Contains(rendered, "feed.example") {
		t.Fatalf("DestinationDiagnostic leaked URL details: %v", attrs)
	}

	srsSafe := downloadError(detailed, "native SRS")
	if got := srsSafe.Error(); got != "native SRS destination is not allowed" {
		t.Fatalf("downloadError(native SRS) = %q", got)
	}
	if srsAttrs, ok := DestinationDiagnostic(srsSafe); !ok || !strings.Contains(fmt.Sprint(srsAttrs), "outside_peers") {
		t.Fatalf("native SRS diagnostic lost: ok=%v attrs=%v", ok, srsAttrs)
	}

	_, dnsFilteredErr := dialFeed(t.Context(), "tcp", "feed.example:443", netip.AddrPort{},
		func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("192.168.1.1")}, nil
		},
		func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dial should not run when all resolved IPs are filtered")
			return nil, nil
		},
	)
	if !errors.Is(dnsFilteredErr, errFeedDestination) {
		t.Fatalf("dnsFilteredErr = %v, want errFeedDestination", dnsFilteredErr)
	}
	if dnsAttrs, ok := DestinationDiagnostic(dnsFilteredErr); !ok ||
		!strings.Contains(fmt.Sprint(dnsAttrs), "dns_filtered") ||
		!strings.Contains(fmt.Sprint(dnsAttrs), "resolved 2") {
		t.Fatalf("dnsFilteredErr diagnostic = %v (ok=%v)", dnsAttrs, ok)
	}

	_, literalErr := dialFeed(t.Context(), "tcp", "127.0.0.1:8080", netip.AddrPort{}, nil, nil)
	if litAttrs, ok := DestinationDiagnostic(literalErr); !ok || !strings.Contains(fmt.Sprint(litAttrs), "local_literal_denied") {
		t.Fatalf("literalErr diagnostic = %v (ok=%v)", litAttrs, ok)
	}
}

func TestFeedEgressGuardAppliesToPublicAndRedirectHops(t *testing.T) {
	// Addresses that pass publicip.Allowed but represent router-owned WAN,
	// LAN on-link global IPv6, and a legitimate WAN destination.
	routerWAN := netip.MustParseAddr("1.1.1.1")
	lanIPv6 := netip.MustParseAddr("2606:4700:1::10")
	legitWAN := netip.MustParseAddr("8.8.8.8")
	for _, ip := range []netip.Addr{routerWAN, lanIPv6, legitWAN} {
		if !publicip.Allowed(ip) {
			t.Fatalf("test fixture %s must pass publicip.Allowed", ip)
		}
	}

	var checked []string
	guardedDialer := net.Dialer{
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			checked = append(checked, address)
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errFeedDestination
			}
			if ap.Addr().Unmap() == legitWAN {
				return nil
			}
			return errFeedDestination
		},
	}

	// Verify the public transport invokes the socket egress guard on direct
	// public fetches and rejects router-owned WAN and LAN IPv6 addresses with
	// redacted errors.
	for _, tc := range []struct {
		name string
		host string
	}{
		{"router WAN IPv4", routerWAN.String()},
		{"LAN global IPv6", lanIPv6.String()},
	} {
		t.Run("direct "+tc.name, func(t *testing.T) {
			checked = nil
			rawURL := "http://" + net.JoinHostPort(tc.host, "8080") + "/sub?token=supersecret"
			u, err := url.Parse(rawURL)
			if err != nil {
				t.Fatal(err)
			}
			client := newFeedClientWithDialer(u, AllowLocalLiteral, guardedDialer)
			defer client.CloseIdleConnections()
			_, _, err = fetchWithClient(t.Context(), rawURL, u, "", "", client)
			if !errors.Is(err, errFeedDestination) {
				t.Fatalf("got %v, want errFeedDestination", err)
			}
			if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), tc.host) {
				t.Fatalf("error leaked sensitive details: %v", err)
			}
			if len(checked) != 1 || checked[0] != net.JoinHostPort(tc.host, "8080") {
				t.Fatalf("egress guard checked %v, want [%s]", checked, net.JoinHostPort(tc.host, "8080"))
			}
		})
	}

	// Verify an AllowLocalLiteral feed works on its exact local origin without
	// triggering the public egress guard, while a redirect away from that
	// origin to a router-owned WAN IP or LAN IPv6 address IS rejected by the
	// public egress guard.
	for _, tc := range []struct {
		name     string
		redirect string
		wantHit  string
	}{
		{"redirect to router WAN IPv4", "http://" + net.JoinHostPort(routerWAN.String(), "8080") + "/next?token=supersecret", net.JoinHostPort(routerWAN.String(), "8080")},
		{"redirect to LAN global IPv6", "http://" + net.JoinHostPort(lanIPv6.String(), "8080") + "/next?token=supersecret", net.JoinHostPort(lanIPv6.String(), "8080")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checked = nil
			feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ok" {
					w.Write([]byte(vlessLink))
					return
				}
				http.Redirect(w, r, tc.redirect, http.StatusFound)
			}))
			defer feed.Close()

			okURL := feed.URL + "/ok"
			uOK, _ := url.Parse(okURL)
			clientOK := newFeedClientWithDialer(uOK, AllowLocalLiteral, guardedDialer)
			defer clientOK.CloseIdleConnections()
			body, _, err := fetchWithClient(t.Context(), okURL, uOK, "", "", clientOK)
			if err != nil || len(body) == 0 {
				t.Fatalf("local literal origin failed: body=%d err=%v", len(body), err)
			}
			if len(checked) != 0 {
				t.Fatalf("local literal origin unexpectedly ran public egress guard: %v", checked)
			}

			redirURL := feed.URL + "/sub?token=supersecret"
			uRedir, _ := url.Parse(redirURL)
			clientRedir := newFeedClientWithDialer(uRedir, AllowLocalLiteral, guardedDialer)
			defer clientRedir.CloseIdleConnections()
			_, _, err = fetchWithClient(t.Context(), redirURL, uRedir, "", "", clientRedir)
			if !errors.Is(err, errFeedDestination) {
				t.Fatalf("redirect got %v, want errFeedDestination", err)
			}
			if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), tc.wantHit) {
				t.Fatalf("redirect error leaked sensitive details: %v", err)
			}
			if len(checked) != 1 || checked[0] != tc.wantHit {
				t.Fatalf("redirect egress guard checked %v, want [%s]", checked, tc.wantHit)
			}
		})
	}

	// Verify a legitimate WAN destination passes the egress guard and reaches
	// the underlying dialer.
	t.Run("approved WAN destination proceeds to dial", func(t *testing.T) {
		checked = nil
		var dialed string
		transport := newFeedTransport(netip.AddrPort{}, guardedDialer)
		// Run ControlContext through the guard directly via dialFeed with a
		// synthetic dialer that invokes guardedDialer.ControlContext.
		_, err := dialFeed(t.Context(), "tcp", net.JoinHostPort(legitWAN.String(), "443"), netip.AddrPort{},
			func(context.Context, string, string) ([]netip.Addr, error) {
				t.Fatal("unexpected DNS lookup for literal IP")
				return nil, nil
			},
			func(ctx context.Context, network, addr string) (net.Conn, error) {
				if err := guardedDialer.ControlContext(ctx, network, addr, nil); err != nil {
					return nil, err
				}
				dialed = addr
				c1, c2 := net.Pipe()
				c2.Close()
				return c1, nil
			},
		)
		if err != nil {
			t.Fatalf("approved WAN dial failed: %v", err)
		}
		if dialed != net.JoinHostPort(legitWAN.String(), "443") || len(checked) != 1 {
			t.Fatalf("dialed=%q checked=%v", dialed, checked)
		}
		_ = transport
	})
}
