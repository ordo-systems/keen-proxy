package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/ordo-systems/keen-proxy/internal/dnsfront"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// probeResult carries one HTTP probe outcome back to serialized health updates.
type probeResult struct {
	latency  time.Duration
	err      error
	unknown  bool
	recovery recoveryEvidence
}

type recoveryEvidence uint8

const (
	recoveryNone recoveryEvidence = iota
	recoveryFailed
	recoveryReached
)

// probeDNSError marks an inconclusive probe cycle caused by DNS resolution
// failure rather than an outbound connectivity failure.
type probeDNSError struct {
	host  string
	cause error
}

func (e *probeDNSError) Error() string {
	return fmt.Sprintf("probe address %s did not resolve: %v", e.host, e.cause)
}

func (e *probeDNSError) Unwrap() error { return e.cause }

// probeTarget is a parsed and address-resolved HTTP probe destination shared
// across all outbound checks in a single probeAll cycle.
type probeTarget struct {
	rawURL     string
	host       string
	addr       probeAddress
	port       uint16
	generation uint64
	recovery   bool
}

// probeAddress is one protected DNS answer. Ordinary reuse requires a positive
// unexpired TTL and the same resolver; only DNS-chain recovery can go beyond it.
type probeAddress struct {
	name     string
	ip       netip.Addr
	resolver *dnsfront.Server
	expires  time.Time
}

// probeAll resolves a named probe target once per cycle under its own bounded
// DNS deadline, then probes members concurrently so each outbound check gets a
// fresh probe deadline.
func (d *Daemon) probeAll(ctx context.Context, ids []string, f model.Failover, targetGeneration uint64) map[string]probeResult {
	timeout := min(10*time.Second, max(3*time.Second, time.Duration(f.Interval)*time.Second))
	return d.probeAllWithTimeouts(ctx, ids, f.URL, targetGeneration, timeout, timeout)
}

func (d *Daemon) probeAllWithTimeouts(ctx context.Context, ids []string, rawURL string, targetGeneration uint64, dnsTimeout, probeTimeout time.Duration) map[string]probeResult {
	out := make(map[string]probeResult, len(ids))
	if len(ids) == 0 {
		return out
	}
	dnsCtx, dnsCancel := context.WithTimeout(ctx, dnsTimeout)
	target, err := d.resolveProbeTarget(dnsCtx, rawURL, targetGeneration)
	dnsCancel()
	recovering := err != nil
	if err != nil {
		var dnsErr *probeDNSError
		unknown := errors.As(err, &dnsErr)
		for _, id := range ids {
			out[id] = probeResult{err: err, unknown: unknown}
		}
		if !unknown || ctx.Err() != nil {
			return out
		}
		target, ids = d.recoveryProbeTarget(target, ids)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			lat, err := d.probeTarget(pctx, id, target)
			var dnsErr *probeDNSError
			mu.Lock()
			if recovering {
				// Keep DNS failure unknown for general selection and status.
				r := out[id]
				if err == nil {
					r.recovery = recoveryReached
				} else if !errors.As(err, &dnsErr) {
					r.recovery = recoveryFailed
				}
				out[id] = r
			} else {
				out[id] = probeResult{latency: lat, err: err, unknown: errors.As(err, &dnsErr)}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// recoveryProbeTarget admits stale dials only on the active DNS VPN and its
// configured VPN backups, with the current target generation and resolver.
func (d *Daemon) recoveryProbeTarget(target probeTarget, ids []string) (probeTarget, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if target.generation != d.probeTargetGeneration || target.addr.resolver == nil || target.addr.resolver != d.dns ||
		d.probeAddr.name != dns.CanonicalName(target.host) || !d.probeAddr.ip.IsValid() {
		return target, nil
	}
	members := d.recoveryProbeMembersLocked(ids)
	if len(members) < 2 {
		return target, nil
	}
	// The error path contributes the current resolver but no expiry. Do not
	// renew the answer or turn this into an ordinary DNS cache hit.
	target.addr.ip = d.probeAddr.ip
	target.recovery = true
	return target, members
}

// recoveryProbeMembersLocked filters the configured order to VPNs probed this cycle.
func (d *Daemon) recoveryProbeMembersLocked(ids []string) []string {
	_, chain := d.dnsRecoveryChainLocked()
	if len(chain) < 2 || !slices.Contains(ids, chain[0]) {
		return nil
	}
	members := []string{chain[0]}
	for _, id := range chain[1:] {
		if dnsRecoveryVPN(d.cfg, id) && slices.Contains(ids, id) {
			members = append(members, id)
		}
	}
	return members
}

func sameDNSQuestion(a, b dns.Question) bool {
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass &&
		strings.EqualFold(dns.CanonicalName(a.Name), dns.CanonicalName(b.Name))
}

// resolveProbeHost tries protected DNS first. A failed lookup may reuse the
// current answer only while its DNS lifetime and resolver generation still hold.
func (d *Daemon) resolveProbeHost(ctx context.Context, host string, targetGeneration uint64) (probeAddress, error) {
	name := dns.CanonicalName(host)
	d.mu.Lock()
	if d.probeTargetGeneration != targetGeneration {
		d.mu.Unlock()
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("probe target changed")}
	}
	resolver := d.dns
	if d.probeAddr.name != name {
		d.probeAddr = probeAddress{}
	}
	d.mu.Unlock()
	if resolver == nil {
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("protected DNS is not running")}
	}

	ip, expires, err := protectedProbeAnswer(ctx, resolver, name)
	addr := probeAddress{name: name, ip: ip, resolver: resolver, expires: expires}
	return d.finishProbeHostLookup(host, targetGeneration, addr, err)
}

// finishProbeHostLookup checks that the lookup still owns the current DNS slot
// before changing or reusing its retained answer.
func (d *Daemon) finishProbeHostLookup(host string, targetGeneration uint64, addr probeAddress, err error) (probeAddress, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if d.probeTargetGeneration != targetGeneration {
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("probe target changed")}
	}
	if d.dns != addr.resolver {
		return probeAddress{}, &probeDNSError{host: host, cause: errors.New("protected DNS resolver changed during lookup")}
	}
	if err != nil {
		if cached := d.probeAddr; cached.name == addr.name && cached.resolver == addr.resolver {
			if now.Before(cached.expires) {
				return cached, nil
			}
		}
		return probeAddress{resolver: addr.resolver}, &probeDNSError{host: host, cause: err}
	}

	// A new reply supersedes the last address even if only recovery can use it.
	d.probeAddr = addr
	if !addr.expires.IsZero() && !now.Before(addr.expires) {
		return probeAddress{resolver: addr.resolver}, &probeDNSError{host: host, cause: errors.New("protected DNS answer expired")}
	}
	return addr, nil
}

// protectedProbeAnswer keeps the upstream receipt time, not the end of DNS
// processing, as the origin of the answer lifetime.
func protectedProbeAnswer(ctx context.Context, resolver *dnsfront.Server, name string) (netip.Addr, time.Time, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	r, receivedAt := resolver.ResolveProtected(ctx, q)
	if err := context.Cause(ctx); err != nil {
		return netip.Addr{}, time.Time{}, err
	}
	if !usableProtectedProbeReply(q, r, receivedAt) {
		rcode := "no reply"
		if r != nil {
			rcode = dns.RcodeToString[r.Rcode]
		}
		return netip.Addr{}, time.Time{}, fmt.Errorf("protected DNS returned %s", rcode)
	}
	ip, ttl := probeAnswerIP(q.Question[0], r.Answer)
	if !ip.IsValid() {
		return netip.Addr{}, time.Time{}, errors.New("protected DNS returned no IPv4 addresses")
	}
	var expires time.Time
	if ttl > 0 {
		expires = receivedAt.Add(time.Duration(ttl) * time.Second)
	}
	return ip, expires, nil
}

// usableProtectedProbeReply admits only a matching, complete upstream reply
// with a receipt time that can anchor its lifetime.
func usableProtectedProbeReply(q, r *dns.Msg, receivedAt time.Time) bool {
	return r != nil &&
		!receivedAt.IsZero() &&
		r.Rcode == dns.RcodeSuccess &&
		!r.Truncated &&
		len(r.Question) == 1 &&
		sameDNSQuestion(r.Question[0], q.Question[0])
}

// probeAnswerIP follows only the question's CNAME chain, taking the shortest
// lifetime from its aliases and A records (including transaction-only TTL zero).
func probeAnswerIP(q dns.Question, answer []dns.RR) (netip.Addr, uint32) {
	name, ttl := q.Name, ^uint32(0)
	for range min(len(answer)+1, 16) {
		var ip netip.Addr
		var alias string
		for _, rr := range answer {
			h := rr.Header()
			if h.Class != q.Qclass || !strings.EqualFold(name, h.Name) {
				continue
			}
			switch rr := rr.(type) {
			case *dns.CNAME:
				alias = rr.Target
				ttl = min(ttl, h.Ttl)
			case *dns.A:
				if v4 := rr.A.To4(); v4 != nil {
					if !ip.IsValid() {
						ip = netip.AddrFrom4([4]byte(v4))
					}
					ttl = min(ttl, h.Ttl)
				}
			}
		}
		if alias == "" {
			return ip, ttl
		}
		name = alias
	}
	return netip.Addr{}, 0
}

// resolveProbeTarget parses rawURL and resolves a named host once for the cycle.
func (d *Daemon) resolveProbeTarget(ctx context.Context, rawURL string, generation uint64) (probeTarget, error) {
	u, port, err := model.ParseProbeURL(rawURL)
	if err != nil {
		return probeTarget{}, err
	}
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	addr := probeAddress{ip: ip.Unmap()}
	if err != nil {
		addr, err = d.resolveProbeHost(ctx, host, generation)
	} else {
		d.mu.Lock()
		if d.probeTargetGeneration != generation {
			d.mu.Unlock()
			return probeTarget{}, &probeDNSError{host: host, cause: errors.New("probe target changed")}
		}
		d.probeAddr = probeAddress{}
		d.mu.Unlock()
	}
	return probeTarget{rawURL: rawURL, host: host, addr: addr, port: port, generation: generation}, err
}

// probe sends one HTTP request through a connection; any response proves
// reachability, regardless of content. It resolves a named probe host through
// the configured protected DNS path because a WireGuard outbound may lack a
// sing-box DNS resolver, and never falls back to the system resolver.
func (d *Daemon) probe(ctx context.Context, id, rawURL string) (time.Duration, error) {
	if !connectionEnabled(d.live.Load(), id) {
		return 0, fmt.Errorf("connection is not running")
	}
	if _, _, ok := d.eng.Outbound(id); !ok {
		return 0, fmt.Errorf("connection is not running")
	}
	d.mu.Lock()
	targetGeneration := d.probeTargetGeneration
	d.mu.Unlock()
	target, err := d.resolveProbeTarget(ctx, rawURL, targetGeneration)
	if err != nil {
		return 0, err
	}
	return d.probeTarget(ctx, id, target)
}

func (d *Daemon) probeTarget(ctx context.Context, id string, target probeTarget) (time.Duration, error) {
	cfg := d.live.Load()
	if !connectionEnabled(cfg, id) {
		return 0, fmt.Errorf("connection is not running")
	}
	out, engCtx, ok := d.eng.Outbound(id)
	if !ok {
		return 0, fmt.Errorf("connection is not running")
	}
	// sing-box outbounds need the engine context; cancellation follows our ctx.
	dctx, cancel := context.WithCancel(engCtx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()

	// Fence replacement for all probes and expiry for ordinary answers, even
	// if the outbound queued after the cycle resolved its target.
	d.mu.Lock()
	targetChanged := target.generation != d.probeTargetGeneration
	resolverChanged := target.addr.resolver != nil && target.addr.resolver != d.dns
	expired := !target.addr.expires.IsZero() && !time.Now().Before(target.addr.expires)
	d.mu.Unlock()
	if targetChanged {
		return 0, &probeDNSError{host: target.host, cause: errors.New("probe target changed")}
	}
	if resolverChanged {
		return 0, &probeDNSError{host: target.host, cause: errors.New("protected DNS resolver changed before probe")}
	}
	if expired {
		return 0, &probeDNSError{host: target.host, cause: errors.New("protected DNS answer expired")}
	}
	start := time.Now()
	var conn net.Conn
	var err error
	if target.recovery && findDNSProfile(cfg, id).RouterCarrierInterface() != "" {
		// Stale evidence cannot use a router carrier unless the actual socket
		// is bound to a currently verified outbound VPN.
		conn, err = dnsVPNDialer(cfg, cfg.DNS)(dctx, "tcp", netip.AddrPortFrom(target.addr.ip, target.port).String(), id)
	} else {
		conn, err = out.DialContext(dctx, "tcp", M.SocksaddrFrom(target.addr.ip, target.port))
	}
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	client := http.Client{
		Transport: &http.Transport{
			DialContext:       func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			DisableKeepAlives: true,
			// Probe reachability only: root certificates may be absent,
			// and the request carries no secrets.
			TLSClientConfig: &tls.Config{ServerName: target.host, InsecureSkipVerify: true},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target.rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		// net/http wraps transport errors with the full probe URL, including its query.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return 0, err
	}
	resp.Body.Close()
	return time.Since(start), nil
}
