// Package dnsfront handles redirected LAN DNS requests with local blocking
// and ordered upstream failover. Its routing policy controls whether requests
// may fall back to the router's system resolver.
package dnsfront

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	blockTTL     = 60
	downDuration = 30 * time.Second // Cooldown before retrying a failed upstream.

	routeWaitLimit = 500 * time.Millisecond
	routeWaitPoll  = 25 * time.Millisecond
	routeWaitSlots = 32

	dnsWarnInterval = time.Minute
)

// AnswerRoute checks a device answer against the active fallback rules.
// Check must be nonblocking and safe under reply admission. A nil Check leaves
// the answer unrestricted; a nil Publish fails immediately if Check fails.
type AnswerRoute struct {
	Check   func() bool
	Publish func()
}

// Config fixes resolver routing, bootstrap data, and observation callbacks for one server.
type Config struct {
	// Admission ties listener replies and fallback cache observations to the active policy.
	Admission *Admission
	// SnapshotQuery captures lock-free policy state while admitting a request.
	// It must not acquire locks held by callers of Admission.Suspend.
	SnapshotQuery    func(context.Context) context.Context
	FakeIP           func(netip.Addr) FakeIPPolicy // Ordinary socket clients only.
	TLSRoots         *x509.CertPool
	DialContext      func(context.Context, string, string) (net.Conn, error)
	Bootstrap        map[string]string
	RequireBootstrap bool
	DirectFallback   bool
	// UDPFallback is a literal direct endpoint, enabled only after both encrypted paths fail.
	UDPFallback netip.AddrPort
	// UDPFallbackOtherListen identifies a second local DNS listener to avoid looping into.
	UDPFallbackOtherListen string
	// UDPFallbackLocal identifies local delivery addresses behind wildcard listeners.
	// It is authoritative when set and must treat uncertain destinations as local.
	UDPFallbackLocal func(netip.Addr) bool
	// AllowUDPFallback checks that the query still belongs to the active policy.
	// It must be lock-free: the final check runs under the DNS admission read lock.
	AllowUDPFallback func(context.Context) bool
	// OnUDPFallback runs just before the plaintext attempt, even if it fails.
	OnUDPFallback func()
	Route         string
	OnRoute       func(string)
	BlockReason   func(string) string
	OnBlock       func(name, client, source string)
	Observe       func(name string, response *dns.Msg, receivedAt time.Time) AnswerRoute
	// StripECH identifies names whose ordinary TLS name is needed for routing.
	// Their HTTPS replies lose ECH. Complete CNAME chains crossing the policy
	// boundary are replaced by records owned by the question on either side.
	StripECH           func(name string) bool
	Listen             string
	IPv4Only           bool   // Limit wildcard listeners, not upstream transports.
	BindInterface      string // Linux listener device; empty leaves both transports unbound.
	BindInterfaceIndex int    // when nonzero, both sockets must bind to this device incarnation
	ReplyMark          uint32 // Socket mark for both transports when BindInterface is set.
	// SelectResolver receives the DNS question name. A nil result keeps the default resolver.
	SelectResolver func(name string) *Server
	Upstreams      []model.Upstream
	// ClientIPUpstream alone may receive the original peer IP over direct DoH.
	ClientIPUpstream *model.Upstream
	Fallback         string // Legacy system resolver host:port over UDP.
	Timeout          time.Duration
	// Blocked reports whether a domain should receive a local block response.
	Blocked func(name string) bool
	// DropAAAA returns empty AAAA answers when IPv6 tunneling is unsupported.
	// This DNS policy alone is not a complete IPv6 traffic guard.
	DropAAAA bool
	Log      *slog.Logger
}

// Server owns UDP/TCP listeners, upstream cooldowns, and reusable resolver transports.
type Server struct {
	clientsMu  sync.Mutex
	clients    map[string]*http.Client
	lifetime   context.Context
	cancel     context.CancelFunc
	cfg        Config
	ups        []*upstream
	fallback   model.Upstream
	boundUDP   atomic.Pointer[netip.AddrPort]
	udp        *dns.Server
	udpWriteMu sync.Mutex
	routeWait  chan struct{}
	tcp        *dns.Server

	warnMu         sync.Mutex
	routeWarnAfter time.Time
	udpWarnAfter   time.Time
}

// upstream adds a synchronized retry cooldown to one configured resolver.
type upstream struct {
	model.Upstream
	mu        sync.Mutex
	downUntil time.Time
}

func (u *upstream) available(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return now.After(u.downUntil)
}

func (u *upstream) markDown(now time.Time) {
	u.mu.Lock()
	u.downUntil = now.Add(downDuration)
	u.mu.Unlock()
}

// New prepares resolver state without opening listener sockets.
func New(cfg Config) *Server {
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Blocked == nil {
		cfg.Blocked = func(string) bool { return false }
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, lifetime: ctx, cancel: cancel, clients: map[string]*http.Client{}}
	if cfg.Observe != nil {
		s.routeWait = make(chan struct{}, routeWaitSlots)
	}
	if cfg.Route == "" && cfg.Fallback != "" {
		var err error
		if s.fallback, err = model.ParseDNSFallback(cfg.Fallback); err != nil {
			cfg.Log.Warn("invalid system resolver; fallback disabled")
		}
	}
	for _, u := range cfg.Upstreams {
		s.ups = append(s.ups, &upstream{Upstream: u})
	}
	return s
}

// Start returns after both UDP and TCP listeners are open, so firewall DNS
// redirection can be installed safely afterward.
func (s *Server) Start() error {
	udpNetwork, tcpNetwork := "udp", "tcp"
	if s.cfg.IPv4Only {
		udpNetwork, tcpNetwork = "udp4", "tcp4"
	}
	listenPacket, listen := net.ListenPacket, net.Listen
	if s.cfg.BindInterface != "" {
		lc, err := boundDNSListenConfig(s.cfg.BindInterface, s.cfg.BindInterfaceIndex, s.cfg.ReplyMark)
		if err != nil {
			return err
		}
		listenPacket = func(network, address string) (net.PacketConn, error) {
			return lc.ListenPacket(s.lifetime, network, address)
		}
		listen = func(network, address string) (net.Listener, error) {
			return lc.Listen(s.lifetime, network, address)
		}
	}
	udpConn, tcpLn, err := listenDNS(udpNetwork, tcpNetwork, s.cfg.Listen, listenPacket, listen)
	if err != nil {
		return err
	}
	if s.cfg.UDPFallback.IsValid() {
		bound := udpConn.LocalAddr().(*net.UDPAddr).AddrPort()
		s.boundUDP.Store(&bound)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		s.serve(w, req, udpConn)
	})
	udp := &dns.Server{PacketConn: udpConn, Handler: h}
	tcp := &dns.Server{Listener: deadlineListener{tcpLn}, Handler: h}
	if err := activateDNS(udp); err != nil {
		udpConn.Close()
		tcpLn.Close()
		return err
	}
	if err := activateDNS(tcp); err != nil {
		tcpLn.Close()
		return errors.Join(err, udp.Shutdown())
	}
	s.udp, s.tcp = udp, tcp
	return nil
}

// listenDNS opens both transports on one port. The kernel allocates ephemeral
// ports independently for UDP and TCP, so a UDP allocation can collide on TCP.
func listenDNS(udpNetwork, tcpNetwork, address string,
	listenPacket func(string, string) (net.PacketConn, error),
	listen func(string, string) (net.Listener, error),
) (net.PacketConn, net.Listener, error) {
	_, port, _ := net.SplitHostPort(address)
	number, err := strconv.ParseUint(port, 10, 16)
	attempts := 1
	if err == nil && number == 0 {
		attempts = 8
	}
	for attempt := 1; ; attempt++ {
		udpConn, err := listenPacket(udpNetwork, address)
		if err != nil {
			return nil, nil, err
		}
		tcpLn, err := listen(tcpNetwork, udpConn.LocalAddr().String())
		if err == nil {
			return udpConn, tcpLn, nil
		}
		udpConn.Close()
		if attempt == attempts || !errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, err
		}
	}
}

// A bound socket is not enough: Shutdown refuses to close a server until
// ActivateAndServe has entered its serving loop.
func activateDNS(server *dns.Server) error {
	start := make(chan error, 1)
	server.NotifyStartedFunc = func() { start <- nil }
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			select {
			case start <- err:
			default:
			}
		}
	}()
	return <-start
}

// Addr returns the bound address, including an automatically assigned port.
func (s *Server) Addr() string {
	return s.udp.PacketConn.LocalAddr().String()
}

// Close cancels resolver requests and shuts down both listener transports.
func (s *Server) Close() error {
	s.CloseIdle()
	if s.udp == nil {
		return nil
	}
	return errors.Join(s.udp.Shutdown(), s.tcp.Shutdown())
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg, udpConn net.PacketConn) {
	admission := s.cfg.Admission
	ctx := context.Background()
	var generation <-chan struct{}
	if admission != nil {
		ctx, generation = admission.begin(ctx, s.cfg.SnapshotQuery)
		if generation == nil {
			s.writeReply(w, req, reply(req, dns.RcodeServerFailure), time.Time{}, nil, nil, nil, udpConn)
			return
		}
		if s.cfg.UDPFallback.IsValid() || s.cfg.SelectResolver != nil {
			ctx = context.WithValue(ctx, udpAdmissionKey{}, udpAdmission{admission, generation})
		}
	}
	ctx = context.WithValue(ctx, clientKey{}, w.RemoteAddr().String())
	var fake FakeIPPolicy
	if s.cfg.FakeIP != nil {
		var peer netip.Addr
		switch addr := w.RemoteAddr().(type) {
		case *net.UDPAddr:
			peer = addr.AddrPort().Addr()
		case *net.TCPAddr:
			peer = addr.AddrPort().Addr()
		}
		if peer = peer.Unmap(); peer.Is4() {
			fake = s.cfg.FakeIP(peer)
		}
	}
	resp, receivedAt := s.resolve(ctx, req, clientFallback)
	if rewritten, ok := rewriteFakeIP(req, resp, receivedAt, fake); ok {
		s.writeReply(w, req, rewritten, time.Time{}, fake.Current, admission, generation, udpConn)
		return
	}
	route := s.observeReply(req, resp, receivedAt, generation)
	rejection := s.awaitRoute(route, generation)
	if rejection != "" {
		resp, receivedAt = reply(req, dns.RcodeServerFailure), time.Time{}
	}
	current := s.writeReply(w, req, resp, receivedAt, route.Check, admission, generation, udpConn)
	if current && rejection != "" && rejection != "canceled" {
		s.warnRouteRejection(rejection)
	}
}

// Keep diagnostics outside the reply and admission locks, without logging
// query names or turning a burst of unavailable routes into a burst of writes.
func (s *Server) warnRouteRejection(reason string) {
	if s.allowWarning(&s.routeWarnAfter) {
		s.cfg.Log.Warn("DNS answer withheld: fallback route unavailable", "reason", reason)
	}
}

func (s *Server) allowWarning(next *time.Time) bool {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	now := time.Now()
	if now.Before(*next) {
		return false
	}
	*next = now.Add(dnsWarnInterval)
	return true
}

// writeReply reports whether the reply for the current generation was sent.
func (s *Server) writeReply(w dns.ResponseWriter, req, resp *dns.Msg, receivedAt time.Time, ready func() bool, admission *Admission, generation <-chan struct{}, udpConn net.PacketConn) bool {
	_, isUDP := w.RemoteAddr().(*net.UDPAddr)
	if isUDP {
		// Wait for the shared socket before acquiring the policy read lock.
		s.udpWriteMu.Lock()
		defer s.udpWriteMu.Unlock()
	}
	current := true
	if admission != nil {
		if !admission.admit(generation) {
			current = false
			resp, receivedAt = reply(req, dns.RcodeServerFailure), time.Time{}
		} else {
			defer admission.mu.RUnlock()
		}
	}
	if s.lifetime.Err() != nil {
		return false
	}
	if !receivedAt.IsZero() {
		live := finalizeAnswerTTLs(resp, receivedAt, time.Now())
		if resp.Rcode == dns.RcodeSuccess && !live {
			resp = reply(req, dns.RcodeServerFailure)
		}
	}
	// Apply the routing reply policy after aging so that it cannot hide the
	// expiry of the original chain from finalizeAnswerTTLs.
	// A decoded request can lack its question; resolve already answered FORMERR.
	if match := s.cfg.StripECH; match != nil && len(req.Question) == 1 {
		resp = scopeRoutingReply(req, resp, match)
	}
	resp.Id = req.Id
	if isUDP {
		size := uint16(dns.MinMsgSize)
		if opt := req.IsEdns0(); opt != nil {
			size = opt.UDPSize()
		}
		resp.Truncate(int(size))
		if err := udpConn.SetWriteDeadline(time.Now().Add(socketWriteTimeout)); err != nil {
			return false
		}
		defer udpConn.SetWriteDeadline(time.Time{})
	} else if resp.Len() > dns.MaxMsgSize {
		// A rewritten binding can be larger than the upstream response.
		// Try compression before deciding it cannot fit a TCP length prefix.
		resp.Compress = true
		if resp.Len() > dns.MaxMsgSize {
			resp = reply(req, dns.RcodeServerFailure)
		}
	}
	// A reload or generation change can invalidate readiness while the reply
	// waits to write. Never wait here or take the engine/daemon mutexes.
	if ready != nil && resp.Rcode == dns.RcodeSuccess && !ready() {
		resp = reply(req, dns.RcodeServerFailure)
	}
	return w.WriteMsg(resp) == nil && current
}

func (s *Server) observeReply(req, resp *dns.Msg, receivedAt time.Time, generation <-chan struct{}) AnswerRoute {
	if !s.shouldObserve(req, resp, receivedAt) {
		return AnswerRoute{}
	}
	if admission := s.cfg.Admission; admission != nil {
		if !admission.admit(generation) {
			return AnswerRoute{}
		}
		defer admission.mu.RUnlock()
	}
	if s.lifetime.Err() != nil {
		return AnswerRoute{}
	}
	return s.cfg.Observe(req.Question[0].Name, resp, receivedAt)
}

// Only misses sleep; each poll checks a bounded answer against the already
// loaded sets. Neither the shared UDP writer nor Apply admission is held.
func (s *Server) awaitRoute(route AnswerRoute, generation <-chan struct{}) string {
	if route.Check == nil || route.Check() {
		return ""
	}
	if route.Publish == nil {
		return "answer cannot be published"
	}
	select {
	case s.routeWait <- struct{}{}:
	default:
		return "wait slots full"
	}
	defer func() { <-s.routeWait }()
	until := time.Now().Add(routeWaitLimit)
	deadline := time.NewTimer(time.Until(until))
	defer deadline.Stop()
	poll := time.NewTicker(routeWaitPoll)
	defer poll.Stop()
	route.Publish()
	for {
		select {
		case <-s.lifetime.Done():
			return "canceled"
		case <-generation:
			return "canceled"
		case <-deadline.C:
			return "timeout"
		case <-poll.C:
			if !time.Now().Before(until) {
				return "timeout"
			}
			if route.Check() {
				return ""
			}
		}
	}
}

// Resolve applies the configured policy and observes successful device A
// answers without waiting for publication. Only socket replies wait.
// Observe borrows the message read-only, before TTL aging; receivedAt is
// when the winning exchange completed, before route journaling.
func (s *Server) Resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	if gate := s.cfg.Admission; gate != nil && s.hasUDPFallback() {
		var generation <-chan struct{}
		ctx, generation = gate.begin(ctx, s.cfg.SnapshotQuery)
		ctx = context.WithValue(ctx, udpAdmissionKey{}, udpAdmission{gate, generation})
	}
	resp, receivedAt := s.resolve(ctx, req, clientFallback)
	if s.shouldObserve(req, resp, receivedAt) {
		s.cfg.Observe(req.Question[0].Name, resp, receivedAt)
	}
	return resp
}

// resolve reports the upstream receipt time so the serving path can age TTLs
// after route journaling and observation. Local synthetic responses carry a
// zero receipt and are never treated as upstream time.
func (s *Server) resolve(ctx context.Context, req *dns.Msg, fallback fallbackPolicy) (*dns.Msg, time.Time) {
	if len(req.Question) != 1 {
		return reply(req, dns.RcodeFormatError), time.Time{}
	}
	q := req.Question[0]
	reason := ""
	if s.cfg.BlockReason != nil && s.cfg.BlockReason(q.Name) == "firefox-canary" {
		return reply(req, dns.RcodeNameError), time.Time{}
	}
	if s.cfg.Blocked(q.Name) {
		reason = "manual"
	}
	if reason == "" && s.cfg.BlockReason != nil {
		reason = s.cfg.BlockReason(q.Name)
	}
	if reason != "" {
		if s.cfg.OnBlock != nil {
			client, _ := ctx.Value(clientKey{}).(string)
			s.cfg.OnBlock(q.Name, client, reason)
		}
		return blocked(req, q), time.Time{}
	}
	if s.cfg.DropAAAA && q.Qtype == dns.TypeAAAA {
		return reply(req, dns.RcodeSuccess), time.Time{}
	}

	resolver := s
	if selectResolver := s.cfg.SelectResolver; selectResolver != nil {
		if selected := selectResolver(q.Name); selected != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(s.lifetime, cancel)
			defer stop()
			resolver = selected
		}
	}

	return resolver.resolveRaw(ctx, req, fallback)
}

func (s *Server) shouldObserve(req, resp *dns.Msg, receivedAt time.Time) bool {
	return s.cfg.Observe != nil && !receivedAt.IsZero() && len(req.Question) == 1 &&
		req.Question[0].Qtype == dns.TypeA && req.Question[0].Qclass == dns.ClassINET &&
		resp.Rcode == dns.RcodeSuccess && !resp.Truncated
}

// ResolveRaw uses configured upstreams without local synthetic block responses.
// It reports the winning upstream receipt time; a synthetic failure has none.
func (s *Server) ResolveRaw(ctx context.Context, req *dns.Msg) (*dns.Msg, time.Time) {
	return s.resolveRaw(ctx, req, legacyFallback)
}

// ResolveProtected uses only the configured upstream path without falling back
// to the plaintext system resolver.
func (s *Server) ResolveProtected(ctx context.Context, req *dns.Msg) (*dns.Msg, time.Time) {
	return s.resolveRaw(ctx, req, noPlaintextFallback)
}

type fallbackPolicy uint8

const (
	noPlaintextFallback fallbackPolicy = iota
	legacyFallback
	clientFallback // Only filtered client queries (including the explicit Check DNS probe).
)

// resolveRaw resolves through the configured upstreams and, on success, reports
// the moment the winning exchange returned. The stamp precedes OnRoute so that
// synchronous route journaling cannot skew it.
func (s *Server) resolveRaw(ctx context.Context, req *dns.Msg, fallback fallbackPolicy) (*dns.Msg, time.Time) {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.lifetime, cancel)
	defer stop()
	ctx = cctx
	if len(req.Question) != 1 {
		return reply(req, dns.RcodeFormatError), time.Time{}
	}
	udpFallback := fallback == clientFallback && s.hasUDPFallback()
	if udpFallback && s.udpQueryCanceled(ctx) {
		return reply(req, dns.RcodeServerFailure), time.Time{}
	}
	allTransportFailures := true
	now := time.Now()
	for _, u := range s.ups {
		// With plaintext enabled, always give encryption a chance to recover.
		if !udpFallback && !u.available(now) {
			continue
		}
		resp, err := s.exchangeTransport(ctx, u.Upstream, req, false, udpFallback)
		if err == nil {
			receivedAt := time.Now()
			if s.cfg.OnRoute != nil {
				route := s.cfg.Route
				if route == "" {
					route = "direct"
				}
				s.cfg.OnRoute(route)
			}
			return resp, receivedAt
		}
		if ctx.Err() != nil || udpFallback && (s.udpQueryCanceled(ctx) || errors.Is(err, context.Canceled)) {
			return reply(req, dns.RcodeServerFailure), time.Time{}
		}
		if !udpFallback {
			u.markDown(now)
			s.cfg.Log.Warn("upstream DNS did not respond, temporarily disabled", "upstream", u.Addr(), "kind", u.Kind, "err", err)
		} else if isExchangeSetupError(err) {
			allTransportFailures = false
		}
	}
	if s.cfg.DirectFallback {
		for _, u := range s.ups {
			resp, err := s.exchangeTransport(ctx, u.Upstream, req, true, udpFallback)
			if err == nil {
				receivedAt := time.Now()
				if s.cfg.OnRoute != nil {
					s.cfg.OnRoute("direct-fallback")
				}
				return resp, receivedAt
			}
			if udpFallback && (s.udpQueryCanceled(ctx) || errors.Is(err, context.Canceled)) {
				return reply(req, dns.RcodeServerFailure), time.Time{}
			}
			if udpFallback && isExchangeSetupError(err) {
				allTransportFailures = false
			}
		}
	}
	if udpFallback {
		if !allTransportFailures {
			return reply(req, dns.RcodeServerFailure), time.Time{}
		}
		resp, err := s.exchangeUDPFallback(ctx, req)
		if err == nil {
			receivedAt := time.Now()
			if s.cfg.OnRoute != nil {
				s.cfg.OnRoute("udp-fallback")
			}
			return resp, receivedAt
		}
		if !s.udpQueryCanceled(ctx) && !errors.Is(err, context.Canceled) && s.allowWarning(&s.udpWarnAfter) {
			s.cfg.Log.Warn("UDP DNS fallback failed", "reason", udpFallbackFailureReason(ctx, err))
		}
		return reply(req, dns.RcodeServerFailure), time.Time{}
	}
	if fallback != noPlaintextFallback && s.fallback.Port != 0 {
		// Keep the fallback deadline visible after the transport cancels its own context.
		fallbackCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
		defer cancel()
		resp, err := s.exchangeSystem(fallbackCtx, s.fallback, req)
		if err == nil {
			receivedAt := time.Now()
			if s.cfg.OnRoute != nil {
				s.cfg.OnRoute("system-fallback")
			}
			return resp, receivedAt
		}
		s.cfg.Log.Warn("system resolver did not respond", "reason", fallbackFailureReason(fallbackCtx, err))
	}
	// All upstreams are in cooldown; let the next request retry them.
	for _, u := range s.ups {
		u.mu.Lock()
		u.downUntil = time.Time{}
		u.mu.Unlock()
	}
	return reply(req, dns.RcodeServerFailure), time.Time{}
}

// ExchangeContext applies the initial deadline but does not interrupt an
// established UDP/TCP read on early cancellation. Close that socket explicitly.
func exchangeDNS(ctx context.Context, c *dns.Client, req *dns.Msg, addr string) (*dns.Msg, error) {
	conn, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	resp, _, err := c.ExchangeWithConnContext(ctx, req, conn)
	return resp, err
}

// CloseIdle releases resolver connections and cancels outstanding requests.
func (s *Server) CloseIdle() {
	s.cancel()
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	for _, c := range s.clients {
		c.CloseIdleConnections()
	}
}

// finalizeAnswerTTLs rewrites reply TTLs for the LAN client from the absolute
// upstream receipt, after route journaling and observation have had their time.
// It ages every ordinary record exactly once, including negative responses, and
// leaves zero-TTL records and OPT pseudo-records alone. It returns false when
// the positive A/CNAME path is proven already expired, or when a cyclic answer
// still issues an IPv4 address: such an address must not be sent even with
// TTL 0, because the client could connect immediately to an IP that was never
// routed. Traversal indexes the reply's own alias owners once and bounds the
// walk by that index, so the fallback cache's chain bound cannot turn a live
// answer into a failure.
func finalizeAnswerTTLs(m *dns.Msg, receivedAt, now time.Time) bool {
	live := true
	if len(m.Question) == 1 && m.Question[0].Qtype == dns.TypeA {
		current := normalizeName(m.Question[0].Name)
		var chain uint32
		chainPositive := false
		var cnames map[string]*dns.CNAME
		for _, rr := range m.Answer {
			cn, ok := rr.(*dns.CNAME)
			if !ok {
				continue
			}
			if cnames == nil {
				cnames = make(map[string]*dns.CNAME)
			}
			owner := normalizeName(cn.Hdr.Name)
			if _, ok := cnames[owner]; !ok {
				cnames[owner] = cn
			}
		}
		terminal := cnames == nil
		if cnames != nil {
			// A simple chain consumes at most one index entry per step; one
			// extra step detects the terminal owner. A longer walk is a cycle.
			for range len(cnames) + 1 {
				cn := cnames[current]
				if cn == nil {
					terminal = true
					break
				}
				next := normalizeName(cn.Target)
				if cn.Hdr.Ttl > 0 && (!chainPositive || cn.Hdr.Ttl < chain) {
					chain, chainPositive = cn.Hdr.Ttl, true
				}
				if next == "" {
					terminal = true
					break
				}
				current = next
			}
		}
		if !terminal {
			// A cycle has no terminal owner. Reject only when the answer
			// actually issues an IPv4 address; a non-address answer must still
			// reach the client aged.
			if hasAAnswer(m) {
				live = false
			}
		} else {
			for _, rr := range m.Answer {
				a, ok := rr.(*dns.A)
				if !ok || normalizeName(a.Hdr.Name) != current {
					continue
				}
				// A zero-TTL record keeps its transaction-only meaning, but it
				// must not suppress the expiry of a positive link elsewhere in
				// the path.
				life := a.Hdr.Ttl
				if chainPositive && (life == 0 || chain < life) {
					life = chain
				}
				if life != 0 && !receivedAt.Add(time.Duration(life)*time.Second).After(now) {
					live = false
				}
			}
		}
	}
	// Aging is independent of the positive-path decision: a negative answer
	// still carries the remaining SOA lifetime in the authority section.
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if _, ok := rr.(*dns.OPT); ok {
				continue
			}
			ttl := rr.Header().Ttl
			if ttl == 0 {
				continue
			}
			remain := receivedAt.Add(time.Duration(ttl) * time.Second).Sub(now)
			if remain <= 0 {
				rr.Header().Ttl = 0
				continue
			}
			rr.Header().Ttl = uint32(remain / time.Second)
		}
	}
	return live
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// hasAAnswer reports whether the answer section issues any IPv4 address.
func hasAAnswer(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.A); ok {
			return true
		}
	}
	return false
}

func reply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	m.RecursionAvailable = true
	return m
}

func blocked(req *dns.Msg, q dns.Question) *dns.Msg {
	m := reply(req, dns.RcodeSuccess)
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: blockTTL}
	switch q.Qtype {
	case dns.TypeA:
		hdr.Rrtype = dns.TypeA
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
	case dns.TypeAAAA:
		hdr.Rrtype = dns.TypeAAAA
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
	}
	return m
}

// fallbackFailureReason reports a bounded category without endpoint or request data.
func fallbackFailureReason(ctx context.Context, err error) string {
	if cause := ctx.Err(); cause != nil {
		err = cause
	}
	var timeout net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	default:
		return "transport"
	}
}
