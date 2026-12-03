package dnsfront

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// clientKey carries the actual DNS socket peer, not data supplied by the requester.
type clientKey struct{}

// connectedDatagram preserves datagram framing when a tunnel dialer returns
// a connected UDP transport wrapped as net.Conn.
type connectedDatagram struct{ net.Conn }

func (c connectedDatagram) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c connectedDatagram) WriteTo(p []byte, addr net.Addr) (int, error) {
	remote := c.RemoteAddr()
	if addr == nil || remote == nil || addr.Network() != remote.Network() || addr.String() != remote.String() {
		return 0, fmt.Errorf("cannot change the peer of a connected DNS datagram")
	}
	return c.Write(p)
}

// exchangeTransport uses configured or explicit direct dialing with bootstrap IPs and TLS identity.
// It bounds response reads and retries truncated UDP answers over TCP.
func (s *Server) exchangeTransport(ctx context.Context, u model.Upstream, req *dns.Msg, direct bool) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	host := u.Host
	if ip := s.cfg.Bootstrap[host]; ip != "" {
		host = ip
	} else if s.cfg.RequireBootstrap {
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("no bootstrap IP for %s", host)
		}
	}
	address := net.JoinHostPort(host, strconv.Itoa(int(u.Port)))
	dial := s.cfg.DialContext
	if direct || dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	open := func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, address) }
	if u.Kind == model.UpstreamHTTPS {
		q := req.Copy()
		q.Id = 0
		wire, err := q.Pack()
		if err != nil {
			return nil, err
		}
		key := u.Addr() + u.Path + strconv.FormatBool(direct)
		s.clientsMu.Lock()
		client := s.clients[key]
		if client == nil {
			tr := &http.Transport{DialContext: open, ForceAttemptHTTP2: true, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, TLSClientConfig: &tls.Config{ServerName: u.Host, MinVersion: tls.VersionTLS12, RootCAs: s.cfg.TLSRoots}}
			client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			s.clients[key] = client
		}
		s.clientsMu.Unlock()

		r, err := http.NewRequestWithContext(ctx, "POST", "https://"+u.Addr()+u.Path, bytes.NewReader(wire))
		if err != nil {
			return nil, errors.New("invalid DoH request URL")
		}
		r.Header.Set("Content-Type", "application/dns-message")
		r.Header.Set("Accept", "application/dns-message")
		if target := s.cfg.ClientIPUpstream; target != nil && *target == u {
			// Identity must not travel over a tunnel or an implicit fallback path.
			addr, err := netip.ParseAddr(host)
			ip := addr.Unmap()
			if err != nil || addr.Zone() != "" || !(ip.IsLoopback() || ip.IsGlobalUnicast()) || s.cfg.Route != "direct" || direct || s.cfg.DialContext != nil {
				return nil, fmt.Errorf("DNS client IP forwarding requires direct DoH with a unicast destination")
			}
			if peer, _ := ctx.Value(clientKey{}).(string); peer != "" {
				if addr, err := netip.ParseAddrPort(peer); err == nil {
					r.Header.Set("X-Real-IP", addr.Addr().Unmap().WithZone("").String())
				}
			}
		}
		res, err := client.Do(r)
		if err != nil {
			// The wrapper includes the URL, whose path may identify a private profile.
			if cause := errors.Unwrap(err); cause != nil {
				err = cause
			}
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("DoH HTTP %d", res.StatusCode)
		}
		if ct := res.Header.Get("Content-Type"); ct != "application/dns-message" {
			return nil, fmt.Errorf("DoH content type %q", ct)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
		if err != nil {
			return nil, err
		}
		if len(raw) > 65535 {
			return nil, fmt.Errorf("DoH response too large")
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(raw); err != nil {
			return nil, err
		}
		if !validResponse(q, resp) {
			return nil, fmt.Errorf("DoH question mismatch")
		}
		return resp, nil
	}
	exchange := func(network string) (*dns.Msg, error) {
		conn, err := open(ctx, network, address)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		rawConn := conn
		stop := context.AfterFunc(ctx, func() { rawConn.Close() })
		defer stop()
		if u.Kind == model.UpstreamTLS {
			tc := tls.Client(conn, &tls.Config{ServerName: u.Host, MinVersion: tls.VersionTLS12, RootCAs: s.cfg.TLSRoots})
			if err := tc.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			conn = tc
		}
		if network == "udp" {
			// miekg/dns checks the interface to distinguish UDP from the
			// two-byte TCP length prefix; the dialer's network is authoritative.
			if _, ok := conn.(net.PacketConn); !ok {
				conn = connectedDatagram{conn}
			}
		}
		c := &dns.Client{Net: network, UDPSize: dns.DefaultMsgSize}
		resp, _, err := c.ExchangeWithConnContext(ctx, req, &dns.Conn{Conn: conn, UDPSize: dns.DefaultMsgSize})
		return resp, err
	}
	if u.Kind == model.UpstreamTLS {
		return exchange("tcp")
	}
	resp, err := exchange("udp")
	if err == nil && resp.Truncated {
		return exchange("tcp")
	}
	return resp, err
}

// validResponse binds a DNS response to the requested ID and single question.
func validResponse(q, r *dns.Msg) bool {
	if !r.Response || r.Id != q.Id || len(r.Question) != 1 || len(q.Question) != 1 {
		return false
	}
	return r.Question[0] == q.Question[0]
}
