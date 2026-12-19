package subscription

import (
	"slices"

	"gopkg.in/yaml.v3"
)

// clashConvertTrustTunnel maps the standalone Mihomo TrustTunnel schema. The
// native outbound carries HTTP/2 over TLS by default and HTTP/3 when quic is
// enabled; both transports require the matching ALPN protocol. Options that
// only tune Mihomo's own connection pool or QUIC congestion window have no
// native equivalent, so a non-default value rejects the profile instead of
// silently changing it.
func clashConvertTrustTunnel(kind string, node *yaml.Node, out map[string]any) bool {
	if kind != "trusttunnel" {
		return false
	}
	var opts struct {
		clashTLSFields    `yaml:",inline"`
		Username          string
		Password          string
		UDP               *bool
		HealthCheck       bool   `yaml:"health-check"`
		Quic              bool   `yaml:"quic"`
		CongestionControl string `yaml:"congestion-controller"`
		CWND              int    `yaml:"cwnd"`
		BBRProfile        string `yaml:"bbr-profile"`
		MaxConnections    int    `yaml:"max-connections"`
		MinStreams        int    `yaml:"min-streams"`
		MaxStreams        int    `yaml:"max-streams"`
		ClientFingerprint string `yaml:"client-fingerprint"`
	}
	// TrustTunnel authenticates with HTTP Basic credentials. The native
	// outbound refuses to start without both of them.
	if node.Decode(&opts) != nil || opts.Username == "" || opts.Password == "" {
		return false
	}
	// The native client cannot import custom pool limits. Explicit Mihomo
	// defaults are equivalent to omitting them.
	if opts.MaxConnections != 0 && opts.MaxConnections != 8 ||
		opts.MinStreams != 0 && opts.MinStreams != 5 || opts.MaxStreams != 0 {
		return false
	}
	requiredALPN := "h2"
	if opts.Quic {
		requiredALPN = "h3"
		out["quic"] = true
		if opts.CWND != 0 && opts.CWND != 32 || opts.BBRProfile != "" && opts.BBRProfile != "standard" {
			return false
		}
		// Mihomo inherits NewReno when no controller is set; the native
		// TrustTunnel client otherwise defaults to BBR.
		switch opts.CongestionControl {
		case "", "new_reno":
			out["quic_congestion_control"] = "reno"
		case "bbr", "bbr_meta_v2":
			out["quic_congestion_control"] = "bbr"
		case "cubic":
			out["quic_congestion_control"] = "cubic"
		default:
			return false
		}
	}
	// An explicit ALPN list must keep the protocol the native client speaks,
	// including the h2 default it inserts when the list is absent.
	if len(opts.ALPN) != 0 && !slices.Contains(opts.ALPN, requiredALPN) {
		return false
	}
	out["username"], out["password"] = opts.Username, opts.Password
	if opts.HealthCheck {
		out["health_check"] = true
	}
	// Mihomo defaults UDP to off, while the native outbound carries both
	// networks unless told otherwise.
	if opts.UDP == nil || !*opts.UDP {
		out["network"] = "tcp"
	}
	server, _ := out["server"].(string)
	tls, ok := opts.clashTLSFields.outbound(true, server)
	if !ok {
		return false
	}
	if !opts.Quic {
		// Mihomo ignores client-fingerprint on its QUIC transport, and the
		// native outbound rejects uTLS with QUIC. Keep the fingerprint only
		// where it has an effect.
		fingerprint, ok := clashClientFingerprint(opts.ClientFingerprint)
		if !ok {
			return false
		}
		if fingerprint != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
		}
	}
	out["tls"] = tls
	return true
}
