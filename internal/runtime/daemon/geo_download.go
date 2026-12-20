package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/geosrs"
	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

var (
	errGeoSuperseded   = errors.New("IP database update canceled: applied download route or sources changed")
	errGeoEngineClosed = errors.New("IP database update canceled: selected connection stopped")
)

// geoUpdate identifies one store reservation, including all of its transport
// work. Apply replaces it under d.mu before any superseded files can publish.
type geoUpdate struct {
	ctx       context.Context
	cancel    context.CancelCauseFunc
	engineCtx context.Context
	close     func()
}

func geoDownloadID(c *model.Config) string {
	return geosrs.DownloadRouteID(c)
}

func geoDownloadChanged(prev, next *model.Config) bool {
	return geosrs.DownloadChanged(prev, next)
}

func (d *Daemon) cancelGeoUpdateLocked(cause error) {
	if a := d.geoUpdate; a != nil {
		a.cancel(cause)
		d.geoUpdate = nil
	}
}

func (d *Daemon) geoUpdateErrorLocked(a *geoUpdate) error {
	if err := context.Cause(a.ctx); err != nil {
		return err
	}
	if d.closed || d.runCtx != nil && d.runCtx.Err() != nil {
		return context.Canceled
	}
	if d.geoUpdate != a {
		return errGeoSuperseded
	}
	if a.engineCtx != nil && a.engineCtx.Err() != nil {
		return errGeoEngineClosed
	}
	return nil
}

// openGeoClientLocked binds HTTP to one applied attempt. A disabled profile
// ID can name a compiler-generated relay; never use that relay or its selector.
func (d *Daemon) openGeoClientLocked(a *geoUpdate, cfg *model.Config) (*http.Client, error) {
	if err := d.geoUpdateErrorLocked(a); err != nil {
		return nil, err
	}
	base := d.geoStore.Client
	if geosrs.DownloadRouteID(cfg) == "" {
		client, closeClient := geosrs.NewDirectClient(a.ctx, base)
		a.close = closeClient
		return client, nil
	}
	route, err := cfg.GeoIPDownloadRoute()
	if err != nil {
		return nil, err
	}
	var (
		out    adapter.Outbound
		engCtx context.Context
		bound  bool
	)
	if route.Subscription != nil {
		out, engCtx, err = d.geoSubscriptionOutboundLocked(route.Subscription)
	} else {
		out, engCtx, bound, err = d.geoConnectionOutboundLocked(route.Connection)
	}
	if err != nil {
		return nil, err
	}

	// Use configured trust roots, never the default client's proxy/dial hooks.
	dnsCfg := geosrs.DNSConfig(cfg.DNS, bound)
	dnsCfg.Log = d.log
	if tr, ok := base.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
		dnsCfg.TLSRoots = tr.TLSClientConfig.RootCAs
	}
	client, closeClient := geosrs.NewOutboundClient(a.ctx, engCtx, out, bound, dnsCfg, base.Timeout)
	a.engineCtx = engCtx
	stopEngine := context.AfterFunc(engCtx, func() { a.cancel(errGeoEngineClosed) })
	a.close = func() { stopEngine(); closeClient() }
	return client, nil
}

func (d *Daemon) geoConnectionOutboundLocked(cn *model.Connection) (adapter.Outbound, context.Context, bool, error) {
	if cn.Disabled {
		return nil, nil, false, fmt.Errorf("GeoIP download connection %q is disabled", cn.ID)
	}
	out, engCtx, ok := d.geoDownloadOutboundLocked(cn.ID)
	if !ok {
		return nil, nil, false, fmt.Errorf("GeoIP download connection %q is not running", cn.ID)
	}
	bound := cn.Type == model.ConnSingBox && cn.Outbound["type"] == model.TargetDirect
	if out.Tag() != cn.ID || (out.Type() == model.TargetDirect) != bound || out.Type() == model.TargetBlock ||
		out.Type() == "selector" || out.Type() == "urltest" || !slices.Contains(out.Network(), N.NetworkTCP) {
		return nil, nil, false, fmt.Errorf("GeoIP download connection %q is not a running standalone TCP exit", cn.ID)
	}
	return out, engCtx, bound, nil
}

func (d *Daemon) geoSubscriptionOutboundLocked(sub *model.Subscription) (adapter.Outbound, context.Context, error) {
	if sub.Disabled {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q is disabled", sub.ID)
	}
	if sub.SelectionRequired {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q requires selecting a connection", sub.ID)
	}
	tag := compile.SubscriptionTagPrefix + sub.ID
	out, engCtx, ok := d.geoDownloadOutboundLocked(tag)
	if !ok {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q is not running", sub.ID)
	}
	group, ok := out.(adapter.OutboundGroup)
	if !ok || out.Tag() != tag || group.Type() != "selector" {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q is not a running selector", sub.ID)
	}
	selectedOut := group.Selected(N.NetworkTCP)
	if selectedOut == nil {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q has no active exit", sub.ID)
	}
	selected := selectedOut.Tag()
	if selected == "" || selected == model.TargetBlock || !slices.Contains(group.All(), selected) {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q has no active exit", sub.ID)
	}
	memberOut, memberCtx, ok := d.geoDownloadOutboundLocked(selected)
	if !ok || memberCtx != engCtx || memberOut.Tag() != selected ||
		memberOut.Type() == model.TargetDirect || memberOut.Type() == model.TargetBlock ||
		memberOut.Type() == "selector" || memberOut.Type() == "urltest" ||
		!slices.Contains(memberOut.Network(), N.NetworkTCP) {
		return nil, nil, fmt.Errorf("GeoIP download subscription %q active exit %q is not a running TCP exit", sub.ID, selected)
	}
	return memberOut, engCtx, nil
}

// geoDownloadOutboundLocked exposes only the selected outbound of a ready runtime.
func (d *Daemon) geoDownloadOutboundLocked(tag string) (adapter.Outbound, context.Context, bool) {
	if d.apply.isStartupBlockedLocked() || d.apply.rollbackPendingLocked() != nil || d.dependenciesPending {
		return nil, nil, false
	}
	return d.eng.Outbound(tag)
}
