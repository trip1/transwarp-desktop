package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Nebula's DNS can be a routed WireGuard address, not the lighthouse itself.
func (a *routePlan) gatewayRoutes(lan, mesh []netip.Prefix, self netip.Addr) error {
	bad := errors.New("failover needs disjoint private LAN routes via one enrolled gateway")
	a.LAN = lan
	for i, l := range lan {
		if !l.Addr().Is4() || l.Contains(self) || l.Contains(a.Hub) || slices.ContainsFunc(mesh, l.Overlaps) || slices.ContainsFunc(lan[:i], l.Overlaps) {
			return bad
		}
		count := 0
		for _, r := range a.Routes {
			if l.Overlaps(r) {
				if r != l {
					return bad
				}
				count++
			}
		}
		if count != 1 {
			return bad
		}
		if len(a.WG.Peers) > 0 {
			a.Primary = a.Hub.String()
			for j, p := range a.WG.Peers {
				if j != a.HubPeer && slices.ContainsFunc(p.AllowedIPs, l.Overlaps) {
					return bad
				}
			}
		} else {
			for _, r := range a.Neb.Routes {
				if r.CIDR == l.String() {
					if a.Primary != "" && a.Primary != r.Via {
						return bad
					}
					a.Primary = r.Via
				}
			}
		}
	}
	if len(a.WG.Peers) == 0 && !a.lighthouse(a.Primary) {
		return bad
	}
	return nil
}

func (a routePlan) lighthouse(ip string) bool {
	addr, e := netip.ParseAddr(ip)
	overlay, _ := netip.ParsePrefix(a.Neb.IP)
	return e == nil && addr.Is4() && overlay.Contains(addr) && addr != overlay.Addr() && slices.ContainsFunc(a.Neb.Lighthouses, func(h nebLighthouse) bool { return h.IP == ip })
}

func (a routePlan) peer(ip string) (wgtypes.Key, bool) {
	var key wgtypes.Key
	for i, p := range a.WG.Peers {
		if !slices.ContainsFunc(p.AllowedIPs, func(r netip.Prefix) bool { return r.String() == ip+"/32" }) {
			continue
		}
		k, e := wgtypes.ParseKey(p.PublicKey)
		if i == a.HubPeer || e != nil || k == (wgtypes.Key{}) || key != (wgtypes.Key{}) || p.Endpoint == "" {
			return wgtypes.Key{}, false
		}
		for j, other := range a.WG.Peers {
			if pk, _ := wgtypes.ParseKey(other.PublicKey); j != i && pk == k {
				return wgtypes.Key{}, false
			}
		}
		key = k
	}
	return key, key != (wgtypes.Key{})
}

type gateway struct {
	routePlan
	apply                   func(string) error
	certified               func(string) bool
	standby, policy         string
	last, confirmed, missed time.Time
	failures, recovery      int
	active                  bool
}

// Adding an exact AllowedIP transfers ownership without replacing other prefixes,
// peer endpoints, keys or the kernel routes (including the two probe paths).
func (g *gateway) wireguard(configure func(string, wgtypes.Config) error) func(string) error {
	return func(ip string) error {
		key, ok := g.peer(ip)
		if ip == g.Primary {
			var err error
			key, err = wgtypes.ParseKey(g.WG.Peers[g.HubPeer].PublicKey)
			ok = err == nil
		}
		if !ok {
			return errors.New("missing gateway peer")
		}
		p := wgtypes.PeerConfig{PublicKey: key, UpdateOnly: true}
		for _, r := range g.LAN {
			p.AllowedIPs = append(p.AllowedIPs, *ipnet(r))
		}
		return configure(wgIface, wgtypes.Config{Peers: []wgtypes.PeerConfig{p}})
	}
}

func (a routePlan) via(ip string) nebProfile {
	p := a.Neb
	p.Routes = slices.Clone(p.Routes)
	for i, r := range p.Routes {
		dst, _ := netip.ParsePrefix(r.CIDR)
		if slices.Contains(a.LAN, dst) {
			p.Routes[i].Via = ip
		}
	}
	return p
}

func (g *gateway) ticks(rs *runState) <-chan time.Time {
	if g.Primary == "" {
		return nil
	}
	rs.Gateway = "primary only"
	return time.Tick(10 * time.Second)
}

type gatewayReply struct {
	Role, Primary, Standby, Client, Policy string
	LAN                                    []string `json:"lan_routes"`
	Ready                                  *bool
}

const gatewayPath = "/v1/mesh/gateway"

func (g *gateway) probe(ctx context.Context, rs runState, ip, role string) (gatewayReply, bool) {
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, diagnosticTunnel{}, rs), 3*time.Second)
	defer cancel()
	var r gatewayReply
	b, err := hubCall(ctx, ip, "GET", gatewayPath, nil)
	if err != nil {
		_, httpError := err.(hubError)
		return r, role == "primary" && !httpError && g.standby != ""
	}
	if json.Unmarshal(b, &r) != nil || r.Role != role || r.Ready == nil || r.Client != rs.MeshIP || r.Primary != g.Primary || r.Standby == r.Primary || r.Standby == r.Client || len(r.Policy) != 64 || strings.ToLower(r.Policy) != r.Policy || len(r.LAN) != len(g.LAN) {
		return r, false
	}
	if _, err := hex.DecodeString(r.Policy); err != nil {
		return r, false
	}
	for _, l := range g.LAN {
		if !slices.Contains(r.LAN, l.String()) {
			return r, false
		}
	}
	if g.standby != "" && (g.standby != r.Standby || g.policy != r.Policy) {
		return r, false
	}
	if len(g.WG.Peers) > 0 {
		_, ok := g.peer(r.Standby)
		return r, ok
	}
	return r, g.lighthouse(r.Standby)
}

func (g *gateway) check(ctx context.Context, rs runState, now time.Time) bool {
	if !now.Before(g.ValidUntil) || now.Before(g.last) || !g.last.IsZero() && (now.Sub(g.last) > 25*time.Second || now.Sub(g.confirmed) >= 5*time.Minute) {
		return false
	}
	p, ok := g.probe(ctx, rs, g.Primary, "primary")
	if !ok {
		return false
	}
	healthy := p.Ready != nil && *p.Ready
	if g.standby == "" {
		if !healthy {
			return false
		}
		g.standby, g.policy = p.Standby, p.Policy
	}
	b, ok := g.probe(ctx, rs, g.standby, "standby")
	if !ok || !*b.Ready || len(g.WG.Peers) == 0 && (g.certified == nil || !g.certified(g.standby)) {
		return false
	}
	g.last = now
	if healthy {
		g.confirmed = now
		g.failures = 0
		g.recovery++
	} else {
		g.recovery = 0
		g.failures++
	}
	return true
}

func (g *gateway) disarm() {
	*g = gateway{routePlan: g.routePlan, apply: g.apply, certified: g.certified}
}

func (g *gateway) poll(ctx context.Context, rs *runState, now time.Time) error {
	valid := ctx.Err() == nil && g.check(ctx, *rs, now) && ctx.Err() == nil
	if valid {
		if g.failures == 1 {
			g.missed = now
		} else if g.recovery == 1 && !g.missed.IsZero() {
			ms := now.Sub(g.missed).Milliseconds()
			rs.PrimaryRecoveryMS = &ms
			g.missed = time.Time{}
			writeState(*rs)
		}
	}
	return g.update(rs, valid)
}

func (g *gateway) update(rs *runState, valid bool) error {
	was := g.active
	if !valid {
		g.disarm()
	} else if g.failures >= 3 {
		g.active = true
	} else if g.recovery >= 3 {
		g.active = false
	}
	ip, status := g.Primary, "primary only"
	if g.active {
		ip, status = g.standby, "standby "+g.standby
	} else if g.standby != "" {
		status = "primary · armed " + g.standby
	}
	if was != g.active {
		if err := g.apply(ip); err != nil {
			if !g.active {
				return err
			}
			if rollback := g.apply(g.Primary); rollback != nil {
				return errors.Join(err, rollback)
			}
			g.disarm()
			status = "primary only (switch failed)"
		}
	}
	if rs.Gateway != status {
		rs.Gateway = status
		writeState(*rs)
	}
	return nil
}
