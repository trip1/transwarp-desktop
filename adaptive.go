package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type measurement struct{ Mean, Jitter, Loss, Download float64 }

func challenge(mode string, a, b measurement) (bool, string) {
	weight := 2.0
	switch mode {
	case "interactive", "gaming":
		weight = 4
	case "balanced", "bulk":
	default:
		return false, "unknown workload"
	}
	cost := func(m measurement) float64 { return m.Mean + weight*m.Jitter + 5*m.Loss }
	for _, m := range []measurement{a, b} {
		if !(m.Mean >= 0 && m.Jitter >= 0 && m.Loss >= 0 && m.Loss <= 100 && cost(m) <= math.MaxFloat64) {
			return false, "invalid hub timing"
		}
		if mode == "bulk" && !(m.Download > 0 && m.Download <= math.MaxFloat64 && m.Loss <= 5) {
			return false, "need two measured downloads with ≤5% probe failures"
		}
	}
	x, y, unit := cost(a), cost(b), "ms cost"
	delta := x - y
	if mode == "bulk" {
		x, y, unit = a.Download, b.Download, "Mbps"
		delta = y - x
	}
	return delta >= 5 && delta >= x/5, fmt.Sprintf("%.2f vs %.2f %s; switch requires 20%% and 5", x, y, unit)
}

// Only the opt-in, five-request Astrometrics probe writes these boot-local records.
type observation struct {
	measurement
	At                    int64
	Replies               int
	Profile, Network, Hub string
}
type selection struct {
	observation
	name, hubName, winnerPath, enrollment string
	publicID, authority, kind             string
	lan                                   bool
}

func observationPath(name string) string {
	return filepath.Join(runDir, "adaptive-"+bridgeID(name)+".json")
}

func profileID(s saved, c routing) string {
	if c.Mode != "away" || c.Auto || c.Trust != "" || c.Failover || len(c.Sites) > 0 || c.Travel != "" || c.From != "" || c.To != "" || c.Alternate != "" || c.Grants == nil {
		return ""
	}
	b, err := json.Marshal([]any{s, c})
	if err != nil {
		return ""
	}
	return bridgeID(string(b))
}

func networkID(n network) string {
	if n.ID == "" || len(n.underlay) == 0 {
		return ""
	}
	return bridgeID(n.ID + "/" + strings.Join(n.underlay, "/"))
}

// Only explicit commands inspect this cache. A return to a previously seen
// network must not resurrect evidence invalidated by an observed change.
func adaptiveNetwork(ctx context.Context) (network, error) {
	n, err := currentNetwork(ctx, true)
	id := networkID(n)
	if err != nil {
		id = ""
	}
	paths, e := filepath.Glob(filepath.Join(runDir, "adaptive-*.json"))
	if e != nil {
		return n, e
	}
	for _, path := range paths {
		b, e := os.ReadFile(path)
		var o observation
		if id == "" || e != nil || json.Unmarshal(b, &o) != nil || o.Network != id {
			if e := os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) {
				return n, e
			}
		}
	}
	if id == "" {
		return n, errors.New("unknown adaptive underlay")
	}
	return n, nil
}

// The hub advertises its own WG public key over both authenticated tunnels.
func (x *selection) verifyDirectory(d directory, raw []byte, r runState) error {
	var flags struct{ Self struct{ Admin, Peers *bool } }
	s := d.Self
	if json.Unmarshal(raw, &flags) != nil || flags.Self.Admin == nil || s.Admin || flags.Self.Peers == nil ||
		!*flags.Self.Peers || !s.Shields || s.Profile != "" || s.AdminUntil != "" || len(s.ServiceGrants) > 0 {
		return errors.New("adaptive needs ordinary peering clients without admin or special grants")
	}
	found := false
	for _, dev := range d.Devices {
		if dev.MeshIP != r.HubIP {
			continue
		}
		k, err := wgtypes.ParseKey(dev.PublicKey)
		if found || dev.Kind != "node" || dev.Name != x.hubName || err != nil || k == (wgtypes.Key{}) {
			return errors.New("ambiguous directory hub")
		}
		id := bridgeID(dev.PublicKey)
		if x.Hub != "" && x.Hub != id {
			return errors.New("directory hub key changed")
		}
		x.Hub = id
		found = true
	}
	if !found {
		return errors.New("hub key unavailable")
	}
	return nil
}

func candidate(name string, n network) (selection, routing, routePlan, error) {
	var x selection
	var a routePlan
	s, key, err := loadProfile(name)
	if err != nil {
		return x, routing{}, a, err
	}
	c, err := readRouting(s, key, "")
	if err != nil {
		return x, c, a, err
	}
	x.name, x.Profile, x.Network, x.enrollment = name, profileID(s, c), networkID(n), c.Enrollment
	g := c.Grants
	bad := errors.New("need fixed Away with current --refresh, ordinary peer routes and no exit or special grants")
	if x.Profile == "" || s.MeshIP == "" || len(key) == 0 || g.LAN == nil || g.Exit == nil || *g.Exit || g.Routing == nil ||
		g.Routing.LAN == nil || !*g.LAN && len(g.Routing.LAN) > 0 || g.ExpiresAt != nil && !g.ExpiresAt.After(time.Now()) {
		return x, c, a, bad
	}
	if (s.ExpiresAt == nil) != (g.ExpiresAt == nil) {
		return x, c, a, bad
	}
	if s.ExpiresAt != nil {
		until, e := time.Parse(time.RFC3339, *s.ExpiresAt)
		if e != nil || !until.Equal(*g.ExpiresAt) {
			return x, c, a, bad
		}
	}
	a, err = planRoutes(s, c, n)
	if err != nil {
		return x, c, a, err
	}
	x.kind, x.lan = s.Kind, *g.LAN
	mesh := netip.PrefixFrom(a.Hub, 16).Masked()
	overlay := nebOverlay(a.Hub)
	for _, raw := range g.Routing.LAN {
		l, _ := netip.ParsePrefix(raw)
		if l.Overlaps(mesh) || l.Overlaps(overlay) || !slices.Contains(a.Routes, l) {
			return x, c, a, bad
		}
	}
	if s.Kind == "wireguard" {
		pk, e := wgtypes.ParseKey(strings.TrimSpace(string(key)))
		if e != nil || pk == (wgtypes.Key{}) || len(a.WG.Address) != 1 || a.WG.Address[0].Bits() != 32 || len(a.WG.DNS) != 1 {
			return x, c, a, bad
		}
		x.publicID = bridgeID(pk.PublicKey().String())
		p := a.WG.Peers[a.HubPeer]
		x.authority = bridgeID(p.PublicKey)
		x.hubName, x.Hub = p.Name, x.authority
		b := mesh.Addr().As4()
		b[2] = 200
		clients := netip.PrefixFrom(netip.AddrFrom4(b), 21)
		if p.Name == "" || !clients.Contains(a.WG.Address[0].Addr()) || !slices.Equal(g.Routing.Mesh, []string{a.Hub.String() + "/32", clients.String(), overlay.String()}) {
			return x, c, a, bad
		}
		for i, peer := range a.WG.Peers {
			if i != a.HubPeer {
				for _, l := range peer.AllowedIPs {
					if !mesh.Contains(l.Addr()) || clients.Contains(l.Addr()) {
						return x, c, a, bad
					}
				}
			}
		}
	} else {
		p := a.Neb
		b := a.Hub.As4()
		b[1]++
		via := netip.AddrFrom4(b).String()
		if len(p.Lighthouses) == 0 || p.Lighthouses[0].IP != via || p.Lighthouses[0].Name == "" || len(p.Exits) > 0 ||
			!slices.Equal(g.Routing.Mesh, []string{mesh.String()}) || len(p.Routes) != 1+len(g.Routing.LAN) {
			return x, c, a, bad
		}
		x.hubName = p.Lighthouses[0].Name
		for _, r := range p.Routes {
			if r.Via != via || r.CIDR != mesh.String() && !slices.Contains(g.Routing.LAN, r.CIDR) {
				return x, c, a, bad
			}
		}
		leaf, _, e := cert.UnmarshalCertificateFromPEM([]byte(p.CertPEM))
		pool, ce := cert.NewCAPoolFromPEM([]byte(p.CAPEM))
		raw, _, curve, ke := cert.UnmarshalPrivateKeyFromPEM(key)
		if e != nil || ce != nil || ke != nil || leaf.Name() != name || leaf.VerifyPrivateKey(curve, raw) != nil ||
			len(leaf.UnsafeNetworks()) != 0 || !slices.Equal(leaf.Groups(), []string{"client"}) || len(leaf.Networks()) == 0 ||
			leaf.Networks()[0].String() != p.IP || leaf.Networks()[0].Masked() != overlay {
			return x, c, a, bad
		}
		x.authority = bridgeID(p.CAPEM)
		x.publicID = bridgeID(base64.StdEncoding.EncodeToString(leaf.PublicKey()))
		if _, err := pool.VerifyCertificate(time.Now(), leaf); err != nil {
			return x, c, a, errors.New("invalid or expired Nebula certificate")
		}
	}
	return x, c, a, nil
}

var checkDisconnected = func() error {
	links, err := netlink.LinkList()
	if err != nil {
		return err
	}
	for _, l := range links {
		if l.Attrs().Name == wgIface || l.Attrs().Name == nebIface {
			return errors.New("tunnel interface still present")
		}
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(fam)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if r.Protocol == strictProtocol || r.Table == strictTable || r.Table == srcTable || r.Table == fwmark || r.Priority == 32759 || r.Priority == 32760 {
				return errors.New("tunnel routing policy still present")
			}
		}
	}
	return nil
}

func selectAdaptive(ctx context.Context, args []string) (*selection, error) {
	if err := checkDisconnected(); err != nil {
		return nil, err
	}
	n, err := adaptiveNetwork(ctx)
	if err != nil {
		return nil, err
	}
	var pair [2]selection
	var first *routingGrants
	var hub netip.Addr
	for i := range pair {
		x, c, a, err := candidate(args[i], n)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			first, hub = c.Grants, a.Hub
		} else if x.kind == pair[0].kind || a.Hub != hub || x.hubName != pair[0].hubName || x.lan != pair[0].lan ||
			!slices.Equal(c.Grants.Routing.LAN, first.Routing.LAN) || c.Grants.Routing.DNS != first.Routing.DNS ||
			(c.Grants.ExpiresAt == nil) != (first.ExpiresAt == nil) || c.Grants.ExpiresAt != nil && !c.Grants.ExpiresAt.Equal(*first.ExpiresAt) {
			return nil, errors.New("need one WireGuard and one Nebula enrollment with matching hub and LAN policy")
		}
		b, err := os.ReadFile(observationPath(x.name))
		o := observation{measurement: measurement{Mean: -1, Jitter: -1, Loss: -1}}
		if err != nil || json.Unmarshal(b, &o) != nil || o.Profile != x.Profile || o.Network != x.Network || o.Hub == "" ||
			x.Hub != "" && o.Hub != x.Hub || o.Mean < 0 || o.Jitter < 0 || o.Replies < 2 || o.Replies > 5 ||
			o.Loss != float64(5-o.Replies)*20 || o.At > time.Now().UnixMilli() ||
			time.Since(time.UnixMilli(o.At)) > 15*time.Minute {
			return nil, fmt.Errorf("%s needs fresh diagnostics --adaptive on this network", safe(x.name))
		}
		x.observation = o
		pair[i] = x
	}
	if pair[0].Hub != pair[1].Hub {
		return nil, errors.New("different hub keys")
	}
	ids := []string{pair[0].enrollment, pair[1].enrollment}
	slices.Sort(ids)
	path := filepath.Join(runDir, "winner-"+bridgeID(ids[0]+ids[1]+args[2]+pair[0].Network))
	prev, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if string(prev) == pair[1].enrollment {
		pair[0], pair[1] = pair[1], pair[0]
	}
	swap, why := challenge(args[2], pair[0].measurement, pair[1].measurement)
	winner := pair[0]
	if swap {
		winner = pair[1]
	}
	winner.winnerPath = path
	fmt.Printf("Hub only; peer sets differ. %s vs %s: %s. Starting %s. Manual: transwarp up NAME\n", safe(pair[0].name), safe(pair[1].name), why, safe(winner.name))
	return &winner, nil
}

func (a *activeRouting) started() {
	if a.choice != nil {
		if err := writeSecret(a.choice.winnerPath, []byte(a.choice.enrollment)); err != nil {
			fmt.Fprintln(os.Stderr, "adaptive history:", err)
		}
		a.choice = nil
	}
}
