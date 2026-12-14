package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type routingGrants struct {
	sites     []site
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LAN       *bool      `json:"lan"`
	Exit      *bool      `json:"exit"`
	Routing   *struct {
		Mesh []string `json:"mesh_routes"`
		LAN  []string `json:"lan_routes"`
		DNS  string   `json:"filtered_dns"`
	} `json:"routing"`
}

type routing struct {
	Travel, From, To                   string
	Sites                              []site `json:",omitempty"`
	Mode, Enrollment, Trust, Alternate string
	Auto, Failover                     bool
	Grants                             *routingGrants
	Updated                            time.Time
}

type network struct {
	underlay []string
	Links    map[netip.Prefix]string
	ID       string
	Routes   []netip.Prefix
}

type routePlan struct {
	underlay         []string
	Travel, From, To string
	Sites            []site
	Mode, Exit       string
	Routes           []netip.Prefix
	Hub, DNS         netip.Addr
	WG               wgConf
	Neb              nebProfile
	Primary          string
	LAN              []netip.Prefix
	HubPeer          int
	ValidUntil       time.Time
}

func (a routePlan) String() string {
	exit := "split"
	if a.Exit != "" {
		exit = "IPv4 via " + a.Exit + ", IPv6 tunnel or blocked"
	}
	if a.Primary != "" {
		exit += " · LAN failover via " + a.Primary + " (primary)"
	}
	scope := "~mesh"
	if a.Travel != "" {
		exit += " · router " + a.Travel + " from " + a.From + " to " + a.To
	}
	for _, v := range a.Sites {
		exit += " · " + v.Name + " " + v.CIDR + " via " + v.Router
		if v.Domain != "" {
			scope += " ~" + v.Domain
		}
	}
	if a.Mode == "privacy" {
		scope = "exclusive static DNS required"
	}
	if a.Mode == "emergency" && a.Exit == "" {
		exit += " · pinned alternate UDP"
	}
	return fmt.Sprintf("Smart Routing: %s · %s · routes %v · DNS %s (%s)", a.Mode, exit, a.Routes, a.DNS, scope)
}

func privateRoute(p netip.Prefix) bool {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
		return false
	}
	for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		b := netip.MustParsePrefix(block)
		if b.Bits() <= p.Bits() && b.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func covers(routes []netip.Prefix, p netip.Prefix) bool {
	return slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) })
}

// Nebula enrollment returns the control mesh address; the certificate and
// directory use its overlay counterpart. Preserve the saved enrollment ID.
func (s saved) matchesIP(ip, hub string) bool {
	if s.MeshIP == ip {
		return true
	}
	addr, _ := netip.ParseAddr(s.MeshIP)
	h, _ := netip.ParseAddr(hub)
	if s.Kind != "nebula" || !addr.Is4() || !h.Is4() || !netip.PrefixFrom(h, 16).Contains(addr) {
		return false
	}
	b := addr.As4()
	b[1]++
	return netip.AddrFrom4(b).String() == ip
}

func planRoutes(s saved, c routing, n network) (a routePlan, err error) {
	bad := errors.New("invalid enrollment routes or hub; renew and re-enroll")
	if s.ExpiresAt != nil {
		exp, e := time.Parse(time.RFC3339, *s.ExpiresAt)
		if e != nil || !exp.After(time.Now()) {
			return a, errors.New("expired or invalid enrollment; renew first")
		}
	}
	a.Mode = c.Mode
	if c.Auto {
		if c.Trust == "" || c.Mode != "away" && c.Mode != "home" {
			return a, errors.New("automatic transitions require home or away and --trust-current")
		}
		a.Mode = "away"
		if n.ID == c.Trust {
			a.Mode = "home"
		}
	}
	switch a.Mode {
	case "home":
		if c.Trust == "" || c.Trust != n.ID {
			return a, errors.New("not on trusted network; select away or pin home with --trust-current")
		}
	case "away", "gaming", "battery", "hotel":
	case "full", "privacy":
		a.Exit = "hub"
	case "emergency":
		if c.Alternate == "" {
			return a, errors.New("specify --alternate with an enrolled secondary UDP endpoint or Nebula exit")
		}
	default:
		return a, errors.New("unknown routing mode")
	}
	if c.Alternate != "" && a.Mode != "emergency" {
		return a, errors.New("--alternate requires emergency")
	}
	g := c.Grants
	var mesh, lan []netip.Prefix
	if g != nil {
		if age := time.Since(c.Updated); age < 0 || age > 24*time.Hour {
			return a, errors.New("stale directory; refresh routing from the enrolled tunnel with --refresh")
		}
		if g.Routing == nil || len(g.Routing.Mesh) == 0 {
			return a, errors.New("directory has no mesh routes; use enrolled routes instead")
		}
		for i, list := range [][]string{g.Routing.Mesh, g.Routing.LAN} {
			for _, raw := range list {
				r, e := netip.ParsePrefix(raw)
				if e != nil || !privateRoute(r) || raw != r.String() {
					return a, errors.New("unsafe directory prefix; refresh after correcting hub configuration")
				}
				if i == 0 {
					mesh = append(mesh, r)
				} else {
					if g.LAN == nil || !*g.LAN && (!r.Addr().Is4() || r.Bits() != 32) {
						return a, errors.New("directory route exceeds LAN grant")
					}
					lan = append(lan, r)
				}
			}
		}
	}
	var self netip.Addr
	switch s.Kind {
	case "wireguard":
		w, e := parseWG(s.Config)
		if e != nil || len(w.DNS) == 0 {
			return a, bad
		}
		self = w.Address[0].Addr()
		a.Hub = w.DNS[0]
		h := w.hub()
		hub := &w.Peers[h]
		if a.Mode == "emergency" {
			ep, e := netip.ParseAddrPort(c.Alternate)
			if len(s.Endpoints) < 2 || e != nil || ep.Port() == 0 || !ep.Addr().IsGlobalUnicast() || !slices.Contains(s.Endpoints[1:], c.Alternate) || c.Alternate == s.Endpoints[0] || c.Alternate == hub.Endpoint {
				return a, errors.New("choose a different enrolled numeric UDP endpoint from the ladder")
			}
			hub.Endpoint = c.Alternate
		}
		if a.Exit != "" && !slices.Contains(hub.AllowedIPs, netip.MustParsePrefix("0.0.0.0/0")) {
			return a, errors.New("hub exit not enrolled; request exit and re-enroll")
		}
		for i := range w.Peers {
			peer := &w.Peers[i]
			orig := peer.AllowedIPs
			peer.AllowedIPs = nil
			for _, r := range orig {
				if r.Bits() == 0 {
					if i != h {
						return a, bad
					}
					if a.Exit != "" {
						peer.AllowedIPs = append(peer.AllowedIPs, r)
					}
					continue
				}
				if !privateRoute(r) || i != h && (!r.IsSingleIP() || r.Contains(a.Hub)) {
					return a, bad
				}
				if i == h && len(mesh) > 0 {
					continue
				}
				if a.Mode == "home" && i == h && !r.Contains(a.Hub) && !r.Contains(self) {
					continue
				}
				peer.AllowedIPs = append(peer.AllowedIPs, r)
			}
			if i == h && len(mesh) > 0 {
				for _, r := range mesh {
					if !r.Contains(a.Hub) && !r.Contains(self) && !slices.Contains(orig, r) && !r.IsSingleIP() && (!a.Hub.Is4() || r != nebOverlay(a.Hub)) {
						return a, errors.New("unrelated mesh range; verify the directory or use enrolled routes")
					}
					for _, l := range lan {
						if r.Overlaps(l) {
							return a, errors.New("directory LAN overlaps overlay")
						}
					}
				}
				peer.AllowedIPs = append(peer.AllowedIPs, mesh...)
				if a.Mode != "home" {
					peer.AllowedIPs = append(peer.AllowedIPs, lan...)
				}
				for _, r := range peer.AllowedIPs {
					if !covers(orig, r) {
						return a, errors.New("directory exceeds enrolled WireGuard routes; re-enroll")
					}
				}
			}
			for _, r := range peer.AllowedIPs {
				if r.Bits() > 0 && !slices.Contains(a.Routes, r) {
					a.Routes = append(a.Routes, r)
				}
			}
		}
		if a.Exit == "" && !covers(hub.AllowedIPs, netip.PrefixFrom(a.Hub, 32)) {
			return a, errors.New("missing split routes; use --refresh while connected through the enrolled hub exit")
		}
		a.WG = w
		a.HubPeer = h
	case "nebula":
		var p nebProfile
		if json.Unmarshal(s.Nebula, &p) != nil {
			return a, bad
		}
		addr, e := netip.ParsePrefix(p.IP)
		if e != nil || !addr.Addr().Is4() || !privateRoute(addr.Masked()) {
			return a, bad
		}
		self = addr.Addr()
		a.Hub, _ = netip.ParseAddr(p.DNS)
		a.Routes = append(a.Routes, addr.Masked())
		if p.IP6 != "" {
			v, e := netip.ParsePrefix(p.IP6)
			if e != nil || !v.Addr().Is6() || !privateRoute(v.Masked()) {
				return a, bad
			}
			a.Routes = append(a.Routes, v.Masked())
		}
		if a.Mode == "emergency" {
			a.Exit = c.Alternate
		}
		if a.Exit != "" {
			ip, e := p.exitIP(a.Exit)
			primary, _ := p.exitIP("hub")
			via, _ := netip.ParseAddr(ip)
			if e != nil || !addr.Contains(via) || via == self || a.Mode == "emergency" && ip == primary {
				return a, errors.New("choose an enrolled exit (a non-hub exit for emergency), or renew exit access")
			}
			a.Exit = ip
		}
		overlay := a.Routes
		routes := p.Routes
		p.Routes = nil
		for _, r := range routes {
			dst, e := netip.ParsePrefix(r.CIDR)
			via, _ := netip.ParseAddr(r.Via)
			if e != nil || !addr.Contains(via) || via == self {
				return a, bad
			}
			if r.CIDR == "0.0.0.0/0" {
				if a.Exit != "" {
					p.Routes = append(p.Routes, r)
				}
				continue
			}
			if !privateRoute(dst) {
				return a, bad
			}
			if g != nil && !covers(mesh, dst) && !covers(lan, dst) && !dst.Contains(a.Hub) {
				return a, errors.New("Nebula route not in current grants; renew enrollment")
			}
			if a.Mode == "home" && !dst.Contains(a.Hub) && !covers(mesh, dst) {
				// Rank only enrolled LANs, before Home drops their tunnel routes.
				if (g == nil || *g.LAN && covers(lan, dst)) && !slices.ContainsFunc(overlay, dst.Overlaps) && !slices.ContainsFunc(mesh, dst.Overlaps) && !slices.Contains(p.preferred, dst) {
					p.preferred = append(p.preferred, dst)
				}
				continue
			}
			a.Routes = append(a.Routes, dst)
			p.Routes = append(p.Routes, r)
		}
		if !covers(a.Routes, netip.PrefixFrom(a.Hub, 32)) {
			return a, bad
		}
		a.Neb = p
	default:
		return a, bad
	}
	if !self.Is4() || !self.IsPrivate() || !a.Hub.Is4() || !a.Hub.IsPrivate() || a.Hub == self || s.MeshIP != "" && !s.matchesIP(self.String(), a.Hub.String()) {
		return a, bad
	}
	if g != nil && a.Exit != "" && (g.Exit == nil || !*g.Exit) {
		return a, errors.New("directory does not authorize exit")
	}
	if len(c.Sites) > 0 || c.Travel != "" || c.From != "" || c.To != "" {
		if err := a.federate(s, c, n, lan); err != nil {
			return a, err
		}
	}
	if c.Failover || len(c.Sites) > 0 {
		a.ValidUntil = c.Updated.Add(24 * time.Hour)
		if s.ExpiresAt != nil {
			exp, _ := time.Parse(time.RFC3339, *s.ExpiresAt)
			if exp.Before(a.ValidUntil) {
				a.ValidUntil = exp
			}
		}
		if g != nil && g.ExpiresAt != nil && g.ExpiresAt.Before(a.ValidUntil) {
			a.ValidUntil = *g.ExpiresAt
		}
		if !time.Now().Before(a.ValidUntil) {
			return a, errors.New("routing approval expired")
		}
	}
	if c.Failover {
		if c.Mode != "away" || c.Auto || g == nil || g.LAN == nil || !*g.LAN || len(lan) == 0 || s.MeshIP != self.String() {
			return a, errors.New("--failover requires fixed away with --refresh and full LAN access")
		}
		if err := a.gatewayRoutes(lan, mesh, self); err != nil {
			return a, err
		}
	}
	a.DNS = a.Hub
	if a.Mode == "privacy" {
		if g == nil || g.LAN == nil || !*g.LAN || g.Routing == nil {
			return a, errors.New("privacy needs --refresh with LAN, exit and operator configured filtered_dns")
		}
		dns, _ := netip.ParseAddr(g.Routing.DNS)
		if !dns.Is4() || !dns.IsPrivate() || dns == self || !covers(lan, netip.PrefixFrom(dns, 32)) {
			return a, errors.New("configure filtered_dns inside a granted LAN on the hub")
		}
		a.DNS = dns
	}
	if a.Exit == "" {
		for _, r := range a.Routes {
			for _, local := range n.Routes {
				if local.Bits() > 0 && local.Overlaps(r) {
					return a, fmt.Errorf("%s overlaps visited %s; refusing split tunnel to prevent local impersonation; change networks or use an authorized full exit", r, local)
				}
			}
		}
	}
	return a, nil
}

// A pinned NetworkManager connection AND its IPv4 gateway's link identity.
// Missing or ambiguous identity is never a match.
var currentNetwork = func(ctx context.Context, trust bool) (network, error) {
	var n network
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return n, err
	}
	n.Links = make(map[netip.Prefix]string)
	var gateway netlink.Route
	for _, r := range routes {
		if r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if r.Dst == nil || r.Dst.String() == "0.0.0.0/0" || r.Dst.String() == "::/0" {
			n.underlay = append(n.underlay, fmt.Sprintf("%d/%d/%s/%s/%d", r.Family, r.LinkIndex, r.Gw, r.Src, r.Priority))
			if r.Gw.To4() != nil && (gateway.Gw == nil || gateway.Priority > r.Priority) {
				gateway = r
			}
			continue
		}
		link, e := netlink.LinkByIndex(r.LinkIndex)
		if e == nil && (link.Attrs().Name == wgIface || link.Attrs().Name == nebIface) {
			continue
		}
		if dst, e := netip.ParsePrefix(r.Dst.String()); e == nil {
			n.Routes = append(n.Routes, dst)
			if link != nil && r.Scope == netlink.SCOPE_LINK && r.Gw == nil {
				n.Links[dst] = link.Attrs().Name
			}
		}
	}
	for _, ip := range localAddrs() {
		n.underlay = append(n.underlay, ip.String())
	}
	slices.Sort(n.underlay)
	if !trust || gateway.Gw == nil {
		return n, nil
	}
	link, e := netlink.LinkByIndex(gateway.LinkIndex)
	if e != nil {
		return n, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, "nmcli", "-g", "GENERAL.CON-UUID", "device", "show", link.Attrs().Name).Output()
	uuid := strings.TrimSpace(string(b))
	if e != nil || len(uuid) != 36 {
		return n, nil
	}
	peers, e := netlink.NeighList(gateway.LinkIndex, netlink.FAMILY_V4)
	if e != nil {
		return n, nil
	}
	for _, peer := range peers {
		if peer.IP.Equal(gateway.Gw) && len(peer.HardwareAddr) == 6 && peer.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE) == 0 {
			n.ID = bridgeID(uuid + "/" + peer.IP.String() + "/" + peer.HardwareAddr.String())
			break
		}
	}
	return n, nil
}

func routingPath(name string) string { return filepath.Join(etcDir, name, "routing.json") }
func enrollment(s saved, key []byte) string {
	return bridgeID(strings.Join([]string{s.Name, s.Kind, s.MeshIP, string(key)}, "\x00"))
}
func readRouting(s saved, key []byte, exit string) (routing, error) {
	var c routing
	b, err := os.ReadFile(routingPath(s.Name))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if json.Unmarshal(b, &c) != nil || c.Mode == "" || c.Enrollment != enrollment(s, key) {
		return c, errors.New("invalid or stale routing selection; reselect or use routing NAME off --apply")
	}
	if exit != "" {
		return c, errors.New("--exit conflicts with Smart Routing; use routing NAME off --apply first")
	}
	return c, nil
}

func refreshRouting(ctx context.Context, s saved) (*routingGrants, error) {
	r, err := readState()
	bad := errors.New("refresh requires this enrollment's active tunnel; connect first")
	if err != nil || !alive(r.PID) || r.Name != s.Name || r.Kind != s.Kind || !s.matchesIP(r.MeshIP, r.HubIP) {
		return nil, bad
	}
	if s.Kind == "wireguard" {
		w, e := parseWG(s.Config)
		if e != nil || r.Iface != wgIface || len(w.DNS) == 0 || w.DNS[0].String() != r.HubIP || r.HubID != bridgeID(w.Peers[w.hub()].PublicKey) || w.Address[0].Addr().String() != r.MeshIP {
			return nil, bad
		}
	} else {
		var p nebProfile
		if json.Unmarshal(s.Nebula, &p) != nil || r.Iface != nebIface || r.HubIP != p.DNS || r.HubID != bridgeID(p.CAPEM) || !strings.HasPrefix(p.IP, r.MeshIP+"/") {
			return nil, bad
		}
	}
	g, err := directoryGrants(ctx, r, nil)
	after, e := readState()
	if e != nil || after.PID != r.PID || after.HubID != r.HubID {
		return nil, bad
	}
	return g, err
}

func directoryGrants(ctx context.Context, r runState, choice *selection) (*routingGrants, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	raw, err := hubCall(context.WithValue(ctx, diagnosticTunnel{}, r), r.HubIP, "GET", "/v1/mesh/directory", nil)
	var d directory
	if err == nil {
		err = json.Unmarshal(raw, &d)
	}
	if err != nil || d.Self.Name != r.Name || d.Self.MeshIP != r.MeshIP || d.Self.Routing == nil || d.Self.ExpiresAt != nil && !time.Now().Before(*d.Self.ExpiresAt) {
		return nil, errors.New("no matching routing directory; check connectivity and update the hub")
	}
	if d.Self.LAN != nil && !*d.Self.LAN {
		for _, cidr := range d.Self.Routing.LAN {
			if !slices.ContainsFunc(d.Services, func(s service) bool { u, e := serviceURL(s.URL); return e == nil && u.Hostname()+"/32" == cidr }) {
				return nil, errors.New("unverified limited service route")
			}
		}
	}
	if choice != nil {
		if err := choice.verifyDirectory(d, raw, r); err != nil {
			return nil, err
		}
	}
	d.Self.sites = d.Sites
	return &d.Self.routingGrants, nil
}

func cmdRouting(ctx context.Context, args []string) error {
	f, pos, err := flags(args, "--apply", "--trust-current", "--auto", "--alternate=", "--refresh", "--failover", "--sites=", "--travel=", "--from=", "--to=")
	if err != nil || len(pos) != 2 || !validName(pos[0]) {
		return errors.New(usage)
	}
	for k, v := range f {
		if v == "" || !slices.Contains([]string{"--alternate", "--sites", "--travel", "--from", "--to"}, k) && v != "true" {
			return errors.New(usage)
		}
	}
	s, key, err := loadProfile(pos[0])
	if err != nil {
		return err
	}
	if pos[1] == "off" {
		if len(f) > 0 && !(len(f) == 1 && f["--apply"] == "true") {
			return errors.New(usage)
		}
		fmt.Println("Use original enrollment and --exit on next up")
		if f["--apply"] == "true" {
			if err := os.Remove(routingPath(s.Name)); !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	c := routing{Travel: f["--travel"], From: f["--from"], To: f["--to"], Mode: pos[1], Enrollment: enrollment(s, key), Auto: f["--auto"] == "true", Alternate: f["--alternate"], Failover: f["--failover"] == "true"}
	n, err := currentNetwork(ctx, c.Auto || c.Mode == "home")
	if err != nil {
		return err
	}
	if f["--trust-current"] == "true" {
		if n.ID == "" {
			return errors.New("home trust needs an active NetworkManager IPv4 connection and known gateway MAC")
		}
		c.Trust = n.ID
	}
	if f["--refresh"] == "true" {
		c.Grants, err = refreshRouting(ctx, s)
		if err != nil {
			return err
		}
		c.Updated = time.Now()
	}
	if names, ok := f["--sites"]; ok {
		if c.Grants == nil {
			return errors.New("--sites requires --refresh")
		}
		c.Sites, err = selectSites(c.Grants.sites, strings.Split(names, ","))
		if err != nil {
			return err
		}
	}
	a, err := planRoutes(s, c, n)
	if err != nil {
		return err
	}
	fmt.Println(a)
	if err := a.checkDNS(); err != nil {
		return err
	}
	if f["--apply"] != "true" {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := writeSecret(routingPath(s.Name), b); err != nil {
		return err
	}
	fmt.Println("Saved for next up")
	return nil
}

// resolved's ~. can lose to more specific domains. Require a static, exclusive
// libc resolver instead of editing the host's DNS or silently falling back.
func onlyResolver(dns netip.Addr, resolv string) bool {
	found := false
	for _, line := range strings.Split(resolv, "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "nameserver" {
			if len(f) != 2 || f[1] != dns.String() {
				return false
			}
			found = true
		}
	}
	return found
}
func exclusiveDNS(dns netip.Addr, resolv, nss string) bool {
	for _, line := range strings.Split(nss, "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "hosts:" {
			return onlyResolver(dns, resolv) && strings.Join(f[1:], " ") == "files dns"
		}
	}
	return false
}
func (a routePlan) checkDNS() error {
	if a.Mode != "privacy" {
		return nil
	}
	info, e := os.Lstat("/etc/resolv.conf")
	resolv, _ := os.ReadFile("/etc/resolv.conf")
	nss, _ := os.ReadFile("/etc/nsswitch.conf")
	if e != nil || !info.Mode().IsRegular() || !exclusiveDNS(a.DNS, string(resolv), string(nss)) {
		return fmt.Errorf("privacy requires static /etc/resolv.conf with only nameserver %s and NSS hosts: files dns; managed/fallback DNS unsupported", a.DNS)
	}
	return nil
}

const strictTable = fwmark + 2
const strictProtocol = 222 // identify our crash leftovers on explicit down

func strictRules(fam int, dns netip.Addr) []*netlink.Rule {
	lookup, block := netlink.NewRule(), netlink.NewRule()
	for _, r := range []*netlink.Rule{lookup, block} {
		r.Family, r.Mark, r.Invert = fam, fwmark, true
	}
	lookup.Table, block.Type = strictTable, unix.FR_ACT_UNREACHABLE
	var rules []*netlink.Rule
	if dns.IsValid() {
		// Even a later DHCP rewrite cannot send port 53 to another upstream.
		if fam == netlink.FAMILY_V4 {
			allow := netlink.NewRule()
			allow.Family, allow.Dst, allow.Table, allow.Dport = fam, ipnet(netip.PrefixFrom(dns, 32)), strictTable, netlink.NewRulePortRange(53, 53)
			rules = append(rules, allow)
		}
		deny := netlink.NewRule()
		deny.Family, deny.Type, deny.Dport = fam, unix.FR_ACT_UNREACHABLE, netlink.NewRulePortRange(53, 53)
		rules = append(rules, deny)
	}
	rules = append(rules, lookup, block)
	for i, r := range rules {
		r.Priority = i + 1
		r.Protocol = strictProtocol
	}
	return rules
}

// Do not consult main first: a visited LAN or DHCP route must not bypass full.
func strictExit(link netlink.Link, dns netip.Addr) (func(), error) {
	var installed []*netlink.Rule
	undo := func() {
		for _, r := range installed {
			netlink.RuleDel(r)
		}
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules := strictRules(fam, dns)
		existing, e := netlink.RuleList(fam)
		if e != nil {
			return undo, e
		}
		for _, r := range existing {
			if r.Priority <= len(rules) && !(r.Priority == 0 && r.Table == unix.RT_TABLE_LOCAL) || r.Table == strictTable {
				return undo, errors.New("conflicting policy rules; stop other VPNs first")
			}
		}
		routes, e := netlink.RouteListFiltered(fam, &netlink.Route{Table: strictTable}, netlink.RT_FILTER_TABLE)
		if e != nil || len(routes) > 0 {
			return undo, errors.New("cannot reserve private exit table")
		}
		dst := netip.IPv4Unspecified()
		if fam == netlink.FAMILY_V6 {
			dst = netip.IPv6Unspecified()
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipnet(netip.PrefixFrom(dst, 0)), Table: strictTable, Scope: netlink.SCOPE_LINK, Family: fam}); err != nil {
			return undo, err
		}
		for _, r := range rules {
			if err := netlink.RuleAdd(r); err != nil {
				return undo, err
			}
			installed = append(installed, r)
		}
	}
	return undo, nil
}

type activeRouting struct {
	choice         *selection
	rebind         func()
	reconnectStart time.Time
	routePlan
	config routing
	events <-chan netlink.RouteUpdate
}

var errTransition = errors.New("trusted network changed")

func (a activeRouting) evaluate(ctx context.Context, s saved) (routePlan, error) {
	var n network
	var err error
	if a.choice != nil {
		n, err = adaptiveNetwork(ctx)
		if networkID(n) != a.choice.Network {
			return routePlan{}, errors.New("adaptive network changed; retry")
		}
	} else {
		n, err = currentNetwork(ctx, a.config.Trust != "")
	}
	if err != nil {
		return routePlan{}, err
	}
	if a.config.Mode == "" {
		return routePlan{underlay: n.underlay}, nil
	}
	next, err := planRoutes(s, a.config, n)
	next.underlay = n.underlay
	if err != nil {
		return next, err
	}
	return next, next.checkDNS()
}

func (c routing) needsMonitor() bool {
	return c.Travel != "" || c.Mode != "" && c.Mode != "full" && c.Mode != "privacy"
}

func (a *activeRouting) changed(ctx context.Context, s saved, ok bool) error {
	// Bound the debounce so continuous events cannot starve routing checks.
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for ok {
		select {
		case <-ctx.Done():
			return nil
		case _, ok = <-a.events:
		case <-timer.C:
			var underlay []string
			if a.config.needsMonitor() {
				next, err := a.evaluate(ctx, s)
				if err != nil {
					return err
				}
				if next.Mode != a.Mode {
					return errTransition
				}
				underlay = next.underlay
			} else {
				n, err := currentNetwork(ctx, false)
				if err != nil {
					return nil
				}
				underlay = n.underlay
			}
			if a.rebind != nil && !slices.Equal(a.underlay, underlay) {
				a.underlay = underlay
				a.rebind()
			}
			return nil
		}
	}
	if a.config.needsMonitor() {
		return errors.New("network monitoring stopped")
	}
	a.events = nil
	fmt.Fprintln(os.Stderr, "Nebula roaming unavailable: network monitoring stopped")
	return nil
}
func (a activeRouting) installExit(link netlink.Link) (func(), error) {
	if a.Mode == "" {
		return func() {}, exitRouting(link)
	}
	var dns netip.Addr
	if a.Mode == "privacy" {
		dns = a.DNS
	}
	return strictExit(link, dns)
}
func (a activeRouting) confirm(ctx context.Context, rs *runState) error {
	if a.config.Grants != nil {
		fresh, err := directoryGrants(ctx, *rs, a.choice)
		if err != nil {
			return err
		}
		if len(a.Sites) > 0 {
			var names []string
			for _, v := range a.Sites {
				names = append(names, v.Name)
			}
			selected, e := selectSites(fresh.sites, names)
			if e != nil || !slices.Equal(selected, a.Sites) {
				return errors.New("site approval changed; refresh again")
			}
		}
		fresh.sites = nil
		if !reflect.DeepEqual(fresh, a.config.Grants) {
			return errors.New("routing grants changed; preview again with --refresh")
		}
	}
	return nil
}
func (a activeRouting) applyDNS(ctx context.Context, rs *runState, hub netip.Addr) error {
	if err := a.confirm(ctx, rs); err != nil {
		return err
	}
	if a.Mode != "" {
		rs.Routing = a.routePlan.String()
	}
	if a.Mode == "privacy" {
		return a.checkDNS()
	}
	var domains []string
	for _, v := range a.Sites {
		if v.Domain != "" {
			domains = append(domains, "~"+v.Domain)
		}
	}
	err := setDNS(rs.Iface, hub, domains...)
	if len(domains) > 0 {
		if err != nil {
			return fmt.Errorf("site split DNS requires systemd-resolved: %w", err)
		}
		return a.verifySiteDNS(ctx)
	}
	if a.Mode == "hotel" && err != nil {
		return fmt.Errorf("hotel requires working systemd-resolved for mesh names: %w", err)
	}
	return nil
}
