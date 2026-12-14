package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

type site struct {
	Name, Router, CIDR, DNS, Domain string
	Online                          *bool  `json:"online,omitempty"`
	RX                              *int64 `json:"rx_bytes,omitempty"`
	TX                              *int64 `json:"tx_bytes,omitempty"`
}

var siteLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (v site) prefix() (netip.Prefix, error) {
	p, _ := netip.ParsePrefix(v.CIDR)
	dns, _ := netip.ParseAddr(v.DNS)
	if !siteLabel.MatchString(v.Name) || !siteLabel.MatchString(v.Router) || !privateRoute(p) || !p.Addr().Is4() || v.CIDR != p.String() ||
		(v.DNS != "" || v.Domain != "") && (!p.Contains(dns) || v.Domain != v.Name+".home.arpa") || v.RX != nil && *v.RX < 0 || v.TX != nil && *v.TX < 0 {
		return p, errors.New("invalid site directory row")
	}
	return p, nil
}

// Pin identities and prefixes, not changing peer telemetry.
func selectSites(rows []site, names []string) ([]site, error) {
	var out []site
	for i, name := range names {
		if slices.Contains(names[:i], name) {
			return nil, errors.New("duplicate site selection")
		}
		j := slices.IndexFunc(rows, func(v site) bool { return v.Name == name })
		if j < 0 {
			return nil, errors.New("requested site not approved")
		}
		v := rows[j]
		p, err := v.prefix()
		if err != nil {
			return nil, err
		}
		for k, other := range rows {
			q, e := other.prefix()
			if e != nil {
				return nil, e
			}
			if j != k && (other.Name == name || p.Overlaps(q)) {
				return nil, fmt.Errorf("site conflict: %s and %s", name, other.Name)
			}
		}
		v.RX, v.TX, v.Online = nil, nil, nil
		out = append(out, v)
	}
	return out, nil
}

func nebOverlay(hub netip.Addr) netip.Prefix {
	b := hub.As4()
	b[1]++
	return netip.PrefixFrom(netip.AddrFrom4(b), 16).Masked()
}

func (a *routePlan) federate(s saved, c routing, n network, lan []netip.Prefix) error {
	g := c.Grants
	if s.Kind != "wireguard" || s.MeshIP != a.WG.Address[0].Addr().String() || c.Auto || c.Failover || g == nil || g.LAN == nil || !*g.LAN || len(c.Sites) == 0 || c.Mode != "away" && !(c.Mode == "full" && c.Travel != "") {
		return errors.New("sites require fixed WireGuard away (or travel full), --refresh, full LAN and no failover")
	}
	w, _ := parseWG(s.Config)
	reserved, _, _ := w.routes("")
	reserved = append(reserved, a.Routes...)
	reserved = append(reserved, netip.PrefixFrom(a.Hub, 16).Masked(), nebOverlay(a.Hub))
	for _, v := range c.Sites {
		p, err := v.prefix()
		if err != nil {
			return err
		}
		if _, err := selectSites(c.Sites, []string{v.Name}); err != nil {
			return err
		}
		if (v.Router == s.Name) != (c.Travel != "") {
			return fmt.Errorf("%s: --travel required only on the site router", v.Name)
		}
		if c.Travel != "" && n.Links[p] != c.Travel {
			return fmt.Errorf("%s not directly connected on travel interface", p)
		}
		for _, r := range reserved {
			if p.Overlaps(r) {
				return fmt.Errorf("%s overlaps reserved %s", p, r)
			}
		}
		local := false
		for _, r := range n.Routes {
			if c.Travel != "" && p == r && !local {
				local = true
				continue
			}
			if r.Bits() > 0 && p.Overlaps(r) {
				return fmt.Errorf("%s overlaps visited %s", p, r)
			}
		}
	}
	a.Sites = c.Sites
	if c.Travel != "" || c.From != "" || c.To != "" {
		if !regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`).MatchString(c.Travel) || c.Travel == wgIface || c.Travel == nebIface || c.Travel == "lo" {
			return errors.New("invalid travel LAN interface")
		}
		var local []netip.Prefix
		for _, v := range c.Sites {
			p, _ := v.prefix()
			local = append(local, p)
		}
		internet := false
		for i, raw := range []string{c.From, c.To} {
			for _, item := range strings.Split(raw, ",") {
				if i == 1 && item == "internet" && !internet {
					internet = true
					continue
				}
				p, _ := netip.ParsePrefix(item)
				if !privateRoute(p) || !p.Addr().Is4() || p.String() != item || i == 0 && !covers(local, p) || i == 1 && !covers(lan, p) {
					return errors.New("--from must be local site CIDRs; --to must be granted home LAN CIDRs or internet")
				}
			}
		}
		if internet != (a.Exit != "") {
			return errors.New("internet requires full mode and vice versa")
		}
		a.Travel, a.From, a.To = c.Travel, c.From, c.To
	}
	return nil
}

// A second equal or more-specific routing domain could send a private
// question to another link even when our resolvectl commands succeeded.
func (a routePlan) splitDNS(resolv, domains string) bool {
	if !onlyResolver(netip.MustParseAddr("127.0.0.53"), resolv) {
		return false
	}
	for _, v := range a.Sites {
		if v.Domain == "" {
			continue
		}
		found := false
		for _, line := range strings.Split(domains, "\n") {
			label, values, _ := strings.Cut(line, ":")
			for _, word := range strings.Fields(values) {
				name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(word, "~"), "."))
				if name == v.Domain || strings.HasSuffix(name, "."+v.Domain) {
					if !strings.HasSuffix(label, "("+wgIface+")") {
						return false
					}
					found = found || name == v.Domain
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (a routePlan) verifySiteDNS(ctx context.Context) error {
	for _, v := range a.Sites {
		if v.Domain == "" {
			continue
		}
		b, err := os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return err
		}
		domains, err := exec.CommandContext(ctx, "resolvectl", "domain").Output()
		if err != nil || !a.splitDNS(string(b), string(domains)) {
			return errors.New("sites require the resolved stub (127.0.0.53) and exclusive site domains on tw0")
		}
		break
	}
	return nil
}

func siteCounter(now, prev *int64, elapsed time.Duration) string {
	if now == nil {
		return "n/a"
	}
	if prev == nil || *now < *prev || elapsed <= 0 {
		return fmt.Sprint(*now)
	}
	return fmt.Sprintf("%d (%.3f Mbps)", *now, mbps(*now-*prev, elapsed))
}

func cmdSites(ctx context.Context, args []string) error {
	if len(args) > 0 && !slices.Equal(args, []string{"--rates"}) {
		return errors.New(usage)
	}
	r, err := readState()
	if err != nil {
		return err
	}
	s, _, err := loadProfile(r.Name)
	if err != nil {
		return err
	}
	g, err := refreshRouting(ctx, s)
	if err != nil {
		return err
	}
	fmt.Printf("Exit: %s · local breakout: away · sites are not exits\n", safe(r.Exit))
	if g.Exit != nil && *g.Exit {
		if s.Kind == "nebula" {
			var p nebProfile
			if json.Unmarshal(s.Nebula, &p) == nil {
				for _, exit := range p.Exits {
					if _, e := p.exitIP(exit.Name); e == nil {
						fmt.Printf("Enrolled exit: up NAME --exit %s (Smart Routing off)\n", safe(exit.Name))
					}
				}
			}
		} else if w, e := parseWG(s.Config); e == nil {
			if _, ok, _ := w.routes("hub"); ok {
				fmt.Println("Home exit: routing NAME full --refresh (not for remote site selection)")
			}
		}
	}
	if len(g.sites) == 0 || g.LAN == nil || !*g.LAN {
		fmt.Println("No approved sites (requires a federation hub and full LAN)")
		return nil
	}
	start := time.Now()
	var previous []site
	if len(args) > 0 {
		previous = g.sites
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		g, err = refreshRouting(ctx, s)
		if err != nil {
			return err
		}
		if g.LAN == nil || !*g.LAN {
			return errors.New("LAN permission lost")
		}
	}
	elapsed := time.Since(start)
	n, err := currentNetwork(ctx, false)
	if err != nil {
		return err
	}
	fmt.Println("Site · router · route · DNS via hub · recent handshake · hub peer bytes (whole router) · status")
	for _, v := range g.sites {
		if _, err := v.prefix(); err != nil {
			return err
		}
		var old site
		for _, o := range previous {
			if o.Router == v.Router && o.Name == v.Name && o.CIDR == v.CIDR {
				old = o
			}
		}
		health := "unknown"
		if v.Online != nil {
			health = fmt.Sprint(*v.Online)
		}
		dns := "-"
		if v.Domain != "" {
			dns = v.Domain + " → " + v.DNS
		}
		status := "available (routing NAME away --refresh --sites " + v.Name + ")"
		selected, e := selectSites(g.sites, []string{v.Name})
		if e == nil {
			_, e = planRoutes(s, routing{Mode: "away", Grants: g, Updated: time.Now(), Sites: selected}, n)
		}
		if e != nil {
			status = e.Error()
		} else if slices.Contains(r.Sites, v.Name) {
			status = "active"
		}
		if v.Router == r.Name && slices.Contains(r.Sites, v.Name) {
			status = "local travel router (active)"
		}
		fmt.Printf("%s · %s · %s · %s · %s · RX %s TX %s · %s\n", v.Name, v.Router, v.CIDR, dns, health, siteCounter(v.RX, old.RX, elapsed), siteCounter(v.TX, old.TX, elapsed), status)
	}

	return nil
}
