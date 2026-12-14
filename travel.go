package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
)

// Close forwarding before bringing up the tunnel. Only replace our own
// chain, in one nft transaction, after a fresh authenticated approval.
const travelDrop = `add rule inet tw_travel transit iifname "tw0" drop
add rule inet tw_travel transit oifname "tw0" drop
`
const travelGuard = `create table inet tw_travel
add chain inet tw_travel transit { type filter hook forward priority -5; policy accept; }
` + travelDrop
const travelDelete = "delete table inet tw_travel\n"

func nft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("travel firewall: %w %s", err, out)
	}
	return nil
}

// Kernel expiry also covers a stalled or killed daemon.
func (a routePlan) travelLease() string {
	const reset = "flush set inet tw_travel lan\n"
	seconds := min(60, int(time.Until(a.ValidUntil)/time.Second))
	if seconds <= 0 {
		return reset
	}
	return reset + fmt.Sprintf("add element inet tw_travel lan { %q timeout %ds }\n", a.Travel, seconds)
}

func (a routePlan) travelRules() string {
	devices := "{ " + strings.ReplaceAll(a.From, ",", ", ") + " }"
	out := `iifname @lan oifname "tw0" ip saddr ` + devices
	in := `iifname "tw0" oifname @lan ip daddr ` + devices
	var b strings.Builder
	b.WriteString("add set inet tw_travel lan { type ifname; flags timeout; }\n")
	b.WriteString(a.travelLease())
	b.WriteString("flush chain inet tw_travel transit\n")
	allow := func(match string) { fmt.Fprintf(&b, "add rule inet tw_travel transit %s accept\n", match) }
	// The hub masquerades authorized inbound connections as its mesh IP.
	allow(in + " ip saddr " + a.Hub.String() + " ct direction original ct state new,established")
	allow(out + " ip daddr " + a.Hub.String() + " ct direction reply ct state established")
	allow(in + " ct direction reply ct state established")
	var home []string
	for _, dst := range strings.Split(a.To, ",") {
		if dst == "internet" {
			allow(out + " ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } ct direction original ct state new,established")
		} else {
			home = append(home, dst)
		}
	}
	if len(home) > 0 {
		allow(out + " ip daddr { " + strings.Join(home, ", ") + " } ct direction original ct state new,established")
	}
	b.WriteString(travelDrop)
	b.WriteString("add chain inet tw_travel translate { type nat hook postrouting priority 95; policy accept; }\n")
	fmt.Fprintf(&b, "add rule inet tw_travel translate %s ct direction original snat ip to %s\n", out, a.WG.Address[0].Addr())
	return b.String()
}

func guardTravel() error {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		return errors.New("travel requires operator-enabled IPv4 forwarding")
	}
	return nft(travelGuard)
}

// Strict full exit bypasses main, including the directly connected site.
func (a routePlan) travelReturns() (func(), error) {
	var installed []*netlink.Route
	undo := func() {
		for _, r := range installed {
			netlink.RouteDel(r)
		}
	}
	link, err := netlink.LinkByName(a.Travel)
	if err != nil {
		return undo, err
	}
	for _, v := range a.Sites {
		p, _ := netip.ParsePrefix(v.CIDR)
		r := &netlink.Route{LinkIndex: link.Attrs().Index, Table: strictTable, Dst: ipnet(p), Scope: netlink.SCOPE_LINK}
		if err := netlink.RouteAdd(r); err != nil {
			return undo, err
		}
		installed = append(installed, r)
	}
	return undo, nil
}
