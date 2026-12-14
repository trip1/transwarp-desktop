package main

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFederation(t *testing.T) {
	old, run, client, snapshot := etcDir, runDir, hc, currentNetwork
	defer func() { etcDir, runDir, hc, currentNetwork = old, run, client, snapshot }()
	etcDir, runDir = t.TempDir(), t.TempDir()
	t.Setenv("PATH", t.TempDir())
	s := saved{Name: "zz-user", Kind: "wireguard", MeshIP: "10.89.200.2", Config: "[Interface]\nAddress=10.89.200.2/32\nDNS=10.89.0.1\n[Peer]\nPublicKey=hub\nAllowedIPs=0.0.0.0/0"}
	key := []byte("fixture")
	if err := saveProfile(s, key); err != nil {
		t.Fatal(err)
	}
	state := runState{Name: s.Name, MeshIP: s.MeshIP, Kind: s.Kind, HubIP: "10.89.0.1", HubID: bridgeID("hub"), Iface: wgIface, PID: os.Getpid()}
	writeState(state)
	const fixture = `{"self":{"name":"zz-user","mesh_ip":"10.89.200.2","lan":true,"exit":true,"routing":{"mesh_routes":["10.89.0.1/32","10.89.200.0/21","10.90.0.0/16"],"lan_routes":["10.0.0.0/16"]}},"sites":[{"name":"cabin","router":"zz-travel","cidr":"192.168.77.0/24","dns":"192.168.77.1","domain":"cabin.home.arpa","online":true,"rx_bytes":12,"tx_bytes":45},{"name":"lake","router":"zz-other","cidr":"172.20.0.0/16"}]}`
	body := fixture
	hc = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Context().Value(diagnosticTunnel{}).(runState).Iface != wgIface {
			t.Fatal("unbound")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	n := network{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	currentNetwork = func(context.Context, bool) (network, error) { return n, nil }
	selectSite := func(names string) error {
		return cmdRouting(ctx, []string{s.Name, "away", "--refresh", "--sites", names, "--apply"})
	}
	if err := cmdSites(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(routingPath(s.Name)); !os.IsNotExist(err) {
		t.Fatal("discovery changed selection")
	}
	body = strings.Replace(fixture, `"lan":true`, `"lan":true,"expires_at":"2000-01-01T00:00:00Z"`, 1)
	if selectSite("cabin") == nil {
		t.Fatal("expired directory")
	}
	body = fixture
	if err := selectSite("cabin,lake"); err != nil {
		t.Fatal(err)
	}
	c, err := readRouting(s, key, "")
	if err != nil {
		t.Fatal(err)
	}
	a, err := planRoutes(s, c, n)
	if err != nil || len(a.Routes) != 4 || len(a.WG.Peers[0].AllowedIPs) != 4 {
		t.Fatal("site installed before approval", a, err)
	}
	for _, bad := range []string{"missing", "cabin,cabin", ""} {
		if selectSite(bad) == nil {
			t.Fatal(bad)
		}
	}
	for _, change := range [][2]string{{`"lan":true`, `"lan":false`}, {"zz-travel", "zz-user"}, {"cabin.home.arpa", "test.org"}, {"77.1", "78.1"}, {"172.20.0.0/16", "192.168.77.4/32"}, {"172.20.0.0/16", "10.90.2.0/24"}, {"172.20.0.0/16", "10.0.1.0/24"}, {"172.20.0.0/16", "8.8.8.0/24"}, {"172.20.0.0/16", "172.20.1.1/16"}, {`"rx_bytes":12`, `"rx_bytes":-1`}} {
		body = strings.Replace(fixture, change[0], change[1], 1)
		if selectSite("cabin,lake") == nil {
			t.Fatal(change)
		}
	}
	body = fixture
	active := activeRouting{routePlan: a, config: c}
	const domains = "Link 4 (tw0): ~mesh ~cabin.home.arpa\n"
	if !a.splitDNS("nameserver 127.0.0.53", domains) || a.splitDNS("nameserver 1.1.1.1", domains) || a.splitDNS("nameserver 127.0.0.53", domains+"Link 1 (wifi): ~a.cabin.home.arpa") {
		t.Fatal("split DNS conflict")
	}

	if active.applyDNS(ctx, &state, a.Hub) == nil {
		t.Fatal("no resolver")
	}
	body = strings.Split(fixture, `,"sites"`)[0] + "}"
	if active.confirm(ctx, &state) == nil || cmdSites(ctx, nil) != nil {
		t.Fatal("legacy hub")
	}
	body = fixture
	before, after := int64(12), int64(125012)
	if siteCounter(&after, &before, time.Second) != "125012 (1.000 Mbps)" || siteCounter(&before, &after, time.Second) != "12" {
		t.Fatal("peer rate/reset")
	}

	body = strings.Replace(body, `"rx_bytes":12`, `"rx_bytes":30`, 1)
	if err := active.confirm(ctx, &state); err != nil {
		t.Fatal(err)
	}
	body = strings.Replace(body, "zz-travel", "zz-new", 1)
	if active.confirm(ctx, &state) == nil {
		t.Fatal("router changed")
	}
	body = fixture
	n.Routes = []netip.Prefix{netip.MustParsePrefix("192.168.77.8/32")}
	if selectSite("cabin") == nil {
		t.Fatal("narrow conflict")
	}
	n.Routes = nil
	body = strings.Replace(fixture, "zz-travel", "zz-user", 1)
	n.Routes = []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24")}
	n.Links = map[netip.Prefix]string{n.Routes[0]: "br-lan"}
	travel := func(mode, iface, from, to string) error {
		return cmdRouting(ctx, []string{s.Name, mode, "--refresh", "--sites", "cabin", "--travel", iface, "--from", from, "--to", to, "--apply"})
	}
	const src = "192.168.77.9/32,192.168.77.1/32"
	const dst = "10.0.1.0/24"
	for _, tc := range [][4]string{{"away", "br-lan", src, "0.0.0.0/0"}, {"away", "br-lan", src, "internet"}, {"away", "br-lan", "192.168.78.1/32", dst}, {"away", "wan", src, dst}, {"away", "br-lan", src, "10.89.0.1/32"}, {"full", "br-lan", src, dst}} {
		if travel(tc[0], tc[1], tc[2], tc[3]) == nil {
			t.Fatal(tc)
		}
	}
	for _, mode := range []string{"away", "full"} {
		to := dst
		if mode == "full" {
			to += ",internet"
		}
		if err := travel(mode, "br-lan", src, to); err != nil {
			t.Fatal(err)
		}
		cfg, err := readRouting(s, key, "")
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planRoutes(s, cfg, n)
		if err != nil {
			t.Fatal(err)
		}
		rules := plan.travelRules()
		for _, rule := range []string{`iifname @lan oifname "tw0"`, `"br-lan" timeout 60s`, `iifname "tw0" oifname @lan`, `ip saddr { 192.168.77.9/32, 192.168.77.1/32 }`, `ip daddr { 10.0.1.0/24 }`, `snat ip to 10.89.200.2`, `ct state established`, `iifname "tw0" drop`, `oifname "tw0" drop`, `ip saddr 10.89.0.1`} {
			if !strings.Contains(rules, rule) {
				t.Fatal(rule, rules)
			}
		}
		plan.ValidUntil = time.Now().Add(-time.Second)
		if plan.travelLease() != "flush set inet tw_travel lan\n" {
			t.Fatal("expired live forwarding")
		}
		if strings.Contains(rules, "169.254.0.0/16") != (mode == "full") {
			t.Fatal(rules)
		}
	}
	n = network{}
	c.Failover = true
	if _, err = planRoutes(s, c, n); err == nil {
		t.Fatal("failover")
	}
	c.Failover = false
	c.Updated = time.Now().Add(-25 * time.Hour)
	if _, err = planRoutes(s, c, n); err == nil {
		t.Fatal("stale")
	}
}
