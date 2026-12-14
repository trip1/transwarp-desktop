package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
)

func TestNebulaHomeRanking(t *testing.T) {
	s := saved{Kind: "nebula", Nebula: json.RawMessage(`{"ip":"10.90.1.2/16","dns":"10.89.0.1","preferred_ranges":["10.0.0.0/8","192.168.0.0/16","0.0.0.0/0"],"routes":[{"cidr":"10.89.0.0/16","via":"10.90.0.1"},{"cidr":"10.0.0.0/16","via":"10.90.0.1"},{"cidr":"10.90.1.0/24","via":"10.90.0.1"}]}`)}
	for _, mode := range []string{"home", "away", ""} {
		var p nebProfile
		if mode == "" {
			if err := json.Unmarshal(s.Nebula, &p); err != nil {
				t.Fatal(err)
			}
		} else {
			a, err := planRoutes(s, routing{Mode: mode, Trust: "pin"}, network{ID: "pin"})
			if err != nil {
				t.Fatal(err)
			}
			p = a.Neb
		}
		conf, err := nebulaConfig(p, "KEY", "", nil)
		var cfg struct {
			Ranges []string `json:"preferred_ranges"`
		}
		if err != nil || json.Unmarshal([]byte(conf), &cfg) != nil {
			t.Fatal(err, conf)
		}
		want := ""
		if mode == "home" {
			want = "10.0.0.0/16"
		}
		if strings.Join(cfg.Ranges, ",") != want {
			t.Errorf("%q: preferred %v, want %q", mode, cfg.Ranges, want)
		}
	}
}

func TestNebulaRoam(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := currentNetwork
		defer func() { currentNetwork = old }()
		n := network{underlay: []string{"eth0", "192.168.1.2"}}
		currentNetwork = func(context.Context, bool) (network, error) { return n, nil }
		s := saved{Kind: "nebula"}
		events := make(chan netlink.RouteUpdate)
		count := 0
		a := activeRouting{events: events, rebind: func() { count++ }}
		ctx := context.Background()
		var err error
		a.routePlan, err = a.evaluate(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.changed(ctx, s, true); err != nil || count != 0 {
			t.Fatal("setup churn", err, count)
		}
		n.underlay = []string{"wifi", "192.168.1.2"}
		go func() { events <- netlink.RouteUpdate{}; events <- netlink.RouteUpdate{} }()
		if err = a.changed(ctx, s, true); err != nil || count != 1 {
			t.Fatal("move", err, count)
		}
		if err = a.changed(ctx, s, true); err != nil || count != 1 {
			t.Fatal("duplicate", err, count)
		}
		n.underlay = []string{"wifi", "192.168.1.3"}
		if err = a.changed(ctx, s, true); err != nil || count != 2 {
			t.Fatal("address", err, count)
		}
	})
}

func TestTravelStillRequiresMonitor(t *testing.T) {
	a := activeRouting{routePlan: routePlan{Mode: "full", Travel: "lan0"}, config: routing{Mode: "full", Travel: "lan0"}}
	if a.changed(context.Background(), saved{Kind: "wireguard"}, false) == nil {
		t.Fatal("lost travel guard")
	}
}

func TestSmartRouting(t *testing.T) {
	old, oldRun := etcDir, runDir
	etcDir, runDir = t.TempDir(), t.TempDir()
	defer func() { etcDir, runDir = old, oldRun }()
	s := saved{Name: "tablet", Kind: "wireguard", MeshIP: "10.8.1.2", Config: `[Interface]
Address=10.8.1.2/32
DNS=10.8.0.1
[Peer]
PublicKey=hub
Endpoint=192.0.2.1:123
AllowedIPs=0.0.0.0/0
[Peer]
PublicKey=friend
Endpoint=192.0.2.3:123
AllowedIPs=10.8.1.3/32`, Endpoints: []string{"192.0.2.1:123", "192.0.2.2:123"}}
	if err := saveProfile(s, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	d := directory{}
	if err := json.Unmarshal([]byte(`{"self":{"name":"tablet","mesh_ip":"10.8.1.2","lan":true,"exit":true,"routing":{"mesh_routes":["10.8.0.0/16"],"lan_routes":["192.168.7.0/24"],"filtered_dns":"192.168.7.53"}}}`), &d); err != nil {
		t.Fatal(err)
	}
	cfg := routing{Trust: "pinned", Auto: true, Mode: "away", Grants: &d.Self.routingGrants, Updated: time.Now()}
	lan := netip.MustParsePrefix("192.168.7.0/24")
	visited := network{Routes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}}
	plan := func(mode string, n network, ok bool) routePlan {
		t.Helper()
		cfg.Mode = mode
		result, e := planRoutes(s, cfg, n)
		if (e == nil) != ok {
			t.Fatalf("%s: %v", mode, e)
		}
		return result
	}
	home := visited
	home.ID = "pinned"
	if a := plan("away", home, true); a.Mode != "home" || strings.Contains(a.String(), lan.String()) {
		t.Fatal(a)
	}
	if a := plan("home", network{}, true); a.Mode != "away" || !strings.Contains(a.String(), lan.String()) {
		t.Fatal(a)
	}
	cfg.Auto = false
	cfg.Trust = ""
	plan("home", network{}, false)
	plan("hotel", visited, false)
	for _, mode := range []string{"away", "hotel", "gaming", "battery"} {
		a := plan(mode, network{}, true)
		if a.Exit != "" || len(a.WG.Peers) != 2 || len(a.WG.Peers[0].AllowedIPs) != 2 || !strings.Contains(a.String(), lan.String()) {
			t.Fatal(a)
		}
	}
	for _, mode := range []string{"full", "privacy"} {
		a := plan(mode, network{}, true)
		if a.Exit != "hub" || mode == "privacy" && a.DNS.String() != "192.168.7.53" {
			t.Fatal(a)
		}
	}
	plan("emergency", network{}, false)
	cfg.Alternate = s.Endpoints[1]
	if a := plan("emergency", network{}, true); a.WG.Peers[0].Endpoint != cfg.Alternate {
		t.Fatal(a)
	}
	cfg.Alternate = ""
	*cfg.Grants.LAN = false
	plan("away", network{}, false)
	plan("privacy", network{}, false)
	cfg.Grants.Routing.LAN = []string{"192.168.7.53/32"}
	plan("away", network{}, true)
	cfg.Grants.Routing.Mesh = []string{"10.8.0.1/32", "192.168.0.0/16"}
	plan("away", network{}, false)
	cfg.Grants.Routing.Mesh = []string{"0.0.0.0/0"}
	plan("away", network{}, false)
	cfg.Updated = time.Now().Add(-48 * time.Hour)
	plan("full", network{}, false)
	cfg.Grants = nil
	plan("away", network{}, false)
	plan("privacy", network{}, false)
	s.Config = strings.Replace(s.Config, "0.0.0.0/0", "10.8.0.0/16,192.168.7.0/24", 1)
	plan("full", network{}, false)
	plan("gaming", network{}, true)
	s.Kind = "nebula"
	s.Nebula = json.RawMessage(`{"ip":"10.8.1.2/16","dns":"10.8.0.1","routes":[{"cidr":"192.168.7.0/24","via":"10.8.0.1"},{"cidr":"0.0.0.0/0","via":"10.8.0.1"}],"exits":[{"ip":"10.8.0.3","name":"backup"}]}`)
	plan("hotel", visited, false)
	cfg.Alternate = "backup"
	if a := plan("emergency", network{}, true); a.Exit != "10.8.0.3" {
		t.Fatal(a)
	}
	if err := saveProfile(s, nil); err != nil {
		t.Fatal(err)
	}
	oldNet := currentNetwork
	currentNetwork = func(context.Context, bool) (network, error) { return network{}, nil }
	defer func() { currentNetwork = oldNet }()
	cli := func(args ...string) error { return run(context.Background(), args) }
	auto := activeRouting{routePlan: routePlan{Mode: "home"}, config: routing{Mode: "home", Trust: "pinned", Auto: true}}
	if err := auto.changed(context.Background(), s, true); err != errTransition {
		t.Fatal("lost trusted network", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if auto.changed(ctx, s, true) != nil || auto.changed(context.Background(), s, false) == nil {
		t.Fatal("cancel or watcher failure")
	}
	if err := cli("routing", "tablet", "away", "--apply"); err != nil {
		t.Fatal(err)
	}
	if cli("routing", "tablet", "privacy", "--apply") == nil || cli("check", "tablet", "--exit", "hub") == nil || cli("check", "tablet") != nil {
		t.Fatal("rollback")
	}
	if cli("routing", "tablet", "off", "--apply") != nil || cli("check", "tablet", "--exit", "hub") != nil {
		t.Fatal("reset")
	}
	if b, err := os.ReadFile(etcDir + "/tablet/key"); err != nil || string(b) != "fixture" {
		t.Fatal("key changed")
	}
}

func TestStrictRouting(t *testing.T) {
	dns := netip.MustParseAddr("192.168.7.53")
	for _, cfg := range []string{"", "nameserver 127.0.0.53", "nameserver 192.168.7.53\nnameserver 1.1.1.1"} {
		if exclusiveDNS(dns, cfg, "hosts: files dns") {
			t.Fatal("fallback permitted")
		}
	}
	if !exclusiveDNS(dns, "nameserver 192.168.7.53", "hosts: files dns") || exclusiveDNS(dns, "nameserver 192.168.7.53", "hosts: resolve dns") {
		t.Fatal("NSS validation")
	}
	for _, family := range []int{2, 10} {
		rules := strictRules(family, netip.Addr{})
		protected := strictRules(family, dns)
		if protected[0].Dport == nil || protected[0].Dport.Start != 53 || protected[0].Type == 0 && protected[0].Dst.String() != "192.168.7.53/32" {
			t.Fatal("DNS fallback", protected)
		}
		if len(rules) != 2 || rules[0].Priority != 1 || rules[0].Mark != fwmark || !rules[0].Invert || rules[1].Type == 0 || rules[1].Priority != 2 {
			t.Fatal(rules)
		}
	}
}

func TestRoutingDirectory(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	old, client, net := runDir, hc, currentNetwork
	defer func() { runDir, hc, currentNetwork = old, client, net }()
	runDir = t.TempDir()
	s := saved{Name: "fixture", Kind: "wireguard", MeshIP: "10.8.1.2", Config: "[Interface]\nAddress=10.8.1.2/32\nDNS=10.8.0.1\n[Peer]\nPublicKey=hub\nAllowedIPs=0.0.0.0/0"}
	state := runState{Name: s.Name, MeshIP: s.MeshIP, Kind: s.Kind, HubIP: "10.8.0.1", HubID: bridgeID("hub"), Iface: wgIface, PID: os.Getpid()}
	writeState(state)
	body := `{"self":{"name":"fixture","mesh_ip":"10.8.1.2","lan":false,"exit":true,"routing":{"mesh_routes":["10.8.0.1/32"],"lan_routes":["192.168.7.53/32"]}},"services":[{"url":"https://192.168.7.53/"}]}`
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Context().Value(diagnosticTunnel{}).(runState).Iface != wgIface || r.URL.Path != "/v1/mesh/directory" {
			t.Fatal("not tunnel bound")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	g, e := refreshRouting(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	a := activeRouting{config: routing{Mode: "away", Grants: g, Updated: time.Now()}}
	currentNetwork = func(context.Context, bool) (network, error) { return network{}, nil }
	a.routePlan, e = a.evaluate(ctx, s)
	if e != nil || len(a.Routes) != 2 {
		t.Fatal(a.routePlan, e)
	}
	body = strings.Replace(body, "192.168.7.53/32", "192.168.7.54/32", 1)
	if a.applyDNS(ctx, &state, a.Hub) == nil {
		t.Fatal("accepted stale service grants")
	}
	state.HubID = "different"
	writeState(state)
	if _, e = refreshRouting(ctx, s); e == nil {
		t.Fatal("wrong tunnel")
	}
}
