package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestNebulaGateway(t *testing.T) {
	s := saved{Kind: "nebula", MeshIP: "10.8.1.2", Nebula: json.RawMessage(`{"ip":"10.9.1.2/16","dns":"10.8.0.1","lighthouses":[{"ip":"10.9.0.1"},{"ip":"10.9.0.2"}],"routes":[{"cidr":"10.8.0.0/16","via":"10.9.0.1"},{"cidr":"192.168.7.0/24","via":"10.9.0.1"},{"cidr":"0.0.0.0/0","via":"10.9.0.1"}]}`)}
	var grants routingGrants
	if err := json.Unmarshal([]byte(`{"lan":true,"routing":{"mesh_routes":["10.8.0.0/16"],"lan_routes":["192.168.7.0/24"]}}`), &grants); err != nil {
		t.Fatal(err)
	}
	plan, err := planRoutes(s, routing{Mode: "away", Grants: &grants, Updated: time.Now(), Failover: true}, network{})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Primary != "10.9.0.1" || plan.lighthouse("10.9.0.3") {
		t.Fatal("wrong lighthouse")
	}
	old, dir := hc, runDir
	defer func() { hc, runDir = old, dir }()
	runDir = t.TempDir()
	rs := runState{MeshIP: "10.9.1.2", HubIP: plan.Hub.String(), Iface: nebIface}
	healthy := true
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		role, ready := "standby", true
		if r.URL.Hostname() == plan.Primary {
			role, ready = "primary", healthy
		} else if r.URL.Hostname() != "10.9.0.2" {
			t.Fatal(r.URL)
		}
		b, _ := json.Marshal(gatewayReply{Role: role, Primary: plan.Primary, Standby: "10.9.0.2", Client: rs.MeshIP, Policy: strings.Repeat("f", 64), LAN: grants.Routing.LAN, Ready: &ready})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})}
	g := gateway{routePlan: plan}
	viaIP := plan.Primary
	g.apply = func(via string) error {
		cfg, e := nebulaConfig(plan.via(via), "fixture", "", nil)
		if e != nil || strings.Contains(cfg, "0.0.0.0/0") || !strings.Contains(cfg, `"route":"192.168.7.0/24","via":"`+via+`"`) || !strings.Contains(cfg, `"route":"10.8.0.0/16","via":"10.9.0.1"`) {
			t.Fatal(cfg, e)
		}
		viaIP = via
		return nil
	}
	now := time.Now()
	tick := func(up bool, want string) {
		t.Helper()
		healthy = up
		now = now.Add(10 * time.Second)
		if e := g.poll(context.Background(), &rs, now); e != nil || viaIP != want {
			t.Fatal(e, viaIP, rs.Gateway)
		}
	}
	tick(true, plan.Primary)
	if strings.Contains(rs.Gateway, "armed") {
		t.Fatal("missing cert check")
	}
	certified := true
	g.certified = func(ip string) bool { return ip == "10.9.0.2" && certified }
	tick(true, plan.Primary)
	tick(false, plan.Primary)
	tick(false, plan.Primary)
	tick(false, "10.9.0.2")
	certified = false
	tick(false, plan.Primary)
}

func TestGatewayFailover(t *testing.T) {
	old, dir := hc, runDir
	defer func() { hc, runDir = old, dir }()
	runDir = t.TempDir()
	primary, backup := wgtypes.Key{1}, wgtypes.Key{2}
	s := saved{Name: "zz-test", Kind: "wireguard", MeshIP: "10.8.1.2", Config: `[Interface]
Address=10.8.1.2/32
DNS=10.8.0.1
[Peer]
PublicKey=` + primary.String() + `
AllowedIPs=0.0.0.0/0
[Peer]
PublicKey=` + backup.String() + `
Endpoint=192.0.2.2:51820
AllowedIPs=10.8.0.2/32`}
	rs := runState{MeshIP: s.MeshIP, HubIP: "10.8.0.1", Iface: wgIface}
	now := time.Now()
	var grants routingGrants
	if err := json.Unmarshal([]byte(`{"lan":true,"routing":{"mesh_routes":["10.8.0.0/16"],"lan_routes":["192.168.7.0/24"]}}`), &grants); err != nil {
		t.Fatal(err)
	}
	cfg := routing{Mode: "away", Failover: true, Grants: &grants, Updated: now}
	plan, err := planRoutes(s, cfg, network{})
	if err != nil {
		t.Fatal(err)
	}
	g := gateway{routePlan: plan}
	owner := primary
	failApply := false
	g.apply = g.wireguard(func(iface string, c wgtypes.Config) error {
		p := c.Peers[0]
		if iface != wgIface || len(c.Peers) != 1 || !p.UpdateOnly || p.ReplaceAllowedIPs || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "192.168.7.0/24" {
			t.Fatalf("unsafe update %+v", c)
		}
		owner = p.PublicKey
		if failApply && owner == backup {
			return errors.New("partial update")
		}
		return nil
	})
	mode, standby := "", ""
	calls := 0
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Context().Value(diagnosticTunnel{}).(runState).Iface != wgIface || r.URL.Path != "/v1/mesh/gateway" || r.URL.Port() != "7453" {
			t.Fatal(r.URL)
		}
		role, state := "primary", mode
		if r.URL.Hostname() == "10.8.0.2" {
			role, state = "standby", standby
			calls++
		} else if r.URL.Hostname() != rs.HubIP {
			t.Fatal(r.URL)
		}
		if state == "lost" {
			return nil, errors.New("offline")
		}
		code := 200
		if state == "denied" {
			code = 403
		}
		policy := strings.Repeat("a", 64)
		if state == "changed" {
			policy = strings.Repeat("b", 64)
		}
		body, _ := json.Marshal(map[string]any{"role": role, "primary": rs.HubIP, "standby": "10.8.0.2", "client": s.MeshIP, "ready": state != "down", "policy": policy, "lan_routes": grants.Routing.LAN})
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	tick := func(p, b string, want wgtypes.Key) {
		t.Helper()
		mode, standby = p, b
		now = now.Add(10 * time.Second)
		if err := g.poll(context.Background(), &rs, now); err != nil || owner != want {
			t.Fatalf("%s/%s %s owner=%v: %v", p, b, rs.Gateway, owner, err)
		}
	}
	tick("", "", primary)
	tick("", "", primary)
	if calls != 2 {
		t.Fatal("standby not monitored")
	}
	fail := func() { tick("lost", "", primary); tick("down", "", primary); tick("lost", "", backup) }
	tick("lost", "", primary)
	tick("", "", primary)
	if b, err := os.ReadFile(statePath()); err != nil || !strings.Contains(string(b), `"primary_recovery_ms": 10000`) {
		t.Fatalf("missing observed primary recovery: %s %v", b, err)
	}
	fail()
	tick("", "", backup)
	tick("lost", "", backup)
	tick("", "", backup)
	tick("", "", backup)
	tick("", "", primary)
	for _, fault := range []string{"lost", "changed", "down"} {
		fail()
		tick("lost", fault, primary)
		tick("lost", "", primary)
		tick("", "", primary)
	}
	fail()
	tick("denied", "", primary)
	tick("", "", primary)
	fail()
	now = now.Add(time.Minute)
	tick("lost", "", primary)
	tick("", "", primary)
	failApply = true
	for range 3 {
		tick("lost", "", primary)
	}
	if !strings.Contains(rs.Gateway, "switch failed") {
		t.Fatal(rs.Gateway)
	}
	if _, ok := plan.peer("10.8.1.2"); ok {
		t.Fatal("self")
	}
	plan.WG.Peers = append(plan.WG.Peers, plan.WG.Peers[1])
	plan.WG.Peers[2].AllowedIPs = nil
	if _, ok := plan.peer("10.8.0.2"); ok {
		t.Fatal("ambiguous key")
	}
	plan.WG.Peers = plan.WG.Peers[:2]
	plan.WG.Peers[1].PublicKey = primary.String()
	if _, ok := plan.peer("10.8.0.2"); ok {
		t.Fatal("same key")
	}
	*grants.LAN = false
	if _, e := planRoutes(s, cfg, network{}); e == nil {
		t.Fatal("restricted grant")
	}
}
