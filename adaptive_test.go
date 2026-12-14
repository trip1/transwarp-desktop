package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestAdaptiveChoice(t *testing.T) {
	for _, v := range []struct {
		mode      string
		a, b      measurement
		switchToB bool
	}{
		{"interactive", measurement{30, 5, 0, 0}, measurement{25, 4, 0, 0}, false},
		{"gaming", measurement{30, 5, 0, 0}, measurement{24, 4, 0, 0}, true},
		{"balanced", measurement{20, 1, 0, 0}, measurement{10, 0, 5, 0}, false},
		{"balanced", measurement{10, 0, 0, 0}, measurement{6, 0, 0, 0}, false},
		{"bulk", measurement{30, 5, 0, 100}, measurement{24, 4, 0, 120}, true},
		{"bulk", measurement{30, 5, 0, 100}, measurement{24, 4, 6, 150}, false},
		{"bulk", measurement{30, 5, 0, 0}, measurement{24, 4, 0, 120}, false},
		{"bulk", measurement{30, 5, 0, 10}, measurement{24, 4, 0, 14}, false},
		{"balanced", measurement{30, 5, 0, 0}, measurement{math.NaN(), 0, 0, 0}, false},
		{"interactive", measurement{30, 5, 0, 0}, measurement{10, -1, 0, 0}, false},
	} {
		if got, why := challenge(v.mode, v.a, v.b); got != v.switchToB || why == "" {
			t.Errorf("%+v: %v %s", v, got, why)
		}
	}
}

func TestAdaptiveStart(t *testing.T) {
	old, dir, netfn, client, launch := etcDir, runDir, currentNetwork, hc, launchTunnel
	defer func() { etcDir, runDir, currentNetwork, hc, launchTunnel = old, dir, netfn, client, launch }()
	idle := checkDisconnected
	defer func() { checkDisconnected = idle }()
	etcDir, runDir = t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", runDir)
	ctx := context.Background()
	n := network{ID: "wifi", underlay: []string{"default"}}
	currentNetwork = func(context.Context, bool) (network, error) { return n, nil }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, e := wgtypes.GeneratePrivateKey()
	must(e)
	hubKey := key.PublicKey().String()
	wg := saved{Name: "zz-w", Kind: "wireguard", MeshIP: "10.89.200.1", Config: `[Interface]
Address=10.89.200.1/32
DNS=10.89.0.1
[Peer]
# Name = lab
PublicKey=` + hubKey + `
Endpoint=192.0.2.1:123
AllowedIPs=10.89.0.1/32,10.89.200.0/21,10.90.0.0/16,192.168.7.0/24`}
	k, e := wgtypes.GeneratePrivateKey()
	must(e)
	wk := []byte(k.String())
	wgPublic := k.PublicKey().String()
	k, e = wgtypes.GeneratePrivateKey()
	must(e)
	nk := cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, k[:])
	pub := k.PublicKey()
	caPub, priv, e := ed25519.GenerateKey(nil)
	must(e)
	tmpl := cert.TBSCertificate{Version: cert.Version2, Name: "lab", IsCA: true, PublicKey: caPub, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	ca, e := tmpl.Sign(nil, cert.Curve_CURVE25519, priv)
	must(e)
	capem, e := ca.MarshalPEM()
	must(e)
	tmpl.Name, tmpl.IsCA, tmpl.PublicKey, tmpl.Groups = "zz-n", false, pub[:], []string{"client"}
	tmpl.Networks = []netip.Prefix{netip.MustParsePrefix("10.90.200.2/16"), netip.MustParsePrefix("fdee:6e65:6275:6c61::c8:2/64")}
	leaf, e := tmpl.Sign(ca, cert.Curve_CURVE25519, priv)
	must(e)
	crt, e := leaf.MarshalPEM()
	must(e)
	neb := saved{Name: "zz-n", Kind: "nebula", MeshIP: "10.89.200.2"}
	neb.Nebula, e = json.Marshal(nebProfile{IP: "10.90.200.2/16", IP6: "fdee:6e65:6275:6c61::c8:2/64", DNS: "10.89.0.1", CAPEM: string(capem), CertPEM: string(crt), Lighthouses: []nebLighthouse{{"lab", "10.90.0.1", []string{"192.0.2.1:4242"}}}, Routes: []nebRoute{{"10.89.0.0/16", "10.90.0.1"}, {"192.168.7.0/24", "10.90.0.1"}}})
	must(e)
	var directoryJSON string
	hc = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Context().Value(diagnosticTunnel{}) == nil {
			t.Fatal("unbound")
		}
		if req.URL.Path == "/v1/mesh/speed/down" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(io.LimitReader(zeros{}, speedBytes))}, nil
		}
		body := `{"lan":true,"exit":false}`
		if req.URL.Path == "/v1/mesh/directory" {
			body = directoryJSON
		}

		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	observe := func(s saved, key []byte, mesh, iface, public, hub string) {
		ip := s.MeshIP
		if s.Kind == "nebula" {
			ip = "10.90.200.2"
		}
		directoryJSON = `{"self":{"name":"` + s.Name + `","mesh_ip":"` + ip + `","shields":true,"peers":true,"admin":false,"lan":true,"exit":false,"routing":{"mesh_routes":` + mesh + `,"lan_routes":["192.168.7.0/24"]}},"devices":[{"name":"lab","mesh_ip":"10.89.0.1","kind":"node","public_key":"` + hubKey + `"}]}`
		var d directory
		must(json.Unmarshal([]byte(directoryJSON), &d))
		must(saveProfile(s, key))
		c := routing{Mode: "away", Enrollment: enrollment(s, key), Grants: &d.Self.routingGrants, Updated: time.Now()}
		b, e := json.Marshal(c)
		must(e)
		must(writeSecret(routingPath(s.Name), b))
		s, key, e = loadProfile(s.Name)
		must(e)
		c, e = readRouting(s, key, "")
		must(e)
		a, e := planRoutes(s, c, n)
		must(e)
		writeState(runState{Name: s.Name, Kind: s.Kind, MeshIP: ip, Iface: iface, HubIP: a.Hub.String(), HubID: bridgeID(hub), EnrollmentID: bridgeID(public), PID: os.Getpid(), Exit: "none", Routing: a.String(), ProfileID: profileID(s, c)})
		_, e = refreshRouting(ctx, s)
		must(e)
		state, e := readState()
		must(e)
		wrong := state
		wrong.EnrollmentID = bridgeID("replaced")
		writeState(wrong)
		if run(ctx, []string{"diagnostics", "--adaptive"}) == nil {
			t.Fatal("accepted wrong active enrollment")
		}
		writeState(state)
		must(run(ctx, []string{"diagnostics", "--adaptive", "--download"}))
		must(os.Remove(statePath()))
	}
	observe(wg, wk, `["10.89.0.1/32","10.89.200.0/21","10.90.0.0/16"]`, wgIface, wgPublic, hubKey)
	observe(neb, nk, `["10.89.0.0/16"]`, nebIface, base64.StdEncoding.EncodeToString(pub[:]), string(capem))
	path := observationPath(wg.Name)
	b, e := os.ReadFile(path)
	must(e)
	var o observation
	must(json.Unmarshal(b, &o))
	if o.Replies != 5 || o.Download <= 0 || strings.Contains(string(b), "wifi") || strings.Contains(string(b), hubKey) {
		t.Fatal("bad observation")
	}
	save := func(x observation) { b, e := json.Marshal(x); must(e); must(writeSecret(path, b)) }
	o.Mean = 500
	save(o)
	refused := errors.New("fixture refusal")
	calls := 0
	launchTunnel = func(_ context.Context, s saved, _ []byte, exit string, _ []netip.Addr, a activeRouting) error {
		calls++
		if s.Name != neb.Name || exit != "" || a.Mode != "away" || a.config.Grants == nil {
			t.Fatal("wrong dispatch")
		}
		return refused
	}
	args := []string{wg.Name, neb.Name, "balanced", "--same-cluster"}
	start := func() error { return startTunnel(ctx, "", "", args) }
	blocked := func() {
		t.Helper()
		if err := start(); err == nil || calls != 0 {
			t.Fatal("not blocked", err)
		}
	}
	lock, e := tunnelLock()
	must(e)
	blocked()
	must(lock.Close())
	writeState(runState{PID: os.Getpid()})
	blocked()
	must(os.Remove(statePath()))
	checkDisconnected = func() error { return errors.New("interface present") }
	blocked()
	checkDisconnected = func() error { return nil }
	nebData, e := os.ReadFile(observationPath(neb.Name))
	must(e)
	for _, id := range []string{"other", ""} {
		n.ID = id
		blocked()
		n.ID = "wifi"
		blocked()
		save(o)
		must(writeSecret(observationPath(neb.Name), nebData))
	}
	var missing map[string]any
	must(json.Unmarshal(b, &missing))
	delete(missing, "Mean")
	partial, e := json.Marshal(missing)
	must(e)
	must(writeSecret(path, partial))
	blocked()
	stale := o
	stale.At = time.Now().Add(-16 * time.Minute).UnixMilli()
	save(stale)
	blocked()
	stale = o
	stale.Replies = 1
	stale.Loss = 80
	save(stale)
	blocked()
	stale = o
	stale.Hub = bridgeID("other")
	save(stale)
	blocked()
	stale = o
	stale.Mean = -1
	save(stale)
	blocked()
	save(o)
	must(saveProfile(wg, []byte("replaced")))
	blocked()
	must(saveProfile(wg, wk))
	if run(ctx, []string{"adaptive", wg.Name, neb.Name, "balanced"}) == nil {
		t.Fatal("unconfirmed pair")
	}
	orig, e := os.ReadFile(routingPath(wg.Name))
	must(e)
	for _, mutate := range []func(*routing){
		func(c *routing) { c.Mode = "privacy" },
		func(c *routing) { c.Failover = true },
		func(c *routing) { c.Auto = true },
		func(c *routing) { c.Trust = "home" },
		func(c *routing) { c.Sites = []site{{Name: "cabin"}} },
		func(c *routing) { c.Updated = time.Now().Add(-25 * time.Hour) },
		func(c *routing) { exp := time.Now().Add(time.Hour); c.Grants.ExpiresAt = &exp },
		func(c *routing) { exp := time.Now().Add(-time.Second); c.Grants.ExpiresAt = &exp },
		func(c *routing) { c.Grants.Routing.LAN = nil },
	} {
		var bad routing
		must(json.Unmarshal(orig, &bad))
		mutate(&bad)
		b, e := json.Marshal(bad)
		must(e)
		must(writeSecret(routingPath(wg.Name), b))
		if _, _, _, err := candidate(wg.Name, n); err == nil {
			t.Fatal("special or stale profile accepted")
		}
		blocked()
	}
	must(writeSecret(routingPath(wg.Name), orig))
	if err := start(); err != refused || calls != 1 {
		t.Fatal(err, calls)
	}
	x, err := selectAdaptive(ctx, args)
	must(err)
	if _, err = os.Stat(x.winnerPath); !os.IsNotExist(err) {
		t.Fatal("refused choice recorded")
	}
	_, c, a, e := candidate(neb.Name, n)
	must(e)
	active := activeRouting{choice: x, config: c, routePlan: a}
	rs := runState{Name: neb.Name, MeshIP: "10.90.200.2", HubIP: "10.89.0.1"}
	must(active.confirm(ctx, &rs))
	raw := directoryJSON
	for _, change := range [][2]string{{`"admin":false`, `"admin":true`}, {`"peers":true`, `"peers":false`}, {hubKey, base64.StdEncoding.EncodeToString(pub[:])}, {`"lan":true`, `"lan":false`}} {
		directoryJSON = strings.Replace(raw, change[0], change[1], 1)
		if active.confirm(ctx, &rs) == nil {
			t.Fatal("accepted changed live directory")
		}
	}
	directoryJSON = raw
	active.started()
	o.Mean = 1
	save(o)
	x, err = selectAdaptive(ctx, args)
	must(err)
	if x.name != neb.Name {
		t.Fatal("lost incumbent")
	}

}
