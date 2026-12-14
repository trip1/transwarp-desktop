package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Only run the compiled test under unshare -n (README). Each child starts
// with another empty network namespace and waits for its own veths on stdin.
func TestIsolatedNebula(t *testing.T) {
	role := os.Getenv("ZZ_LAN_TEST")
	if role == "" {
		t.Skip("see README for isolated LAN test")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	host, e := os.Readlink("/proc/1/ns/net")
	must(e)
	here, e := os.Readlink("/proc/self/ns/net")
	must(e)
	links, e := net.Interfaces()
	must(e)
	if os.Geteuid() != 0 || here == host || len(links) != 1 || links[0].Name != "lo" || links[0].Flags&net.FlagUp != 0 {
		t.Fatal("requires fresh unshare -n")
	}
	run := func(cmd string) string {
		t.Helper()
		a := strings.Fields(cmd)
		out, err := exec.Command(a[0], a[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", cmd, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("ip link set lo up")
	start := func(raw string) (*nebula.Control, *config.C) {
		l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
		c := config.NewC(l)
		must(c.LoadString(raw))
		ctl, e := nebula.Main(c, false, "zz-test", l, nil)
		must(e)
		must(ctl.Start())
		t.Cleanup(ctl.Stop)
		return ctl, c
	}
	const primary, backup, client = "10.90.0.1", "10.90.0.2", "10.90.200.2"
	const lan, target, mesh = "192.168.7.0/24", "192.168.7.9:8080", "10.89.0.1:8080"
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, netip.MustParseAddrPort(r.RemoteAddr).Addr())
	})
	if role != "client" {
		// Signal the parent only after verifying the empty namespace.
		fmt.Println("zz-ready")
		var raw string
		must(json.NewDecoder(os.Stdin).Decode(&raw))
		if role == "target" {
			must(http.ListenAndServe(target, echo))
			return
		}
		ip := primary
		if role == "standby" {
			ip = backup
		} else if role != "primary" {
			t.Fatal(role)
		}
		must(os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0600))
		run("nft add table ip zz-lab")
		run("nft add chain ip zz-lab post { type nat hook postrouting priority srcnat ; }")
		run("nft add rule ip zz-lab post oifname zz-lan ip saddr " + client + " masquerade")
		start(raw)
		if role == "primary" {
			ln, err := net.Listen("tcp", mesh)
			must(err)
			go http.Serve(ln, echo)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/mesh/gateway", func(w http.ResponseWriter, r *http.Request) {
			policy := "a"
			if role == "standby" {
				if _, err := os.Stat("zz-mismatch"); err == nil {
					policy = "b"
				}
			}
			c, err := net.DialTimeout("tcp", target, time.Second)
			ready := err == nil
			if ready {
				c.Close()
			}
			json.NewEncoder(w).Encode(gatewayReply{Role: role, Primary: primary, Standby: backup, Client: netip.MustParseAddrPort(r.RemoteAddr).Addr().String(), LAN: []string{lan}, Ready: &ready, Policy: strings.Repeat(policy, 64)})
		})
		must(http.ListenAndServe(ip+":7453", mux))
		return
	}
	old, dir := etcDir, runDir
	defer func() { etcDir, runDir = old, dir }()
	etcDir, runDir = t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", etcDir)
	child := func(name string) (string, *json.Encoder) {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestIsolatedNebula$", "-test.timeout=90s")
		cmd.Dir = runDir
		cmd.Env = append(os.Environ(), "ZZ_LAN_TEST="+name)
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		cmd.Stderr = os.Stderr
		out, e := cmd.StdoutPipe()
		must(e)
		in, e := cmd.StdinPipe()
		must(e)
		must(cmd.Start())
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		var msg string
		_, e = fmt.Fscanln(out, &msg)
		must(e)
		if msg != "zz-ready" {
			t.Fatal(msg)
		}
		go io.Copy(os.Stderr, out)
		return strconv.Itoa(cmd.Process.Pid), json.NewEncoder(in)
	}
	// No shared bridge: pulling one underlay cannot disconnect the other.
	inNS := func(pid, cmd string) {
		if pid != "" {
			cmd = "nsenter -n -t " + pid + " " + cmd
		}
		run(cmd)
	}
	pair := func(a, b, left, right, subnet string) {
		run("ip link add " + left + " type veth peer name " + right)
		for i, pid := range []string{a, b} {
			dev := []string{left, right}[i]
			if pid != "" {
				run("ip link set " + dev + " netns " + pid)
			}
			inNS(pid, "ip addr add "+subnet+strconv.Itoa(i+1)+"/30 dev "+dev)
			inNS(pid, "ip link set "+dev+" up")
		}
	}
	pub, priv, e := ed25519.GenerateKey(nil)
	must(e)
	now := time.Now()
	tmpl := cert.TBSCertificate{Version: cert.Version2, Name: "zz-ca", IsCA: true, PublicKey: pub, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	ca, e := tmpl.Sign(nil, cert.Curve_CURVE25519, priv)
	must(e)
	pem, e := ca.MarshalPEM()
	must(e)
	issue := func(name, ip, route string) (string, string) {
		k, e := wgtypes.GeneratePrivateKey()
		must(e)
		pk := k.PublicKey()
		tmpl.Name, tmpl.IsCA, tmpl.PublicKey = "zz-"+name, false, pk[:]
		tmpl.Networks = []netip.Prefix{netip.MustParsePrefix(ip + "/16"), netip.MustParsePrefix("fd00::" + ip + "/64")}
		tmpl.UnsafeNetworks = nil
		if route != "" {
			tmpl.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix(route)}
		}
		leaf, e := tmpl.Sign(ca, cert.Curve_CURVE25519, priv)
		must(e)
		crt, e := leaf.MarshalPEM()
		must(e)
		return string(crt), string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, k[:]))
	}
	dst, server := child("target")
	inNS(dst, "ip addr add 192.168.7.9/32 dev lo")
	p := nebProfile{IP: client + "/16", IP6: "fd00::" + client + "/64", CAPEM: string(pem), DNS: "10.89.0.1", Routes: []nebRoute{{"10.89.0.0/16", primary}, {lan, primary}, {"0.0.0.0/0", primary}}}
	var primaryPID string
	for i, name := range []string{"primary", "standby"} {
		n := strconv.Itoa(i + 1)
		pid, send := child(name)
		under := "172.16." + n + "."
		back := "172.17." + n + "."
		pair("", pid, "zz-wan"+n, "zz-in", under)
		pair(pid, dst, "zz-lan", "zz-out"+n, back)
		inNS(pid, "ip route add "+lan+" via "+back+"2")
		ip, unsafe := backup, lan
		if i == 0 {
			primaryPID = pid
			ip, unsafe = primary, "0.0.0.0/0"
			inNS(pid, "ip addr add 10.89.0.1/32 dev lo")
		}
		crt, key := issue(name, ip, unsafe)
		p.Lighthouses = append(p.Lighthouses, nebLighthouse{"zz-" + name, ip, []string{under + "2:4242"}})
		rule := []map[string]string{{"proto": "any", "port": "any", "host": "any", "local_cidr": "any"}}
		raw, e := json.Marshal(map[string]any{
			"firewall":   map[string]any{"inbound": rule, "outbound": rule},
			"pki":        map[string]string{"ca": p.CAPEM, "cert": crt, "key": key, "initiating_version": "2"},
			"listen":     map[string]any{"host": "0.0.0.0", "port": 4242},
			"lighthouse": map[string]bool{"am_lighthouse": true},
			"tun":        map[string]string{"dev": "zz-neb"},
		})
		must(e)
		must(send.Encode(string(raw)))
	}
	must(server.Encode(""))
	crt, key := issue("client", client, "")
	p.CertPEM = crt
	raw, e := json.Marshal(p)
	must(e)
	var grants routingGrants
	must(json.Unmarshal([]byte(`{"lan":true,"routing":{"mesh_routes":["10.89.0.0/16"],"lan_routes":["192.168.7.0/24"]}}`), &grants))
	profile := saved{Name: "zz-client", MeshIP: "10.89.200.2", Kind: "nebula", Nebula: raw}
	cfg := routing{Mode: "away", Grants: &grants, Updated: now, Failover: true}
	grants.Routing.LAN = append(grants.Routing.LAN, "192.168.8.0/24")
	if _, err := planRoutes(profile, cfg, network{}); err == nil {
		t.Fatal("directory added a route absent from enrollment")
	}
	grants.Routing.LAN = grants.Routing.LAN[:1]
	plan, e := planRoutes(profile, cfg, network{})
	must(e)
	conf, e := nebulaConfig(plan.Neb, key, "", nil)
	must(e)
	ctl, c := start(conf)
	g := gateway{routePlan: plan}
	g.bindNebula(ctl, c, []byte(key), nil)
	rs := runState{MeshIP: client, Iface: nebIface, HubIP: p.DNS}
	tick := func() {
		t.Helper()
		now = now.Add(10 * time.Second)
		must(g.poll(context.Background(), &rs, now))
	}
	get := func(addr string) string {
		h := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
		r, e := h.Get("http://" + addr)
		if e != nil {
			return ""
		}
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		must(err)
		return string(b)
	}
	routes := run("ip route show dev " + nebIface)
	if strings.Contains(routes, "default") || strings.Contains(routes, "192.168.8.") {
		t.Fatal(routes)
	}
	check := func(want string) {
		t.Helper()
		got := get(target)
		t.Log(rs.Gateway, "target saw", got)
		if got != want || run("ip route show default") != "" || run("ip route show dev "+nebIface) != routes {
			t.Fatal("unexpected LAN path or extra route", got, want)
		}
	}
	for until := time.Now().Add(10 * time.Second); get(target) == "" && time.Now().Before(until); {
		time.Sleep(100 * time.Millisecond)
	}
	tick()
	if g.standby != backup {
		t.Fatal("not armed before mismatch", rs.Gateway)
	}
	mismatch := runDir + "/zz-mismatch"
	must(os.WriteFile(mismatch, nil, 0600))
	tick()
	if g.standby != "" {
		t.Fatal("armed on disagreement")
	}
	check("172.17.1.1")
	must(os.Remove(mismatch))
	tick()
	if g.standby != backup {
		t.Fatal(rs.Gateway)
	}
	run("ip link set zz-wan1 down")
	tick()
	tick()
	check("")
	tick()
	check("172.17.2.1")
	if get(mesh) != "" {
		t.Fatal("mesh moved")
	}
	run("ip link set zz-wan1 up")
	tick()
	tick()
	check("172.17.2.1")
	if get(mesh) != client {
		t.Fatal("mesh no longer via primary")
	}
	tick()
	check("172.17.1.1")
	run("ip link set zz-wan2 down")
	tick()
	if g.standby != "" {
		t.Fatal("armed despite standby loss")
	}
	check("172.17.1.1")
	run("ip link set zz-wan2 up")
	tick()
	if g.standby != backup {
		t.Fatal(rs.Gateway)
	}
	inNS(primaryPID, "ip route del "+lan)
	for range 3 {
		tick()
	}
	check("172.17.2.1")
	// Poll through 290s since the healthy pair; at 300s the lease must lapse.
	for range 26 {
		tick()
	}
	check("172.17.2.1")
	tick()
	check("")
	inNS(primaryPID, "ip route add "+lan+" via 172.17.1.2")
	check("172.17.1.1")
}
