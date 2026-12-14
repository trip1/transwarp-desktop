package main

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func TestDiagnostics(t *testing.T) {
	oldLink := diagnosticLink
	defer func() { diagnosticLink = oldLink }()
	diagnosticLink = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{MTU: 1300, Index: 2, Statistics: &netlink.LinkStatistics{RxBytes: 123, TxBytes: 456}}}, nil
	}
	old, dir, out := hc, runDir, os.Stdout
	defer func() { hc, runDir, os.Stdout = old, dir, out }()
	runDir = t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", runDir)
	r := runState{PID: os.Getpid(), Name: "fixture", Kind: "nebula", Iface: nebIface, HubIP: "192.0.2.1", MeshIP: "192.0.2.2", Expires: "2000-01-01T00:00:00Z", Skipped: []string{"192.0.2.0/24"}, Hosts: []nebHost{{Addrs: []string{"192.0.2.1"}, Relays: []string{"secret"}}}}
	r.reconnected(time.Now().Add(-time.Second))
	if r.ReconnectMS == nil || *r.ReconnectMS < 1000 {
		t.Fatal("missing reconnect time")
	}
	primary := int64(10000)
	r.PrimaryRecoveryMS = &primary
	writeState(r)
	var calls []string
	status := 200
	hc = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" || req.Host != "192.0.2.1:7453" {
			t.Fatal(req.URL)
		}
		if _, ok := req.Context().Deadline(); !ok {
			t.Fatal("unbounded")
		}
		if bound, ok := req.Context().Value(diagnosticTunnel{}).(runState); !ok || bound.Iface != nebIface || bound.MeshIP != r.MeshIP {
			t.Fatal("unbound diagnostics")
		}
		calls = append(calls, req.URL.RequestURI())
		if status == 0 {
			return nil, context.DeadlineExceeded
		}
		body := `{"dns":"unknown","wan":"unknown","lan":true,"exit":false}`
		switch req.URL.RawQuery {
		case "check=1":
			body = `{"dns":"down","wan":"up","lan":true,"exit":false}`
		case "pad=1":
			body = strings.TrimSuffix(body, "}") + `,"padding":"` + strings.Repeat("x", 1152) + `"}`
		}
		if req.URL.Path == "/v1/mesh/bridge" {
			body = `{"services":[{"name":"secret","state":"down"}]}`
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cli := func() string {
		f, err := os.CreateTemp(runDir, "output")
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = f
		if err := run(context.Background(), []string{"diagnostics"}); err != nil {
			t.Fatal(err)
		}
		f.Close()
		b, _ := os.ReadFile(f.Name())
		return string(b)
	}
	text := cli()
	const base = "/v1/mesh/diagnostics"
	if strings.Join(calls, " ") != base+"?check=1 "+strings.Repeat(base+" ", 5)+base+"?pad=1 /v1/mesh/bridge" {
		t.Fatal(calls)
	}
	for _, want := range []string{"MTU 1300", "▁", "relay", "expired", "overlap", "DNS down", "WAN up", "exit not granted", "padded OK", "packet loss N/A", "1 down", "5/5", "Nebula/UDP", "HTTP probe loss 0%", "jitter ", "path relay", "reconnect " + metric(r.ReconnectMS, "ms"), "primary recovery 10000ms"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s: %s", want, text)
		}
	}
	r.recoveryTimes = recoveryTimes{}
	r.Hosts[0].Remote = "192.0.2.3:4242"
	writeState(r)
	if text = cli(); !strings.Contains(text, "hub path unknown") || strings.Count(text, "primary recovery 10000ms") != 1 {
		t.Fatal(text)
	}
	r.Hosts[0].Relays = nil
	writeState(r)
	if text = cli(); !strings.Contains(text, "hub path direct") {
		t.Fatal(text)
	}
	status = 404
	if text = cli(); !strings.Contains(text, "older hub") || !strings.Contains(text, "quality N/A") || !strings.Contains(text, "HTTP probe loss N/A") {
		t.Fatal(text)
	}
	status = 0
	if text = cli(); !strings.Contains(text, "quality 0/100") || !strings.Contains(text, "failed 100%") || !strings.Contains(text, "hub path unknown") || !strings.Contains(text, "packet loss N/A") {
		t.Fatal(text)
	}
	status = 429
	for range 12 {
		text = cli()
	}
	if !strings.Contains(text, "Rate limited") || strings.Count(text, "  RTT ") != 12 {
		t.Fatal(text)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n := len(calls)
	if run(ctx, []string{"diagnostics"}) != context.Canceled || len(calls) != n {
		t.Fatal("did not cancel")
	}
	files, _ := filepath.Glob(runDir + "/transwarp/*.json")
	if len(files) != 1 {
		t.Fatal(files)
	}
	b, _ := os.ReadFile(files[0])
	info, _ := os.Stat(files[0])
	if info.Mode().Perm() != 0600 || strings.Contains(string(b), "secret") || strings.Contains(string(b), "192.0.") {
		t.Fatal(string(b))
	}
}

func TestNebulaPath(t *testing.T) {
	for _, tc := range []struct {
		remote string
		relay  bool
		want   string
	}{
		{"8.8.8.8:4242", false, "direct WAN"}, {"10.0.0.4:4242", false, "direct LAN"}, {"10.1.1.4:4242", false, "unknown"}, {"100.64.0.1:4242", false, "unknown"}, {"", true, "relay"}, {"8.8.8.8:4242", true, "unknown"}, {"", false, "unknown"},
	} {
		p := nebProfile{preferred: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}}
		remote, _ := netip.ParseAddrPort(tc.remote)
		h := p.host(remote)
		h.Addrs = []string{"hub"}
		if tc.relay {
			h.Relays = []string{"via"}
		}
		r := runState{Kind: "nebula", HubIP: "hub", Hosts: []nebHost{h}}
		if got, _ := pathName(r.hubPath()); got != tc.want {
			t.Errorf("%+v got %s", tc, got)
		}
	}
}

func TestRoutedHubPath(t *testing.T) {
	p := nebProfile{DNS: "10.8.0.1", Routes: []nebRoute{{"10.8.0.0/16", "10.9.0.1"}, {"0.0.0.0/0", "10.9.0.3"}}}
	r := runState{Kind: "nebula", HubIP: p.DNS, Hosts: []nebHost{{Addrs: []string{"10.9.0.1"}, Remote: "192.0.2.1:4242"}}}
	r.HubVia = p.hubVia(r.HubIP)
	if got, _ := pathName(r.hubPath()); got != "direct WAN" {
		t.Fatal("missing routed hub peer")
	}
}

func TestDiagnosticMetrics(t *testing.T) {
	s := summarize([]time.Duration{10 * time.Millisecond, 30 * time.Millisecond, 20 * time.Millisecond})
	if s.Mean != 20 || s.Jitter != 15 || s.Quality != 55 || summarize(nil).Quality != 0 || summarize([]time.Duration{time.Second}).Quality != -1 {
		t.Fatal(s)
	}
	prev := sample{At: 1000, Index: 1, PID: 1, RX: 10, TX: 20}
	now := sample{At: 3000, Index: 1, PID: 1, RX: 110, TX: 60}
	if rx, tx := now.rates(prev); rx != 50 || tx != 20 {
		t.Fatal(rx, tx)
	}
	now.At = 302000
	if rx, tx := now.rates(prev); rx != -1 || tx != -1 {
		t.Fatal("stale")
	}
	now.At = 3000
	now.TX = 0
	if rx, tx := now.rates(prev); rx != -1 || tx != -1 {
		t.Fatal("reset")
	}
}
