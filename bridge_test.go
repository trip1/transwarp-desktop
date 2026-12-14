package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBridge(t *testing.T) {
	oldDir, oldClient, stdout := runDir, hc, os.Stdout
	defer func() { runDir, hc, os.Stdout = oldDir, oldClient, stdout }()
	runDir = t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", runDir)
	state := runState{PID: os.Getpid(), Name: "fixture", HubIP: "192.0.2.1"}
	writeState(state)
	const target = "https://nas.internal:8080/photos?a=1&b=2"
	const visible = `{"self":{"admin":true,"lan":true},"services":[{"name":"Photos","url":"` + target + `","kind":"media","source":"manual"}],"wol":[{"name":"server"}]}`
	directoryJSON := visible
	health := `{"services":[{"name":"hidden","state":"up"},{"name":"Photos","state":"up","latency_ms":0}],"host":{"cpu_percent":23.5,"mem_total_bytes":9000000000,"uptime_seconds":123}}`
	wakes, checks := 0, 0
	revoke := false
	firstDown := false
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		var body string
		status := 200
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /v1/mesh/directory":
			if directoryJSON == "redirect" {
				return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"/redirect"}}, Body: http.NoBody}, nil
			}
			body = directoryJSON
		case "GET /redirect":
			body = visible
		case "GET /v1/mesh/bridge":
			body = health
			if health == "" {
				status = 404
			}
		case "POST /v1/mesh/wol":
			b, _ := io.ReadAll(r.Body)
			if string(b) != `{"name":"server"}` {
				t.Fatal(string(b))
			}
			wakes++
		case "GET /v1/mesh/bridge?service=Photos":
			checks++
			body = health
			if firstDown {
				body = `{"services":[{"name":"Photos","state":"down"}]}`
				firstDown = false
			}
			if health == "" {
				status = 404
			}
			if revoke {
				directoryJSON = `{}`
			}
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	cli := func(ok bool, args ...string) string {
		t.Helper()
		out, err := os.CreateTemp(runDir, "out")
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = out
		err = run(ctx, append([]string{"services"}, args...))
		out.Close()
		if (err == nil) != ok {
			t.Fatalf("%v: %v", args, err)
		}
		b, _ := os.ReadFile(out.Name())
		return string(b)
	}
	dashboard := cli(true, "refresh")
	for _, s := range []string{"BRIDGE", "Photos", "manual", "nas.internal", "up 0ms", "Hub CPU 23.5%", "RAM ?/9000000000", "disk ?", "uptime 123s"} {
		if !strings.Contains(dashboard, s) {
			t.Fatalf("missing %q: %s", s, dashboard)
		}
	}
	if strings.Contains(dashboard, "hidden") {
		t.Fatal(dashboard)
	}
	directoryJSON = strings.Replace(visible, `"admin":true`, `"admin":false`, 1)
	if strings.Contains(cli(true), "23.5") {
		t.Fatal("non-admin stats")
	}

	health = `{"services":[{"name":"Photos","state":"unknown","latency_ms":4}]}`
	if !strings.Contains(cli(true), "unknown 4ms") {
		t.Fatal("lost latency")
	}
	health = ""
	if !strings.Contains(cli(true), "directory only") {
		t.Fatal("old hub")
	}
	if cli(true, "host", "Photos") != "nas.internal\n" || cli(true, "open", "Photos", "--print") != target+"\n" {
		t.Fatal("shortcut")
	}
	cli(false, "open", "photos", "--print")
	for _, bad := range []string{"file:///tmp/a", "https:foo", "http://user:pass@host", "https://:80", "https://host:65536", "https://host:/", "https://foo bar", "https://foo\\bar", "https://[invalid]"} {
		directoryJSON = strings.Replace(visible, target, bad, 1)
		cli(false, "open", "Photos", "--print")
	}
	directoryJSON = visible
	t.Setenv("PATH", runDir)
	t.Setenv("ARGV", runDir+"/argv")
	if err := os.WriteFile(runDir+"/xdg-open", []byte(`#!/bin/sh
printf '%s:%s' "$#" "$1" > "$ARGV"
`), 0700); err != nil {
		t.Fatal(err)
	}
	cli(os.Geteuid() != 0, "open", "Photos")
	argv, _ := os.ReadFile(runDir + "/argv")
	if os.Geteuid() != 0 && string(argv) != "1:"+target || os.Geteuid() == 0 && argv != nil {
		t.Fatal(string(argv))
	}

	cli(true, "favorite", "Photos", "on")
	cli(true, "category", "Photos", "Family albums")
	cli(false, "category", "Photos", target)
	cli(false, "map", "Photos", "other")
	cli(false, "map", "hidden", "server")
	cli(true, "map", "Photos", "server")
	dashboard = cli(true)
	for _, s := range []string{"★ Photos", "Family albums", "wake=server"} {
		if !strings.Contains(dashboard, s) {
			t.Fatal(dashboard)
		}
	}
	state.HubIP = "192.0.2.2"
	writeState(state)
	if strings.Contains(cli(true), "Family albums") {
		t.Fatal("cross-hub prefs")
	}
	state.HubIP = "192.0.2.1"
	writeState(state)
	directoryJSON = `{}`
	if strings.Contains(cli(true), "Photos") {
		t.Fatal("hidden service")
	}
	cli(false, "open", "Photos", "--print")
	files, err := os.ReadDir(runDir + "/transwarp")
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	prefs, _ := os.ReadFile(runDir + "/transwarp/" + files[0].Name())
	for _, s := range []string{"Photos", "server", "nas.internal", "https:"} {
		if strings.Contains(string(prefs), s) {
			t.Fatal(string(prefs))
		}
	}
	directoryJSON = strings.Replace(visible, `"lan":true`, `"lan":false`, 1)
	cli(false, "map", "Photos", "server")
	cli(false, "open", "Photos", "--print")
	if strings.Contains(cli(true), "server") {
		t.Fatal("LAN revoked")
	}
	directoryJSON = visible

	if wakes != 0 {
		t.Fatal("unexpected wake")
	}
	health = `{"services":[{"name":"Photos","state":"up"}]}`
	firstDown = true
	if cli(true, "open", "Photos", "--print") != target+"\n" || wakes != 1 || checks != 2 {
		t.Fatal("wake before open")
	}
	revoke = true
	if cli(false, "open", "Photos", "--print") != "" {
		t.Fatal("stale grant")
	}
	revoke = false
	directoryJSON = visible
	health = ""
	cli(false, "open", "Photos", "--print")
	for _, response := range []string{`{"services":[{"name":"other","state":"up"}]}`, `{"services":[{"name":"Photos","state":"down"}]}`} {
		health = response
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
		if cli(false, "open", "Photos", "--print") != "" {
			t.Fatal("blind launch")
		}
		cancel()
	}
	ctx = context.Background()
	cli(true, "map", "Photos", "-")
	cli(true, "favorite", "Photos", "off")
	cli(true, "category", "Photos", "-")
	if strings.Contains(cli(true), "Family albums") {
		t.Fatal("category not cleared")
	}
	directoryJSON = "redirect"
	cli(false, "open", "Photos", "--print")
}
