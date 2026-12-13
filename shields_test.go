package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestShields(t *testing.T) {
	old := hc
	defer func() { hc = old }()
	enabled := true
	var writes []string
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		var response string
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/mesh/directory":
			response = `{"self":{"name":"owner","admin":true,"shields":true},"services":[{"name":"Files"}]}`
			if !enabled {
				response = `{"self":{"name":"owner","admin":true}}`
			}
		case "GET /v1/mesh/admin/clients":
			response = `[{"name":"tablet","kind":"wireguard","admin":true},{"name":"neb","kind":"nebula"},{"name":"kid","profile":"guest","kind":"wireguard"}]`
		case "GET /v1/mesh/admin/audit":
			response = `{"events":[{"at":"2026-01-01T00:00:00Z","actor":"owner","method":"PATCH","path":"/clients/tablet?token=hidden","status":200}]}`
		default:
			var b []byte
			if r.Body != nil {
				b, _ = io.ReadAll(r.Body)
			}
			writes = append(writes, r.Method+" "+r.URL.Path+" "+string(b))
			response = `{"code":"transwarp://fixture"}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
	})}
	cmd := func(args string) error { return cmdAdmin(context.Background(), "fixture", strings.Fields(args)) }
	must := func(args string) {
		t.Helper()
		if err := cmd(args); err != nil {
			t.Fatalf("%s: %v", args, err)
		}
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	oldOut := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = oldOut }()
	must("set tablet --profile crew --service-grants Files")
	must("clients")
	must("history")
	b, _ := os.ReadFile(out.Name())
	for _, s := range []string{"Files", "LAN", "legacy", "PATCH"} {
		if !strings.Contains(string(b), s) {
			t.Errorf("missing %s", s)
		}
	}
	if strings.Contains(string(b), "hidden") {
		t.Fatal("query leaked")
	}
	for _, args := range []string{
		"set owner --profile officer --apply",
		"revoke owner",
		"renew owner",
		"set owner --admin=false",
		"add x --profile bad --apply",
		"set neb --profile guest --apply",
		"add x --guest --nebula",
		"add x --profile guest --ttl 25h --apply",
		"renew kid --ttl 25h",
		"set tablet --profile crew --lan --apply",
		"set tablet --profile officer --admin-ttl 1h --apply",
		"add x --profile captain --admin-ttl 2h --apply",
		"add x --service-grants Files",
		"revoke tablet --ttl 10m",
		"renew tablet --admin",
		"add x --guest --lan",
		"add x --profile crew --service-grants files --apply",
		"add x --profile crew --groups= --apply",
	} {
		if cmd(args) == nil {
			t.Errorf("accepted %s", args)
		}
	}
	enabled = false
	if cmd("add x --profile officer --apply") == nil || cmd("renew kid") == nil || cmd("history") == nil {
		t.Fatal("old hub")
	}
	must("clients")
	if len(writes) != 0 {
		t.Fatal(writes)
	}
	enabled = true
	must("set tablet --profile crew --service-grants Files --apply")
	must("add x --profile captain --apply")
	must("add y --guest --apply")
	must("renew kid --ttl 1h")
	must("revoke tablet")
	want := []string{
		`PATCH /v1/mesh/admin/clients/tablet {"profile":"crew","service_grants":["Files"]}`,
		`POST /v1/mesh/admin/clients {"admin_ttl":"15m","kind":"wireguard","name":"x","profile":"captain","service_grants":[]}`,
		`POST /v1/mesh/admin/clients {"kind":"wireguard","name":"y","profile":"guest","service_grants":[],"ttl":"24h"}`,
		`POST /v1/mesh/admin/clients/kid/renew {"ttl":"1h"}`,
		`DELETE /v1/mesh/admin/clients/tablet `,
	}
	if !slices.Equal(writes, want) {
		t.Fatal(writes)
	}
}
func TestOffline(t *testing.T) {
	old := etcDir
	defer func() { etcDir = old }()
	etcDir = t.TempDir()
	s := saved{Name: "tablet", Kind: "wireguard", Config: "[Interface]\nAddress=10.1.0.2/32\nDNS=10.1.0.1\n[Peer]\nAllowedIPs=10.1.0.0/16,0.0.0.0/0"}
	save := func() {
		if err := saveProfile(s, []byte("fixture-private")); err != nil {
			t.Fatal(err)
		}
	}
	save()
	cli := func(args ...string) error { return run(context.Background(), args) }
	if err := cli("check", "tablet", "--exit", "hub"); err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/backup"
	password := func(args ...string) error {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		w.WriteString("long fixture only\n")
		w.Close()
		orig := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = orig }()
		return cli(args...)
	}
	if err := password("backup", "tablet", file); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(b), "fixture-private") || strings.Contains(string(b), "10.1.0.1") {
		t.Fatal("not encrypted")
	}
	if password("restore", file) == nil || password("backup", "tablet", file) == nil {
		t.Fatal("overwrite")
	}
	etcDir = t.TempDir()
	if err := password("restore", file); err != nil {
		t.Fatal(err)
	}
	restored, key, err := loadProfile("tablet")
	if err != nil || string(key) != "fixture-private" || restored.Config != s.Config {
		t.Fatal("restore mismatch")
	}
	etcDir = t.TempDir()
	b[len(b)-1] ^= 1
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	if password("restore", file) == nil {
		t.Fatal("accepted tampered backup")
	}
	s.Config = strings.Replace(s.Config, ",0.0.0.0/0", "", 1)
	save()
	if cli("check", "tablet", "--exit", "hub") == nil {
		t.Fatal("missing exit")
	}
	s.Config = strings.Replace(s.Config, "10.1.0.1", "10.2.0.1", 1)
	save()
	if cli("check", "tablet") == nil {
		t.Fatal("unrouted DNS")
	}
	s.Kind = "nebula"
	s.Nebula = []byte(`{"ip":"10.1.0.2/16","dns":"10.1.0.1"}`)
	save()
	if err := cli("check", "tablet"); err != nil {
		t.Fatal(err)
	}
	s.Nebula = []byte(`{"ip":"10.1.0.2/16","dns":"10.1.0.1","ip6":"invalid"}`)
	save()
	if cli("check", "tablet") == nil {
		t.Fatal("bad IPv6")
	}
}
