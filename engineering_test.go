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

func TestEngineering(t *testing.T) {
	oldDir, oldClient, stdout := runDir, hc, os.Stdout
	defer func() { runDir, hc, os.Stdout = oldDir, oldClient, stdout }()
	runDir = t.TempDir()
	state := runState{PID: os.Getpid(), Name: "tablet", MeshIP: "192.0.2.2", HubIP: "192.0.2.1", Iface: wgIface}
	writeState(state)
	const visible = `{"self":{"name":"tablet","mesh_ip":"192.0.2.2","lan":true,"admin":true},"wol":[{"name":"pc"}],"services":[{"name":"relay","kind":"viewscreen","source":"manual","url":"https://relay.mesh/"},{"name":"desktop","url":"http://pc.mesh:80/"}]}`
	dir := visible
	const id = "abcdef0123456789abcdef0123456789"
	const pending = `{"id":"` + id + `","actor":"owner","host":"pc","state":"pending","expires_at":"2099-01-01T00:00:00Z"}`
	own := strings.Replace(pending, "owner", "tablet", 1)
	req := pending
	code := 200
	health := "up"
	change := ""
	var writes []string
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if bound, ok := r.Context().Value(diagnosticTunnel{}).(runState); !ok || bound.MeshIP != state.MeshIP || bound.Iface != state.Iface || r.URL.Host != "192.0.2.1:7453" {
			t.Fatal("wrong tunnel")
		}
		var body string
		status := 200
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			writes = append(writes, r.URL.Path+" "+string(b))
		}
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /v1/mesh/directory":
			body = dir
		case "GET /v1/mesh/engineering":
			status = code
			body = `{"systems":[{"kind":"unifi","name":"router","state":"up","detail":"healthy"}],"requests":[` + req + `]}`
		case "POST /v1/mesh/engineering/wake":
			status = 201
			body = own
		case "POST /v1/mesh/admin/engineering/decision":
			result := "sent"
			if strings.Contains(writes[len(writes)-1], "false") {
				result = "denied"
			}
			body = strings.Replace(pending, "pending", result, 1)
		case "POST /v1/mesh/wol":
			status = 204
		case "GET /v1/mesh/bridge?service=desktop":
			body = `{"services":[{"name":"desktop","state":"` + health + `"}]}`
			if change != "" {
				dir = change
			}
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	cli := func(ok bool, args string) string {
		t.Helper()
		out, err := os.CreateTemp(runDir, "out")
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = out
		err = run(ctx, strings.Fields("engineering "+args))
		out.Close()
		if (err == nil) != ok || err != nil && strings.Contains(err.Error(), "healthy") {
			t.Fatalf("%s: %v", args, err)
		}
		b, _ := os.ReadFile(out.Name())
		return string(b)
	}
	if s := cli(true, "refresh"); !strings.Contains(s, "healthy") || !strings.Contains(s, id) {
		t.Fatal(s)
	}
	cli(false, "approve "+id)
	dir = strings.Replace(visible, `"admin":true`, `"admin":false`, 1)
	if s := cli(true, ""); strings.Contains(s, "healthy") || strings.Contains(s, id) {
		t.Fatal(s)
	}
	cli(false, "approve "+id+" --confirm")
	cli(false, "request absent")
	dir = visible
	req = own
	cli(false, "approve "+id+" --confirm")
	req = strings.Replace(pending, "2099", "2000", 1)
	cli(false, "deny "+id+" --confirm")
	req = pending
	if len(writes) != 0 || !strings.Contains(cli(true, "request pc"), "pending") || !strings.Contains(cli(true, "approve "+id+" --confirm"), "sent") || !strings.Contains(cli(true, "deny "+id+" --confirm"), "denied") {
		t.Fatal(writes)
	}
	if len(writes) != 3 || writes[0] != `/v1/mesh/engineering/wake {"host":"pc"}` || writes[1] != `/v1/mesh/admin/engineering/decision {"approve":true,"id":"`+id+`"}` || writes[2] != strings.Replace(writes[1], "true", "false", 1) {
		t.Fatal(writes)
	}
	code = 404
	if !strings.Contains(cli(true, ""), "unavailable") {
		t.Fatal("old hub")
	}
	for _, code = range []int{202, 400, 403, 409, 429} {
		cli(false, "")
	}
	code = 200
	const open = "viewscreen relay desktop --print"
	const url = "https://relay.mesh/?role=control\n"
	if s := cli(true, open); s != url {
		t.Fatal(s)
	}
	for _, bad := range []string{"http://relay.mesh/", "https://user@relay.mesh/", "https://relay.mesh/?server=x", "https://relay.mesh/#", "https://relay.mesh/?", "https://relay.mesh/path", "https://relay.mesh/%2f"} {
		dir = strings.Replace(visible, "https://relay.mesh/", bad, 1)
		cli(false, open+" --wake pc")
	}
	dir = strings.Replace(visible, "viewscreen", "media", 1)
	cli(false, open)
	dir = visible
	cli(false, open+" --wake unknown")
	cli(false, open+" --sent "+id)
	req = strings.Replace(own, "pending", "sent", 1)
	if cli(true, open+" --sent "+id) != url || len(writes) != 3 {
		t.Fatal(writes)
	}
	if cli(true, open+" --wake pc") != url || len(writes) != 4 || writes[3] != `/v1/mesh/wol {"name":"pc"}` {
		t.Fatal(writes)
	}
	for old, replacement := range map[string]string{"relay.mesh": "other.mesh", "pc.mesh": "changed.mesh", `"lan":true`: `"lan":false`, `"name":"pc"`: `"name":"other"`} {
		change = strings.Replace(visible, old, replacement, 1)
		if cli(false, open+" --sent "+id) != "" {
			t.Fatal("stale launch")
		}
		dir = visible
	}
	change = ""
	health = "down"
	cli(false, open)
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	cli(false, open+" --sent "+id)
}
