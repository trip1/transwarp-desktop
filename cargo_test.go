package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func zzCargo(t *testing.T, serve func(*http.Request) (int, string)) runState {
	old, dir := hc, runDir
	t.Cleanup(func() { hc, runDir = old, dir })
	runDir = t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", runDir)
	s := runState{PID: os.Getpid(), EnrollmentID: bridgeID("zz-public"), Name: "zz-client", Kind: "wireguard", Iface: wgIface, HubID: bridgeID("zz-hub"), MeshIP: "127.0.0.2", HubIP: "127.0.0.1"}
	writeState(s)
	hc = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if bound, ok := r.Context().Value(diagnosticTunnel{}).(runState); !ok || bound.Iface != wgIface || bound.MeshIP != s.MeshIP || r.URL.Host != "127.0.0.1:7453" {
			t.Fatal("unbound request")
		}
		status, body := serve(r)
		return &http.Response{StatusCode: status, Header: http.Header{"Location": {"/redirect"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	return s
}
func TestCargoBrowse(t *testing.T) {
	stdout := os.Stdout
	out, e := os.CreateTemp(t.TempDir(), "zz-output")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { os.Stdout = stdout; out.Close() }()
	os.Stdout = out
	status := 200
	zzCargo(t, func(r *http.Request) (int, string) {
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /v1/mesh/cargo/roots":
			return status, `{"roots":["nas"]}`
		case "GET /v1/mesh/cargo/list?path=zz%2Fa%2Bb&root=nas":
			return 200, `{"entries":[{"name":"zz-test","dir":false,"size":4}]}`
		case "POST /v1/mesh/cargo/share":
			return 200, fmt.Sprintf(`{"token":"%s","expires_at":"2030-01-01T00:00:00Z"}`, strings.Repeat("a", 64))
		case "GET /v1/mesh/cargo/clipboard":
			return 200, `{"text":"zz-hello"}`
		default:
			t.Fatal("unexpected request", r.URL)
			return 500, ""
		}
	})
	for _, a := range [][]string{{"roots"}, {"list", "nas", "zz/a+b"}, {"share", "nas", "zz-test", "900"}, {"clipboard", "get"}} {
		if err := run(context.Background(), append([]string{"cargo"}, a...)); err != nil {
			t.Fatal(err)
		}
	}
	b, e := os.ReadFile(out.Name())
	if e != nil || !strings.Contains(string(b), "transwarp://cargo/"+strings.Repeat("a", 64)) || !strings.HasSuffix(string(b), "zz-hello") {
		t.Fatal("missing explicit share or clipboard output")
	}
	for _, status = range []int{302, 404, 403} {
		if err := run(context.Background(), []string{"cargo", "roots"}); err == nil {
			t.Fatal("accepted", status)
		}
	}
	for _, name := range []string{"../zz", "/zz", "zz//x", `zz\x`, "zz/.hidden"} {
		if run(context.Background(), []string{"cargo", "list", "nas", name}) == nil {
			t.Fatal(name)
		}
	}
}
func TestCargoQueue(t *testing.T) {
	data := strings.Repeat("x", 262144) + "!"
	id := strings.Repeat("b", 32)
	offset := 0
	fail := true
	state := zzCargo(t, func(r *http.Request) (int, string) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/mesh/cargo/begin":
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), bridgeID(data)) {
				t.Fatal("missing digest")
			}
		case "PUT /v1/mesh/cargo/write":
			if r.URL.Query().Get("id") != id || r.URL.Query().Get("offset") != fmt.Sprint(offset) {
				t.Fatal("wrong offset")
			}
			b, _ := io.ReadAll(r.Body)
			if len(b) > 262144 || !strings.HasPrefix(data[offset:], string(b)) {
				t.Fatal("chunk")
			}
			offset += len(b)
			if fail {
				return 503, "zz-secret"
			}
		default:
			t.Fatal("unexpected request")
		}
		return 200, fmt.Sprintf(`{"id":"%s","offset":%d,"done":%t}`, id, offset, offset == len(data))
	})
	file := runDir + "/zz-source"
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := func(a ...string) error { return run(t.Context(), append([]string{"cargo"}, a...)) }
	if err := cmd("put", file, "nas", "zz-test"); err != nil {
		t.Fatal(err)
	}
	other := state
	other.EnrollmentID = bridgeID("zz-other")
	writeState(other)
	if err := cmd("run"); err != nil || offset != 0 {
		t.Fatal("cross enrollment", err)
	}
	writeState(state)
	if err := cmd("run"); err == nil || strings.Contains(err.Error(), "zz-secret") || offset != 262144 {
		t.Fatal("expected interruption", err, offset)
	}
	fail = false
	if err := cmd("run"); err != nil || offset != len(data) {
		t.Fatal("resume", err, offset)
	}
	if err := cmd("status"); err != nil {
		t.Fatal(err)
	}
}
func TestCargoDownload(t *testing.T) {
	token := strings.Repeat("c", 64)
	data := "zz-test"
	fail := true
	reads := 0
	zzCargo(t, func(r *http.Request) (int, string) {
		if r.Header.Get("X-Transwarp-Share") != token || strings.Contains(r.URL.String(), token) || r.URL.Query().Has("path") {
			t.Fatal("token transport")
		}
		switch r.URL.Path {
		case "/v1/mesh/cargo/stat":
			return 200, fmt.Sprintf(`{"name":"zz-name","size":7,"sha256":"%s"}`, bridgeID(data))
		case "/v1/mesh/cargo/read":
			reads++
			switch r.URL.Query().Get("offset") {
			case "0":
				if reads > 1 {
					t.Fatal("lost partial")
				}
				return 200, "zz-"
			case "3":
				if fail {
					return 503, ""
				}
				return 200, "test"
			}
		}
		t.Fatal(r.URL)
		return 500, ""
	})
	dst := runDir + "/zz-out"
	stdin := os.Stdin
	rd, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	os.Stdin = rd
	defer func() { os.Stdin = stdin }()
	fmt.Fprintln(w, "transwarp://cargo/"+token)
	w.Close()
	cmd := func(a ...string) error { return run(t.Context(), append([]string{"cargo"}, a...)) }
	if err = cmd("link", dst); err != nil {
		t.Fatal(err)
	}
	if err = cmd("run"); err == nil {
		t.Fatal("interrupted")
	}
	if _, e := os.Stat(dst); !os.IsNotExist(e) {
		t.Fatal("published partial")
	}
	fail = false
	if e := cmd("run"); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(dst)
	if e != nil || string(b) != data {
		t.Fatal("bad content", e)
	}
}
func TestCargoSync(t *testing.T) {
	begins := 0
	zzCargo(t, func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/v1/mesh/cargo/stat":
			switch r.URL.Query().Get("path") {
			case "zz/sub/same":
				return 200, fmt.Sprintf(`{"name":"same","size":2,"sha256":"%s"}`, bridgeID("zz"))
			case "zz/conflict":
				return 200, fmt.Sprintf(`{"name":"conflict","size":2,"sha256":"%s"}`, bridgeID("xx"))
			case "zz/sub/new":
				return 404, ""
			}
		case "/v1/mesh/cargo/begin":
			begins++
			return 200, `{"id":"","offset":0,"done":true}`
		}
		t.Fatal("unexpected", r.URL)
		return 500, ""
	})
	src := runDir + "/zz-src"
	if e := os.MkdirAll(src+"/sub", 0700); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"sub/same", "sub/new", "conflict", ".hidden"} {
		data := "zz"
		if path == "sub/new" {
			data = ""
		}
		if e := os.WriteFile(src+"/"+path, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Symlink(src+"/sub", src+"/link"); e != nil {
		t.Fatal(e)
	}
	if err := run(t.Context(), []string{"cargo", "sync", src, "nas", "zz"}); err == nil {
		t.Fatal("silent conflict")
	}
	if e := run(t.Context(), []string{"cargo", "run"}); e != nil || begins != 1 {
		t.Fatal(e, begins)
	}
}
func TestCargoSend(t *testing.T) {
	called := false
	zzCargo(t, func(r *http.Request) (int, string) {
		if r.URL.Path != "/v1/mesh/directory" {
			t.Fatal(r.URL)
		}
		called = true
		return 200, `{"devices":[]}`
	})
	file := runDir + "/zz-send"
	if e := os.WriteFile(file, []byte("zz"), 0600); e != nil {
		t.Fatal(e)
	}
	err := run(t.Context(), []string{"cargo", "send", file, "zz-missing"})
	if !called || err == nil || strings.Contains(err.Error(), "zz-") {
		t.Fatal(called, err)
	}
}
func TestCargoRejectsCorruptionAndLateConflict(t *testing.T) {
	dst := runDir
	bad := true
	zzCargo(t, func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/v1/mesh/cargo/stat":
			return 200, fmt.Sprintf(`{"name":"zz-file","size":2,"sha256":"%s"}`, bridgeID("zz"))
		case "/v1/mesh/cargo/read":
			if bad {
				return 200, "xx"
			}
			if err := os.WriteFile(dst, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			return 200, "zz"
		}
		t.Fatal("unexpected request")
		return 500, ""
	})
	dst = runDir + "/zz-file"
	cmd := func(a ...string) error { return run(t.Context(), append([]string{"cargo"}, a...)) }
	if e := cmd("get", "nas", "zz-file", dst); e != nil {
		t.Fatal(e)
	}
	if e := cmd("run"); e != badCargo {
		t.Fatal(e)
	}
	if _, e := os.Stat(dst); !os.IsNotExist(e) {
		t.Fatal("published corrupt data")
	}
	bad = false
	if e := cmd("get", "nas", "zz-file", dst); e != nil {
		t.Fatal(e)
	}
	if e := cmd("run"); e != cargoConflict {
		t.Fatal(e)
	}
	if b, _ := os.ReadFile(dst); string(b) != "original" {
		t.Fatal("overwritten")
	}
}
func TestCargoCancelRetryAndAck(t *testing.T) {
	requests := 0
	zzCargo(t, func(r *http.Request) (int, string) {
		requests++
		return 200, `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","offset":0,"done":false}`
	})
	file := runDir + "/zz-data"
	if e := os.WriteFile(file, []byte("zz"), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := func(a ...string) error { return run(t.Context(), append([]string{"cargo"}, a...)) }
	if e := cmd("put", file, "nas", "zz-file"); e != nil {
		t.Fatal(e)
	}
	c, _ := activeCargo()
	dir, e := c.dir()
	if e != nil {
		t.Fatal(e)
	}
	jobs, e := os.ReadDir(dir)
	if e != nil || len(jobs) != 1 {
		t.Fatal(e)
	}
	id := strings.TrimSuffix(jobs[0].Name(), ".json")
	if info, e := jobs[0].Info(); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("not private")
	}
	if e = cmd("cancel", id); e != nil {
		t.Fatal(e)
	}
	if e = cmd("run"); e != nil || requests != 0 {
		t.Fatal("ignored cancel", e)
	}
	if e = cmd("retry", id); e != nil {
		t.Fatal(e)
	}
	if e = cmd("run"); e != badCargo || requests != 2 {
		t.Fatal("accepted stalled ack", e, requests)
	}
	if e = cmd("retry", id); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(file, []byte("xx"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = cmd("run"); e != cargoLocal || requests != 2 {
		t.Fatal("changed upload", e, requests)
	}
}
func TestCargoClipboardPut(t *testing.T) {
	called := false
	zzCargo(t, func(r *http.Request) (int, string) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "PUT" || r.URL.Path != "/v1/mesh/cargo/clipboard" || string(b) != `{"text":"zz-text"}` {
			t.Fatal("clipboard")
		}
		called = true
		return 200, `{"ok":true}`
	})
	stdin := os.Stdin
	defer func() { os.Stdin = stdin }()
	rd, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer rd.Close()
	os.Stdin = rd
	fmt.Fprint(w, "zz-text")
	w.Close()
	if e = run(t.Context(), []string{"cargo", "clipboard", "put"}); e != nil || !called {
		t.Fatal(e)
	}
}
func TestCargoFinishedJobForgetsShare(t *testing.T) {
	token := strings.Repeat("a", 64)
	zzCargo(t, func(r *http.Request) (int, string) {
		return 200, fmt.Sprintf(`{"name":"zz-file","size":0,"sha256":"%s"}`, bridgeID(""))
	})
	c, _ := activeCargo()
	if e := c.enqueue(t.Context(), cargoJob{Local: runDir + "/zz-empty", Download: true, Token: token}, false); e != nil {
		t.Fatal(e)
	}
	if e := c.queue(t.Context(), "run", ""); e != nil {
		t.Fatal(e)
	}
	dir, _ := c.dir()
	jobs, e := os.ReadDir(dir)
	if e != nil || len(jobs) != 1 {
		t.Fatal("job or part cleanup")
	}
	b, e := os.ReadFile(dir + "/" + jobs[0].Name())
	if e != nil || strings.Contains(string(b), token) || strings.Contains(string(b), "zz-empty") {
		t.Fatal("retained finished job secrets")
	}
	if e = c.queue(t.Context(), "status", ""); e != nil {
		t.Fatal(e)
	}
}
func TestCargoWatchCancel(t *testing.T) {
	s := zzCargo(t, nil)
	ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
	defer stop()
	started, aborted := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.RemoteAddr, "127.0.0.2:") || r.URL.Path != "/v1/mesh/cargo/begin" {
			t.Error("wrong source or endpoint")
		}
		io.Copy(io.Discard, r.Body)
		close(started)
		select {
		case <-r.Context().Done():
			close(aborted)
		case <-ctx.Done():
		}
	}))
	defer srv.Close()
	hc = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		bound := ctx.Value(diagnosticTunnel{}).(runState)
		if bound.Iface != s.Iface || addr != "127.0.0.1:7453" {
			t.Error("wrong binding")
		}
		bound.Iface = "lo"
		return dialMesh(context.WithValue(ctx, diagnosticTunnel{}, bound), network, srv.Listener.Addr().String())
	}}}
	file := runDir + "/zz-cancel"
	if e := os.WriteFile(file, []byte("zz"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := run(ctx, []string{"cargo", "put", file, "nas", "zz-cancel"}); e != nil {
		t.Fatal(e)
	}
	c, _ := activeCargo()
	dir, _ := c.dir()
	jobs, e := os.ReadDir(dir)
	if e != nil || len(jobs) != 1 {
		t.Fatal(e)
	}
	id := strings.TrimSuffix(jobs[0].Name(), ".json")
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"cargo", "run", "--watch"}) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("did not run")
	}
	if e := run(ctx, []string{"cargo", "cancel", id}); e != nil {
		t.Fatal(e)
	}
	select {
	case <-aborted:
	case <-ctx.Done():
		t.Fatal("cancel did not stop in-flight request")
	}
}
