package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

const cargoUsage = `cargo roots | list ROOT [PATH] | stat ROOT PATH | share ROOT PATH [SECONDS]
  cargo put FILE ROOT PATH | get ROOT PATH FILE | link FILE (reads link from stdin)
  cargo sync DIR ROOT [PATH] | send FILE PEER
  cargo status | cancel ID | retry ID | run [--watch]
  cargo clipboard get|put                    put reads stdin`
const cargoLink = "transwarp://cargo/"
const cargoChunk = 262144
const cargoMax = 1 << 30

var (
	cargoHash        = regexp.MustCompile(`^[a-f0-9]{64}$`)
	badCargo         = errors.New("invalid Cargo response")
	cargoUnavailable = errors.New("Cargo unavailable or item missing (404)")
	cargoOffline     = errors.New("Cargo network interrupted")
	cargoSession     = errors.New("Cargo needs an active, matching tunnel; restart up after upgrading")
	cargoConflict    = errors.New("conflict; not overwritten")
	cargoPath        = errors.New("unsupported Cargo path")
)

type cargo struct {
	state   runState
	binding string
}

func activeCargo() (cargo, error) {
	s, e := readState()
	if e != nil || !alive(s.PID) || !validName(s.Name) || !cargoHash.MatchString(s.HubID) || !cargoHash.MatchString(s.EnrollmentID) ||
		net.ParseIP(s.HubIP) == nil || net.ParseIP(s.MeshIP) == nil ||
		!(s.Iface == wgIface && s.Kind == "wireguard" || s.Iface == nebIface && s.Kind == "nebula") {
		return cargo{}, cargoSession
	}
	return cargo{s, bridgeID(strings.Join([]string{s.EnrollmentID, s.HubID, s.Name, s.Kind, s.MeshIP, s.HubIP}, "\x00"))}, nil
}
func (c cargo) check(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now, e := activeCargo()
	if e != nil || now.binding != c.binding || now.state.PID != c.state.PID {
		return cargoSession
	}
	return nil
}
func cargoValid(root, path string) bool {
	if !siteLabel.MatchString(root) {
		return false
	}
	if path == "" {
		return true
	}
	if !fs.ValidPath(path) || len(path) > 4096 || strings.Contains(path, `\`) || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if strings.HasPrefix(part, ".") || len(part) > 255 {
			return false
		}
	}
	return true
}
func cargoQuery(root, path string) url.Values { return url.Values{"root": {root}, "path": {path}} }

// Keep query paths, share tokens, server bodies and transport errors out of diagnostics.
func (c cargo) call(ctx context.Context, method, action string, q url.Values, token string, input, out any) error {
	if err := c.check(ctx); err != nil {
		return err
	}
	ctx = context.WithValue(ctx, diagnosticTunnel{}, c.state)
	base := "http://" + net.JoinHostPort(c.state.HubIP, fmt.Sprint(dirPort)) + "/v1/mesh/cargo/" + action
	var body io.Reader
	ct := "application/json"
	if b, ok := input.([]byte); ok {
		body = bytes.NewReader(b)
		ct = "application/octet-stream"
	} else if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return badCargo
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base, body)
	if err != nil {
		return badCargo
	}
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Cache-Control", "no-store")
	if token != "" {
		req.Header.Set("X-Transwarp-Share", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := meshHTTP(true).Do(req)
	if err != nil {
		return cargoOffline
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
	case 404:
		return cargoUnavailable
	case 409:
		return cargoConflict
	case 408, 429, 500, 502, 503, 504:
		return cargoOffline
	default:
		return fmt.Errorf("Cargo HTTP %d", resp.StatusCode)
	}
	raw, isRaw := out.(*[]byte)
	limit := int64(8 << 20)
	if isRaw {
		limit = cargoChunk
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return cargoOffline
	}
	if int64(len(b)) > limit {
		return badCargo
	}
	if err = c.check(ctx); err != nil {
		return err
	}
	if isRaw {
		*raw = b
	} else if !utf8.Valid(b) || json.Unmarshal(b, out) != nil {
		return badCargo
	}
	return nil
}

type cargoStat struct {
	Name, SHA256 string
	Size         int64
}

func (c cargo) stat(ctx context.Context, root, path, token string) (cargoStat, error) {
	s := cargoStat{Size: -1}
	q := cargoQuery(root, path)
	if token != "" {
		q = nil
	}
	if err := c.call(ctx, "GET", "stat", q, token, nil, &s); err != nil {
		return s, err
	}
	if !cargoHash.MatchString(s.SHA256) || s.Size < 0 || s.Size > cargoMax || s.Name == "" || strings.Contains(s.Name, "/") || !cargoValid("nas", s.Name) {
		return s, badCargo
	}
	return s, nil
}
func cargoInput(limit int64) (string, error) {
	b, e := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	if e != nil || !utf8.Valid(b) || int64(len(b)) > limit {
		return "", errors.New("invalid or oversized input")
	}
	return string(b), nil
}
func cmdCargo(ctx context.Context, a []string) error {
	if len(a) == 0 {
		return errors.New(cargoUsage)
	}
	if os.Geteuid() == 0 {
		return errors.New("run Cargo as your regular user")
	}
	if a[0] == "run" && len(a) == 2 && a[1] == "--watch" {
		return watchCargo(ctx)
	}
	c, err := activeCargo()
	if err != nil {
		return err
	}
	n := len(a)
	op := a[0]
	switch {
	case op == "send" && n == 3:
		file, size, e := cargoSource(a[1])
		if e != nil {
			return e
		}
		defer file.Close()
		if size > beamMax {
			return errors.New("Beam limit is 512 MiB")
		}
		ctx = context.WithValue(ctx, diagnosticTunnel{}, c.state)
		ip, e := resolvePeer(ctx, a[2])
		if e != nil || net.ParseIP(ip) == nil || c.check(ctx) != nil {
			return errors.New("Beam peer unavailable")
		}
		if beamTransfer(ctx, file, ip, size) != nil {
			return errors.New("Beam transfer failed")
		}
		return nil
	case op == "sync" && (n == 3 || n == 4):
		path := ""
		if n == 4 {
			path = a[3]
		}
		if !cargoValid(a[2], path) {
			return cargoPath
		}
		return c.syncFolder(ctx, a[1], a[2], path)
	case op == "put" && n == 4:
		return c.enqueue(ctx, cargoJob{Local: a[1], Root: a[2], Path: a[3]}, false)
	case op == "get" && n == 4:
		return c.enqueue(ctx, cargoJob{Local: a[3], Root: a[1], Path: a[2], Download: true}, false)
	case op == "link" && n == 2:
		var link string
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, "Paste Cargo link: ")
			b, e := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if e != nil {
				return cargoPath
			}
			link = string(b)
		} else {
			link, err = cargoInput(128)
		}
		token, ok := strings.CutPrefix(strings.TrimSpace(link), cargoLink)
		if err != nil || !ok || !cargoHash.MatchString(token) {
			return errors.New("invalid Cargo link")
		}
		return c.enqueue(ctx, cargoJob{Local: a[1], Token: token, Download: true}, false)
	case (op == "run" || op == "status") && n == 1:
		return c.queue(ctx, op, "")
	case (op == "cancel" || op == "retry") && n == 2 && wakeID.MatchString(a[1]):
		return c.queue(ctx, op, a[1])
	case op == "roots" && n == 1:
		var v struct{ Roots []string }
		if err = c.call(ctx, "GET", "roots", nil, "", nil, &v); err != nil {
			return err
		}
		if v.Roots == nil {
			return badCargo
		}
		for _, r := range v.Roots {
			if !siteLabel.MatchString(r) {
				return badCargo
			}
			fmt.Println(r)
		}
		return nil
	case op == "list" && (n == 2 || n == 3):
		path := ""
		if n == 3 {
			path = a[2]
		}
		if !cargoValid(a[1], path) {
			return cargoPath
		}
		var v struct {
			Entries []struct {
				Name string
				Dir  bool
				Size int64
			}
		}
		if err = c.call(ctx, "GET", "list", cargoQuery(a[1], path), "", nil, &v); err != nil {
			return err
		}
		if v.Entries == nil {
			return badCargo
		}
		for _, f := range v.Entries {
			if f.Name == "" || strings.Contains(f.Name, "/") || !cargoValid(a[1], f.Name) || f.Size < 0 {
				return badCargo
			}
			kind := "file"
			if f.Dir {
				kind = "dir"
			}
			fmt.Printf("%s\t%d\t%q\n", kind, f.Size, f.Name)
		}
		return nil
	case op == "stat" && n == 3 || op == "share" && (n == 3 || n == 4):
		if !cargoValid(a[1], a[2]) || a[2] == "" {
			return cargoPath
		}
		if op == "stat" {
			s, e := c.stat(ctx, a[1], a[2], "")
			if e == nil {
				fmt.Println(s.Size, s.SHA256)
			}
			return e
		}
		ttl := 900
		if n == 4 {
			ttl, err = strconv.Atoi(a[3])
			if err != nil || ttl < 60 || ttl > 3600 {
				return errors.New("TTL must be 60..3600 seconds")
			}
		}
		var v struct {
			Token   string
			Expires time.Time `json:"expires_at"`
		}
		if err = c.call(ctx, "POST", "share", nil, "", map[string]any{"root": a[1], "path": a[2], "ttl": ttl}, &v); err != nil {
			return err
		}
		if !cargoHash.MatchString(v.Token) || v.Expires.IsZero() {
			return badCargo
		}
		fmt.Println(cargoLink + v.Token)
		return nil
	case op == "clipboard" && n == 2:
		switch a[1] {
		case "get":
			var v struct{ Text *string }
			if err = c.call(ctx, "GET", "clipboard", nil, "", nil, &v); err != nil {
				return err
			}
			if v.Text == nil || len(*v.Text) > 65536 {
				return badCargo
			}
			if term.IsTerminal(int(os.Stdout.Fd())) {
				fmt.Printf("%q\n", *v.Text)
			} else {
				_, err = fmt.Print(*v.Text)
			}
			return err
		case "put":
			text, e := cargoInput(65536)
			if e != nil {
				return e
			}
			var v struct{ OK bool }
			if err = c.call(ctx, "PUT", "clipboard", nil, "", map[string]string{"text": text}, &v); err != nil {
				return err
			}
			if !v.OK {
				return badCargo
			}
			return nil
		}
	}
	return errors.New(cargoUsage)
}
