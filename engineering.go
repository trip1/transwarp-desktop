package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const engineeringPath = "/v1/mesh/engineering"

var wakeID = regexp.MustCompile(`^[0-9a-f]{32}$`)

type wakeRequest struct {
	ID, Actor, Host, State string
	Expires                time.Time `json:"expires_at"`
}

func (r wakeRequest) show() {
	fmt.Printf("%s %s → %s · %s · expires %s\n", r.ID, safe(r.Actor), safe(r.Host), r.State, r.Expires.UTC().Format(time.RFC3339))
}

func (r wakeRequest) valid() bool {
	return wakeID.MatchString(r.ID) && r.Actor != "" && r.Host != "" && !r.Expires.IsZero() && slices.Contains([]string{"pending", "sent", "denied", "failed"}, r.State)
}

// Never surface a hub response body (including on directory and WoL failures).
func engineeringError(err error) error {
	var e hubError
	if errors.As(err, &e) {
		switch e.status {
		case 400:
			return errors.New("invalid Engineering request")
		case 403:
			return errors.New("Engineering access denied")
		case 404:
			return errors.New("Engineering unavailable or target not found")
		case 409:
			return errors.New("request expired or already handled; refresh Engineering")
		case 429:
			return errors.New("Engineering rate limited; try later")
		}
	}
	return errors.New("Engineering unavailable; check tunnel and refresh")
}

func cmdEngineering(ctx context.Context, args []string) error {
	state, err := readState()
	if err != nil || !alive(state.PID) || state.HubIP == "" || state.Name == "" || state.MeshIP == "" || state.Iface == "" {
		return errors.New("no tunnel is up (transwarp up)")
	}
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, diagnosticTunnel{}, state), 60*time.Second)
	defer cancel()
	hub := state.HubIP
	d, err := engineeringDirectory(ctx, state)
	if err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "viewscreen" {
		return viewscreen(ctx, state, d, args[1:])
	}
	dashboard := len(args) == 0 || slices.Equal(args, []string{"refresh"})
	var panel engineeringPanel
	if dashboard || len(args) == 3 && (args[0] == "approve" || args[0] == "deny") && args[2] == "--confirm" {
		panel, err = fetchEngineering(ctx, hub)
		if err != nil {
			var e hubError
			if dashboard && errors.As(err, &e) && e.status == 404 {
				fmt.Println("Engineering unavailable · upgrade the hub")
				return nil
			}
			return engineeringError(err)
		}
		if dashboard {
			fmt.Println("▰▰ LCARS // ENGINEERING")
			if d.Self.Admin {
				for _, s := range panel.Systems {
					if slices.Contains([]string{"gofire", "proxmox", "unifi", "pihole"}, s.Kind) && slices.Contains([]string{"up", "down", "unknown"}, s.State) {
						fmt.Println(s.Kind, safe(s.Name), s.State, safe(s.Detail))
					}
				}
			}
			fmt.Println("Wake requests:")
			for _, r := range panel.Requests {
				if r.valid() && (d.Self.Admin || r.Actor == state.Name) && r.Expires.After(time.Now()) {
					r.show()
				}
			}
			return nil
		}
	} else if len(args) != 2 || args[0] != "request" {
		return errors.New(usage)
	}
	path := engineeringPath + "/wake"
	body := map[string]any{"host": args[1]}
	want := wakeRequest{Actor: state.Name, Host: args[1], State: "pending"}
	if args[0] == "request" {
		if want.Host == "" || d.wakeHost(bridgeID(want.Host)) != want.Host {
			return errors.New("choose a LAN-authorized host from transwarp devices")
		}
	} else {
		i := slices.IndexFunc(panel.Requests, func(r wakeRequest) bool { return r.ID == args[1] })
		if !d.Self.Admin || i < 0 {
			return errors.New("admin and visible request required")
		}
		want = panel.Requests[i]
		if !want.valid() || want.Actor == state.Name || want.State != "pending" || !want.Expires.After(time.Now()) {
			return errors.New("choose another client's pending request")
		}
		approve := args[0] == "approve"
		want.State = "denied"
		if approve {
			want.State = "sent"
		}
		path = apath("engineering", "decision")
		body = map[string]any{"id": want.ID, "approve": approve}
	}
	b, err := hubCall(ctx, hub, "POST", path, body)
	if err != nil {
		return engineeringError(err)
	}
	var got wakeRequest
	if json.Unmarshal(b, &got) != nil || !got.valid() || got.Actor != want.Actor || got.Host != want.Host ||
		want.ID != "" && got.ID != want.ID || got.State != want.State && got.State != "failed" {
		return errors.New("unexpected wake result; refresh Engineering")
	}
	got.show()
	if got.State == "failed" {
		return errors.New("wake failed")
	}
	return nil
}

func engineeringDirectory(ctx context.Context, state runState) (directory, error) {
	hub := state.HubIP
	d, err := fetchDirectory(ctx, hub)
	if err != nil {
		return directory{}, engineeringError(err)
	}
	current, err := readState()
	if err != nil || current.PID != state.PID || !alive(current.PID) ||
		current.HubIP != hub || current.HubID != state.HubID || current.Name != state.Name ||
		current.MeshIP != state.MeshIP || current.Iface != state.Iface ||
		d.Self.Name != state.Name || d.Self.MeshIP != state.MeshIP {
		return directory{}, errors.New("tunnel identity changed")
	}
	return d, ctx.Err()
}

type engineeringPanel struct {
	Systems  []struct{ Kind, Name, State, Detail string }
	Requests []wakeRequest
}

func fetchEngineering(ctx context.Context, hub string) (engineeringPanel, error) {
	var panel engineeringPanel
	b, err := hubCall(ctx, hub, "GET", engineeringPath, nil)
	if err != nil {
		return panel, err
	}
	if json.Unmarshal(b, &panel) != nil || panel.Systems == nil || panel.Requests == nil {
		return engineeringPanel{}, errors.New("invalid Engineering response")
	}
	return panel, ctx.Err()
}

func viewscreen(ctx context.Context, state runState, d directory, args []string) error {
	f, pos, err := flags(args, "--print", "--wake=", "--sent=")
	host, wakeNow := f["--wake"]
	id, sent := f["--sent"]
	printFlag, printOnly := f["--print"]
	if err != nil || len(pos) != 2 || pos[0] == "" || pos[1] == "" ||
		printOnly && printFlag != "true" || wakeNow && (sent || host == "") || sent && !wakeID.MatchString(id) {
		return errors.New(usage)
	}
	if !canOpen(printOnly) {
		return errors.New("open as a desktop user or specify --print")
	}
	find := func(d directory, name string) service {
		var found service
		for _, s := range d.Services {
			if s.Name == name {
				if found.Name != "" {
					return service{}
				}
				found = s
			}
		}
		return found
	}
	relay, ready := find(d, pos[0]), find(d, pos[1])
	u, err := serviceURL(relay.URL)
	if err != nil || relay.Kind != "viewscreen" || relay.Source != "manual" ||
		u.Scheme != "https" || u.EscapedPath() != "" && u.EscapedPath() != "/" || strings.ContainsAny(relay.URL, "?#") {
		return errors.New("choose a registered Viewscreen HTTPS origin")
	}
	if _, err := serviceURL(ready.URL); err != nil {
		return errors.New("choose a visible desktop readiness service")
	}
	if sent {
		panel, err := fetchEngineering(ctx, state.HubIP)
		if err != nil {
			return engineeringError(err)
		}
		for _, r := range panel.Requests {
			if r.valid() && r.ID == id && r.Actor == state.Name && r.State == "sent" && r.Expires.After(time.Now()) {
				host = r.Host
			}
		}
		if host == "" {
			return errors.New("refresh Engineering and choose your sent request")
		}
	}
	if host != "" {
		if d.wakeHost(bridgeID(host)) != host {
			return errors.New("choose a LAN-authorized host from transwarp devices")
		}
		if wakeNow {
			if err := wake(ctx, state.HubIP, host); err != nil {
				return engineeringError(err)
			}
		}
		fmt.Fprintln(os.Stderr, "Wake sent · waiting for TCP from hub (Ctrl-C to cancel)")
	}
	if err := waitReady(ctx, state.HubIP, ready.Name, host != ""); err != nil {
		return err
	}
	fresh, err := engineeringDirectory(ctx, state)
	if err != nil {
		return err
	}
	if find(fresh, relay.Name) != relay || find(fresh, ready.Name) != ready || host != "" && fresh.wakeHost(bridgeID(host)) != host {
		return errors.New("service or LAN access changed")
	}
	u.Path = "/"
	u.RawQuery = "role=control"
	return openURL(ctx, u.String(), printOnly)
}
