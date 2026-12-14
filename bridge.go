package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type bridgeStatus struct {
	Services []struct {
		Name, State string
		Latency     *int64 `json:"latency_ms"`
	}
	Host *struct {
		CPU       *float64 `json:"cpu_percent"`
		RAM       *int64   `json:"mem_used_bytes"`
		RAMTotal  *int64   `json:"mem_total_bytes"`
		Disk      *int64   `json:"disk_used_bytes"`
		DiskTotal *int64   `json:"disk_total_bytes"`
		Uptime    *int64   `json:"uptime_seconds"`
	}
}

func fetchBridge(ctx context.Context, hub, name string) (bridgeStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	path := "/v1/mesh/bridge"
	if name != "" {
		path += "?service=" + url.QueryEscape(name)
	}
	b, err := hubCall(ctx, hub, "GET", path, nil)
	var status bridgeStatus
	if err != nil || json.Unmarshal(b, &status) != nil || status.Services == nil {
		return bridgeStatus{}, errors.New("Bridge unavailable")
	}
	return status, nil
}

func metric(n *int64, unit string) string {
	if n == nil || *n < 0 {
		return "?"
	}
	return fmt.Sprint(*n) + unit
}

func serviceURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	bad := errors.New("expected an HTTP(S) service URL without credentials")
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		strings.HasSuffix(u.Host, ":") || strings.ContainsAny(raw, `\<>"`) ||
		strings.IndexFunc(raw, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 {
		return nil, bad
	}
	if strings.ContainsAny(u.Host, "[]") {
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.Is6() || ip.Zone() != "" {
			return nil, bad
		}
	} else if strings.Contains(u.Hostname(), ":") {
		return nil, bad
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, bad
		}
	}
	return u, nil
}

// Never persist the directory: resolve opaque name keys only against a fresh response.
func bridgeID(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

type shortcut struct {
	Favorite       bool
	Category, Wake string
}

func (d directory) wakeHost(id string) string {
	// Older directories expose LAN permission through the filtered WoL list alone.
	if d.Self.LAN != nil && !*d.Self.LAN {
		return ""
	}
	for _, w := range d.WoL {
		if w.Name != "" && safe(w.Name) == w.Name && bridgeID(w.Name) == id {
			return w.Name
		}
	}
	return ""
}

func wakeForService(ctx context.Context, hub string, s service, host string) error {
	if host == "" {
		return errors.New("wake host unavailable; check LAN access or clear the mapping")
	}
	if err := wake(ctx, hub, host); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Wake sent · waiting for TCP from hub (Ctrl-C to cancel)")
	if err := waitReady(ctx, hub, s.Name, true); err != nil {
		return err
	}
	d, err := fetchDirectory(ctx, hub)
	if err != nil {
		return err
	}
	if !slices.Contains(d.Services, s) || d.wakeHost(bridgeID(host)) != host {
		return errors.New("service or LAN access changed")
	}
	return nil
}

func waitReady(ctx context.Context, hub, name string, wait bool) error {
	for {
		status, err := fetchBridge(ctx, hub, name)
		if err != nil {
			return err
		}
		if len(status.Services) != 1 || status.Services[0].Name != name {
			return errors.New("service unavailable")
		}
		switch status.Services[0].State {
		case "up":
			return nil
		case "down", "unknown":
			if !wait {
				return errors.New("service not ready")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		default:
			return errors.New("invalid readiness response")
		}
	}
}

func cmdServices(ctx context.Context, hub string, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	d, err := fetchDirectory(ctx, hub)
	if err != nil {
		return err
	}
	state, err := readState()
	if err != nil || state.HubIP != hub {
		return errors.New("tunnel changed")
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	id := bridgeID(strings.Join([]string{hub, state.HubID, state.Kind, state.Name}, "\x00"))
	path := filepath.Join(config, "transwarp", "bridge-"+id+".json")
	prefs := map[string]shortcut{}
	if b, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(b, &prefs) != nil || prefs == nil {
			return errors.New("invalid Bridge preferences")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(args) == 0 || slices.Equal(args, []string{"refresh"}) {
		status, err := fetchBridge(ctx, hub, "")
		if ctx.Err() != nil {
			return ctx.Err()
		}
		showBridge(d, prefs, status, err)
		return nil
	}
	if len(args) < 2 || len(args) > 3 || args[1] == "" {
		return errors.New(usage)
	}
	i := slices.IndexFunc(d.Services, func(s service) bool { return s.Name == args[1] })
	if i < 0 {
		return errors.New("service unavailable")
	}
	s := d.Services[i]
	key := bridgeID(s.Name)
	p := prefs[key]
	printOnly := len(args) == 3 && args[0] == "open" && args[2] == "--print"
	if len(args) == 3 && !printOnly {
		if err := p.edit(d, args[0], args[2]); err != nil {
			return err
		}
		prefs[key] = p
		if p == (shortcut{}) {
			delete(prefs, key)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		b, err := json.Marshal(prefs)
		if err != nil {
			return err
		}
		return writeSecret(path, b)
	}
	if args[0] != "open" && args[0] != "host" {
		return errors.New(usage)
	}
	u, err := serviceURL(s.URL)
	if err != nil {
		return err
	}
	if args[0] == "host" {
		fmt.Println(u.Hostname())
		return nil
	}
	if !canOpen(printOnly) {
		return errors.New("open as a desktop user or specify --print")
	}
	if p.Wake != "" {
		if err := wakeForService(ctx, hub, s, d.wakeHost(p.Wake)); err != nil {
			return err
		}
	}
	return openURL(ctx, s.URL, printOnly)
}

func canOpen(printOnly bool) bool { return printOnly || os.Geteuid() != 0 && os.Getuid() != 0 }

func openURL(ctx context.Context, target string, printOnly bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if printOnly {
		fmt.Println(target)
		return nil
	}
	return exec.CommandContext(ctx, "xdg-open", target).Run()
}

func (p *shortcut) edit(d directory, action, value string) error {
	switch action {
	case "favorite":
		if value != "on" && value != "off" {
			return errors.New(usage)
		}
		p.Favorite = value == "on"
	case "category":
		if len(value) > 64 || strings.TrimSpace(value) == "" || strings.ContainsAny(value, ":/\\?=@") ||
			strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return errors.New("use a short category label")
		}
		p.Category = value
		if value == "-" {
			p.Category = ""
		}
	case "map":
		p.Wake = ""
		if value != "-" {
			p.Wake = bridgeID(value)
			if d.wakeHost(p.Wake) == "" {
				return errors.New("choose a LAN-authorized host from transwarp devices")
			}
		}
	default:
		return errors.New(usage)
	}
	return nil
}

func showBridge(d directory, prefs map[string]shortcut, status bridgeStatus, err error) {
	fmt.Println("▰▰ LCARS // BRIDGE · TCP from hub")
	if err != nil {
		fmt.Println("Bridge unavailable · directory only")
	}
	if h := status.Host; d.Self.Admin && h != nil {
		cpu := "?"
		if h.CPU != nil && *h.CPU >= 0 && *h.CPU <= 100 {
			cpu = fmt.Sprintf("%.1f%%", *h.CPU)
		}
		fmt.Printf("Hub CPU %s · RAM %s/%s B · disk %s/%s B · uptime %s\n", cpu, metric(h.RAM, ""), metric(h.RAMTotal, ""), metric(h.Disk, ""), metric(h.DiskTotal, ""), metric(h.Uptime, "s"))
	}
	health := map[string]string{}
	for _, s := range status.Services {
		if s.State == "up" || s.State == "down" || s.State == "unknown" {
			health[s.Name] = s.State
			if ms := metric(s.Latency, "ms"); ms != "?" {
				health[s.Name] += " " + ms
			}
		}
	}
	slices.SortStableFunc(d.Services, func(a, b service) int {
		x, y := prefs[bridgeID(a.Name)], prefs[bridgeID(b.Name)]
		if x.Favorite != y.Favorite {
			if x.Favorite {
				return -1
			}
			return 1
		}
		return cmp.Compare(x.Category, y.Category)
	})
	for _, s := range d.Services {
		p := prefs[bridgeID(s.Name)]
		star := "·"
		if p.Favorite {
			star = "★"
		}
		wake := ""
		if p.Wake != "" {
			host := d.wakeHost(p.Wake)
			if host == "" {
				host = "unavailable"
			}
			wake = " wake=" + host
		}
		state := health[s.Name]
		if state == "" {
			state = "unknown"
		}
		fmt.Printf("%s %-24s %-12s [%s] %s/%s %s%s\n", star, safe(s.Name), state, safe(p.Category), safe(s.Kind), safe(s.Source), safe(s.URL), wake)
	}
	if len(d.Services) == 0 {
		fmt.Println("(no services)")
	}
}
