package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
)

type diagnosticTunnel struct{}

var diagnosticLink = netlink.LinkByName

type hubCheck struct {
	DNS, WAN, Padding string
	DNSms             *int64 `json:"dns_ms"`
	LAN, Exit         *bool
}

func health(s string) string {
	if s == "up" || s == "down" {
		return s
	}
	return "unknown"
}

func grant(b *bool) string {
	if b == nil {
		return "unknown"
	}
	if *b {
		return "granted"
	}
	return "not granted"
}

type recoveryTimes struct {
	ReconnectMS       *int64 `json:"reconnect_ms,omitempty"`
	PrimaryRecoveryMS *int64 `json:"primary_recovery_ms,omitempty"`
}

func (r *runState) reconnected(start time.Time) {
	if !start.IsZero() {
		ms := time.Since(start).Milliseconds()
		r.ReconnectMS = &ms
	}
}

// Only numeric measurements and a path code go to disk. Negative means unavailable.
type sample struct {
	recoveryTimes
	At               int64
	PID, Index, Path int
	RX, TX           uint64
	Mean, Jitter     float64
	Replies, Quality int
}

func summarize(times []time.Duration) sample {
	n := len(times)
	s := sample{Replies: n, Mean: -1, Jitter: -1, Quality: -1}
	if n == 0 {
		s.Quality = 0
		return s
	}
	var total, diff time.Duration
	for i, t := range times {
		total += t
		if i > 0 {
			diff += (t - times[i-1]).Abs()
		}
	}
	s.Mean = float64(total) / float64(n) / 1e6
	if n >= 2 {
		s.Jitter = float64(diff) / float64(n-1) / 1e6
		s.Quality = max(0, 100-(5-n)*20-int(s.Mean/10)-int(s.Jitter/5))
	}
	return s
}

func cmdDiagnostics(ctx context.Context, adaptive, download bool) error {
	r, err := readState()
	if err != nil || !alive(r.PID) {
		return errors.New("no tunnel is up (transwarp up)")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fmt.Printf("Astrometrics · %s %s · %s · selected exit %s\n", safe(r.Kind), safe(r.Name), safe(r.Iface), safe(r.Exit))
	if exp, err := time.Parse(time.RFC3339, r.Expires); err == nil && !exp.After(time.Now()) {
		fmt.Println("Credentials expired: ask an admin to renew and re-enroll.")
	}
	for _, prefix := range r.Skipped {
		fmt.Println("Local address overlap: skipped", safe(prefix), "· check LAN routes")
	}
	src, e1 := netip.ParseAddr(r.MeshIP)
	dst, e2 := netip.ParseAddr(r.HubIP)
	if e1 != nil || e2 != nil || !src.IsGlobalUnicast() || !dst.IsGlobalUnicast() || src == dst || src.BitLen() != dst.BitLen() ||
		!(r.Kind == "wireguard" && r.Iface == wgIface || r.Kind == "nebula" && r.Iface == nebIface) {
		return errors.New("invalid tunnel or gateway; check transwarp status")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, diagnosticTunnel{}, r)
	var x selection
	if adaptive {
		if !validName(r.Name) || r.ProfileID == "" || r.Exit != "none" || len(r.Sites) > 0 || r.Gateway != "" || len(r.Skipped) > 0 {
			return errors.New("need an active refreshed fixed Away profile")
		}
		if err := os.Remove(observationPath(r.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("adaptive diagnostics need sudo: %w", err)
		}
		n, err := adaptiveNetwork(ctx)
		if err != nil {
			return err
		}
		var c routing
		var a routePlan
		x, c, a, err = candidate(r.Name, n)
		if err != nil {
			return err
		}
		if r.EnrollmentID != x.publicID || r.Kind != x.kind || r.HubID != x.authority || r.ProfileID != x.Profile || r.Routing != a.String() || r.HubIP != a.Hub.String() {
			return errors.New("profile changed; reconnect first")
		}
		active := activeRouting{config: c, routePlan: a, choice: &x}
		if err := active.confirm(ctx, &r); err != nil {
			return err
		}
		x.At = time.Now().UnixMilli()
	}
	var reason string
	get := func(query string, timeout time.Duration) (hubCheck, bool) {
		var c hubCheck
		if ctx.Err() != nil || reason != "" {
			return c, false
		}
		req, stop := context.WithTimeout(ctx, timeout)
		defer stop()
		b, err := hubCall(req, r.HubIP, "GET", "/v1/mesh/diagnostics"+query, nil)
		if e, ok := err.(hubError); ok {
			switch e.status {
			case 403:
				reason = "Inactive credentials (403): ask an admin to verify access."
			case 404:
				reason = "Diagnostics unavailable (404): older hub; upgrade or use transwarp status."
			case 429:
				reason = "Rate limited (429): retry later."
			}
		}
		if err != nil || json.Unmarshal(b, &c) != nil || c.DNS == "" && c.WAN == "" && c.LAN == nil && c.Exit == nil {
			return hubCheck{}, false
		}
		return c, true
	}
	check, checked := get("?check=1", 6*time.Second)
	var times []time.Duration
	for range 5 {
		start := time.Now()
		if _, ok := get("", 2*time.Second); ok {
			times = append(times, time.Since(start))
		}
	}
	s := summarize(times)
	pad := "unknown"
	if reason != "" {
		s = sample{Mean: -1, Jitter: -1, Quality: -1, Replies: -1}
	} else {
		padded, ok := get("?pad=1", 2*time.Second)
		if ok && padded.Padding == strings.Repeat("x", 1152) {
			pad = "OK"
		} else if len(times) > 0 && reason == "" {
			pad = "failed; retry and check MTU or filtering"
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	bridge, bridgeErr := fetchBridge(ctx, r.HubIP, "")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	current, err := readState()
	if err != nil || current.ProfileID != r.ProfileID || current.EnrollmentID != r.EnrollmentID || current.Name != r.Name ||
		current.Kind != r.Kind || current.PID != r.PID || current.HubID != r.HubID || current.MeshIP != r.MeshIP ||
		current.HubIP != r.HubIP || current.Iface != r.Iface || !alive(r.PID) {
		return errors.New("tunnel changed; rerun diagnostics")
	}
	if reason != "" {
		fmt.Println(reason)
	} else if !checked && len(times) == 0 && bridgeErr != nil {
		fmt.Println("Gateway may be unreachable: check tunnel, handshake and hub listener with transwarp status.")
	} else if !checked {
		fmt.Println("Hub checks unavailable; retry or upgrade the hub.")
	}
	if check.LAN != nil && !*check.LAN || check.Exit != nil && !*check.Exit {
		fmt.Println("For missing permissions, ask an admin and refresh the profile.")
	}
	fmt.Printf("Hub DNS %s (%s) · WAN %s (not a device exit test) · LAN %s · exit %s (permissions only)\n", health(check.DNS), metric(check.DNSms, "ms"), health(check.WAN), grant(check.LAN), grant(check.Exit))
	if check.DNS == "down" {
		fmt.Println("Check the hub resolver and its upstream DNS.")
	}
	if check.WAN == "down" {
		fmt.Println("Check the hub uplink or outbound firewall.")
	}
	if bridgeErr != nil {
		fmt.Println("Bridge service TCP unknown; try transwarp services.")
	} else {
		counts := map[string]int{}
		for _, svc := range bridge.Services {
			counts[health(svc.State)]++
		}
		fmt.Printf("Bridge TCP from hub: %d up, %d down, %d unknown · transwarp services for details\n", counts["up"], counts["down"], counts["unknown"])
	}
	mtu := "?"
	if link, err := diagnosticLink(r.Iface); err == nil {
		a := link.Attrs()
		mtu = fmt.Sprint(a.MTU)
		if a.Statistics != nil {
			s.Index, s.RX, s.TX = a.Index, a.Statistics.RxBytes, a.Statistics.TxBytes
		}
	}
	s.recoveryTimes = current.recoveryTimes
	s.At, s.PID = time.Now().UnixMilli(), r.PID
	if s.Replies > 0 {
		s.Path = current.hubPath()
	}
	replies, quality, loss := "N/A", "N/A", "N/A"
	if s.Replies >= 0 {
		replies = fmt.Sprintf("%d/5", s.Replies)
		loss = fmt.Sprintf("%d%%", (5-s.Replies)*20)
	}
	if s.Quality >= 0 {
		quality = fmt.Sprintf("%d/100", s.Quality)
	}
	fmt.Printf("Configured MTU %s · small HTTP replies %s · padded %s (not PMTU proof)\n", mtu, replies, pad)
	transport := "Nebula/UDP"
	if r.Kind == "wireguard" {
		transport = "WireGuard/UDP"
	}
	path, _ := pathName(s.Path)
	fmt.Printf("%s · hub path %s · HTTP probe loss %s · RTT %s · jitter %s\n", transport, path, loss, ms(s.Mean), ms(s.Jitter))
	fmt.Printf("HTTP quality %s (request failures, mean RTT and jitter) · ICMP packet loss N/A\n", quality)
	if adaptive {
		if reason != "" || !checked || check.LAN == nil || *check.LAN != x.lan || check.Exit == nil || *check.Exit || s.Replies < 2 {
			return errors.New("adaptive requires confirmed hub checks and two successful timings")
		}
		x.Mean, x.Jitter, x.Replies, x.Loss = s.Mean, s.Jitter, s.Replies, float64(5-s.Replies)*20
		if download {
			x.Download, err = hubDownload(ctx, r.HubIP)
			if err != nil {
				return err
			}
			fmt.Printf("Adaptive download %.1f Mbps\n", x.Download)
		}
		n, e := adaptiveNetwork(ctx)
		end, err := readState()
		if e != nil || networkID(n) != x.Network || err != nil || end.PID != r.PID || !alive(r.PID) ||
			end.ProfileID != r.ProfileID || end.EnrollmentID != r.EnrollmentID || ctx.Err() != nil {
			return errors.New("network or tunnel changed; rerun diagnostics")
		}
		b, err := json.Marshal(x.observation)
		if err != nil {
			return err
		}
		if err := writeSecret(observationPath(r.Name), b); err != nil {
			return err
		}
		fmt.Println("Adaptive observation ready for 15 minutes on this network")
	}
	return diagnosticHistory(r, s)
}

// Nebula may reach the directory through an unsafe route rather than an overlay IP.
func (p nebProfile) hubVia(ip string) string {
	hub, _ := netip.ParseAddr(ip)
	via, bits := "", 0
	for _, route := range p.Routes {
		if prefix, err := netip.ParsePrefix(route.CIDR); err == nil && prefix.Bits() > bits && prefix.Contains(hub) {
			via, bits = route.Via, prefix.Bits()
		}
	}
	return via
}

func (h nebHost) path() int {
	remote, err := netip.ParseAddrPort(h.Remote)
	if len(h.Relays) > 0 {
		if h.Remote == "" || h.Remote == (netip.AddrPort{}).String() {
			return 2
		}
		return 0
	}
	ip := remote.Addr().Unmap()
	if err != nil || remote.Port() == 0 || !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return 0
	}
	if h.LAN && ip.IsPrivate() {
		return 3
	}
	if ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return 0
	}
	return 4
}

func (r runState) hubPath() int {
	if r.Kind == "wireguard" {
		if r.Endpoint != "" {
			return 1
		}
		return 0
	}
	peer := r.HubIP
	if r.HubVia != "" {
		peer = r.HubVia
	}
	path := 0
	for _, host := range r.Hosts {
		if !slices.Contains(host.Addrs, peer) {
			continue
		}
		if path != 0 {
			return 0
		}
		path = host.path()
		if path == 0 {
			return 0
		}
	}
	return path
}

func pathName(path int) (string, string) {
	switch path {
	case 1:
		return "direct", "D"
	case 2:
		return "relay", "R"
	case 3:
		return "direct LAN", "L"
	case 4:
		return "direct WAN", "W"
	}
	return "unknown", "?"
}

func diagnosticHistory(r runState, s sample) error {
	config, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	id := bridgeID(strings.Join([]string{r.HubID, r.HubIP, r.Kind, r.Name, r.MeshIP}, "\x00"))
	path := filepath.Join(config, "transwarp", "diagnostics-"+id+".json")
	var samples []sample
	if b, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(b, &samples) != nil {
			return errors.New("invalid diagnostics history: " + path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	samples = append(samples, s)
	samples = samples[max(0, len(samples)-12):]
	fmt.Println("Oldest → newest · HTTP trends (? unavailable) · RX/TX tunnel device")
	var prev sample
	var trends [5][]float64
	var paths string
	for _, x := range samples {
		path, code := pathName(x.Path)
		paths += code
		rx, tx := x.rates(prev)
		traffic := "RX/TX ?"
		if rx >= 0 {
			traffic = fmt.Sprintf("RX +%d B (%.1f B/s) TX +%d B (%.1f B/s)", x.RX-prev.RX, rx, x.TX-prev.TX, tx)
		}
		failure := -1.0
		failures := "?"
		if x.Replies >= 0 {
			failure = float64((5 - x.Replies) * 20)
			failures = fmt.Sprintf("%.0f%%", failure)
		}
		for i, v := range []float64{x.Mean, x.Jitter, failure, rx, tx} {
			trends[i] = append(trends[i], v)
		}
		fmt.Printf("%s  RTT %s  jitter %s  failed %s  %s  %s  reconnect %s  primary recovery %s\n", time.UnixMilli(x.At).Format("Jan 02 15:04:05"), ms(x.Mean), ms(x.Jitter), failures, path, traffic, metric(x.ReconnectMS, "ms"), metric(x.PrimaryRecoveryMS, "ms"))
		prev = x
	}
	for i, label := range []string{"RTT ms", "Jitter ms", "HTTP failures %", "RX B/s", "TX B/s"} {
		peak := slices.Max(trends[i])
		var bars strings.Builder
		for _, v := range trends[i] {
			if v < 0 {
				bars.WriteByte('?')
			} else if peak == 0 {
				bars.WriteRune('▁')
			} else {
				bars.WriteRune('▁' + rune(v/peak*7))
			}
		}
		fmt.Printf("%-16s %s\n", label, bars.String())
	}
	fmt.Println("Path (D direct, L direct LAN, W direct WAN, R relay):", paths)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.Marshal(samples)
	if err != nil {
		return err
	}
	return writeSecret(path, b)
}

func ms(v float64) string {
	if v < 0 {
		return "?"
	}
	return fmt.Sprintf("%.2fms", v)
}

func (s sample) rates(prev sample) (float64, float64) {
	dt := float64(s.At-prev.At) / 1000
	if s.Index == 0 || s.Index != prev.Index || s.PID != prev.PID || dt <= 0 || dt > 300 || s.RX < prev.RX || s.TX < prev.TX {
		return -1, -1
	}
	return float64(s.RX-prev.RX) / dt, float64(s.TX-prev.TX) / dt
}
