package main

// Phase 38 admin API: /v1/mesh/admin/X on the hub mirrors the operator /v1/mesh/X; auth = this client's tunnel
// source + key (gofire mesh client set NAME --admin=true). Responses to add/renew carry join codes: print them to
// stdout for the operator, never log them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const adminUsage = `usage: transwarp admin history | add NAME | set NAME --profile captain|officer|crew|civilian|guest|systems|iot
         [--service-grants a,b] [--admin-ttl 15m|1h|8h] [--apply] (preview by default)
       | clients | add NAME [--nebula] [--lan] [--exit] [--peers] [--admin] [--groups a,b] [--ttl D] [--guest]
       | renew NAME [--ttl D] | revoke NAME | set NAME [--lan=B] [--exit=B] [--peers=B] [--admin=B] [--groups a,b]
       | rules [add FROM TO PROTO PORT | rm ID] | wol [add NAME MAC [BROADCAST] | rm NAME] | services [add NAME URL [KIND] | rm NAME]`

func apath(segs ...string) string {
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return "/v1/mesh/admin/" + strings.Join(segs, "/")
}

func newClientBody(name string, f map[string]string) (map[string]any, error) {
	b := map[string]any{"name": name}
	nebula := f["--nebula"] == "true"
	b["kind"] = map[bool]string{true: "nebula", false: "wireguard"}[nebula]
	for _, k := range []string{"lan", "exit", "admin"} {
		b[k] = f["--"+k] == "true"
	}
	if f["--peers"] == "true" {
		if nebula {
			return nil, errors.New("--peers is WireGuard only (Nebula members always reach each other)")
		}
		b["peers"] = true
	}
	if g := f["--groups"]; g != "" {
		b["groups"] = strings.Split(g, ",")
	}
	if t := f["--ttl"]; t != "" {
		b["ttl"] = t
	}
	return b, nil
}

func printCode(raw []byte) error {
	var r struct {
		Name      string `json:"name"`
		MeshIP    string `json:"mesh_ip"`
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || !strings.HasPrefix(r.Code, "transwarp://") {
		return errors.New("no join code in response")
	}
	q, err := qrcode.New(r.Code, qrcode.Medium)
	if err != nil {
		return err
	}
	fmt.Print(q.ToSmallString(false))
	fmt.Printf("%s (%s) join code, one-time, valid until %s:\n%s\n", safe(r.Name), r.MeshIP, r.ExpiresAt, r.Code)
	return nil
}

func cmdAdmin(ctx context.Context, hub string, args []string) error {
	f, pos, err := flags(args, "--nebula", "--lan", "--exit", "--peers", "--admin", "--guest", "--groups=", "--ttl=", "--profile=", "--service-grants=", "--admin-ttl=", "--apply")
	if err != nil || len(pos) == 0 {
		return errors.New(adminUsage)
	}
	call := func(method, path string, body any) ([]byte, error) { return hubCall(ctx, hub, method, path, body) }
	n := len(pos)
	if guest, ok := f["--guest"]; ok {
		if guest != "true" || pos[0] != "add" {
			return errors.New(adminUsage)
		}
		if _, ok := f["--profile"]; ok {
			return errors.New("choose --guest or --profile")
		}
		delete(f, "--guest")
		f["--profile"] = "guest"
	}
	for _, k := range []string{"--profile", "--service-grants", "--admin-ttl", "--apply"} {
		if _, ok := f[k]; ok {
			if n != 2 || (pos[0] != "add" && pos[0] != "set") {
				return errors.New(adminUsage)
			}
			return shields(ctx, hub, pos[0], pos[1], f)
		}
	}
	if n == 2 && (pos[0] == "renew" || pos[0] == "revoke" || pos[0] == "set") {
		for k, v := range f {
			if pos[0] == "revoke" || (pos[0] == "renew" && (k != "--ttl" || v == "")) || (pos[0] == "set" && (k == "--nebula" || k == "--ttl")) {
				return errors.New(adminUsage)
			}
		}
		d, err := fetchDirectory(ctx, hub)
		if err != nil {
			return err
		}
		c, err := otherClient(ctx, hub, pos[1], d)
		if err != nil {
			return err
		}
		if c.Profile != "" && !d.Self.Shields {
			return errors.New("Shields not available on this hub")
		}
		if pos[0] == "set" && c.Profile != "" {
			return errors.New("use --profile for Shields clients")
		}
		if pos[0] == "renew" && c.Profile == "guest" {
			if err := guestTTL(f); err != nil {
				return err
			}
		}
		fmt.Println(pos[0], safe(c.Name), access(c.Profile, c.Admin, c.AdminUntil, c.ServiceGrants))
	}
	if n == 1 && (pos[0] == "history" || pos[0] == "audit") {
		return history(ctx, hub)
	}
	switch {
	case pos[0] == "clients" && n == 1:
		cs, err := clients(ctx, hub)
		if err != nil {
			return err
		}
		yn := map[bool]string{true: "yes", false: "-"}
		fmt.Printf("%-18s %-9s %-13s %-5s %-4s %-3s %-5s %-6s %s\n", "NAME", "KIND", "MESH IP", "PEERS", "EXIT", "LAN", "ADMIN", "ONLINE", "EXPIRES  SHIELDS")
		for _, c := range cs {
			on := c.LastHandshake != nil && time.Since(*c.LastHandshake) < 3*time.Minute
			fmt.Printf("%-18s %-9s %-13s %-5s %-4s %-3s %-5s %-6s %s\n", safe(c.Name), safe(c.Kind), safe(c.MeshIP), yn[c.Peers], yn[c.Exit], yn[c.Lan], yn[c.Admin], yn[on], safe(deref(c.ExpiresAt))+"  "+access(c.Profile, c.Admin, c.AdminUntil, c.ServiceGrants))
		}
		return nil
	case pos[0] == "add" && n == 2:
		if f["--admin"] == "true" {
			fmt.Fprintln(os.Stderr, "WARNING: permanent legacy admin; prefer --profile captain")
		}
		body, err := newClientBody(pos[1], f)
		if err != nil {
			return err
		}
		b, err := call("POST", apath("clients"), body)
		if err != nil {
			return err
		}
		return printCode(b)
	case pos[0] == "renew" && n == 2:
		var body any
		if f["--ttl"] != "" {
			body = map[string]string{"ttl": f["--ttl"]}
		}
		b, err := call("POST", apath("clients", pos[1], "renew"), body)
		if err != nil {
			return err
		}
		return printCode(b)
	case pos[0] == "revoke" && n == 2:
		if _, err := call("DELETE", apath("clients", pos[1]), nil); err != nil {
			return err
		}
		fmt.Println("revoked", pos[1])
		return nil
	case pos[0] == "set" && n == 2:
		body := map[string]any{}
		for _, k := range []string{"lan", "exit", "peers", "admin"} {
			if v := f["--"+k]; v != "" {
				bv, err := strconv.ParseBool(v)
				if err != nil {
					return fmt.Errorf("--%s=%s: not a bool", k, v)
				}
				body[k] = bv
			}
		}
		if g, ok := f["--groups"]; ok {
			body["groups"] = strings.FieldsFunc(g, func(r rune) bool { return r == ',' })
		}
		if len(body) == 0 {
			return errors.New(adminUsage)
		}
		if _, err := call("PATCH", apath("clients", pos[1]), body); err != nil {
			return err
		}
		fmt.Println("updated", pos[1])
		return nil
	case pos[0] == "rules" && n == 1, pos[0] == "wol" && n == 1, pos[0] == "services" && n == 1:
		p := map[string]string{"rules": "nebula/rules", "wol": "wol-hosts", "services": "services"}[pos[0]]
		b, err := call("GET", "/v1/mesh/admin/"+p, nil)
		if err != nil {
			return err
		}
		var rows []map[string]any
		if err := json.Unmarshal(b, &rows); err != nil {
			return err
		}
		cols := map[string][]string{"rules": {"id", "from_group", "to_group", "proto", "port"}, "wol": {"name", "mac", "broadcast"}, "services": {"name", "kind", "source", "url"}}[pos[0]]
		for _, r := range rows {
			var out []string
			for _, c := range cols {
				out = append(out, safe(fmt.Sprint(r[c])))
			}
			fmt.Println(strings.Join(out, "  "))
		}
		if len(rows) == 0 {
			fmt.Println("(none)")
		}
		return nil
	case pos[0] == "rules" && n == 6 && pos[1] == "add":
		b, err := call("POST", apath("nebula", "rules"), map[string]string{"from_group": pos[2], "to_group": pos[3], "proto": pos[4], "port": pos[5]})
		if err == nil {
			fmt.Printf("%s\n", b)
		}
		return err
	case pos[0] == "rules" && n == 3 && pos[1] == "rm":
		_, err := call("DELETE", apath("nebula", "rules", pos[2]), nil)
		return err
	case pos[0] == "wol" && (n == 4 || n == 5) && pos[1] == "add":
		body := map[string]string{"mac": pos[3]}
		if n == 5 {
			body["broadcast"] = pos[4]
		}
		_, err := call("PUT", apath("wol-hosts", pos[2]), body)
		return err
	case pos[0] == "wol" && n == 3 && pos[1] == "rm":
		_, err := call("DELETE", apath("wol-hosts", pos[2]), nil)
		return err
	case pos[0] == "services" && (n == 4 || n == 5) && pos[1] == "add":
		body := map[string]string{"name": pos[2], "url": pos[3]}
		if n == 5 {
			body["kind"] = pos[4]
		}
		_, err := call("POST", apath("services"), body)
		return err
	case pos[0] == "services" && n == 3 && pos[1] == "rm":
		_, err := call("DELETE", apath("services", pos[2]), nil)
		return err
	}
	fmt.Fprintln(os.Stderr, adminUsage)
	return errors.New("bad admin command")
}

type adminClient struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	MeshIP string `json:"mesh_ip"`
	Peers  bool   `json:"peers"`
	Exit   bool   `json:"exit"`
	Lan    bool   `json:"lan"`
	Admin  bool   `json:"admin"`

	ExpiresAt     *string    `json:"expires_at"`
	LastHandshake *time.Time `json:"last_handshake"`
	Profile       string     `json:"profile"`
	ServiceGrants []string   `json:"service_grants"`
	AdminUntil    string     `json:"admin_until"`
}

func clients(ctx context.Context, hub string) ([]adminClient, error) {
	b, err := hubCall(ctx, hub, "GET", apath("clients"), nil)
	if err != nil {
		return nil, err
	}
	var cs []adminClient
	err = json.Unmarshal(b, &cs)
	return cs, err
}

func access(profile string, admin bool, until string, grants []string) string {
	if profile == "" {
		if admin && until == "" {
			return "WARNING: permanent legacy admin"
		}
		return "legacy"
	}
	if profile == "officer" || profile == "captain" {
		grants = []string{"all"}
	}
	if until != "" {
		until = " admin_until=" + until
	}
	return safe(fmt.Sprintf("%s directory=%q%s", profile, grants, until))
}

func otherClient(ctx context.Context, hub, name string, d directory) (adminClient, error) {
	if !validName(name) || safe(name) != name || d.Self.Name == "" || strings.EqualFold(name, d.Self.Name) {
		return adminClient{}, errors.New("cannot modify self or unidentified client; use another admin")
	}
	cs, err := clients(ctx, hub)
	if err != nil {
		return adminClient{}, err
	}
	for _, c := range cs {
		if c.Name == name && (c.MeshIP == "" || c.MeshIP != d.Self.MeshIP) {
			return c, nil
		}
	}
	return adminClient{}, errors.New("client not found or is self")
}

func guestTTL(f map[string]string) error {
	if _, ok := f["--ttl"]; !ok {
		f["--ttl"] = "24h"
	}
	ttl, err := time.ParseDuration(f["--ttl"])
	if err != nil || ttl <= 0 || ttl > 24*time.Hour {
		return errors.New("guest TTL must be positive and at most 24h")
	}
	return nil
}

func shields(ctx context.Context, hub, op, name string, f map[string]string) error {
	profile := f["--profile"]
	full := profile == "captain" || profile == "officer"
	if !full && !slices.Contains([]string{"crew", "civilian", "guest", "systems", "iot"}, profile) {
		return errors.New(adminUsage)
	}
	if !validName(name) || name != safe(name) {
		return errors.New("invalid client name")
	}
	for k, v := range f {
		switch k {
		case "--profile", "--service-grants":
		case "--admin-ttl":
			if profile != "captain" || (v != "15m" && v != "1h" && v != "8h") {
				return errors.New("admin TTL: captain only, 15m, 1h or 8h")
			}
		case "--ttl", "--nebula":
			if op != "add" || v == "" || (k == "--nebula" && v != "true" && v != "false") {
				return errors.New(adminUsage)
			}
		case "--apply":
			if v != "true" && v != "false" {
				return errors.New(adminUsage)
			}
		default:
			return fmt.Errorf("cannot combine --profile with %s", k)
		}
	}
	d, err := fetchDirectory(ctx, hub)
	if err != nil {
		return err
	}
	if !d.Self.Shields || !d.Self.Admin {
		return errors.New("requires a Shields-enabled hub and admin access")
	}
	if d.Self.Profile == "" && d.Self.AdminUntil == "" {
		fmt.Println("WARNING: you have permanent legacy admin access. Keep an independent recovery admin.")
	}
	grants := []string{}
	if v := f["--service-grants"]; v != "" {
		if full {
			return errors.New("captain and officer already see all services")
		}
		for _, g := range strings.Split(v, ",") {
			found := false
			for _, s := range d.Services {
				if s.Name == g {
					found = true
					break
				}
			}
			if !found || g == "" || safe(g) != g || slices.Contains(grants, g) {
				return fmt.Errorf("unknown or duplicate service %q", g)
			}
			grants = append(grants, g)
		}
	}
	body := map[string]any{"profile": profile, "service_grants": grants}
	kind := "wireguard"
	if op == "set" {
		c, err := otherClient(ctx, hub, name, d)
		if err != nil {
			return err
		}
		kind = c.Kind
		fmt.Printf("Current: %s LAN=%t exit=%t peers=%t admin=%t expires=%s\n", access(c.Profile, c.Admin, c.AdminUntil, c.ServiceGrants), c.Lan, c.Exit, c.Peers, c.Admin, safe(deref(c.ExpiresAt)))
	} else {
		if f["--nebula"] == "true" {
			kind = "nebula"
		}
		body["name"], body["kind"] = name, kind
		if profile == "guest" {
			if err := guestTTL(f); err != nil {
				return err
			}
		}
		if ttl := f["--ttl"]; ttl != "" {
			body["ttl"] = ttl
		}
	}
	if kind != "wireguard" && !(full && kind == "nebula") {
		return errors.New("limited profiles require WireGuard; check client kind")
	}
	admin := "none"
	if profile == "captain" {
		ttl := f["--admin-ttl"]
		if ttl == "" {
			ttl = "15m"
		}
		body["admin_ttl"] = ttl
		admin = ttl + " then officer"
	}
	fmt.Printf("Preview %s %s (%s): %s admin=%s\nRouted: full LAN=%t, internet exit=%t. WireGuard peers=%t; Nebula peer rules are separate.\n", op, name, kind, access(profile, false, "", grants), admin, full, full || profile == "civilian", full && kind == "wireguard")
	if !full {
		fmt.Println("Directory grants do not authorize arbitrary URLs. LAN via hub only for validated registered IPv4 TCP host:port pairs.")
	}
	if profile == "guest" {
		fmt.Println("Guest enrollment: maximum 24h.")
	}
	if ttl := f["--ttl"]; ttl != "" {
		fmt.Printf("Enrollment TTL: %q\n", ttl)
	}
	if op == "set" {
		fmt.Println("Replaces existing permissions and service grants. Keep another administrator available.")
	}
	if f["--apply"] != "true" {
		fmt.Println("Preview only; repeat with --apply to replace permissions and grants.")
		return nil
	}
	if op == "set" {
		_, err := hubCall(ctx, hub, "PATCH", apath("clients", name), body)
		if err == nil {
			fmt.Println("updated", name, "— renew and re-enroll for route changes")
		}
		return err
	}
	b, err := hubCall(ctx, hub, "POST", apath("clients"), body)
	if err != nil {
		return err
	}
	return printCode(b)
}

func history(ctx context.Context, hub string) error {
	d, err := fetchDirectory(ctx, hub)
	if err != nil {
		return err
	}
	if !d.Self.Shields || !d.Self.Admin {
		return errors.New("history requires Shields admin access")
	}
	b, err := hubCall(ctx, hub, "GET", apath("audit"), nil)
	if err != nil {
		return err
	}
	var audit struct {
		Events []struct {
			At                  time.Time
			Actor, Method, Path string
			Status              int
		}
	}
	if err := json.Unmarshal(b, &audit); err != nil {
		return err
	}
	for _, e := range audit.Events[:min(50, len(audit.Events))] {
		path, _, _ := strings.Cut(e.Path, "?")
		fmt.Println(e.At.UTC().Format(time.RFC3339), safe(e.Actor), safe(e.Method), safe(path), e.Status)
	}
	if len(audit.Events) == 0 {
		fmt.Println("(none)")
	}
	return nil
}
