// transwarp: Linux desktop client for the gofire mesh (WireGuard or Nebula), the Transwarp app's sibling.
//
// ponytail: Linux only, CLI only (no tray), no Mac/Windows yet; WireGuard uses kernel wireguard, Nebula is embedded.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

var version = "dev"

const usage = `usage: transwarp COMMAND
  enroll 'transwarp://enroll?...' | -    enroll (- reads stdin) (WireGuard or Nebula), save to /etc/transwarp/<name>/
  up [NAME] [--exit NAME|none]            bring the tunnel up (foreground; Ctrl-C or 'down' stops it)
  daemon [NAME] [--exit NAME|none]        same as up, for the systemd unit
  routing NAME home|away|full|hotel|privacy|gaming|battery|emergency|off
          [--trust-current] [--auto] [--alternate VALUE] [--refresh] [--failover] [--apply]
          [--sites NAME[,NAME...]] [--travel IFACE --from CIDRS --to CIDRS[,internet]]
  sites [--rates]
  down | status | profiles
  diagnostics [--adaptive [--download]]  Astrometrics · check active tunnel and show trends
  adaptive FIRST SECOND balanced|interactive|gaming|bulk --same-cluster  start one Away tunnel (hub only)
  check [NAME] [--exit NAME|none]         offline routing, DNS and IPv6 configuration
  backup NAME FILE | restore FILE         encrypted local profile, no overwrite
  services [refresh]                      Bridge · hub TCP reachability, not application health
  services host NAME | open NAME [--print]   open wakes a mapped host first; --print returns the URL instead of xdg-open
  services favorite NAME on|off | category NAME LABEL|- | map NAME HOST|-    local; - clears
  engineering [refresh] | request HOST | approve ID --confirm | deny ID --confirm
  engineering viewscreen RELAY READY [--wake HOST | --sent ID] [--print]
  devices | wake NAME | speed
  beam send FILE PEER | beam receive [DIR]
  ` + cargoUsage + `
  admin history | add NAME | set NAME --profile PROFILE [--service-grants a,b] [--admin-ttl D] [--apply]
  admin clients | add NAME [--nebula] [--lan] [--exit] [--peers] [--admin] [--groups a,b] [--ttl D] [--guest]
        renew NAME [--ttl D] | revoke NAME | set NAME [--lan=B] [--exit=B] [--peers=B] [--admin=B] [--groups a,b]
        rules [add FROM TO PROTO PORT | rm ID] | wol [add NAME MAC [BROADCAST] | rm NAME]
        services [add NAME URL [KIND] | rm NAME]
  version`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "transwarp:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version":
		fmt.Println(version)
		return nil
	case "enroll":
		if len(rest) != 1 {
			return errors.New("usage: transwarp enroll 'transwarp://enroll?...'")
		}
		return cmdEnroll(ctx, rest[0])
	case "backup":
		if len(rest) != 2 || !validName(rest[0]) {
			return errors.New(usage)
		}
		return backup(rest[0], rest[1])
	case "restore":
		if len(rest) != 1 {
			return errors.New(usage)
		}
		return backup("", rest[0])
	case "up", "daemon", "check":
		f, pos, err := flags(rest, "--exit=")
		if err != nil || len(pos) > 1 {
			return errors.New(usage)
		}
		name := ""
		if len(pos) == 1 {
			name = pos[0]
		}
		if cmd == "check" {
			return checkProfile(ctx, name, f["--exit"])
		}
		return cmdUp(ctx, name, f["--exit"], nil)
	case "adaptive":
		if len(rest) != 4 || !validName(rest[0]) || !validName(rest[1]) || rest[0] == rest[1] || rest[3] != "--same-cluster" ||
			(rest[2] != "balanced" && rest[2] != "interactive" && rest[2] != "gaming" && rest[2] != "bulk") {
			return errors.New(usage)
		}
		return cmdUp(ctx, "", "", rest)
	case "sites":
		return cmdSites(ctx, rest)
	case "routing":
		return cmdRouting(ctx, rest)
	case "down":
		return cmdDown()
	case "status":
		return cmdStatus(ctx)
	case "diagnostics":
		if len(rest) > 2 || len(rest) > 0 && rest[0] != "--adaptive" || len(rest) == 2 && rest[1] != "--download" {
			return errors.New(usage)
		}
		return cmdDiagnostics(ctx, len(rest) > 0, len(rest) == 2)
	case "profiles":
		return cmdProfiles()
	case "engineering":
		return cmdEngineering(ctx, rest)
	case "services", "devices", "speed":
		h, err := hub()
		if err != nil {
			return err
		}
		switch cmd {
		case "services":
			return cmdServices(ctx, h, rest)
		case "devices":
			return cmdDevices(ctx, h)
		}
		return cmdSpeed(ctx, h)
	case "wake":
		if len(rest) != 1 {
			return errors.New("usage: transwarp wake NAME")
		}
		h, err := hub()
		if err != nil {
			return err
		}
		return cmdWake(ctx, h, rest[0])
	case "cargo":
		return cmdCargo(ctx, rest)
	case "beam":
		switch {
		case len(rest) == 3 && rest[0] == "send":
			return cmdBeamSend(ctx, rest[1], rest[2])
		case len(rest) <= 2 && len(rest) >= 1 && rest[0] == "receive":
			dir := "."
			if len(rest) == 2 {
				dir = rest[1]
			}
			return cmdBeamReceive(ctx, dir)
		}
		return errors.New("usage: transwarp beam send FILE PEER | beam receive [DIR]")
	case "admin":
		h, err := hub()
		if err != nil {
			return err
		}
		return cmdAdmin(ctx, h, rest)
	}
	return errors.New(usage)
}

// flags splits flags from positionals. known: "--k=" takes a value (--k v or --k=v); "--k" is a bool (--k or --k=B).
func flags(args []string, known ...string) (map[string]string, []string, error) {
	f := map[string]string{}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		k, v, hasV := strings.Cut(a, "=")
		isBool, ok := false, false
		for _, n := range known {
			if n == k || n == k+"=" {
				ok, isBool = true, n == k
			}
		}
		if !ok {
			return nil, nil, fmt.Errorf("unknown flag %s", k)
		}
		switch {
		case hasV:
		case isBool:
			v = "true"
		case i+1 < len(args) && !strings.HasPrefix(args[i+1], "--"):
			i++
			v = args[i]
		default:
			return nil, nil, fmt.Errorf("%s needs a value", k)
		}
		if _, exists := f[k]; exists {
			return nil, nil, fmt.Errorf("duplicate flag %s", k)
		}
		f[k] = v
	}
	return f, pos, nil
}

func cmdEnroll(ctx context.Context, raw string) error {
	if os.Geteuid() != 0 {
		return errors.New("enroll stores keys in /etc/transwarp: run with sudo")
	}
	if raw == "-" { // keeps the code off argv/shell history
		b, _ := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		raw = string(b)
	}
	c, err := parseCode(raw)
	if err != nil {
		return err
	}
	s, key, err := enroll(ctx, c)
	if err != nil {
		return err
	}
	if err := saveProfile(s, key); err != nil {
		return fmt.Errorf("enrolled as %s but saving failed: %w", s.Name, err)
	}
	fmt.Printf("Enrolled %s as %s (%s), saved %s/%s\n", s.Kind, s.Name, s.MeshIP, etcDir, s.Name)
	return nil
}
