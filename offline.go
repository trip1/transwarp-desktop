package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/term"
)

func checkProfile(ctx context.Context, name, exit string) error {
	s, key, err := loadProfile(name)
	if err != nil {
		return err
	}
	c, err := readRouting(s, key, exit)
	if err != nil {
		return err
	}
	if c.Mode != "" {
		n, err := currentNetwork(ctx, c.Trust != "")
		if err != nil {
			return err
		}
		a, err := planRoutes(s, c, n)
		if err != nil {
			return err
		}
		fmt.Println(a)
		return a.checkDNS()
	}
	var routes, addresses []netip.Prefix
	var dns netip.Addr
	switch s.Kind {
	case "wireguard":
		c, err := parseWG(s.Config)
		if err != nil {
			return errors.New("invalid WireGuard address or routes")
		}
		routes, _, err = c.routes(exit)
		if err != nil {
			return err
		}
		addresses = c.Address
		if len(c.DNS) > 0 {
			dns = c.DNS[0]
		}
	case "nebula":
		var p nebProfile
		if err := json.Unmarshal(s.Nebula, &p); err != nil {
			return err
		}
		if _, err := p.exitIP(exit); err != nil {
			return err
		}
		dns, _ = netip.ParseAddr(p.DNS)
		for i, raw := range []string{p.IP, p.IP6} {
			if i == 1 && raw == "" {
				continue
			}
			a, err := netip.ParsePrefix(raw)
			if err != nil || a.Addr().Is6() != (i == 1) || a.Bits() == 0 {
				return errors.New("invalid Nebula IPv4/IPv6 address")
			}
			addresses = append(addresses, a)
			routes = append(routes, a.Masked())
		}
		for _, r := range p.Routes {
			a, err := netip.ParsePrefix(r.CIDR)
			via, e := netip.ParseAddr(r.Via)
			if err != nil || e != nil || !routes[0].Contains(via) {
				return errors.New("invalid Nebula route or next hop")
			}
			if a.Bits() > 0 {
				routes = append(routes, a.Masked())
			}
		}
	default:
		return errors.New("unknown profile kind")
	}
	fmt.Printf("Offline configuration only (not a leak test): %s addresses=%v routes=%v\n", s.Kind, addresses, routes)
	if exit == "" || exit == "none" {
		fmt.Println("Split tunnel: IPv4 and IPv6 defaults remain local.")
	} else {
		fmt.Printf("Exit %q: IPv4 and IPv6 defaults use tunnel policy; no guaranteed IPv6 internet. More-specific routes can bypass it.\n", exit)
	}
	if !slices.ContainsFunc(addresses, func(a netip.Prefix) bool { return a.Addr().Is6() }) {
		fmt.Println("No mesh IPv6 address configured.")
	}
	fmt.Printf("DNS ~mesh: %v (requires systemd-resolved); other DNS may use local resolvers.\n", dns)
	if !dns.IsGlobalUnicast() || !slices.ContainsFunc(routes, func(a netip.Prefix) bool { return a.Contains(dns) }) {
		return errors.New("missing DNS or no explicit mesh route to DNS")
	}
	return nil
}

func passphrase(confirm bool) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if len(b) > 4096 {
			return "", errors.New("passphrase too long")
		}
		return string(bytes.TrimRight(b, "\r\n")), err
	}
	fmt.Fprint(os.Stderr, "Backup passphrase: ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err == nil && confirm {
		again, err := passphrase(false)
		if err != nil || again != string(b) {
			return "", errors.New("passphrases did not match")
		}
	}
	return string(b), err
}

// Empty name restores. Format: magic, 16-byte salt, random-nonce AES-GCM encrypted JSON.
func backup(name, file string) error {
	const magic = "TW01"
	var data struct {
		Profile saved
		Key     []byte
	}
	header := make([]byte, len(magic)+16)
	copy(header, magic)
	var encrypted []byte
	var err error
	if name != "" {
		data.Profile, data.Key, err = loadProfile(name)
		if err != nil {
			return err
		}
		if data.Profile.Name != name || len(data.Key) == 0 {
			return errors.New("incomplete or mismatched profile")
		}
		rand.Read(header[len(magic):])
	} else {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := io.ReadFull(f, header); err != nil || !bytes.HasPrefix(header, []byte(magic)) {
			return errors.New("not a Transwarp backup")
		}
		encrypted, err = io.ReadAll(io.LimitReader(f, 8<<20))
		if err != nil {
			return err
		}
	}
	pass, err := passphrase(name != "")
	if err != nil {
		return err
	}
	if len(pass) < 12 {
		return errors.New("use at least 12 bytes for the backup passphrase")
	}
	key, err := pbkdf2.Key(sha256.New, pass, header[len(magic):], 600000, 32)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	if name != "" {
		plain, err := json.Marshal(data)
		if err != nil {
			return err
		}
		out := gcm.Seal(header, nil, plain, header)
		if len(out) > 8<<20 {
			return errors.New("profile too large")
		}
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err := f.Write(out); err != nil {
			f.Close()
			os.Remove(file)
			return err
		}
		return f.Close()
	}
	plain, err := gcm.Open(nil, nil, encrypted, header)
	if err != nil {
		return errors.New("wrong passphrase or damaged backup")
	}
	if json.Unmarshal(plain, &data) != nil || !validName(data.Profile.Name) || len(data.Key) == 0 {
		return errors.New("invalid backup profile")
	}
	if err := os.MkdirAll(etcDir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(etcDir, data.Profile.Name), 0700); err != nil {
		return err
	}
	if err := saveProfile(data.Profile, data.Key); err != nil {
		return err
	}
	fmt.Printf("Restored %q offline. Check expiry and revocation before connecting.\n", data.Profile.Name)
	return nil
}
