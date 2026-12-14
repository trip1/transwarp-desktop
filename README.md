# transwarp (desktop)

Linux client for the gofire mesh — the desktop sibling of the Transwarp Android app. One static Go binary:
enroll with a `transwarp://enroll?...` code, bring up **WireGuard** (kernel, `tw0`) or **Nebula** (embedded,
`tw-neb0`), and use the hub's services, Beam, speed test, Wake-on-LAN and admin API.

Linux only for now (no tray, no macOS/Windows yet). One tunnel at a time.

## Install

```sh
V=v0.1.0; A=amd64   # or arm64
curl -LO https://github.com/trip1/transwarp-desktop/releases/download/$V/transwarp-$V-linux-$A.tar.gz
curl -LO https://github.com/trip1/transwarp-desktop/releases/download/$V/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf transwarp-$V-linux-$A.tar.gz
sudo install transwarp-$V-linux-$A/transwarp /usr/local/bin/
```

WireGuard needs the kernel module (Linux ≥ 5.6). `*.mesh` names need systemd-resolved (`resolvectl`); without
it, transwarp warns and you can still use `10.89.0.1` as DNS for `.mesh`.

## Use

```sh
sudo transwarp enroll 'transwarp://enroll?u=...'   # or: ... | sudo transwarp enroll -   (keeps it off argv)
sudo transwarp up [NAME] [--exit NAME|none]       # foreground; Ctrl-C or `sudo transwarp down`
transwarp status                                   # sudo for WireGuard peer stats
transwarp diagnostics                              # Astrometrics; Ctrl-C to cancel
transwarp devices | services | speed | wake NAME
transwarp beam send FILE PEER                      # PEER = directory name or mesh IP
transwarp beam receive [DIR]                       # listens on the tunnel address :7449 only
```

- Enrollment generates the key locally and only sends the public key, over TLS pinned to the code's `ca`
  (sha256 of the cluster CA; the server cert must chain to it). The code's `u=` is usually the LAN control URL,
  so enroll on the home network.
- Profiles live in `/etc/transwarp/<name>/` (`profile.json` + `key`, root-only 0600, dir 0700).
- `--exit`: route all traffic via the hub (WireGuard: the hub's name; Nebula: any name from the profile's `exits`).
  Default `none` = mesh routes only. The client needs the exit flag server-side.
- Routes containing one of this machine's own addresses (e.g. the home LAN `10.0.0.0/16` when you are at home)
  are skipped and logged. Routes another interface already owns are not taken over; only transwarp's own traffic
  uses the tunnel for them (source policy rule).
- Nebula renews its cert/profile over the tunnel shortly after start and every 6 h (`/v1/mesh/nebula/renew`),
  reloading only when the profile changed.

### Cargo Bay (regular user, not sudo)

Restart `up` with the updated binary after upgrading: the public tunnel state now
includes a fingerprint of the enrollment public key. Cargo uses only the active
hub's directory listener on TCP 7453, binding both tunnel IP and interface. No
redirects or LAN fallback. The hub operator grants LAN access and pins each
member's public key in `DATA_DIR/mesh/cargo.json` (0600). All members share the
configured roots. To expose a NAS, the operator mounts a **dedicated private**
SMB or WebDAV export on the hub with the filesystem guarantees in gofire's
`docs/cargo.md`. Clients take root labels, not URLs, mounts or NAS credentials.
403 means denied; 404 means missing, disabled or an older hub. Check `roots` first.

```sh
transwarp cargo roots
transwarp cargo list nas                 # repeat with a relative directory to browse
transwarp cargo list nas reports
transwarp cargo stat nas reports/a.pdf   # bytes and SHA-256
transwarp cargo put ./a.pdf nas reports/a.pdf
transwarp cargo get nas reports/b.pdf ./b.pdf
transwarp cargo sync ./photos nas photos # manual recursive push, never a mirror
transwarp cargo run                      # one pass, or use the background runner below
transwarp cargo status                   # opaque job ID, state, bytes/total
transwarp cargo cancel ID
transwarp cargo retry ID                 # requeue, then run again
transwarp cargo send ./a.pdf laptop      # immediate Beam, peer runs beam receive
```

`put`, `get`, `link` and `sync` print queued job IDs, **not completion**. Keep
upload sources unchanged. Sync compares size and SHA-256, skips identical files,
reports conflicts and unsupported entries, and still queues independent files.
No deletes, overwrites, empty-directory creation, metadata copying or continuous
watch of the source. Re-run the scan after an interruption. Remote paths are
relative UTF-8 components separated by `/`; dot-prefixed entries, traversal,
backslashes and controls are unsupported. Use ordinary single-link files, no
symlinks or devices. Limit 1 GiB per file; Beam uses its existing 512 MiB limit,
peer access rules and TCP 7449, without queuing or resume.

For a login-session background worker, run once as the same user:

```sh
systemd-run --user --unit=transwarp-cargo --collect --property=Restart=on-failure /usr/local/bin/transwarp cargo run --watch
# Stop just the worker:
systemctl --user stop transwarp-cargo
```

Alternatively leave `transwarp cargo run --watch` running. The transient unit
isn't installed at boot; start it again after logout or reboot. One runner per
enrollment drains jobs serially, polling every five seconds, waiting for a tunnel
and retrying network failures. Permanent failures need `retry` when idle. Cancel
interrupts active requests but cannot undo a completed write. Status and retry
use the active enrollment and hub only. An interrupted upload repeats `begin`;
downloads resume from private partials and publish only after size and SHA-256
verification. Chunks are at most 256 KiB. Linux needs `openat2`, `/proc` and a
destination filesystem supporting `O_TMPFILE` and hard links. Choose a new file
in an existing directory; allow space for both staging and the final copy.

State lives under `${XDG_CONFIG_HOME:-$HOME/.config}/transwarp/cargo/` (private
0700 directories, 0600 files). Pending jobs include paths and any share token;
completed records discard them. Canceled partials remain for retry. Treat this
as private data; with the runner stopped, removing the Cargo state directory
forgets **all** local queues and partials, not already delivered files.

```sh
transwarp cargo clipboard put < note.txt  # explicitly send UTF-8, up to 64 KiB
transwarp cargo clipboard get             # quoted on a terminal; raw when piped
transwarp cargo share nas reports/a.pdf 900
transwarp cargo link ./copy.pdf           # paste the link at the hidden prompt
```

Clipboard text is shared in hub memory for five minutes. No OS clipboard is
read or written automatically. `share` prints a read-only `transwarp://cargo/…`
link (60–3600 seconds, default 900); only paste it on the intended hub, never
into an argument or log. `link` also accepts stdin and sends the token in a
header, never the HTTP URL. Both members must remain eligible and the content
unchanged. Use `run` before expiry; restarting the hub invalidates links.

### Smart Routing (opt-in per enrollment)

```sh
sudo transwarp routing laptop away                  # preview, no changes
sudo transwarp routing laptop away --refresh --apply # from this laptop's active tunnel
sudo transwarp routing laptop home --trust-current --auto --apply
sudo transwarp check laptop                          # saved plan on this network, no connection
sudo transwarp routing laptop off --apply           # restore original behavior on next up
```

`--apply` atomically replaces only `routing.json` beside the enrolled key. Each selection
replaces all options. Restart `up` or `daemon` to use it; `status` shows the active plan.
Do not combine a saved selection with `--exit`. Backups omit this machine-local choice.
If re-enrolling under the same name, select again or switch off. Failed previews don't write.

- **away** routes the overlay and enrolled LAN/service prefixes, not internet defaults.
  **hotel** also requires working `resolvectl` for `.mesh`. Split modes refuse overlapping
  visited prefixes (including narrower routes) rather than exposing remote names to local
  lookalikes. Do not use sensitive names while disconnected.
- **home** keeps only the overlay. Pin `--trust-current` on a trusted, secured network:
  NetworkManager connection UUID plus IPv4 gateway address and MAC, not SSID or subnet.
  Missing identity isn't trusted. These identifiers aren't cryptographic authentication.
  Add `--auto` for Home ↔ Away only. Netlink route changes trigger a debounced recheck;
  a changed mode reconnects, conflicts or rapid flapping stop the tunnel. Without `--auto`,
  losing Home trust stops rather than switching. Full and Privacy never switch to split.
- **Nebula roaming (Phase 3):** only trusted Home ranks enrolled private LAN routes
  as `preferred_ranges`, excluding hub/overlay routes and respecting refreshed LAN grants.
  Other modes and legacy profiles ignore broad enrollment preferences. This changes only
  endpoint order, not routes, peer discovery, relay eligibility, access or MTU (1300).
  Linux batches netlink route events for one second and compares default routes and
  local link addresses. A changed underlay in the same mode calls `RebindUDPServer`:
  Nebula v1.12.0's Linux socket rebind is a no-op, but it advertises to lighthouses and
  triggers peer rediscovery on subsequent sends, including via relay. Native
  `TryPromoteBest` retries direct candidates with traffic, not an idle probe loop.
  No guarantee of direct connectivity or recovery time. `go test -run 'TestNebula'`
  checks generated configuration, synthetic network changes and hostmap classification
  offline; physical roaming and relay recovery remain unmeasured.
- **gaming** keeps enrolled direct WireGuard host routes ahead of hub ranges and Nebula's
  native direct paths. No new peers or guaranteed direct connectivity. **battery** slows
  WireGuard ladder checks and Nebula hostmap snapshots, not keepalives or renewal.
- **full** requires an enrolled hub exit. Both families use tunnel policy before specific
  main-table routes; unsupported IPv6 traffic is sunk, not sent out locally. This is not
  an always-on kill switch after disconnect. Use `down` to clear crash leftovers.
- **privacy** adds `--refresh` (required), LAN access and operator-declared `filtered_dns`.
  Requires static `/etc/resolv.conf` listing only that IP and `hosts: files dns` in
  `/etc/nsswitch.conf`; managed/fallback DNS is refused. Other upstream port 53 traffic
  is blocked. This controls system DNS, not applications with their own encrypted resolvers.
- **emergency --alternate VALUE** pins one enrolled secondary numeric WireGuard UDP
  `IP:port` (split, no ladder rotation) or a non-hub Nebula exit name/IP (full).

Use `--refresh` when WireGuard enrollment has only a default route: first connect with
an authorized hub exit, then preview and save from another terminal. Only routing grants
are kept, for up to 24 hours; activation rechecks them through the matching tunnel.
If stale, refresh again (use `off` then the original exit if necessary). No inferred LAN,
DNS filter or automatic backup gateway by default. `check` and previews don't test live connectivity.

### Federation: private sites (opt-in WireGuard)

Start the enrolled tunnel first. Both endpoints need current **full LAN** access.
The operator must approve each disjoint private IPv4 subnet on the primary hub,
pinning the travel router's enrolled public key. Discovery alone changes nothing.

```sh
sudo transwarp sites                 # approved routes, conflicts, DNS, handshake and peer totals
sudo transwarp sites --rates         # two directory samples, not a bandwidth probe
sudo transwarp routing laptop away --refresh --sites cabin,lake       # preview
sudo transwarp routing laptop away --refresh --sites cabin,lake --apply
sudo transwarp down
sudo transwarp up laptop
```

RX/TX are hub counters for the **whole router**, not per site or LAN device.
Missing data is unavailable; resets have no rate. A recent handshake is not a LAN
health check. Older hubs without sites grant none. Fixed Away only, no failover,
automatic switching or alternate gateway. Site routes are added to the enrolled
primary only after live confirmation. Overlaps (even local host routes), changed
approvals or a failed recheck stop activation or tear down the tunnel. Approval
is checked every 30 seconds and expires by 24 hours or enrollment expiry, whichever
comes first. Refresh and restart to renew. To deselect, save Away without `--sites`
or `routing NAME off --apply` and restart.

For sites with DNS, use systemd-resolved's `127.0.0.53` stub and reserve the
site suffix exclusively for Transwarp. `~cabin.home.arpa` goes to **hub MagicDNS**,
not directly to the displayed LAN DNS server. No public resolver fallback is
configured. Don't use private names disconnected or in apps bypassing system DNS.
Sites aren't exits. Outside federation use `up NAME --exit hub` or an enrolled
Nebula exit name after switching Smart Routing off.

#### Travel router setup

Use a dedicated Linux router with kernel WireGuard, nftables (`nft`), IPv4
forwarding enabled by the operator, and a trusted LAN on a separate interface.
Configure LAN addresses, DHCP/default gateway or return routes, anti-spoofing,
host input firewall and normal local internet/NAT yourself. Keep forwarding to
other tunnels and untrusted networks blocked, including during initial enrollment
and when disconnected. Existing firewall drops still win. The CLI never changes
sysctls, DHCP, host input rules or WAN NAT. Reserve `tw0` and `inet tw_travel`.

Example: the hub approves `cabin` (`192.168.77.0/24`) for `zz-travel`.
Connect that profile normally, then in another shell choose **one**:

```sh
# Local internet; only the named devices may reach this part of the home LAN.
sudo transwarp routing zz-travel away --refresh --sites cabin --travel br-lan \
  --from 192.168.77.9/32,192.168.77.53/32 --to 10.0.1.0/24 --apply
# Or use the enrolled and currently authorized home exit (router itself too).
sudo transwarp routing zz-travel full --refresh --sites cabin --travel br-lan \
  --from 192.168.77.9/32,192.168.77.53/32 --to 10.0.1.0/24,internet --apply
sudo transwarp down
sudo transwarp up zz-travel
```

Omit `--apply` to preview. Each site must be directly attached on that interface;
never route your own site through the tunnel. `--from` also selects which LAN
devices authorized callers can reach via the hub (include the site DNS server if
behind the router). Use `/32` for individual devices. LAN-initiated traffic is
SNATed to this enrollment and subject to its Shields policy; replies are stateful.
Full requires `internet` and blocks other devices' tunnel access, not a second
local breakout. No IPv6 forwarding through the tunnel. The dedicated nft table
starts closed; its interface permission times out within 60 seconds without renewal.
Normal stop or failed startup removes the table and owned routes. After a hard kill,
run `down`, inspect `nft list table inet tw_travel` and remove that reserved table
only if it's this instance's leftover; check strict table 51822 for leftover LAN
routes before restarting. `go test -run TestFederation` exercises the directory,
selection and forwarding rules fixture without touching interfaces or firewalls.

### LAN gateway failover (optional)

With this profile connected to the healthy primary, in another terminal:

```sh
sudo transwarp routing laptop away --refresh --failover          # preview
sudo transwarp routing laptop away --refresh --failover --apply  # save; restart up/daemon
transwarp status                                                # primary only, armed, or standby
sudo transwarp routing laptop away --refresh --apply             # disable; restart again
```

Requires fixed Away (no `--auto`), full LAN access and non-overlapping private IPv4
routes. WireGuard needs a distinct enrolled peer with its own key, endpoint and `/32`,
not another hub endpoint. Nebula needs a second enrolled lighthouse whose live
certificate includes the LAN subnets. No new peers or certificates are provisioned here.

Both gateways must first agree on identity, policy and routes and report ready. The
client polls through the tunnel every 10 seconds. Three consecutive primary transport
failures or not-ready replies move only those LAN prefixes; three healthy replies move
them back. Lost standby, denied access, disagreement, stale checks or five minutes
without a healthy pair restore primary-only routing. Reconnects learn the pair anew.
Refresh the routing selection before its 24-hour limit. Use direct authorized LAN IPs:
DNS, mesh services, admin, internet defaults and enrollment don't fail over. Existing
connections may need restarting. If rollback fails the tunnel stops.

#### Isolated Linux packet check

From a trusted checkout with a warm module cache, TUN, iproute2, nftables,
util-linux and permission to create network namespaces:

```sh
GOPROXY=off GOMAXPROCS=2 mise exec go@1.27.4 -- go test -p 1 -count=1 \
  -timeout=80s -run '^TestIsolatedNebula$' -v \
  -exec "sudo -n unshare -n -- env ZZ_LAN_TEST=client GOMAXPROCS=2 TMPDIR=${TMPDIR:-/tmp}" .
```

Only the test binary runs privileged. Four anonymous namespaces start with
loopback alone; veths, forwarding and masquerade exist only inside the lab.
Disposable `zz-*` certificates and two Nebula lighthouses exercise the Linux
planner, bound gateway probes, certificate check and live route reload. The
HTTP gateway replies are fixtures with real TCP readiness checks. Poll time is
advanced in ten-second steps, not a wall-clock failover measurement.

Observed at the independent target `192.168.7.9`: primary `172.17.1.1`,
standby `172.17.2.1` after primary loss, then primary after recovery. Policy
mismatch and standby loss disarm the pair. With the primary LAN route missing,
standby works at 290 seconds but not 300; restoring the route restores access.
The mesh stays on primary and no default or extra LAN prefix is added. This
checks client expiry, not gofire's gateway filter, enrollment or control HA.

### Astrometrics

With the tunnel up, run `transwarp diagnostics` again to compare samples. It binds to the
tunnel interface and address, never changes routes or MTU, and stops within 25 seconds.
Both engines use HTTP (the embedded Nebula control is in the separate `up` process).
One active check asks the hub to resolve `example.com` and connect to `1.1.1.1:443`.
These test the hub, not desktop DNS or exit routing. LAN and exit are permissions only.
Five sequential small GETs measure HTTP latency, then one padded response checks whether
1152 extra bytes arrive. TCP may segment it; this cannot establish path MTU. Bridge checks
service TCP status once. On older hubs, use `status` and `services` or upgrade the hub.

Quality starts at 100 and subtracts HTTP failure percentage, one point per full 10 ms of
mean latency and one per full 5 ms of jitter (mean absolute difference between successive
replies). Minimum 0; all failed scores 0, one reply or unsupported is N/A. No ICMP packet
loss is inferred. HTTP probe loss counts missing or invalid small replies, not lost packets.
The transport is WireGuard/UDP or Nebula/UDP. Hub path requires a small reply: WireGuard
uses a direct UDP endpoint; Nebula uses the latest hostmap for the hub or its routed
next hop. `status` and diagnostics distinguish direct LAN (trusted preferred range),
  direct WAN (global unicast outside private and carrier-shared ranges), and relay.
  Missing or ambiguous evidence (including both remote and relay) is unknown.
This describes the hub, not traffic to other peers or the internet exit.

Each row includes the latest timings observed by `up`, not a new event per sample:
- **Reconnect** measures local tunnel setup after an automatic network-mode restart,
  from the restart decision after teardown to local setup, not a successful handshake.
- **Primary recovery** measures from the first missed or not-ready primary check to
  the first ready check during continuous validated LAN failover monitoring. Resolution
  is the existing 10-second poll interval; this is not failback time or exact downtime.

Initial starts, unobserved events and older samples show `?`. No extra probes are sent.
The last 12 samples per tunnel/device are stored in `diagnostics-*.json` (0600) beside
Bridge preferences under `${XDG_CONFIG_HOME:-$HOME/.config}/transwarp/`. Delete to clear.
RX/TX include all traffic on that tunnel device. Rates need consecutive samples on the
same running interface within five minutes, without counter resets. `?` means unavailable.

### Adaptive start (optional, Linux CLI)

Use only for workloads aimed at the **common hub**. WireGuard and Nebula have
**different peer sets**; use `sudo transwarp up NAME` for peer-specific work.
Adaptive never changes a routing selection, takes over a running tunnel, or
tries the other profile after refusal. It is not a daemon or failover mode.

1. Pick two existing, trusted enrollments, one per protocol. Both need ordinary
   fixed Away split with `--refresh` (less than 24 hours old). If not already
   configured, review the Smart Routing instructions above: while manually
   connected, preview `sudo transwarp routing NAME away --refresh`, then add
   `--apply` only if that is your intended policy. Reconnect to use it.
2. On the same network, manually run `sudo transwarp up NAME` for each in turn.
   In a second terminal run `sudo transwarp diagnostics --adaptive` (append
   `--download` on **both** for bulk; 10 MB per tunnel). Finish any transfers
   and stop the foreground tunnel normally before starting the next one.
3. Once fully disconnected, explicitly confirm both enrollments belong to the
   same trusted cluster and start one tunnel, for example:

   ```sh
   sudo transwarp adaptive laptop-wg laptop-neb balanced --same-cluster
   ```

There is no common enrollment CA field. Each invocation pairs the named
identities for this start only; the two tunnel-bound directories must also
report the same hub name, address and WireGuard public key, matching the WG
peer and the Nebula hub lighthouse mapping. Both need peering, matching LAN
permissions, routes, expiry and filtered DNS, and no exit or admin grant. Special
Shields profiles, service grants, custom certificate groups, sites, failover,
travel, auto and trusted modes aren't candidates. The selected tunnel checks
its live directory again during ordinary startup. The other profile's grants
cannot be rechecked live while disconnected.

Only explicit adaptive diagnostics supply evidence: at least two of five small
HTTP requests per tunnel within 15 minutes. NetworkManager connection UUID,
IPv4 gateway MAC, default routes and local addresses must remain identifiable
and match at measurement and start. Changes between checks that leave no visible
difference cannot be detected. No background tests or idle polling. Adaptive
records in `/run/transwarp` are boot-local, mode 0600, with measurements and
hashed identities, not raw keys, endpoints or SSIDs. Re-measure after profile,
routing or network changes. Missing or stale probes block adaptive start.

`balanced` minimizes mean RTT + 2 × jitter (ms) + 5 × HTTP failure percentage
points; `interactive` and `gaming` use 4 × jitter. `bulk` maximizes measured hub
download Mbps; without two downloads with ≤5% probe failures it retains the
incumbent. The first name is the initial choice. A challenger must improve on
the last successful choice for this pair, network and workload by **both** 20%
and 5 ms of cost (5 Mbps for bulk). The command reports its choice and why.

### Engineering: assisted wake and Viewscreen

With the tunnel up, `transwarp engineering` or `transwarp engineering refresh` fetches a
fresh snapshot. You see your requests; admins see all requests plus configured gofire,
Proxmox, UniFi and Pi-hole status. Older hubs report Engineering unavailable. Nothing
is cached, woken or opened by refresh.

```sh
transwarp devices                         # registered wake hosts
transwarp engineering request pc          # full LAN access; returns a pending ID
transwarp engineering refresh             # check actor, host, expiry and outcome
# On another admin device, choose ONE after reviewing the request:
transwarp engineering approve ID --confirm
transwarp engineering deny ID --confirm
```

The hub can notify the owner privately via Warp if configured. Approve in Transwarp,
not by replying to the message. Requests expire after five minutes. Approval asks the
hub to send one magic packet; `sent` does not mean the desktop is ready. Refresh for
`sent`, `denied` or `failed` before retrying. Direct `transwarp wake pc` is unchanged.

```sh
transwarp services                         # choose two exact visible service names
transwarp engineering viewscreen relay desktop           # already ready: check once
transwarp engineering viewscreen relay desktop --sent ID # your sent request; no second wake
transwarp engineering viewscreen relay desktop --wake pc # explicit direct wake instead
```

`relay` must be a manually registered `viewscreen` HTTPS origin (root only, no credentials,
query or fragment). For a separate relay, choose a service on the target desktop for
`desktop`, not the relay itself. After a wake the CLI polls Bridge for that service's TCP
readiness from the hub (60-second command limit; Ctrl-C cancels waiting, not a sent wake).
It rechecks both directory entries and any wake permission before opening `/?role=control`
with `xdg-open`. Add `--print` to print the URL instead (required as root); it still performs
any requested wake and readiness checks. Sign in to Viewscreen normally. No room, token
or server override is passed, and a successful handoff does not verify a remote session.

### As a service

```sh
sudo cp transwarp.service /etc/systemd/system/   # edit ExecStart for NAME / --exit
sudo systemctl enable --now transwarp
```

### Shields and admin

Use an active admin tunnel. `devices` shows your access; `admin clients` shows effective flags,
profile, service grants and expiration times. Legacy admins without a deadline are permanent.
Keep a separate tested operator login before changing access. Older hubs remain readable;
profile writes and `admin history` require `self.shields=true`. No automatic migration.

```sh
transwarp admin clients
transwarp admin history                         # latest 50, newest first, no local log
transwarp services                              # exact, case-sensitive service names
transwarp admin add tablet --profile guest --service-grants Files    # preview
transwarp admin add tablet --profile guest --service-grants Files --apply
transwarp admin set tablet --profile crew --service-grants Files,Music
transwarp admin set tablet --profile crew --service-grants Files,Music --apply
transwarp admin set laptop --profile captain --admin-ttl 1h          # preview
transwarp admin renew tablet --ttl 12h          # issues a new one-time code immediately
transwarp admin revoke tablet                   # immediate; use another admin
```

Profile changes preview by default; `--apply` prints the preview and writes. Grants replace the
entire list; omitted means none for limited profiles. Never combine profiles with legacy access
flags or groups. Renew and re-enroll after route changes. Do not renew, revoke or change your
own client from its tunnel. `renew` is for enrollment, not extending captain privileges.

- `officer`: all services, LAN, internet exit and WireGuard peers. `captain` adds admin for
  `15m` (default), `1h` or `8h`, then has officer access. Only these profiles can use `--nebula`;
  Nebula peer reachability depends on separate firewall rules, not the WireGuard peers flag.
- WireGuard only: `crew`, `systems`, `iot` and `guest` see approved services; `civilian` also gets
  internet exit. Guest enrollment defaults to 24h and cannot exceed it. `--guest` is shorthand
  for `--profile guest`, including preview. Service names filter the directory, not arbitrary URLs.
  The hub can allow a registered TCP port on a validated IPv4 host on an advertised LAN; a `/32`
  route alone grants no ports. This does not restrict direct local access outside the tunnel.

Legacy commands (no Shields preview):

```sh
transwarp admin clients
transwarp admin add NAME [--nebula] [--lan] [--exit] [--peers] [--admin] [--groups a,b] [--ttl 90d]
transwarp admin set NAME --lan=false --exit=true --groups a,b
transwarp admin rules [add FROM TO PROTO PORT | rm ID]
transwarp admin wol [add NAME MAC [BROADCAST] | rm NAME]
transwarp admin services [add NAME URL [KIND] | rm NAME]
```

Join codes are printed to stdout only (never logged); treat that output as a secret.

## Offline recovery — keep a copy with the binary

1. Before changing access, keep local console access, a separate hub operator login and a verified
   binary. While the profile is not being renewed, run `sudo transwarp backup NAME /media/offline/NAME.tw`.
   Repeat for each client. Use a long unique passphrase (minimum 12 bytes), prompted without echo
   or supplied on stdin. Store it separately. The 0600 archive contains the local configuration **and
   private key**, encrypted with AES-256-GCM and PBKDF2-SHA256. No hub policy, history or service unit
   is included. Existing archives are never overwritten. Refresh backups after re-enrollment.
2. If locked out, use the console. Stop the service or foreground process before recovery; avoid
   running two machines with the same identity. On a trusted offline machine, run
   `sudo transwarp restore /media/offline/NAME.tw`. Restore authenticates the archive and refuses
   existing profile directories. Preserve any existing directory in protected root-only storage
   before retrying. Do not restore keys suspected of compromise.
3. Run `sudo transwarp profiles` and `sudo transwarp check NAME` (also `--exit hub` if intended).
   Check configured addresses, prefixes, DNS reachability by prefix, IPv6 and exit eligibility.
   These commands do not connect. They cannot verify live routing, firewall, DNS resolution, leaks,
   expiry enforcement or revocation. Without an exit, non-mesh defaults remain local. With an exit,
   IPv6 internet may be unavailable and specific local routes can still win. Only `.mesh` DNS is
   assigned to the link; other queries may use local resolvers.
4. A backup cannot undo revocation or extend a deadline. For stale, lost or compromised credentials,
   use another admin or the local hub operator to revoke if needed and issue a fresh enrollment.
   Use `sudo transwarp enroll -` on a trusted LAN. Reconnect only after verifying the intended
   permissions; check `devices`, `services` and `admin history` when authorized.

## Build

```sh
make test   # go vet + go test -race
make dist   # dist/transwarp-<ver>-linux-{amd64,arm64}.tar.gz + SHA256SUMS (static, CGO_ENABLED=0)
```

Go 1.27.4 (`mise exec go@1.27.4`). Not done yet: the `wss://` relay rung of the WireGuard endpoint ladder
(UDP rungs only), dynamic WG peer discovery, tray UI, macOS/Windows.
