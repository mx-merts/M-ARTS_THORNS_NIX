# SKIN

The network membrane of THORNS: five layers between this computer (YOU) and the INTERNET,
each in one of three modes. Written in Rust, no dependencies except `libc`.

| Mode | What passes |
| --- | --- |
| **SEAL** | only the tunnel (WARP). Every boot starts here |
| **SEVER** | like SEAL, plus what is on the exception list |
| **ROT** | everything. All layers together ask first and seal themselves after 30 minutes |

| Layer | Short | SEAL | SEVER | ROT |
| --- | --- | --- | --- | --- |
| IDENTITY | ID | random MAC address, no hostname | same | real MAC address and hostname |
| LAN | LAN | gateway only; open in a known network | plus the local addresses on the list | open |
| DNS | DNS | encrypted (`dnscrypt-proxy`); ports 53 and 853 closed outside the tunnel | plus DNS servers on the list | the DNS of the network, plain |
| KILLSWITCH | KS | only WARP and encrypted DNS leave beside the tunnel | plus the list | off |
| TUNNEL | TUN | WARP | WARP, which steps aside while an exception needs the way | off |

Incoming connections are never opened, in no mode. SKIN changes no table of nftables except
its own (`inet skin`).

## Commands

Small letters work too (`sudo skin sever tun`).

```bash
SKIN                      # state
SKIN KS                   # one layer
SKIN LIVE                 # the same screen, live, with a line for commands
SKIN LOG                  # what was done and what happened
SKIN HELD                 # what was refused: where to, which port, which user
SKIN EXCEPT               # exceptions

sudo SKIN SEAL            # everything closed; ends a VPN of the list too
sudo SKIN SEVER           # closed, except the exceptions
sudo SKIN ROT             # everything open for 30 minutes
sudo SKIN ROT TUN KS      # only these layers, no timer
sudo SKIN TRUST           # this Wi-Fi is home: LAN stays open (DISTRUST: not any more)
```

## Reading the screen

```
 YOU
  │  LAYER        MODE   NOW                DETAIL              HELD
  ●  KILLSWITCH   SEAL   ARMED              TUNNEL ONLY           12
  ✖  TUNNEL       SEVER  WARP · MASQUE      UP 05:08               -
  ┊
 INTERNET : OPEN
```

- `●` SEAL, and it works. `✖` anything else: green SEAL, yellow SEVER, red ROT or broken.
- `│` all layers are in the same mode, `┊` they are not.
- NOW is what the watcher saw, not what was asked for. HELD: packets refused.
- `NOT SEALED`: a layer is in SEAL and does not work. `NOT WATCHED`: `skin-watch` is down;
  the rules stay in the kernel.

`SKIN LIVE` runs as the user. A command that changes something goes through `sudo`, so the
password is asked for then. While it is closed nothing runs.

## Something new needs the internet

SKIN knows no products, only five kinds of exception. They count in SEVER only.

| Kind | Example | WARP | Needs SEVER on |
| --- | --- | --- | --- |
| INTERFACE | `sudo SKIN EXCEPT ADD INTERFACE wg0` | steps aside while it carries the internet | TUN KS |
| ADDRESS | `sudo SKIN EXCEPT ADD ADDRESS 203.0.113.7 UDP 51820` | stays | KS (local address: LAN; port 53 or 853: DNS too) |
| SERVICE | `sudo SKIN EXCEPT ADD SERVICE x.service` | stays | TUN KS (own network: LAN too) |
| APP | `sudo SKIN EXCEPT ADD APP proton` | stays | TUN KS |
| PROGRAM | `sudo SKIN RUN steam` | steps aside while it runs | TUN KS |

1. `sudo SKIN SEVER`, start it.
2. It does not work? `SKIN HELD` shows what was refused, the newest first.
3. `sudo SKIN EXCEPT ADD 3` allows number 3. `sudo SKIN EXCEPT DEL 2` takes one back.

No rebuild is needed. The list is in `/var/lib/skin/exceptions` (this machine only); what
should come along with the configuration goes into `programs.skin.exceptions`.

An APP is a program with a window, known by the name of its `.desktop` file; while it is open
a part of the name is enough. An APP or a SERVICE may run all day, so it does not move WARP:
with WARP up its traffic goes through WARP, and only what leaves outside the tunnel needs the
exception. What has to go out directly is started with `SKIN RUN`.

**Another VPN** needs up to three lines: its INTERFACE, its APP if it has a window, and its
SERVICE if it has a daemon of its own. Not the addresses of its servers: these three may try
any server, port and protocol except those of plain DNS (53, 853): for a server there add its
ADDRESS. VPNs of NetworkManager need no SERVICE (NetworkManager itself is
let out while an INTERFACE is on the list), WireGuard servers are found with `wg`.

**A tunnel is judged by what it carries**, not by its name or by being up: does the way to
the internet lead through it (`ip route get`)? Tailscale without an exit node, or an office
VPN for one network, is `LOCAL ONLY`, and WARP stays. When nothing comes in through a tunnel
for 60 seconds and no name is answered either, its server is dead: WARP comes back, and makes
room again when it answers or is connected anew.

**While a VPN connects** (NetworkManager starts one, a tunnel of the list asks for the
default route, or a dummy interface has taken it) WARP steps aside at once:
`PROTON0  CONNECTING`. Without any sign for 60 seconds (the app has died, or a password is
missing) WARP comes back, and makes room again when the VPN moves. When a VPN has ended WARP
comes back after 8 seconds (`PROTON0  GONE`). Until then everything else has no internet.
Sooner: `sudo SKIN SEVER`.

**WARP has a way of its own.** While it is wanted, rules of SKIN stand before those of VPNs
(`ip rule`: 733, 734 in SEAL, 7734 in SEVER; `ip route show table 7733`), so a VPN that tries
in SEAL, or one that has died and left its default route behind, cannot take WARP with it.

**Why WARP steps aside:** while it is connected its own firewall (`inet cloudflare-warp`,
policy drop) lets nothing but the own network pass beside the tunnel, and no rule of SKIN
can change that. So during a PROGRAM exception everything else has no internet.

**What an exception costs:** the network you are in sees that traffic. An APP that asks its
servers something while no tunnel stands does so with the real address, and a program of the
same user could pretend to be that app. Programs started by an
exempted program are exempt too. A program that hands its work to one that already runs
(a second Firefox window) is not: close it first.

## Proton VPN

`proton0` and the window of Proton (`proton.vpn.app.gtk`) are on the list from the start.

```bash
sudo SKIN SEVER      # then connect Proton as usual
```

Before Proton builds its tunnel it knocks at the server (TCP), and its own kill switch takes
the default route for that time. SKIN 0.3.0 refused the knock and Proton gave up with
"timeout" (26 Dec 2026). Now the window and NetworkManager may knock wherever they like, WARP
steps aside when it begins, and the kill switch stays shut for everything else. When Proton
ends WARP comes back after 8 seconds. Keep Proton's own kill switch off. In SEAL it may try
as long as it likes: nothing of it gets out beside WARP, and WARP goes on.

An endpoint stays allowed for 2 minutes after it was last seen (`/run/skin/vpn-endpoints`):
the app tears a connection down before it makes a new one.

## Login page (cafe, hotel)

```bash
sudo SKIN SEVER
sudo SKIN LOGIN      # Firefox with a profile of its own, which is thrown away
sudo SKIN SEAL
```

Only this Firefox reaches the network, with the DNS of the network, for 10 minutes at most.
All other programs wait. The MAC address stays the masked one.

## A network where WARP does not work

`sudo SKIN ROT TUN KS`: no tunnel, no kill switch. DNS stays encrypted, LAN and IDENTITY stay
closed. There is no timer; `KILLSWITCH STILL OFF` reminds after 30 minutes, then every hour.
Back: `sudo SKIN SEAL`.

## No internet, and SKIN does not help

```bash
SKIN                                 # the first row that is not green
SKIN HELD                            # what is refused
journalctl -u skin-watch -b          # the watcher
sudo journalctl -k -g skin-ks        # the same from the kernel, at most 10 lines a minute
ip rule; ip route get 1.1.1.1        # which tunnel has the way
sudo SKIN ROT KS                     # kill switch off
sudo nft delete table inet skin      # all rules away; the watcher brings them back at once
```

A reboot sets everything back to SEAL. When Cloudflare changes the addresses of WARP: `sudo ss
-tunap | grep warp-svc` shows the new one, `sudo SKIN EXCEPT ADD ADDRESS ...` helps at once in
SEVER, and `programs.skin.tunnel.servers` for good. A line that SKIN does not understand is
left out and shown in `SKIN KS` as `BAD LINE`.

## Settings (`programs.skin`)

`knownNetworks`, `exceptions`, `tunnel.interface`, `tunnel.servers`, `tunnel.checks`,
`dnsServers`. They become `/etc/skin/skin.conf`.

## The watcher

`skin-watch` sleeps until something changes: the kernel (interfaces, routes, nft tables),
NetworkManager (connections, VPNs), files (commands of SKIN, SPINE PANIC), a service or an app
of the list that starts. It looks at least
every 15 seconds, and every 3 while no tunnel stands. It

- loads the rules before the network comes up, and again within a moment if they disappear;
- reconnects WARP after 30, 90 and 210 seconds, then every 5 minutes (`TUNNEL KICKED`);
- keeps the way of WARP, and follows the network with it;
- tries DNS every 30 seconds;
- tells SPINE PANIC whether the tunnel stands (`/run/skin/tunnel`); during PANIC it reports
  no outage;
- writes what it saw to `/run/skin/live`, from which every screen is made.

Notifications: `TUNNEL LOST` (15 s without WARP), `TUNNEL STILL LOST` (5 min), `TUNNEL BACK`,
`DNS LOST` / `DNS BACK`, `KILLSWITCH FAILED` / `KILLSWITCH BACK`, `UNKNOWN NETWORK`, `ROT EXPIRED`,
`HELD BY SPINE PANIC`, `SETTINGS NOT UNDERSTOOD`, `... DOES NOT CONNECT` (a VPN without a sign for 60 s), `... DOES NOT ANSWER`, and every change of a mode.

## Files

| File | What |
| --- | --- |
| `default.nix`, `package.nix` | NixOS module and package |
| `source/src/main.rs` | commands |
| `source/src/model.rs`, `state.rs` | layers and modes; files in `/run/skin` and `/var/lib/skin`; log |
| `source/src/conf.rs` | settings |
| `source/src/except.rs` | exceptions |
| `source/src/firewall.rs` | the table `inet skin` |
| `source/src/held.rs` | what was refused |
| `source/src/launch.rs` | SKIN RUN, SKIN LOGIN |
| `source/src/layers.rs` | steps from one mode to another |
| `source/src/net.rs` | network, WARP, VPN, DNS |
| `source/src/route.rs` | who carries the internet; the way of WARP |
| `source/src/events.rs`, `watch.rs` | what wakes the watcher; the watcher |
| `source/src/facts.rs` | what the watcher saw |
| `source/src/screen.rs`, `tui.rs`, `paint.rs` | screens, live screen, colors |
| `source/src/notify.rs` | notifications |
| `source/src/sys.rs` | files, commands with a time limit, time |

## Limits

- Closing closes the firewall first and waits for WARP afterwards. Interrupted in between
  (Ctrl+C), the kill switch is shut; `sudo SKIN SEAL` once more does the rest.
- TUNNEL starts and stops only WARP. Other VPNs are started by their own app.
- A known network is known by its Wi-Fi name; Ethernet is always unknown.
- The rules know the user behind a refused packet, not the program.
- Root can do anything, past SKIN too.
- The log (`/var/lib/skin/log`, 128 KB) holds no names of networks.
