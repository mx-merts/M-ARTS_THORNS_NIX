# SKIN

The network membrane of THORNS: five layers between this computer (YOU) and the INTERNET,
each in one of three modes. Written in Rust, no dependencies except `libc`.

| Mode | What passes |
| --- | --- |
| **SEAL** | only the tunnel (WARP). Every boot starts here |
| **SEVER** | for other VPNs and tools: WARP is off and everything may use the network, except the guarded programs, if there are any: these only through a tunnel |
| **ROT** | everything. All layers together ask first and seal themselves after 30 minutes |

| Layer | Short | SEAL | SEVER | ROT |
| --- | --- | --- | --- | --- |
| IDENTITY | ID | random MAC address, no hostname | same | real MAC address and hostname |
| LAN | LAN | gateway only; open in a known network | open; guarded programs as in SEAL | open |
| DNS | DNS | encrypted (`dnscrypt-proxy`); ports 53 and 853 closed outside the tunnel | the names of the computer as in SEAL; a tool may use a DNS of its own | the DNS of the network, plain |
| KILLSWITCH | KS | only WARP and encrypted DNS leave beside the tunnel | guarded programs only through a tunnel, everything else free | off |
| TUNNEL | TUN | WARP | WARP off; whichever tunnel comes is left alone | WARP off |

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

sudo SKIN SEAL            # everything closed, WARP on; ends the VPNs of NetworkManager
sudo SKIN SEVER           # WARP off, VPNs and tools free, guarded programs only through a tunnel
sudo SKIN ROT             # everything open for 30 minutes
sudo SKIN ROT TUN KS      # only these layers, no timer
sudo SKIN TRUST           # this Wi-Fi is home: LAN stays open (DISTRUST: not any more)
```

## Reading the screen

```
 YOU
  │  LAYER        MODE   NOW                DETAIL              HELD
  ●  KILLSWITCH   SEAL   ARMED              TUNNEL ONLY           12
  ✖  TUNNEL       SEVER  PROTON0            WARP OFF               -
  ┊
 INTERNET : OPEN
 GUARDED  : OPEN  FIREFOX, QBITTORRENT
```

- `●` SEAL, and it works. `✖` anything else: green SEAL, yellow SEVER, red ROT or broken.
- `│` all layers are in the same mode, `┊` they are not.
- NOW is what the watcher saw, not what was asked for. HELD: packets refused.
- `OPEN, REAL ADDRESS`: no tunnel carries the internet, and what is not guarded goes out as
  it is. GUARDED (only while KILLSWITCH is in SEVER): `OPEN`, `CLOSED, NO TUNNEL`, or
  `NOT GUARDED`: a program was started past SKIN. `NOBODY GUARDED`: the list is empty.
- `NOT SEALED`: a layer is in SEAL and does not work. `NOT WATCHED`: `skin-watch` is down;
  the rules stay in the kernel.

`SKIN LIVE` runs as the user. A command that changes something goes through `sudo`, so the
password is asked for then. While it is closed nothing runs.

## Other VPNs and network tools

```bash
sudo SKIN SEVER      # then start the VPN or the tool as usual
sudo SKIN SEAL       # afterwards
```

There is no list and nothing to announce. SKIN ends WARP once (while it is connected its own
firewall holds every other tool) and then touches no route, no rule and no service of anybody.
A tunnel may connect, change its server, fall and come back as often as it likes.

**What stays closed**: the guarded programs outside a tunnel, plain DNS of the computer itself
(`systemd-resolved`), incoming connections; the MAC address and the hostname stay masked.

**What does not**: everything else goes out with the real address as long as no tunnel stands,
and again when it falls. That is the difference to SEAL, and the price for tools that work.

**DNS keeps up.** `dnscrypt-proxy` holds its connections open, and when a tunnel begins or ends
they stay on the way that is gone: names got no answer for up to minutes, and WARP could not
connect, because it asks for a name first. SKIN cuts exactly these (`ss -K`) as soon as the way
changes. Nothing is started again and the cache stays.

### Guarded programs

The laptop of this repository guards nobody (`programs.skin.guarded = { }` in `hosts/portable`):
in SEVER Firefox and qBittorrent go out with the real address too, until a tunnel stands. Without
that line the module guards these two:

| | no tunnel | a tunnel stands |
| --- | --- | --- |
| Firefox, qBittorrent | router only (and the devices of a known network) | through the tunnel |
| everything else | free | free |

- A tunnel is known by its kind (`tun`, `wireguard`, `amneziawg`, `ovpn`), never by its name.
- SKIN cannot see whether a tunnel hides the address. One that does not, or a proxy on this
  computer that the program is told to use, shows the address that it uses itself.
- A tool that makes no interface (some IPsec VPNs, tools that only change packets) opens nothing for them.
  `sudo SKIN ROT KS` lets them out too, `sudo SKIN SEVER KS` holds them again.
- The list is `programs.skin.guarded` (Nix): the name of the command, the real program and the
  name of its `.desktop` file. `{ }` guards nobody.

```nix
programs.skin.guarded.thunderbird.program = "${pkgs.thunderbird}/bin/thunderbird";
```

(One entry of your own replaces the two from the start: write them down as well.)

**How it works.** The command `firefox` is a small wrapper: it starts the program in a group of
its own (`app-guard.slice` of the user), whether from the menu, a link or a terminal, and one
rule of the firewall holds that group. The program waits until the rule for exactly this group
is loaded, and otherwise does not start (`FIREFOX NOT STARTED`). A program that was started
past the wrapper (by its full path, or before there was one) is out of reach: `SKIN SEVER`
refuses until it is closed (`CLOSE FIRST`), and one that comes later is told within seconds
(`NOT GUARDED`).

**SEAL needs none of this**: there everybody goes through WARP. A VPN that tries in SEAL gets
nowhere, and WARP does not notice: its way has rules of its own (`ip rule`: 733, 734;
`ip route show table 7733`), also when a VPN has died and left its default route behind.

## Login page (cafe, hotel)

```bash
sudo SKIN SEVER
sudo SKIN LOGIN      # Firefox with a profile of its own, which is thrown away
sudo SKIN SEAL
```

This Firefox reaches the network without a tunnel and with the DNS of the network, for 10
minutes at most. The MAC address stays the masked one.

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
-tunap | grep warp-svc` shows the new one; it belongs into `programs.skin.tunnel.servers`.
Until then: `sudo SKIN ROT KS`. A line that SKIN does not understand is
left out and shown in `SKIN KS` as `BAD LINE`.

## Settings (`programs.skin`)

`knownNetworks`, `guarded`, `tunnel.interface`, `tunnel.servers`, `tunnel.checks`,
`dnsServers`. They become `/etc/skin/skin.conf`.

## The watcher

`skin-watch` sleeps until something changes: the kernel (interfaces, routes, nft tables),
NetworkManager (connections, VPNs), files (commands of SKIN, SPINE PANIC) and the group
of the guarded programs. It looks at least every 15 seconds, and every 3 while WARP is missing
in SEAL. It

- loads the rules before the network comes up, and again within a moment if they disappear;
- in SEAL reconnects WARP after 30, 90 and 210 seconds, then every 5 minutes (`TUNNEL KICKED`);
- keeps the way of WARP in SEAL, and follows the network with it;
- in SEVER says which tunnel begins and ends to carry the internet, and which guarded program is
  out of reach;
- cuts the connections of `dnscrypt-proxy` that a tunnel has left behind;
- tries DNS every 30 seconds;
- tells SPINE PANIC whether the tunnel stands (`/run/skin/tunnel`); during PANIC it reports
  no outage;
- writes what it saw to `/run/skin/live`, from which every screen is made.

Notifications: `TUNNEL LOST` (15 s without WARP), `TUNNEL STILL LOST` (5 min), `TUNNEL BACK`,
`DNS LOST` / `DNS BACK`, `KILLSWITCH FAILED` / `KILLSWITCH BACK`, `UNKNOWN NETWORK`, `ROT EXPIRED`,
`TUNNEL NOT UP YET` (`SKIN SEAL` waited 30 seconds for WARP; the watcher goes on, just wait),
`HELD BY SPINE PANIC`, `SETTINGS NOT UNDERSTOOD`, `TUNNEL ...` / `... ENDED` (SEVER),
`NOT GUARDED`, `... NOT STARTED`, and every change of a mode.

## Files

| File | What |
| --- | --- |
| `default.nix`, `package.nix` | NixOS module and package |
| `source/src/main.rs` | commands |
| `source/src/model.rs`, `state.rs` | layers and modes; files in `/run/skin` and `/var/lib/skin`; log |
| `source/src/conf.rs` | settings |
| `source/src/guard.rs` | guarded programs |
| `source/src/firewall.rs` | the table `inet skin` |
| `source/src/held.rs` | what was refused |
| `source/src/launch.rs` | SKIN LOGIN |
| `source/src/layers.rs` | steps from one mode to another |
| `source/src/net.rs` | network, WARP, tunnels, DNS |
| `source/src/route.rs` | who carries the internet; the way of WARP |
| `source/src/events.rs`, `watch.rs` | what wakes the watcher; the watcher |
| `source/src/facts.rs` | what the watcher saw |
| `source/src/screen.rs`, `tui.rs`, `paint.rs` | screens, live screen, colors |
| `source/src/notify.rs` | notifications |
| `source/src/sys.rs` | files, commands with a time limit, time |

## Limits

- Closing closes the firewall first and waits for WARP afterwards. Interrupted in between
  (Ctrl+C), the kill switch is shut; `sudo SKIN SEAL` once more does the rest.
- TUNNEL starts and stops only WARP. Other VPNs are started by their own app, and only SEAL
  ends them, if they belong to NetworkManager.
- What a guarded program starts itself (a file opened from Firefox) belongs to its group and is
  held like it.
- A guarded program is known by its command. Another copy of it (Flatpak, a second package) is
  seen as `NOT GUARDED`, not held.
- A known network is known by its Wi-Fi name; Ethernet is always unknown.
- The rules know the user behind a refused packet, not the program.
- Root can do anything, past SKIN too.
- The log (`/var/lib/skin/log`, 128 KB) holds no names of networks.
