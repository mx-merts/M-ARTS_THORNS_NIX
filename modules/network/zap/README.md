# ZAP

Gets through a network that blocks by looking into the traffic (DPI). Two ways, told apart by
what is in the book:

- **WARP.** The tunnel itself is brought through. SKIN stays in **SEAL**: everything is hidden
  as always, Firefox and qBittorrent work. This is the one to reach for first.
- **Sites.** Single sites without a tunnel, with the **real address**. ZAP takes SKIN to
  **SEVER** for it and back to SEAL afterwards.

The work is done by [zapret2](https://github.com/bol-van/zapret2); ZAP finds out how, keeps it
in a book and switches it on and off. Written in Rust, no dependencies except `libc`.

## Commands

Small letters work too (`sudo zap on`).

```bash
sudo ZAP FIND WARP                   # how does WARP get through here? SKIN stays in SEAL
sudo ZAP ON                          # WARP if it is in the book (hidden), otherwise the sites
sudo ZAP OFF                         # nothing is changed any more, back to SEAL

sudo ZAP FIND https://example.org    # 3 to 7 strategies for one site; SEVER only while it looks
sudo ZAP ON SITES                    # the sites alone, with the real address
sudo ZAP REPORT                      # what does this network block, and how?

ZAP                                  # state
ZAP LIVE                             # the same screen, live, with a line for commands
ZAP BOOK [SITE]                      # the strategies
sudo ZAP DROP example.org            # takes a site (or WARP) out of the book
sudo ZAP FIND example.org DEEP       # the whole catalogue of blockcheck2, can take hours
```

## WARP through a blocking network

WARP speaks MASQUE, by default over QUIC (UDP 443). Where that is blocked, it can speak the same
over HTTP/2: TCP 443, a connection like any other HTTPS. To that one the strategies apply, and
SKIN already lets WARP's servers out in SEAL, so the kill switch never opens.

`sudo ZAP FIND WARP` goes step by step, the cheapest first, and writes every step to
`/var/lib/zap/find-warp.log`:

1. WARP as it is. If it connects and carries, nothing is needed.
2. WARP over TCP (h2-only). If the usual server (162.159.198.2) is shut, another of the same
   network is tried.
3. WARP over TCP with one strategy after the other, until 3 to 7 open the tunnel.

"Connected" is not enough for ZAP: it fetches 1 MB through the tunnel, because some blockers let
a connection begin and freeze it after 16 KB. If the first server refuses, two others are asked.

Found, it goes into the book as `warp`. `sudo ZAP ON` then connects WARP through it and, if that
needs it, closes SKIN around the tunnel. The strategy that works moves to the top.

The first strategies of the list put a decoy before the connection that is no TLS (a question of
STUN, a request of HTTP): the blocker takes the connection for something else. WARP's server
throws the decoy away. The log says for each one how many packets left the computer (`SENT 16`);
`SENT 0` would mean that something here holds them, not the network.

While ZAP holds WARP open it borrows two of WARP's settings (`masque-options`, and `endpoint` if
the usual server is shut). `sudo ZAP OFF` gives them back; so does the boot service `zap-back`,
in case the computer went down with ZAP on. `ZAP FIND WARP` never opens SKIN: in SEAL there is no
internet while it looks, and only WARP's servers see the computer, as always.

`sudo ZAP REPORT` tests whether WARP is blocked by address, by name or by the kind of traffic, and
writes it to `/var/lib/zap/report`. This part works in SEAL. For Proton and the sites it needs
SEVER for half a minute (the real address) and asks first. `CERTIFICATE BY` shows who has signed
what comes back: a network that opens every TLS connection on the way shows its own name there.

If WARP does not connect after `sudo ZAP OFF`, the internet stays closed
(safe, nothing leaks) and ZAP asks: stay sealed, or SEVER with the real address.

## Sites

A blocker reads the name of the site in the first packet of a connection. A strategy cuts,
reorders or doubles this packet so that the blocker does not see the name and the site still
understands it.

`blockcheck2` knows about 9,300 strategies for one site; with 3 seconds each that is hours. ZAP
gives it a short list of 48 far apart from one another (`source/strategies.txt`) and stops at
seven that opened the site three times in a row. `ZAP FIND WARP` tries its own list first
(`source/warp.txt`: decoys that are no TLS, which open WARP where every TLS trick fails), then
the short one.

`sudo ZAP ON` with sites in the book takes SKIN from SEAL to SEVER and tries each site.
`sudo ZAP OFF` goes back to SEAL. ZAP marks that it was the one who moved SKIN (`SEVER, BY ZAP`
on the screen); it brings SKIN back only from where it took it, and leaves a mix of modes made
by hand alone.

## What it does to the network

- One nftables table of its own, `ip zap`. The first 16 packets of a connection to port 443 go
  to `nfqws2`; whatever belongs to no entry of the book passes unchanged. For WARP it goes by
  the servers' addresses, for a site by its name.
- It stands behind SKIN and SPINE PANIC: what they refuse never gets to it, and what it sends
  has to pass them as well. Tunnels and the local network are left alone.
- If `nfqws2` crashes, the packets pass unchanged, and systemd starts it again.
- `zap.service` runs without root, with the rights for the firewall and raw packets only.
- During SPINE PANIC `ZAP OFF` leaves SKIN and WARP as they are and says to run it once more
  later.

## Reading the screen

```
 STATE    : ON, FOR WARP                NETWORK  : enp4s0
 SINCE    : 16:40                       SKIN     : SEAL

 YOU
  │  SITE                           BOOK   NOW           CHECKED
  ●  WARP                           7      CONNECTED     16:41
  │
 INTERNET : THROUGH WARP
```

- `ON, FOR WARP` / `THROUGH WARP`: the tunnel is up through ZAP, everything is hidden.
- `ON` with sites: SEVER, the real address; `ON, WITHOUT EFFECT`: another tunnel carries all.
- `ENDED, NOW: sudo ZAP OFF`: it was killed, not switched off — WARP's settings are not back yet.
- `GUARDED ... HELD BY SKIN`: in SEVER these go out only through a tunnel. For Firefox:
  `sudo SKIN ROT TUN KS` (then **everything** leaves with the real address), back `sudo SKIN SEAL`.

## The book

`/var/lib/zap/book`, written by root only, not in git. zapret2 has no such book, only arguments.
A site's strategies go under its orchestrator `circular`: it begins with the first and takes the
next when the site failed three times within a minute, so a site can need a few tries. `warp` is
no site: it goes by address, keeps only the strategy that works, and `ZAP ON` moves that to the
top. Only known functions with plain arguments get into the book, never Lua code.

## Limits

- A site is many names: `discord.com` alone is not enough for Discord (`discord.gg`, ...). What
  is below a name belongs to it (`cdn.example.org`).
- IPv4 only. HTTP/3 (QUIC, UDP) is not touched.
- The book belongs to no network: what works at home may not work at school. Then search again.
- Blocked by address (no server answers over TCP): only a tunnel helps, and ZAP cannot make one
  where WARP's whole network is shut. `ZAP REPORT` says which it is.
- A network that opens every TLS connection itself (with a certificate of its own, like that of a
  school) is hard to get past: the decoys help only if it then lets the connection alone.

## If something is wrong

```bash
sudo ZAP OFF                        # first; gives WARP its settings back and seals
sudo systemctl stop zap             # the service alone
sudo nft delete table ip zap        # the rules alone
journalctl -u zap -b                # what nfqws2 said
cat /var/lib/zap/find-warp.log      # the last ZAP FIND WARP, step by step
cat /var/lib/zap/report             # the last ZAP REPORT
```

## Files

| File | What |
| --- | --- |
| `default.nix`, `package.nix` | NixOS module (`programs.zap.enable`), package, `zap-back` |
| `source/strategies.txt`, `warp.txt` | the short list for sites, and the one for WARP |
| `source/src/main.rs` | commands |
| `source/src/site.rs`, `book.rs` | links; the book and the arguments of nfqws2 |
| `source/src/find.rs` | the search for a site |
| `source/src/hunt.rs` | the search for WARP |
| `source/src/warp.rs` | WARP over TCP: its settings, states, the TLS probe |
| `source/src/switch.rs` | ON, OFF, BACK |
| `source/src/report.rs` | ZAP REPORT |
| `source/src/run.rs` | the service and the firewall |
| `source/src/skin.rs` | reads SKIN, and asks it for SEAL / SEVER |
| `source/src/screen.rs`, `tui.rs`, `paint.rs` | screens, live screen, colors |
| `source/src/sys.rs` | files, commands with a time limit, time |

Tests: `cd source && cargo test` (41 tests).
