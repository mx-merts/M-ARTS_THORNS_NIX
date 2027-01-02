# ZAP

Gets through a network that blocks by looking into the traffic (DPI). Two ways, told apart by
what is in the book:

- **WARP.** The tunnel itself is brought through. SKIN stays in **SEAL**: everything is hidden
  as always, Firefox and qBittorrent work. This is the one to reach for first.
- **Sites.** Whatever is blocked, without a tunnel and with the **real address**: sites, the
  other names that their pages need, programs. Nothing has to be searched first, ZAP learns while
  the internet is used. It takes SKIN to **SEVER** for it and back to SEAL afterwards.

The work is done by [zapret2](https://github.com/bol-van/zapret2); ZAP finds out how, keeps it
in a book and switches it on and off. Written in Rust, no dependencies except `libc`.

## Commands

Small letters work too (`sudo zap on`).

```bash
sudo ZAP FIND WARP                   # how does WARP get through here? SKIN stays in SEAL
sudo ZAP ON                          # WARP if it is in the book (hidden), otherwise the sites
sudo ZAP OFF                         # nothing is changed any more, back to SEAL

sudo ZAP ON SITES                    # everything that is blocked, with the real address
sudo ZAP FIND https://example.org    # 3 to 7 strategies for one site; SEVER only while it looks
sudo ZAP REPORT                      # what does this network block, and how?

ZAP                                  # state
ZAP LIVE                             # the same screen, live, with a line for commands
ZAP BOOK [SITE]                      # the strategies
ZAP LEARNED                          # the blocked names it has found out by itself
sudo ZAP DROP example.org            # takes a site (or WARP) out of the book and out of LEARNED
sudo ZAP DROP LEARNED                # forgets all names it has learned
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

`sudo ZAP ON SITES` is all it takes, with an empty book too. **If a page opens badly or not at
all, load it again, two to four times.** What happens meanwhile:

1. Every name that is not in the book is only watched. What opens by itself is left as it is.
2. A name whose connections are cut (RST) or get no answer, twice within five minutes, is learned
   (`/var/lib/zap/learned`), with everything below it. So the server that the CSS comes from, and
   the names a program uses, need not be known.
3. A learned name goes through up to five strategies, one failure each, until it opens: first
   those of the book that work for most sites, then `source/general.txt`. It stays with the one
   that works until that fails twice within a minute. The next new name begins with what has
   worked last, so it takes fewer tries.
4. At the end stands a strategy that changes nothing. A name that got there by mistake (a server
   that was down, a bad connection) opens again that way.

It goes by name and not by program, so it works for everything that speaks TLS over TCP: browsers,
Discord, game launchers. When the network changes, the strategies move on by themselves. Banks and
offices (`source/never.txt`) are never learned.

`sudo ZAP FIND` is for what stays closed after that. `blockcheck2` knows about 9,300 strategies for
one site; with 3 seconds each that is hours. ZAP gives it a short list of 48 far apart from one
another (`source/strategies.txt`) and stops at seven that opened the site three times in a row. `ZAP
FIND WARP` tries its own list first (`source/warp.txt`: decoys that are no TLS, which open WARP
where every TLS trick fails), then the short one.

`sudo ZAP ON` with sites in the book takes SKIN from SEAL to SEVER and tries each site. With an
empty book only `ZAP ON SITES` does that, never `ZAP ON`. If WARP does not get through, `ZAP ON`
asks whether it shall be the sites. `sudo ZAP OFF` goes back to SEAL. ZAP marks that it was the one
who moved SKIN (`SEVER, BY ZAP` on the screen); it brings SKIN back only from where it took it, and
leaves a mix of modes made by hand alone.

## What it does to the network

- One nftables table of its own, `ip zap`. The first 16 packets of a connection to port 443 go
  to `nfqws2`; whatever is neither in the book nor learned passes unchanged. For WARP it goes by
  the servers' addresses, for a site by its name. For the sites also ports 2053, 2083, 2087, 2096
  and 8443, the other ones that Cloudflare has for TLS.
- Only for the sites: QUIC (UDP 443) is dropped for the names of the book and the learned ones, so
  that the program takes TCP, where the strategies are. Other names keep it.
- Only for the sites, and only where the network has IPv4: a second table, `ip6 zap`, refuses
  these ports over IPv6. Programs then take IPv4 at once. Without that a blocked site with an
  IPv6 address would stay closed. It also counts for a device of the own network that has a
  public IPv6 address, and a site without any IPv4 address is closed meanwhile.
- It stands behind SKIN and SPINE PANIC: what they refuse never gets to it, and what it sends
  has to pass them as well. Tunnels and the local network are left alone.
- If `nfqws2` crashes, the packets pass unchanged, and systemd starts it again.
- `zap.service` runs without root, with the rights for the firewall and raw packets only. The one
  file it may write into is `/var/lib/zap/learned`; what is no name in it is thrown out at every
  start.
- During SPINE PANIC `ZAP OFF` leaves SKIN and WARP as they are and says to run it once more
  later.

## Reading the screen

```
 STATE    : ON, FOR WARP                NETWORK  : enp4s0
 SINCE    : 16:40                       SKIN     : SEAL

 YOU
  │  SITE                           BOOK   NOW           CHECKED
  ●  WARP                           7      CONNECTED     16:41
  ●  ALL OTHERS                     12     THROUGH WARP
  │
 INTERNET : THROUGH WARP
```

- `ON, FOR WARP` / `THROUGH WARP`: the tunnel is up through ZAP, everything is hidden.
- `ALL OTHERS`: how many names it has learned. `LEARNS`: it is at it (only for the sites).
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

- Only what speaks TLS over TCP. Not: games and calls over UDP, plain HTTP, other ports.
- It sees that a connection is cut, not what a page looks like. A blocker that lets a connection
  begin and freezes it after 16 KB, or that answers with a page of its own, teaches it nothing.
- `learned` says which blocked names were used. It is not in git and only on this disk, like the
  book. `sudo ZAP DROP LEARNED` empties it.
- On a very bad connection (30% of the packets lost, in the lab) it learns a wrong name now and
  then, and gives up a connection sooner than without ZAP: after three repeats.
- Whether the network has IPv4 is looked at when ZAP goes on. If that changes, or IPv4 came later
  than ZAP: `ZAP ON SITES` once more.
- The book belongs to no network: what works at home may not work at school. Then search again.
- Blocked by address (no server answers over TCP): only a tunnel helps, and ZAP cannot make one
  where WARP's whole network is shut. `ZAP REPORT` says which it is.
- A network that opens every TLS connection itself (with a certificate of its own, like that of a
  school) is hard to get past: the decoys help only if it then lets the connection alone.

## If something is wrong

```bash
sudo ZAP OFF                        # first; gives WARP its settings back and seals
sudo systemctl stop zap             # the service alone
sudo nft delete table ip zap        # the rules alone (and: table ip6 zap)
journalctl -u zap -b                # what nfqws2 said
cat /var/lib/zap/find-warp.log      # the last ZAP FIND WARP, step by step
cat /var/lib/zap/report             # the last ZAP REPORT
```

## Files

| File | What |
| --- | --- |
| `default.nix`, `package.nix` | NixOS module (`programs.zap.enable`), package, `zap-back` |
| `source/strategies.txt`, `warp.txt` | the short list for sites, and the one for WARP |
| `source/general.txt`, `never.txt` | what is tried on a learned name; what is never learned |
| `source/src/main.rs` | commands |
| `source/src/site.rs`, `book.rs` | links; the book and the arguments of nfqws2 |
| `source/src/learn.rs`, `zap.lua` | learning what is blocked, and which strategy comes next |
| `source/lua_test.lua` | tries `zap.lua` with the real `circular`; part of `cargo test` |
| `source/src/find.rs` | the search for a site |
| `source/src/hunt.rs` | the search for WARP |
| `source/src/warp.rs` | WARP over TCP: its settings, states, the TLS probe |
| `source/src/switch.rs` | ON, OFF, BACK |
| `source/src/report.rs` | ZAP REPORT |
| `source/src/run.rs` | the service and the firewall |
| `source/src/skin.rs` | reads SKIN, and asks it for SEAL / SEVER |
| `source/src/screen.rs`, `tui.rs`, `paint.rs` | screens, live screen, colors |
| `source/src/sys.rs` | files, commands with a time limit, time |

Tests: `cd source && cargo test` (52 tests, in every rebuild). The one of `zap.lua` needs `luajit`
and `ZAP_ZAPRET2=<zapret2>/share/zapret2`; without the second it is skipped. A rebuild has both.
