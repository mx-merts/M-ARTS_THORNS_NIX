# ZAP

Opens sites that the network blocks by looking into the traffic (DPI), without a tunnel. The
work is done by [zapret2](https://github.com/bol-van/zapret2); ZAP finds out how, keeps it in a
book and switches it on and off. Written in Rust, no dependencies except `libc`.

**It hides nothing.** The site and the provider see the real address. For privacy: WARP or
Proton (SKIN).

## Commands

Small letters work too (`sudo zap on`).

```bash
sudo SKIN SEVER                      # first: in SEAL everything goes through WARP
sudo ZAP FIND https://example.org    # looks for 3 to 7 strategies, asks, puts them into the book
sudo ZAP ON                          # on; tries every site of the book
sudo ZAP OFF                         # off; also after every boot

ZAP                                  # state
ZAP LIVE                             # the same screen, live, with a line for commands
ZAP BOOK                             # the strategies
sudo ZAP DROP example.org            # takes a site out of the book
sudo ZAP FIND example.org DEEP       # the whole catalogue of blockcheck2, can take hours
```

## Reading the screen

```
 STATE    : ON                          NETWORK  : enp4s0
 SINCE    : 16:40                       SKIN     : SEVER

 YOU
  │  SITE                           BOOK   NOW           CHECKED
  ●  example.org                    7      OPENS         16:41
  │
 INTERNET : OPEN, REAL ADDRESS
 GUARDED  : HELD BY SKIN  FIREFOX, QBITTORRENT
```

- NOW is what the last try said, not what was asked for. BOOK: how many strategies.
- `ON, WITHOUT EFFECT`: a tunnel carries everything, or SKIN lets nothing out beside it.
- `HELD BY SKIN`: these programs only go out through a tunnel. ZAP is none, so they stay shut.
  For Firefox: `sudo SKIN ROT TUN KS` (then **everything** goes out with the real address,
  qBittorrent too), back with `sudo SKIN SEAL`.

## How it looks for strategies

A blocker reads the name of the site in the first packet of a connection. A strategy cuts,
reorders or doubles this packet so that the blocker does not see the name and the site still
understands it. Which one works depends on the network.

`blockcheck2` of zapret2 knows about 9,300 for one site; with 3 seconds for each that would be
hours. ZAP gives it a list of 48 from the same catalogue that are far apart from each other
(`source/strategies.txt`) and stops at seven that opened the site three times in a row.

- It asks for TLS 1.3 over IPv4, like a browser. Its DNS test is off: that one asks foreign
  servers in plain for the names of blocked sites. Names are resolved like everywhere on THORNS.
- A site that opens anyway is not put into the book.
- `NOTHING WORKS`: probably blocked by address. Then only a tunnel helps.
- The whole output of the last search: `/run/zap/find.log` (root, gone after a restart).

## The book

`/var/lib/zap/book`, written by root only, not in git. zapret2 has no such book, only arguments.
All strategies of a site go under its orchestrator `circular`: it begins with the first and takes
the next when the site failed three times within a minute. So a site can need a few tries
until it opens again. When none is left that works: `ZAP FIND` once more, it replaces the old ones.

Only known functions with plain arguments get into the book, never Lua code.

## What it does to the network

- One nftables table of its own, `ip zap`. The first 16 packets of a connection to port 443 go to
  `nfqws2`; whatever belongs to no site of the book passes unchanged.
- It stands behind SKIN and SPINE PANIC: what they refuse never gets to it, and what it sends
  has to pass them as well. Tunnels and the local network are left alone.
- If `nfqws2` crashes, the packets pass unchanged, and systemd starts it again.
- `zap.service` runs without root, with the rights for the firewall and raw packets only.

## Limits

- A site consists of many names. `discord.com` alone is not enough for Discord: look for the
  others as well (`discord.gg`, ...). What is below a name belongs to it (`cdn.example.org`).
- IPv4 only. HTTP/3 (QUIC, UDP) is not touched; browsers fall back to TCP when it is blocked.
- The book belongs to no network: what works at home may not work at school. Then search again.
- Blocks that begin only after some data, or that go by address, are not opened.

## If something is wrong

```bash
sudo ZAP OFF                        # first
sudo systemctl stop zap             # the same without ZAP
sudo nft delete table ip zap        # the rules alone
journalctl -u zap -b                # what nfqws2 said
```

## Files

| File | What |
| --- | --- |
| `default.nix`, `package.nix` | NixOS module (`programs.zap.enable`) and package |
| `source/strategies.txt` | the short list |
| `source/src/main.rs` | commands |
| `source/src/site.rs`, `book.rs` | links; the book and the arguments of nfqws2 |
| `source/src/find.rs` | the search |
| `source/src/run.rs` | the service and the firewall |
| `source/src/skin.rs` | what SKIN says about the network |
| `source/src/screen.rs`, `tui.rs`, `paint.rs` | screens, live screen, colors |
| `source/src/sys.rs` | files, commands with a time limit, time |

Tests: `cd source && cargo test` (22 tests).
