# VEIN

Fast virus scanner with a screen, started by hand. It reads files with as much of the
hardware as you allow, shows every file to all witnesses at once (ClamAV, YARA-X, the
URLhaus list), and says what it found.

**It decides nothing.** Nothing is moved, changed or deleted. What is critical or surely
malware is locked where it lies (no program can open it, what runs from it is stopped);
everything else is only listed. The rest is up to you, in `VEIN LOG`.

    VEIN                       the screen: choose, start, watch
    VEIN FULL|ROOT|HOME|BOOT   start at once
    VEIN SPOT <path>           one file or folder
    VEIN LOG                   what was found, and what to do about it
    VEIN STOP                  end the running scan

| Target | Reads |
|---|---|
| `FULL` | the whole system and connected drives |
| `SPOT` | one file or folder, always all of it |
| `ROOT` | `/` without `/home`, `/boot`, `/mnt`, `/media` |
| `HOME`, `BOOT` | `/home`, `/boot` |

## The screen

- **EXCLUDE LIST:** `A` adds a path (type it or drop a file into the window), `D` removes the
  chosen line. `TAB` goes to the next part.
- **HARDWARE:** what ACCELERATE may use: threads, memory, how fast files are read, how hot
  the processor may get. Above that it takes readers away until it is cooler.
- **During a scan:** `B` switches ACCELERATE on and off, `SPACE` pauses, `S` stops, `X`
  closes the window while the scan goes on. `VEIN` shows it again.
- **At the end:** a sound, a notification, and the result comes to the front.
- **LOG:** `K` locks or unlocks, `D` deletes (asks first), `E` excludes and unlocks, `U` shows
  what nobody could look into. The last 30 scans are kept.

## Speed

- Without ACCELERATE a third of the threads read, and your programs come first. With it all
  threads you allow, and the scanners get as much of the processor as your programs.
- Files above 64 MB are read in pieces by several scanners at the same time.
- What was clean and has not changed is not read again: 7 days, above 64 MB 30 days. `R`
  reads it again anyway. SPINE's list of clean files counts as well.
- Packages in `/nix/store` are compared with the fingerprint Nix has of them. Only what does
  not fit is read.

## How it works

| Unit | Does |
|---|---|
| `vein-scan` | the scan (root, reads only), in `scanners.slice` |
| `vein-yara` | YARA-X with 16 threads and the rules of SPINE, only during a scan |
| `vein-tell` (user) | notification, sound, window to the front |

The reading and the locks are SPINE's library (`../spine/source`), so SPINE's gate has to run
for a lock to hold. `sudo SPINE LOCK` lists the locks of VEIN as well, and a file allowed with
`SPINE ALLOW` is not reported here. Not read: `/proc`, `/sys`, `/dev`, `/run`, network drives,
and the lists of malware themselves.

Settings and logs: `/var/lib/vein`.
