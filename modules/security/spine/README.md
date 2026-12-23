# SPINE-0.4.0 — Security Spine

> The backbone of THORNS: it sees everything that concerns security, grades it, writes it down and reports it. In `HOLD` it also keeps malware from being opened. SKIN watches the network, NERV the hardware.

## Usage

```bash
SPINE                  # report
SPINE THREATS          # threats        (all books: -n 50)
SPINE ACTIONS          # what was done about them
SPINE FLAWS            # problems of the system itself
SPINE LOG              # all of it, unfiltered
SPINE SHOW 12          # one entry
SPINE STATUS           # is every part running?
sudo SPINE WATCH       # report everything, stop nothing
sudo SPINE HOLD        # malware cannot be opened (every boot starts here)
sudo SPINE ALLOW 12    # false alarm; undo: DENY 12
sudo SPINE CLEAR 12    # dealt with; all of them: CLEAR ALL
```

Upper or lower case makes no difference. Reading needs no `sudo`, changing does.

## Grades

| Grade | Example | Notification |
| --- | --- | --- |
| INFO | Mode changed, the known LKRG false alarm during sleep | None |
| LOW | Unwanted program, test file | Disappears by itself |
| MEDIUM | Autostart entry changed, phishing, crypto miner, address of a malware site, unclean shutdown | Stays until you close it |
| HIGH | Trojan, password stealer, ransomware, **any virus of unknown type** | Stays, prominent |
| CRITICAL | Attack on the kernel, driver from outside the Nix store | Stays, on top |

The type of a virus is read from the name of its signature (`grade.rs`). A name is only a hint and can be wrong. The old names used by other tools (`notice`, `warn`, `crit`) are accepted.

States in the report: `HELD` cannot be opened right now · `OPEN` do not rely on a block · `SEEN` an event, not a file · `GONE` the file is not there any more · `ALLOWED` / `CLEARED` your decision. `HELD` is only shown while the block is **really working**.

## The gate (`spine-gate`)

When a program opens a file in a guarded place, the kernel asks SPINE first (fanotify). SPINE shows the file to its witnesses; if one of them calls it malware, it is not opened. The answer is remembered until the file changes, so every file is examined **once**. New files are examined in the background before anybody opens them, and whoever opens a file during its scan waits for that same scan.

- **Guarded places:** ClamAV's `OnAccessIncludePath` (Downloads and Desktop, with everything below them) and every drive mounted below `/run/media`. A file found to be malware stays blocked when it is moved somewhere else, until the gate restarts.
- **Why not ClamAV's own blocking?** It scans the file from the start at every read: a clean 20 MB file went from 0.005 s to 4 s (23 Dec 2026).
- **It does not freeze the computer.** If the scanner is off, files open at once. A scan that takes longer than 8 s stops holding the program; after three such files in a row nobody waits for a minute. If the gate hangs, systemd kills it after 20 s and the kernel lets everybody continue.

**What it cannot stop:** files above 25 MB (`programs.spine.maxFileSizeMB`), other folders, malware no witness knows. Root can read a blocked file (the scanners run as root) but not run it.

## Witnesses

SPINE decides, scanners are only witnesses (`witness.rs`). If two of them call the same file malware, the grade goes up one step.

| Witness | Knows | Note |
| --- | --- | --- |
| ClamAV | Viruses, by signature | Looks into archives |
| URLhaus (`urls.rs`) | Addresses that spread malware, inside any file: a script that would download a virus | Does not look into archives (their files are checked once unpacked); the weekly scan of the home folder does not use it |

ClamAV used to search the URLhaus list as well. All of its 288,000 entries begin with `http`, and that alone was nine tenths of the scan time; SPINE needs about 0.02 s for 20 MB. The published entries also end with a line break, so ClamAV only noticed an address at the very end of a line and missed `curl http://... | sh` and every link in a web page. SPINE finds it anywhere. Only a 64-bit fingerprint of each address is kept in memory (2.3 MB instead of 28). The list is only downloaded by hand: `rebuild.sh` asks in its update step, or `sudo systemctl start thorns-urlhaus`. SPINE loads a new list within half a minute. `SPINE STATUS` shows its size and age.

## Flaws

`FLAWS` are not attacks: a service that failed, a kernel update that waits for a reboot, a shutdown that was cut off, a scanner that does not answer. When it is over, SPINE marks the entry as solved and the report no longer shows it; the book keeps it. `sudo SPINE CLEAR 12` works here too. Entries from before 0.3 have no number and are only in the book.

## Light by design

SPINE runs all day, so it has to be small while nothing happens. Nothing is polled that the kernel can announce, and nothing big stays loaded.

| Part | 0.3.1 | 0.4.0 | What changed |
| --- | --- | --- | --- |
| `spined` | 59 MB | about 3 MB | Two `journalctl` ran all day. The kernel log is now read directly; the journal is asked twice a minute (3 ms) |
| `spine-gate` | 31 MB | about 5 MB | Fingerprints instead of addresses; buffers are returned after use |

0.3.1 was measured on THORNS (23 Dec 2026), 0.4.0 on a test system.

## The log

One file, `/var/lib/spine/events.jsonl`; the books are views of it. Every line is on the disk the moment it is written. Lines that start with zero bytes after a power cut are still read. Above 10000 lines the oldest are removed, but not those that belong to a book. Allowed files are remembered by content (SHA-256) in `/var/lib/spine/allowed`: change one byte and the permission is gone.

## Files

| File | What |
| --- | --- |
| `default.nix` | Services (`spined`, `spine-gate`, `spine-notify`) and options |
| `source/src/gate.rs` | The gate |
| `source/src/witness.rs`, `urls.rs`, `grade.rs` | Witnesses and verdict, address list, grades |
| `source/src/event.rs` | Log and books |
| `source/src/audit.rs`, `clam.rs`, `lkrg.rs`, `kernel.rs`, `flaws.rs` | Sources of events |
| `source/src/cli.rs`, `notify.rs` | Report and commands, notifications |

Tests: `cd source && cargo test` (60 tests).
