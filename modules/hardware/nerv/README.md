# NERV-0.0.5 — Hardware Nervous System

> The nervous system of THORNS. On every computer the system is plugged into, it scans the hardware, binds missing drivers, says which GRUB entry fits, and lets you switch parts on and off from the terminal. SPINE watches security, NERV the hardware.

## What it does

| Part | When | What |
| --- | --- | --- |
| `nerv-boot` service | Once per boot (root) | Binds parts that have a driver but are not attached to it, writes the result to `/run/nerv/boot` |
| `nerv-rescue` service | Once per boot (root) | Resets an Ethernet card that came up dead (see below) |
| `nerv-notify` service | Once per login (user) | Sends a notification if there is something to say; silent when all is well |
| `nerv-watch` timer | 45 s after login, then every 2 minutes (user) | Looks for stuck parts (`⚠ STUCK`) and tells about each one once (see below) |
| `NERV` command | When you run it | Lists all parts and controls them one by one |

**It has no memory of a computer.** `/run/nerv` is on tmpfs; at every boot NERV meets the computer for the first time. That is on purpose, because the system is plugged into many different computers.

## Usage

```bash
NERV                          # full report
NERV BT                       # one section
NERV GPU 2 INFO               # details of one part
sudo NERV BT 1 ENABLE         # switch on (binds the driver if it is missing)
sudo NERV CAM 1 DISABLE       # switch off
sudo NERV WF 1 RESET          # detach the driver and attach it again
sudo NERV ETH 1 RESET         # rescue a stuck (⚠ STUCK) Ethernet card
sudo NERV CONSOLE             # NERV ▸ prompt: commands without typing NERV
NERV HELP
```

A command always looks the same: **`NERV <PART> <N> <ACTION>`**. `<N>` is the number in that section of the list. Upper or lower case makes no difference (`nerv bt 1 enable` works too). Everybody may read; changing needs `sudo`.

### Parts

| Long | Short | | Long | Short |
| --- | --- | --- | --- | --- |
| `GPU` | | | `TOUCHPAD` | `TP` |
| `AUDIO` | `AUD` | | `KEYBOARD` | `KB` |
| `WIFI` | `WF` | | `DISK` | |
| `ETHERNET` | `ETH` | | `USB` | |
| `BLUETOOTH` | `BT` | | `THUNDERBOLT` | `TB` |
| `CAMERA` | `CAM` | | `BATTERY` | `BAT` |
| `FINGERPRINT` | `FP` | | | |

### Actions and how they work

| Part | ENABLE / DISABLE | RESET |
| --- | --- | --- |
| Wi-Fi, Bluetooth | Radio switch (rfkill); Bluetooth is also powered on or off | Detaches the driver and attaches it again |
| Camera, fingerprint, USB | USB authorisation (`authorized`): the kernel acts as if the device were not plugged in | Takes the authorisation away and gives it back (like plugging it in again) |
| Ethernet | PCI: detach/attach the driver; USB: USB authorisation | Detaches the driver and attaches it again |
| Touchpad, keyboard | The kernel's input switch (`inhibited`) | Off and on |
| Disk (USB only) | DISABLE: unmounts the partitions and powers the drive off (`udisksctl`). Plug it in again to use it | — |
| Sound card | — | Detaches the driver and attaches it again (brings lost sound back) |
| Graphics card, battery, Thunderbolt | `INFO` only | — |

On a part that is not bound (`✖`), `ENABLE` tries to load and attach its driver.

### Rules

- **Changes are gone after a reboot.** Radio switches are the exception: systemd remembers them, like the button in KDE.
- **It refuses what would kill the system:** the disk THORNS runs from and the USB path to it, graphics cards, the only keyboard. Internal disks are never switched off.
- **It respects policy:** drivers blacklisted in `hardening.nix` (FireWire, for example) are never loaded; such parts show up as `⊘ BLOCKED BY POLICY`.
- **At boot it only adds,** with one exception: it binds missing drivers and detaches nothing, except from an Ethernet card that is dead anyway (`nerv-rescue`).

## Signs in the report

| Sign | Meaning |
| --- | --- |
| `●` | Works |
| `○` | Off on purpose |
| `◐` | Its driver was missing, NERV attached it at boot |
| `✖` | Seen but not bound (the reason is in `INFO` and under the report) |
| `⊘` | Its driver is blocked by `hardening.nix` |
| `⚠` | **STUCK:** connected but not working. For now network cards: link up, packets sent, none received. The cure is `RESET` (the command is under the report and in the notification) |

## Which graphics entry

NERV finds the generation of an NVIDIA card from the chip name in the `pci.ids` database (or from the range of the PCI id if it is not listed):

| Generation | Example | Recommended entry |
| --- | --- | --- |
| No NVIDIA | Intel, AMD | DESK |
| Kepler and older | GTX 600/700 | DESK (nouveau) |
| Maxwell, Pascal, Volta | GTX 900/1000 | NVIDIA-L |
| Turing and newer | GTX 16, RTX 20–50 | NVIDIA |
| Turing and newer, this laptop | RTX 4050 + Intel, addresses as in `prime-bus.nix` | PRIME |

NERV knows the current entry by itself: the NixOS module writes `session=` into `/etc/nerv/nerv.conf` for each of them.

## Notifications

They have a channel of their own, independent of SPINE:

- `NVIDIA PASCAL DETECTED` — `NVIDIA-L RECOMMENDED (current: DESK)`: you booted the wrong entry (stays on screen)
- `2 DEVICES SEEN BUT NOT BOUND` — parts that could not be bound (stays on screen)
- `1 DEVICE BOUND AT BOOT` — what NERV bound at boot
- `FINGERPRINT READER DETECTED` — if there is one
- `ETHERNET 1 STUCK` — `link up, nothing received ── sudo NERV ETH 1 RESET` (stays on screen)
- `ETHERNET WAS STUCK, FIXED` — `nerv-rescue` reset the card at boot and it works again
- `ETHERNET RESET DID NOT HELP` — it reset the card in vain (stays on screen)

To see what it would send: `NERV NOTIFY --DRY`.

**Ethernet rescue (`nerv-rescue`, 0.0.5).** On some boots the RTL8168h Ethernet card (`r8169`) comes up with a dead receive side: link at 1 Gbps, DHCP requests go out, `rx_packets` stays 0 (29 Nov and 23 Dec 2026; 3 of the 23 boots in the log had no network in time). Detaching the driver and attaching it again repairs it, so NERV now does that itself. It looks at wired PCI cards for up to 2 minutes after boot and resets a card only if it has a link, has sent at least 5 packets, has **never** received one, and looked like that twice in a row. At most once per card and boot. Its log: `journalctl -b -u nerv-rescue`.

**Watcher (`nerv-watch`, 0.0.3).** 45 s after login, then every 2 minutes, it looks for stuck parts. It tells about each one **once**, and again if the part recovers and gets stuck again. It does not repair anything, it gives you the command: after boot, control is yours. It only reads (sysfs) and needs no root. To try it: `NERV WATCH --DRY`.

**SOF sound cards (0.0.4).** Intel's newer sound driver (SOF, `sof-audio-pci-*`) attaches the sound card to a machine driver below the PCI device, not to the PCI device itself (`…/0000:00:1f.3/skl_hda_dsp_generic/sound/card0`). 0.0.3 only looked for a card attached directly and showed working sound as `NO SOUND CARD` (ThinkCentre M920s, 30 Nov 2026). Cards below the PCI device now count as well. On another boot that day the card really was missing: LKRG was being loaded at that very moment and the drivers of the sound chips could not be loaded (see the main README, "LKRG ve modül yükleme yarışı"). `sudo NERV AUD 1 RESET` brought it back; NERV now suggests RESET in that case.

## Title

In Kitty the title is drawn as **ƝΞᚱꝞ**: Ɲ (N with hook), Ξ (Greek), ᚱ (rune R), Ꝟ (V with stroke). All four letters come from the **Junicode** font (`terminal.nix`: `fonts.packages` + kitty `symbol_map`), so they have the same height. On a TTY and in a pipe (`|`) it is plain `NERV`.

## Files

| File | What |
| --- | --- |
| `default.nix` | NixOS module: services, `/etc/nerv/nerv.conf` |
| `package.nix` | Rust package; tools used at run time (modprobe, bluetoothctl, nmcli, udisksctl, notify-send) and `pci.ids` |
| `source/src/main.rs` | Command line and console |
| `source/src/scan.rs` | Scan: header facts, PCI/USB list, driver policy |
| `source/src/probe.rs` | One scanner for each kind of part |
| `source/src/gpu.rs` | NVIDIA generations and recommended entry |
| `source/src/action.rs` | ENABLE / DISABLE / RESET and the safety rules |
| `source/src/boot.rs` | Boot scan |
| `source/src/rescue.rs` | Rescue of a stuck Ethernet card |
| `source/src/notify.rs` | Notifications |
| `source/src/report.rs` | Colours and the form of all output |
| `source/src/state.rs` | Files in `/run/nerv` |
| `source/src/model.rs` | Definitions of part, state and device |
| `source/src/sys.rs` | Reading sysfs, running commands, names of parts |

Tests: `cd source && cargo test` (23 tests).

## Limits

- Fingerprint readers are only shown; fingerprint support (`services.fprintd`) is off in THORNS for now.
- Graphics cards are not switched on or off by NERV; the right driver comes from choosing a GRUB entry.
- A USB disk that was switched off has to be unplugged and plugged in again.
- The rescue covers wired PCI cards at boot; Wi-Fi, USB adapters and a card that gets stuck later are only reported. Other known problems follow once there are real cases.
