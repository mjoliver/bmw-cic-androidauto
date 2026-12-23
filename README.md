# AAPlugin: Android Auto for BMW CIC HIGH (UK E9x / E92 M3 Edition)

[![CI](https://github.com/mjoliver/bmw-cic-androidauto/actions/workflows/ci.yml/badge.svg)](https://github.com/mjoliver/bmw-cic-androidauto/actions/workflows/ci.yml)

Native software plugin that runs **wired and wireless-dongle Android Auto** directly on a BMW **CIC HIGH** head unit (`1280×480` 8.8" widescreen, 600 MHz Renesas SH-4A, QNX 6.3.2). No MMI box, no dashboard teardown, and no analogue AUX noise: video is decoded on the CIC's own TI DM642 DSP straight to Carmine hardware Layer 1, and 48 kHz PCM audio plays natively over the digital **MOST fibre-optic ring** into HiFi, Harman/Kardon Logic7 (`S677A`), or Individual Audio (`S752A`) amplifiers.

This fork builds on [josemalm32/bmw-cic-androidauto](https://github.com/josemalm32/bmw-cic-androidauto) (`v1.1.3`) with targeted performance optimisations, protocol/DSP bug fixes, and quality-of-life features tailored for **UK-spec (Right-Hand Drive) BMW E9x / E92 M3** — including **CCC → CIC HIGH retrofits**.

---

## What's New in This Fork

* **UK RHD & CCC → CIC Retrofit Ready:**
  * `rhd.on` switch for **UK Right-Hand Drive** driver layout (status bar/navigation docked on the right nearest the driver).
  * **Voice Mix (`nosvs.on` / Settings toggle):** Mixes Google Maps & Assistant voice directly into the `dra300` music DSP (`0x80` / `DEC2`) with smooth **`-9 dB` music ducking** and a **12-tap Hamming-sinc `16 → 48 kHz` FIR upsampler** — essential for CCC → CIC retrofits without the `0017` SVS Voice Control FSC while keeping OEM roof-microphone (`0x2E`) capture active.
  * **Audiophile MOST Resampler & Volume Boost:** 129-phase, **16-tap Blackman windowed-sinc** polyphase clock-drift resampler (eliminates single-sample drop/insert ticks on Logic7 / Individual Audio amps) plus selectable **`+4.5 dB` / `+9 dB` Volume Boost** to match FM/CD loudness.
* **Wireless Dongle Support (`AAWireless NEXUS` / `wireless.on`):**
  * Gentle `12 s → 25 s` `KL30G` wake-on-unlock standby backoff so permanently plugged wireless dongles never hit the wired *"waiting for unplug"* lockout when you unlock the car before your phone is in range, plus immediate ~10 s mid-drive USB drop recovery.
* **BMW Rain/Light Sensor Automatic Night Mode (`carnight.on`):**
  * Hooks `CPxyVehicle::CDayNight_ChangeOver` (direct verified property read on E9x `C1A` + universal SH-4 shape-verified listener on `C16A`/`C13`/`C10`) so Android Auto switches **Day ↔ Night** automatically with your xenons/tunnels and starts directly in Night theme after dark with zero white flash.
* **In-Car iDrive `Settings` Menu, `Now Playing` & Quick-Return:**
  * Configure **Night Mode**, **Volume Boost**, **30 FPS Lock**, **Split Screen (Beta)**, **Voice Mix**, **Sharp Text**, and **Wireless Mode** directly from the iDrive controller in 8 languages — and **future USB updates preserve your in-car choices**.
  * Live **`Now Playing: Artist - Title`** metadata (`MediaPlaybackStatusService`) on the plugin status line.
  * Press **`OPTION`** to hide Android Auto and check M3 Oil Level / TPMS / M Drive while audio & decoding keep running; **hold Steering-Wheel `Voice` (PTT) for ~1.2 s** to pop Android Auto straight back onto the screen.
* **Faster SH-4A TLS / Video Pipeline & `30 FPS Lock`:**
  * Hand-written **SH-4A assembly AES-GCM** decrypt kernel (`aa_gcm_sh4.s`, runtime self-tested against mbedTLS) + direct TLS 1.2 RX (~5× faster TLS decryption, saving ~4 ms CPU per 720p frame).
  * Zero-`memmove` lazy RX cursor, zero-copy `/cicaa_live` shared-ring H.264 NAL assembly, zero-copy `video_data2` SEI+IDR packetizer (`-512 KB` BSS), and non-blocking async ring logging in `libcicaa.so`.
  * **`fps30.on` (30.0 Hz 1:1 pacing)** to eliminate 25-vs-30 Hz frame-drop cadence judder on 30 Hz phone encoders (plus dynamic 60 fps negotiation on `800×480` SD when `maxfps.txt > 30`), and 32-MB-row (`512`-line → `480` crop) decoding to eliminate bottom-edge scroll block noise.
* **CarPlay Coexistence & Sanitizer-Verified CI:**
  * Cleanly shares vtable key hooks and checks `/cpl_live` so `AAPlugin` and `bmw-cic-mmi` (Apple CarPlay) can coexist on the same CIC without rebooting.
  * Fixes `aadsp` `dspipc_destroy` handle leak, 64-bit `PING_REQUEST` timestamp echo, multi-byte `AV_START` session IDs, stuck `speech_want` on refused voice routes, 2009 `0947B`/`0920E` camera guard & MOST connector selection, and unknown-DSP `AADUMP/dvd_dm642.bin` auto-dump. Every push runs 30 host C/C++/shell test suites + C64x `rgbout` PCI/QDMA simulation under GCC/G++ **ASan + UBSan**.

---

## What You Get

| Feature | Details |
|---|---|
| **Video** | 720p H.264 decoded on the CIC's TI DM642 DSP straight to Carmine L1 (`1280×480` full widescreen, or opt-in `800×480` Split Screen Beta), 25 fps or 1:1 **30 fps** with backlog flow control. |
| **Audio** | Digital 48 kHz stereo over the CIC `dra300` music DSP (**AA Audio** → MOST fibre optic) or **BT Audio** (Combox A2DP), with 16-tap Blackman sinc resampling and optional `+4.5` / `+9 dB` boost. |
| **Microphone & Voice** | OEM roof microphone (`0x2E`) for Google Assistant & voice search; prompts via native nav voice (`0x58`) or **Voice Mix** (`nosvs.on`) with `-9 dB` music ducking. |
| **iDrive Controls** | Rotary, push, 4-way tilt, `BACK`. `MENU` → AA Home, `NAV` → Maps, `CD/MEDIA` → Music, `TEL` → Phone, `OPTION` → Plugin page (AA stays warm in background). |
| **Steering Wheel** | Short press `Voice` → Google Assistant; **hold `Voice` (~1.2 s)** while AA is hidden → instant return to AA; MFL Next/Prev track buttons (and F-series scroll wheel) control media. |
| **Day / Night** | Automatic BMW rain/light sensor + xenon switching (`Car Sensor`), `Always Night`, `Always Day`, or `Auto (Phone)` sunset calculation. |
| **Reverse / PDC** | Automatically yields the screen to BMW PDC / reverse camera and restores Android Auto when clear. |
| **GPS** | Forwards CIC dead-reckoning GPS (`vehicle.location`, wheel-speed + gyro assisted for tunnels & car parks) to the phone. |
| **Recovery** | Automatic reconnect on transient drops, fast ~10 s active-session USB reset, and PCI-safe `io-usb` / DM642 DSP hang recovery without restarting the CIC. |

Phone calls use the car's factory Bluetooth (HFP) as usual.

---

## Recommended UK E92 M3 (CCC → CIC HIGH Retrofit) Setup

* **Wireless Adapter:** **AAWireless NEXUS** (or wired USB-C data cable) plugged into the CIC USB port. *(Note: on CCC → CIC retrofits with a single USB cable wired to the rear beige/curry 4-pin HSD update socket on the CIC, use that glovebox port for both installing and running the dongle.)*
* **Install Stick:** 16–32 GB **FAT32** USB 2.0 flash drive (e.g. KIOXIA TransMemory U202 32 GB).
* **Recommended Initial Flags on the USB Stick Root:**
  * `rhd.on` — UK Right-Hand Drive layout
  * `carnight.on` — BMW rain/light sensor & xenon automatic night mode
  * `wireless.on` — AAWireless `KL30G` standby mode
  * `fps30.on` — 1:1 30.0 fps lock for modern 30 Hz phone encoders (e.g. Pixel)
  * *(Optional)* `nosvs.on` — enable if your retrofit lacks the `0017` SVS Voice Control FSC (can also be toggled anytime in-car under **Settings → Voice Mix**).
* **CIC Coding Requirement:** `HU_CIC` → `REMOTE_HMI` must be `aktiv` (checked automatically and reported in `AASETTINGS.TXT` on your USB stick after install; code via NCS Expert or BimmerCode if `nicht_aktiv`).

---

## Compatibility

**CIC HIGH only.** NBT, NBT EVO, CIC MID (6.5" Business Navigation), and CCC are not supported.

The installer verifies both your **HmiMain build** and **DM642 DSP image** before making any changes and writes a full report to `AAINSTALL.TXT` and `AASETTINGS.TXT`.

Legend: ✅ confirmed in a car · 🟢 supported profile, awaiting car report · 🧪 experimental

### HmiMain Builds

| HmiMain build | CIC software | Confirmed in | Status |
|---|---|---|---|
| B1107-501-1123L Build 32 (9283417A) | C1A | E81, E82, E90, E91, E92 (incl. UK & Japan), E93 | ✅ |
| B1107-501-1121A Build 11 | C1A | E60, E61, E70, E71 | ✅ |
| B1107-501-1123S Build 46 (Rev 76617) | C1A | F07, F25, F30 | ✅ |
| B1107-501-1123B Build 14 | C1A | F10, F11 | ✅ |
| B1103-500-1048A Build 43 | C16A | E9x LCI | ✅ |
| B1009-500-1019C Build 91 | C13 | E90 LCI | ✅ |
| B1003-500-0947B Build 51 | C10 | E90 LCI | ✅ |
| B1107-501-1123Q Build 41 (Rev 71363) | C1A | | 🟢 |
| B1107-501-1123I Build 23 | C1A | | 🟢 |
| B1107-501-1123C Build 15 | C1A, Japan | | 🟢 |
| B1103-500-1049A Build 44 | C16A | | 🟢 |
| B1009-500-1023AJ Build 100 | | | 🟢 |
| B1009-500-1023B Build 103 | | | 🟢 |
| B1009-500-1023BJ Build 106 | | | 🟢 |
| B1009-500-1023C Build 107 | | | 🟢 |
| B1203-490-1135A Build 68 | China | | 🟢 |
| B1203-490-1143A Build 72 | E89 China | | 🟢 |
| B1203-490-1215A Build 105 | F-series China | | 🟢 |
| L5 B1107-501-1121A | Rolls-Royce | | 🟢 |
| L5 B1203-490-1207A Build 77 | Rolls-Royce China | | 🟢 |
| B0909-500-0920E Build 84 | 2009 | | 🧪 |

### DSP Images

| DSP image (bytes) | Found on | Video | Status |
|---|---|---|---|
| 2363004 | C1A | 720p | ✅ |
| 2356132 | C13 | 720p | ✅ |
| 2362340 | 1023C | 720p | 🟢 |
| 2362232 | 1023B | 720p | 🟢 |
| 2026684 | C10 0947B, 0920E | 720p | ✅ |

The stock DSP image in flash is **never** modified: the patched copy is built on `/mnt/hbdebug/aap/` from your car's own image and overlaid in RAM via `pathmgr_symlink`. Every CIC reboot starts from stock BMW firmware.

---

## Installation, Updating & Uninstalling

1. Copy the contents of `out/usb/` (or an `AAPlugin-<version>.zip` build) plus your head-unit PEM certificate (`AAHU.CRT` and `AAHU.KEY`) to the **root** of a FAT32 USB stick.
2. Turn the car/CIC on and wait ~60 seconds until navigation has **fully booted**.
3. Plug the USB stick into the **glovebox** CIC USB port. An on-screen progress banner appears (~20–30 s).
4. Leave the stick plugged in until the CIC **restarts by itself** (it only restarts when binaries or plugin descriptors changed).
5. Unplug the stick and plug in your wireless dongle or phone.

* **Updating:** Repeat with a newer build. **In-car Settings toggles are automatically preserved across updates** (unless you explicitly place a `<name>.off` or `default` file on the stick).
* **Uninstalling:** Copy `copie_scr.sh` from `out/uninstall_usb/` (or `AAPlugin-Uninstaller-<version>.zip`) onto an otherwise empty FAT32 USB stick and plug it into the booted CIC. It backs up logs to `AALOGS/`, removes the 6 KB flash shim and `/mnt/hbdebug/aap/`, and reboots 100% back to stock (`AAUNINSTALL.TXT`).

| Location on CIC | Installed Files |
|---|---|
| Flash `/mnt/EFS_RO/Hmi/data/ro/Plugins/AAP/` | `AAPlugin.so` (~7.8 KB loader shim), `AAPlugin.xml`, `AAPlugin.manifest` |
| HDD `/mnt/hbdebug/aap/` | `libaahmi.so`, `libcicaa.so`, `cicaalive`, `aadsp`, `dspload`, `texts.bin`, certificate, RAM-patched DSP copy, settings |

---

## Using It & In-Car Settings

Open **CD/Multimedia → External Devices** (or **ConnectedDrive**) **→ Android Auto**:

* **Connect / Disconnect**: Start or cleanly end (`ByeByeRequest`) an Android Auto session. While connected, the status line displays **`Now Playing: Artist - Title`** during music playback.
* **Settings**: Opens the in-car configuration submenu (see below) — no USB stick needed.
* **AA Audio**: Checked = digital USB PCM through the CIC `dra300` music DSP; unchecked = Bluetooth audio.
* **Logging**: Off by default. When enabled, async ring logs are written to `/mnt/hbdebug/aap/logs/` and moved to `AALOGS/<n>/` the next time an install/uninstall USB stick is inserted.
* **Autoconnect**: Automatically launches Android Auto once the CIC finishes booting and a phone or paired wireless dongle is ready.

### In-Car `Settings` Submenu

Settings that require an Android Auto service-discovery or audio-writer restart display **`Reconnect to apply`** on the main status line rather than dropping your active navigation mid-drive:

| Setting | Options | Applies |
|---|---|---|
| **Night Mode** | `Car Sensor` → `Always Night` → `Always Day` → `Auto (Phone)` | **Live** across `Car Sensor` / `Always Night` / `Always Day`; next Connect when crossing `Auto (Phone)` |
| **Volume Boost** | `Off` → `+4.5 dB` → `+9 dB` | Next Connect |
| **30 FPS Lock** | `ON` (30.0 fps) / `OFF` (25 fps) | Next Connect |
| **Split Screen (Beta)** | `OFF` (`1280×480` full) / `ON` (`800×480` left pane beside BMW right Split Screen) | Next Connect |
| **Voice Mix** | `OFF` (OEM `0x58` nav voice) / `ON` (`dra300` voice mix + `-9 dB` ducking) | Latched per session (next Connect) |
| **Sharp Text** | `OFF` / `ON` (lossless 1:1 `X_ID` limited-range YCbCr repack if text halos appear) | Next Connect |
| **Wireless Mode** | `ON` (wireless dongle `KL30G` standby) / `OFF` (wired phone) | Immediate |

---

## First-Drive Verification & Real-Car Test Plan

Enable **Logging** on the Android Auto plugin page before your first test session. Afterwards, insert the install USB stick for ~20 seconds to automatically collect `AALOGS/<n>/`, `AAINSTALL.TXT`, and `AASETTINGS.TXT` (without triggering a reboot), then turn **Logging** off for daily driving.

### 1. Core Driveway Smoke Checks (~5 min)
1. **Install Report:** Check `AAINSTALL.TXT` (`INSTALL: OK`, detected `HmiMain` profile and DM642 DSP size) and `AASETTINGS.TXT` (`REMOTE_HMI=aktiv`, `driver_side=right`).
2. **Connection & RHD Layout:** Enable **AA Audio**, press **Connect**, and verify startup reaches `100%` within ~5–8 s, fills the `1280×480` 8.8" screen, docks the AA status/navigation rail on the **right** (`rhd.on`), and logs `AA GCM receive kernel: sh4` in `cicaa.log`.
3. **Controls & Reverse/PDC Guard:** Test rotary spin, 4-way tilt, push, `BACK`, and hardkeys (`NAV`, `CD/MEDIA`, `TEL`, `MENU`). Shift into **Reverse** and verify PDC / camera takes over cleanly with normal colours and returns to AA ~1.5 s after shifting out of Reverse.
4. **MOST Audio & CCC → CIC Retrofit Voice Check:** Play music for 2–3 minutes over **AA Audio** (confirm zero periodic drift clicks and compare loudness vs. FM/DAB; adjust **Settings → Volume Boost** if needed). Trigger Google Assistant via the steering-wheel **Voice** button — if your retrofitted CIC lacks the `0017` SVS FSC and produces no spoken reply on `0x58`, enable **Settings → Voice Mix → ON**, reconnect, and verify `-9 dB` music ducking + clear spoken prompts over `dra300`.

### 2. Fork Features Requiring Real-Car Hardware Verification
These features are verified across the 30 Ubuntu ASan/UBSan host suites and SH-4/C64x simulators, and should be validated on real vehicle hardware:
* **BMW Rain/Light Sensor Auto Night Mode (`carnight.on`):** Toggle dipped headlights ON/OFF (or cover the windscreen light sensor) while Google Maps is displayed — verify ~1 s automatic Day ↔ Night switching, night-start dark theme without a white flash, and live `Car Sensor → Always Night → Always Day` cycling in **Settings**.
* **`30 FPS Lock` (`fps30.on`) vs. `25 FPS`:** Compare map panning smoothness and iDrive controller responsiveness on dense 3D maps between `30 FPS Lock: ON` and `OFF`.
* **`Sharp Text` (`limrange.on`):** Compare small street-label edges and dark-mode black levels with `Sharp Text` `OFF` (`X_F2L`) vs. `ON` (`X_ID` 1:1 limited-range repack) on your phone's H.264 encoder.
* **Hold Steering-Wheel `Voice` (~1.2 s) Quick-Return:** Press `OPTION` (or open BMW Vehicle Info), then hold steering-wheel **Voice** for ~1.5 s and confirm parked Android Auto pops back onto the screen without unwanted BMW SVS prompts.
* **Wireless Dongle `KL30G` Standby (`wireless.on`):** With **Autoconnect** ON and your phone out of Bluetooth range, unlock the car (waking `KL30G` USB), wait ~60 s, then enter with your phone and verify automatic connection within ~12–25 s without a physical USB unplug.
* **`Now Playing` Metadata:** Play, skip, and pause tracks (including accented/UTF-8 titles) and press `OPTION` to confirm `Now Playing: Artist - Title` updates cleanly on the status line.
* **`Split Screen (Beta)` (`split.on`):** With BMW's native right-hand Split Screen enabled in iDrive, switch **Settings → Split Screen (Beta) → ON** and reconnect to test whether your `HmiMain` build's `cid 256` layer leaves the left `800×480` pane transparent over Carmine Layer 1 (`L1WP=0, L1WS=800`). If `cid 256` covers the left pane, switch **Split Screen (Beta) → OFF** and reconnect to return immediately to full `1280×480`.

---

## Optional USB Flags (`.on` / `.off`) & Expert `.txt` Overrides

You can pre-seed switches on the root of the install USB stick (case-insensitive on FAT32):

* `<name>.on` on stick → enables the switch on the CIC.
* `<name>.off` on stick → disables the switch on the CIC.
* Neither on stick → **preserves** whatever you selected in the in-car **Settings** menu.

| Switch Flag | Effect |
|---|---|
| `rhd.on` / `rhd.off` | Right-Hand Drive layout (UK / JDM / AU). |
| `carnight.on` / `carnight.off` | BMW rain/light sensor + xenon automatic Day/Night switching. |
| `wireless.on` / `wireless.off` | Wireless dongle `KL30G` standby mode (prevents unplug-wait lockout). |
| `fps30.on` / `fps30.off` | 30.0 fps 1:1 frame pacing (default when off: 25 fps). |
| `nosvs.on` / `nosvs.off` | Mix navigation & Assistant voice into `dra300` music with `-9 dB` ducking. |
| `boost.on` / `boost.off` | `+4.5 dB` `dra300` digital volume boost. |
| `limrange.on` / `limrange.off` | 1:1 limited-range YUV repack (**Sharp Text**). |
| `split.on` / `split.off` | `800×480` left-pane Split Screen (Beta). |

Expert `.txt` overrides on the USB stick root (write `default` as the first word to reset):

| File | Content | Default |
|---|---|---|
| `daynight.txt` | `car`, `night`, `day`, or `auto` (`default` resets; preserved on reinstall if absent) | `car` if `carnight.on`, else `auto` |
| `boost.txt` | `1`..`12` dB gain on `dra300` (`default` resets; preserved on reinstall if absent) | `off` (`+4.5 dB` if `boost.on`) |
| `maxfps.txt` | `5`..`60` fps, or `0` uncapped (on `800×480` SD, `> 30` or `0` negotiates 60 fps AA video) | `30` if `fps30.on`, else `25` |
| `driver.txt` | `right` or `left` (overrides `rhd.on`) | `right` if `rhd.on`, else `left` |
| `gps.txt` | `off` to use the phone's own GPS instead of CIC dead-reckoning | `on` |
| `keymap.txt` | lines of `cic_key android_key` | built-in map |
| `video.txt` | `margin_w margin_h [dpi] [topleft]` | built-in |
| `vlead_ms.txt` | `20`..`2000` ms DSP video clock lead | built-in |
| `dra300_ms.txt` / `dra300_packs.txt` | `dra300` ring target latency (ms) / burst packs | built-in |
| `connector.txt` | MOST connector ID override (`0`, `124`, or `137`) | auto-detected |

---

## Building from Source

Requires:
1. **QNX Momentics 6.3.0 SP3** SH-4 toolchain (`ntosh-gcc-3.3.5`, `ntosh-g++-3.3.5`, `ntosh-as`, `ntosh-ld`, `ntosh-strip`).
2. **TI C6000 Code Generation Tools 7.4.24** (`cl6x`) to build the 5 DM642 `c64avc` H.264 DSP blobs.
3. **Git for Windows** (provides `bash.exe` on Windows for `src/c64avc/scripts/dsp_build.sh`) and **Python 3.8+**.
4. **mbed TLS 3.6.7** (`third_party/mbedtls` submodule).

```bash
git clone --recursive https://github.com/mjoliver/bmw-cic-androidauto.git
cd bmw-cic-androidauto
python tools/build.py
```

| Environment Variable | Default |
|---|---|
| `QNX_HOST` | `C:/QNX630/host/win32/x86` |
| `QNX_TARGET` | `C:/QNX630/target/qnx6` |
| `C6X_ROOT` | `C:/c6000_7.4.24` (also checks `~/Downloads/c6000_7.4.24`) |
| `MBEDTLS_DIR` | `third_party/mbedtls` |

* Place your private Android Auto head-unit certificate and key (`*.crt` + `*.key`, PEM, git-ignored) inside `certs/` before running `tools/build.py`; they are automatically staged into `out/usb/AAHU.CRT` and `out/usb/AAHU.KEY`.
* Run `python tools/build_uninstaller.py` after a build to package `out/AAPlugin-Uninstaller-<version>.zip`.
* Host unit & integration suites (`tools/test_*.py`, `tools/check_pipeline.py`, and `tools/c64avc_host/test_rgbout.c`) run automatically on Linux under GCC/G++ `-fsanitize=address,undefined` via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Repository Layout

```text
src/plugin/        HMI plugin: NOR-flash loader shim (loader.cpp) + libaahmi.so (UI, Settings, keys, L1 display, RLS night mode, audio routing, profiles)
src/libcicaa/      Android Auto protocol: USB/AOA, TLS 1.2 + SH-4A asm AES-GCM, channels, Now Playing metadata, in-ring video assembly
src/cicaalive/     DM642 DSP video feeder & Carmine L1 window/vsync coordination
src/c64avc/        Custom TI DM642 C64x H.264 decoder (CAVLC + CABAC + QDMA NV12->UYVY422 strip delta)
src/aadsp/         dra300 MOST digital audio streamer, 16-tap Blackman sinc resampler, 12-tap FIR voice mixer & ducking
src/dspload/       RAM-only DM642 DSP image patcher, symlink overlay & recovery reboot
installer/         Atomic USB installer (copie_scr.plain.sh) and uninstaller (uninstall_scr.plain.sh)
tools/             Cross-build script, SH-4 emulator, profile generator, and 30+ host test suites
```

---

## Adding Support for an Unlisted CIC Build

If the installer reports an unknown `HmiMain` build or DSP image:
* **DSP image:** automatically copied to `AADUMP/dvd_dm642.bin` on the USB stick.
* **HmiMain:** create an empty `AAP/dumpflash` file on the stick; the installer dumps the CIC flash to `AADUMP/fs0.img` with on-screen progress (remove `AAP/dumpflash` afterwards). `tools/hmi_profile.py` generates a profile from that dump.

---

## Credits & License

* **[josemalm32/bmw-cic-androidauto](https://github.com/josemalm32/bmw-cic-androidauto)**: Original AAPlugin author and architecture.
* **[wdijahah/bmw-cic-mmi](https://github.com/wdijahah/bmw-cic-mmi)** (CarPlay port): Custom DM642 `c64avc` decoder foundation, Carmine L1 display route, camera guard, iDrive/roller key scanners, `dra300` sinc resampler, USB recovery, HmiMain profiles, and DSP mappings.
* Community contributors, translators, and in-car testers across both projects.

Licensed under **[PolyForm Noncommercial 1.0.0](LICENSE.md)**: free to use, study, modify, and share for any **noncommercial** purpose. Commercial use, selling pre-installed units/sticks, or bundling into a paid product or service requires written permission from [josemalm32](https://github.com/josemalm32). See [NOTICE.md](NOTICE.md) (includes mbed TLS under Apache-2.0).

## Disclaimer

Not affiliated with or endorsed by BMW AG or Google LLC. This software loads a small plugin shim into CIC flash and invokes internal head-unit interfaces. Use entirely at your own risk and never interact with settings or screens while driving.
