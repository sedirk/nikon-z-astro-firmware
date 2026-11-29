# Nikon Z6 C3.80 Astro RAW & Extended Exposure Firmware

> 🌐 **Language / 语言**: **[简体中文](README.md)** | **English**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Base Firmware](https://img.shields.io/badge/Nikon%20Firmware-C3.80-orange.svg)](https://downloadcenter.nikonimglib.com/en/download/fw/557.html)
[![Release Version](https://img.shields.io/badge/Release-v3.80--modified26-brightgreen.svg)](https://github.com/sedirk/nikon-z-astro-firmware/releases/tag/v3.80-modified26)

An open-source reverse-engineering and firmware enhancement suite for the **Nikon Z6 (official firmware C3.80)**. By reconstructing key stages of the in-camera Image Signal Processor (ISP), Video Graphics Controller (VGC), native Z-mount lens power/focus state machines (`ML_LENS` / `LensInfo`), RTOS property evaluators, hardware bit-packer, and menu/timer schedulers, this firmware resolves the five major limitations affecting deep-sky astrophotography and night-sky time-lapse imaging on first-generation Nikon Z mirrorless bodies: **hardcoded RAW spatial vignette/gain comb artifacts (Concentric Colored Rings), aggressive dark-frame hot-pixel clamping ("Star Eater" & broken dark-frame subtraction), the 30-second M-mode shutter cap / start-to-start interval timer bottleneck, the lack of a dark-adaptation pure-red display mode, and standby-sleep focus loss on third-party focus-by-wire Z-mount lenses**.

---

## 1. Feature Matrix

| Problem / Capability | Stock Nikon C3.80 Behavior | Enhanced Firmware Behavior (`Modified26`) | Technical Mechanism & Evidence |
| :--- | :--- | :--- | :--- |
| **Concentric Colored Rings**<br>*(RAW Histogram Comb)* | Frontend ISP injects mandatory $4.39\text{ DN}$ periodic digital gain & 2D spatial shading modulation into full-size RAW, creating periodic missing codes ($0.2276\text{ cyc/DN}$ FFT spike) and severe colored rings under deep-sky stretching | **Decisively Suppressed**: Selecting `Astro RAW (sRGB)` yields smooth continuous RAW histograms, reducing comb spectral peaks by **$9.8\sim 13.5\times$** ($0.2276\text{ cyc/DN}$ bin drops from $27,242$ to $2,012$; `[0.22, 0.24]` band peak drops from $278,093$ to $28,451$) | Routes full-size frontend RAW directly past backend replacement buffers, zeroes 54 2D polynomial terms, locks 4-channel Q12 multipliers to unity $1.0\times$ (`4096`), and configures lossless hardware bit-packing (see [Tech Doc 01](docs/01_ASTRO_RAW_AND_CONCENTRIC_RINGS_EN.md)) |
| **Star-Eater & Dark Clamping**<br>*(Hot Pixel Suppression)* | Backend ISP applies aggressive $3\times 3$ same-color neighborhood clamping (`max8 + 8k`), erasing faint single-pixel pinpoint stars and invalidating Master Dark calibration | **True Physical Preservation**: Completely bypasses neighborhood hot-pixel suppression; faint stellar photons and true dark-current hot pixels are recorded linearly for clean dark subtraction | Frozen 112 hot-pixel benchmark records `0/112` clamp hits across both lossless and uncompressed long-exposure darks (`5s` & `60s`), unclipped bias readout noise $\approx 4.11\text{ DN}$ ($3.54\text{ DN}$ central 68%), and zero `0 ADU` clipped pixels (see [Tech Doc 02](docs/02_STAR_EATER_AND_DARK_CURRENT_EN.md)) |
| **Seamless Menu Toggle & sRGB Lock**<br>*(UI-Switchable Astro Mode)* | Cannot disable internal RAW spatial scaling | **Borrowed Color Space Menu Switch**: Toggle freely under `Photo Shooting Menu -> Astro RAW mode` (repurposes stock *Color space*), decoupled from `NEF (RAW) recording` (12/14-bit and Lossless/Uncompressed/Lossy at all shutter speeds), with `i`-menu, `My Menu`, and `U1/U2/U3` support | Repurposes Color Space menu property `PID 0x0526` (`RAM 0xC24CDEA0`) while locking effective color space `PID 0x130A = 0` (`sRGB`) at `0x1014BB28` — filenames always remain `Z61_xxxx.NEF` (see [Tech Doc 03](docs/03_UI_SWITCH_AND_COLOR_SPACE_ARCHITECTURE_EN.md)) |
| **Resident `30"~600"` Shutter Speeds**<br>*(Extended M-Mode Exposures)* | M-mode timed exposures stop at `30"`, requiring external intervalometers or manual Bulb/Time actuation for longer subs | **8 Built-in Long Shutter Steps**: Directly dial **`60", 90", 120", 180", 240", 300", 480", 600"`** in M mode without an external release cable | Extends 1/3-EV shutter lookup tables, UI labels, and exposure timer dividers (see [Tech Doc 04](docs/04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER_EN.md)) |
| **Post-Exposure Pure Wait Intervalometer**<br>*(Interval Timer Shooting)* | Stock interval is measured *start-to-start*, shrinking sensor cooldown gaps or dropping frames whenever exposure + LENR exceeds interval | **Countdown Starts After Exposure**: Configured interval acts as pure post-exposure wait/cooldown gap, with dynamic **End day/time** calculation accounting for exposure + LENR + delay | Hooks exposure-completion callback `0x101FF392` and injects dynamic end-time predictor `0x1049C26C -> 0x1002E000` (see [Tech Doc 04](docs/04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER_EN.md)) |
| **Zeroed Gain Boost & Astro-Mod Restoration**<br>*(Unity Q12 Channel Gain)* | Applies hidden non-unity Q12 digital pre-scaling before NEF encoding ($k_R \approx 1.295\times$, $k_B \approx 1.263\times$), causing severe red casts in RAW viewers and premature red-channel clipping on UV/IR-cut modified ($\text{H}\alpha$) bodies | **Gain Pre-Scaling Zeroed ($1.0\times$ Unity)**: Eliminates artificial in-camera channel multipliers, restoring linear sensor photo-electron response and full red-channel headroom on astro-modified bodies without abnormal reddening | Locks all 4 Bayer channel Q12 multipliers at `0x10122CBC` to exact `4096` ($1.0000\times$); center flat `R/G1` median drops from pre-scaled `1.0103` to native QE ratio `0.8997` (see [Tech Doc 01](docs/01_ASTRO_RAW_AND_CONCENTRIC_RINGS_EN.md)) |
| **In-Camera Night Vision Red Display**<br>*(Dark-Adaptation Red UI & LiveView)* | First-gen Z6 lacks a warm/red display mode; bright blue/green/white light from the rear LCD and OLED EVF ruins human scotopic dark adaptation | **Pure-Red Rear LCD + OLED EVF Toggle**: Switch under `Setup Menu -> Astro red display` (repurposes stock *Information display*, `G = 0, B = 0`), bindable to the top of `My Menu` for one-button blind toggling; recorded NEF RAW, JPEGs, metering/histograms, and external HDMI output remain **100% uncontaminated full color** | Repurposes `PID 0x1111` (`RAM 0xC24DD0EC`), intercepting only VGC Channel 1 (`0x20144000`) hardware CSC (`0x00003000`) and framing grid (`0x20145618`), while permanently locking the `DISP` info screen to `Light on dark` (see [Tech Doc 05](docs/NIGHT_VISION_RED_DISPLAY_ARCHITECTURE_EN.md)) |
| **Standby & Mode-Switch Focus Retention**<br>*(Fly-by-Wire Z-Mount Lenses)* | Stock *Save focus position* only restores focus on cold power-off/on; automatic standby sleep (`ML_LENS` `IPC_Case02`) or Playback power cycling resets stepping-motor lenses (e.g., Viltrox AF 16mm F1.8 Z) to `0`, ruining stellar infinity focus | **Seamless Standby & Playback Focus Memory**: With `Setup Menu -> Save focus position = ON`, pinpoint stellar focus is automatically preserved and restored across standby sleep/wake cycles, Playback review, and cold reboots (`OFF` preserves 100% stock behavior) | Hooks native `LensInfo.c` `PID 0x4523` (`RAM 0xC24E2AB4`) & `PID 0x460B` per-cycle token (`buf[15] = 0xA5`) via 4 trampolines driving `ML_LENS` save & `Cmd 0x48` restore (see [Tech Doc 06](docs/STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md)) |

---

## 2. Real-Camera Verification

Matched flat, bias, and long-exposure dark frames captured on physical Nikon Z6 hardware confirm end-to-end signal integrity:

![Real-Camera Histogram & Comb Suppression Verification](docs/images/modified22_real_camera_verification.png)

- **Left Column (`Standard (sRGB)`)**: Around the ~3300 DN flat-field peak, the RAW histogram exhibits periodic missing-code spikes, producing an intense $278,093$ FFT comb peak in the $0.2276\text{ cyc/DN}$ band;
- **Right Column (`Astro RAW (sRGB)`)**: The histogram follows a smooth physical Poisson-Gaussian envelope with comb amplitude suppressed by **$9.8\sim 13.5\times$** ($0.2276$ bin reduced from $27,242$ to $2,012$; band peak reduced to $28,451$), while preserving standard `Z61_xxxx.NEF` naming and native `sRGB` EXIF/preview metadata;
- **Long-Exposure Lossless & Uncompressed Parity**: Across `5s` and extended M-mode `60s` 14-bit dark frames, both `Lossless compressed` and `Uncompressed` (`42,920,960` B `packed-14`) match `LibRaw 0.22.2` with zero pixel diffs, identical readout noise (`5s` central 68% $\approx 4.24\text{ DN}$), and `0/112` hot-pixel clamp hits.

---

## 3. Zero-Python One-Click Patcher & Camera Flash Guide

> [!NOTE]
> **Copyright & Clean-Room Distribution Policy (Zero Proprietary Firmware Hosted)**: Out of respect for Nikon Corporation's firmware intellectual property, **neither this Git repository nor GitHub Releases host or distribute any proprietary Nikon or pre-patched firmware binaries (`.bin` / `.BIN`)**. Instead, download official `Z_6_0380.bin` directly from Nikon and double-click our **zero-install one-click patcher** to build and cryptographically verify `EG162080.BIN` locally on your own computer in ~1 second (100% offline, zero uploads).

### 3.1 Option A (Recommended · Beginner-Friendly): Zero-Python One-Click GUI Tools
No Python, command line, or developer tools needed — just **3 easy steps**:
1. **Download Official C3.80 Firmware from Nikon**: Open the **[Nikon Download Center (Z6 Firmware C3.80)](https://downloadcenter.nikonimglib.com/en/download/fw/557.html)**, accept the license agreement at the bottom, and download **`Z_6_0380.bin`** (`34,923,366` bytes, SHA-256: `ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54`);
2. **Double-Click Either One-Click Patcher** (both produce 100% byte-identical output):
   - 🪟 **Standalone Windows Native GUI App** (from **[GitHub Releases (`v3.80-modified26`)](https://github.com/sedirk/nikon-z-astro-firmware/releases/tag/v3.80-modified26)**):
     - **[`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`](https://github.com/sedirk/nikon-z-astro-firmware/releases/download/v3.80-modified26/Nikon-Z6-C380-Astro-OneClick-Patcher.exe)** (`87,040` B, SHA-256: `7061b1afeabd48bb2ce505079fbcfc7182a2b7046a0960504d54e546f3e56783`; runs out-of-the-box on Windows 10/11, **auto-detects `Z_6_0380.bin` in your `Downloads` / `Desktop` folder**, and can write `EG162080.BIN` directly to your memory card with read-back SHA-256 verification; repo clones can also double-click [`Start-Windows-OneClick-Patcher.bat`](Start-Windows-OneClick-Patcher.bat));
   - 🌐 **Cross-Platform Offline Single-File Browser Patcher** (Windows / macOS / Linux, zero SmartScreen prompts, included in both repo root and Releases):
     - **[`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](Nikon-Z6-C380-Astro-OneClick-Patcher.html)** (`67,904` B, SHA-256: `1dd842040593f881dce42e99b2fa09c83490aa8e542a40d4f38fc8a2aa387ef3`; double-click to open in Edge/Chrome/Safari/Firefox, select or drag-and-drop `Z_6_0380.bin`, and click the big green button; standalone checksums in [`SHA256SUMS.txt`](https://github.com/sedirk/nikon-z-astro-firmware/releases/download/v3.80-modified26/SHA256SUMS.txt));
3. **Click the Big Green Button to Generate `EG162080.BIN`**: Defaults to the latest camera-verified **`Modified26`** release (with dropdown support for `Modified24` and Stock C3.80 rollback), verifying all 117 patch spans, byte-for-byte reversibility, CRC-16, and SHA-256 in memory:
   - Patched Astro module `EG162080.BIN` (`01_MODIFIED26/EG162080.BIN` inside full kit `.zip`): `33,502,842` B, SHA-256: `2a7faa0c0913947380065391b554a440a4e10468b757846dcb5f28c7bd8d9014`, CRC-16/XMODEM: `0xdd4d`;
   - Official Stock C3.80 rollback module `02_STOCK_C380_ROLLBACK/EG162080.BIN`: `33,502,842` B, SHA-256: `1e6348d58750e67372d0a8e363932c57ee9c04d0eb8f62803bcd19812df0d25c`.

### 3.2 Option B (For Developers): Reproducible Python CLI Builder
With Python 3.10+ (standard library only, zero third-party packages), build the full kit directory and deterministic `.zip` from the command line:
```bash
python tools/build_modified26.py --stock /path/to/Z_6_0380.bin --output-dir outputs/Nikon-Z6-C380-Modified26-Astro-Firmware --zip
```

### 3.3 Camera Flashing & Anytime Rollback Steps (4 Easy Steps)
1. Format an XQD / CFexpress memory card inside your Nikon Z6;
2. Copy the generated **`EG162080.BIN`** (`01_MODIFIED26/EG162080.BIN`) to the **top-level root directory** of the memory card (do not place it inside any subfolder, and keep only **one** `.BIN` file at the card root);
3. Insert a **fully charged genuine Nikon battery**, power on, open **`Setup Menu (wrench icon) -> Firmware version -> Update`**, and follow on-screen prompts;
4. Wait ~2 minutes without turning off the camera or removing the battery/card, then power off when prompted.

> [!TIP]
> Whenever the camera boots normally into the menu system, you can place the Stock rollback `EG162080.BIN` (`02_STOCK_C380_ROLLBACK/EG162080.BIN`, exported by the one-click patcher) at the memory card root and run `Firmware version -> Update` to revert cleanly to 100% Stock C3.80.
### 3.4 Core Menu Switches & In-Camera Operation (All 36 Camera Languages)

To integrate natively with Nikon's UI state machine, `i`-menu, `My Menu`, and `U1/U2/U3` user-setting banks without invasive menu-tree reallocation, two low-frequency stock menu slots are repurposed alongside extending stock *Save focus position* across standby cycles:

| Enhanced Feature Toggle | Menu Location & Property ID | Original Stock Options | Enhanced Options & Runtime Behavior |
| :--- | :--- | :--- | :--- |
| **Astro RAW mode**<br>*(天文直通RAW模式)* | **Photo Shooting Menu -> Color space**<br>(`PID 0x0526` @ `RAM 0xC24CDEA0`) | `0 = sRGB`<br>`1 = Adobe RGB` | **`0 = Standard (sRGB)`**: 100% stock C3.80 ISP pipeline<br>**`1 = Astro RAW (sRGB)`**: Enables Astro RAW bypass & $1.0\times$ unity Q12 channel gain<br>*Effective color space `PID 0x130A` is permanently locked to `0 (sRGB)`; filenames always stay `Z61_xxxx.NEF`* |
| **Astro red display**<br>*(天文红光显示)* | **Setup Menu (Wrench) -> Information display**<br>(`PID 0x1111` @ `RAM 0xC24DD0EC`, `rom_default = 0`) | `0 = Dark on light`<br>`1 = Light on dark` | **`0 = Off (Standard)`**: Rear LCD & OLED EVF render normal full color<br>**`1 = On (Astro Red)`**: Rear LCD & OLED EVF (including hardware framing grid) switch to pure-red night vision (`G = 0, B = 0`)<br>*The `DISP` shooting-info screen is permanently locked to eye-friendly **`Light on dark`**; recorded NEF/JPEG & external HDMI are unaffected* |
| **Save focus position**<br>*(保存对焦位置)* | **Setup Menu (Wrench) -> Save focus position**<br>(`PID 0x4523` @ `RAM 0xC24E2AB4`, `rom_default = 0`) | `0 = OFF`<br>`1 = ON` (cold power-off only; standby sleep loses focus) | **`0 = OFF`**: 100% stock C3.80 behavior<br>**`1 = ON`**: Automatically saves and restores exact focus coordinates across cold power cycles, **standby timer sleep/wake**, and **Playback transitions** (supports Viltrox & third-party Z lenses; cleared safely on hot-unmount) |
> [!IMPORTANT]
> **First-Boot Red Display Note (NVRAM Setting Inheritance)**: Nikon firmware updates preserve personal settings stored in camera NVRAM. If you previously set **`Setup Menu -> Information display`** to **`Light on dark` (`1`)** under stock firmware, the camera will inherit `PID 0x1111 == 1` and boot directly into **Astro Red** mode after flashing. Simply open **`Setup Menu -> Astro red display`** once and switch it back to **`Off (Standard)` (`0`)** to persist normal full-color display (*Reset all settings* defaults to `0 = Off` via `rom_default = 0`).

Menu navigation and display pipelines were also validated in a QEMU system-emulation harness (screenshots below show an earlier prototype UI for interaction reference):

| LiveView & Info Strip | Menu System & Mode Selection |
| :---: | :---: |
| ![QEMU LiveView Prototype Screenshot](docs/images/qemu_simulator_liveview.png) | ![QEMU Menu Prototype Screenshot](docs/images/qemu_simulator_menu.png) |

1. **Enable Astro RAW**: Open **`Photo Shooting Menu -> Astro RAW mode`** (repurposes *Color space*) and select **`Astro RAW (sRGB)`**, or toggle it via the `i` menu / `U1/U2/U3` banks;
2. **One-Button Blind Red Display Toggle**: Open **`Setup Menu -> Astro red display`** (repurposes *Information display*) to toggle night-vision red mode; register it as the top item in **`My Menu`** and assign `Fn1/Fn2` to *Access top item in My Menu* for instant blind toggling in the dark;
3. **Extended M-Mode Shutter & Pure-Wait Intervalometer**: Turn the mode dial to **M** and rotate the main command dial past `30"` to select **`60"`, `90"`, `120"`, `180"`, `240"`, `300"`, `480"`, `600"`**; in Interval Timer Shooting, each interval countdown begins strictly after the preceding exposure completes.
4. **Enable Standby Focus Retention**: When shooting with focus-by-wire Z-mount lenses (e.g., Viltrox AF 16mm F1.8 Z), enable **`Setup Menu -> Save focus position`** (`ON`) so stellar infinity focus persists across automatic standby sleep and image review.

---

## 4. Technical Documentation & Quantitative Evidence

Architecture monographs, disassembly notes, real-camera pixel audits, and release history are organized below:

1. **[Tech Monograph 01 — Astro RAW Pipeline Reconstruction & Concentric Ring Elimination](docs/01_ASTRO_RAW_AND_CONCENTRIC_RINGS_EN.md)**  
   *Disassembly of 14 dynamic ISP & hardware bit-packer hooks, 54-term 2D shading polynomial sanitization, and Q12 unity-gain locking.*
2. **[Tech Monograph 02 — Bypassing Star-Eater & Preserving Physical Dark Current](docs/02_STAR_EATER_AND_DARK_CURRENT_EN.md)**  
   *Analysis of the `0x100C2654` $3\times 3$ same-color neighborhood clamp bypass and frozen 112 hot-pixel benchmarks.*
3. **[Tech Monograph 03 — Seamless UI Switch & Dual-Layer Color Space Architecture](docs/03_UI_SWITCH_AND_COLOR_SPACE_ARCHITECTURE_EN.md)**  
   *Orthogonal repurposed-menu architecture (`PID 0x0526` & `PID 0x1111`) paired with effective `PID 0x130A = 0 (sRGB)` locking.*
4. **[Tech Monograph 04 — M-Mode 600s Extended Shutter & Post-Exposure Interval Timer](docs/04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER_EN.md)**  
   *Shutter table extension, exposure-complete callback hooking (`0x101FF392`), and dynamic end-time prediction (`0x1002E000`).*
5. **[Tech Monograph 05 — In-Camera Night Vision Red Display & VGC Backend Isolation](docs/NIGHT_VISION_RED_DISPLAY_ARCHITECTURE_EN.md)**  
   *Nikon Z8 `d11` warm-display reverse engineering, Z6 VGC Channel 1 (`0x20144000`) CSC & framing-grid red transformation, HDMI clean-feed isolation, and QEMU/camera verification.*
6. **[Tech Monograph 06 — Standby & Mode-Switch Focus Retention Architecture (`ML_LENS` v3)](docs/STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md)**  
   *Root-cause disassembly of `ML_LENS` `IPC_Case02` standby veto, `PID 0x4523` / `PID 0x460B` `buf[15] = 0xA5` token gating, and 4 `LensInfo.c` hooks.*
7. **[Real-Camera Verification — Uncompressed Astro RAW Hardware Bit-Packer Fix & 9-NEF Audit](docs/MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18_EN.md)**  
   *Root-cause analysis of `0x100A34D0 -> 0x1002DB5C`, 437-case Unicorn matrix, and physical `5s`/`60s` NEF pixel verification.*
8. **[One-Click Patchers & Reproducible Build Guide](docs/TOOLS_EN.md)** / **[Documentation Index](docs/README_EN.md)**  
   *Guide to zero-Python browser/Windows one-click patchers, `build_modified26.py`, clean-room XOR mask recovery, and automated repository hygiene checks.*
9. **[Machine-Readable Sample Evidence Catalog](docs/SAMPLE_EVIDENCE_CATALOG.json)**  
   *SHA-256 digests, EXIF/MakerNote metadata, spectral/noise measurements across all 130 real-camera NEF test frames, and `docs/evidence/` native probe records.*
10. **[Release Changelog & Iteration History](docs/CHANGELOG_EN.md)** · **[New-Camera Native Astro Features Porting TODO Roadmap](docs/TODO_NEW_CAMERA_ASTRO_FEATURES_EN.md)**  
    *Standalone official release history alongside the prioritized roadmap for porting Z8 / Z9 / Zf / Z6III native astro features.*

---

## 5. Acknowledgements & Credits

This project builds upon foundational research and tooling from the open-source camera reverse-engineering and astrophotography communities:

- **[Wonder-Lantern / z6-qemu / z7-qemu](https://github.com/WonderLantern)**: Created by **vic2349** and the WonderLantern contributors, enabling safe offline execution and peripheral emulation before physical camera testing.
- **[RealCaCl2 / z30-firmware-extensions](https://github.com/RealCaCl2/z30-firmware-extensions)**: Clean-room spanning-tree XOR mask recovery methodology, CRC conventions, and Nikon Z firmware container insights.
- **[Mark Shelley](https://www.markshelley.co.uk/Astronomy/concentric_ring_diagnosis.html)**: Pioneering diagnosis of Nikon's concentric colored rings and FFT histogram comb quantification methodology.
- **[Simeon Pilgrim / Nikon-Patch](https://simeonpilgrim.com/nikon-patch/nikon-patch.html)**: Early DSLR firmware patching and dark-current preservation research that inspired the community.

---

## 6. License

Original code, patch recipes, and documentation in this repository are licensed under the **[GNU General Public License v3.0 or later (`GPL-3.0-or-later`)](LICENSE)**. See **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)** for third-party attributions and proprietary firmware notices.

```text
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.
```

*Disclaimer: Flashing modified camera firmware carries inherent hardware risks. Read all flashing and recording instructions carefully before proceeding; you assume sole responsibility for any operational errors or hardware damage.*
