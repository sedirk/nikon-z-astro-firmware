# Porting Newer Nikon Z Native Astrophotography Features to Original Z6 — Unified Roadmap & TODO

> 🌐 **Language / 语言**: **[简体中文](TODO_NEW_CAMERA_ASTRO_FEATURES.md)** | **English** · 🏠 [Back to Main README](../README_EN.md) | **[Docs Index](README_EN.md)** | **[Changelog](CHANGELOG_EN.md)**

## 1. Scope & Production Baseline

With the release of **`Modified26` (`v3.80-modified26`)**, the first-generation **Nikon Z6 (EXPEED 6, official base firmware C3.80)** has resolved all core image-pipeline and field-reliability bottlenecks from our initial roadmap:
- **Scientific RAW Fidelity**: Eliminated hardcoded 2D polynomial shading concentric rings, locked 4-channel Q12 digital multipliers to unity (`1.0000×`), bypassed $3\times 3$ same-color neighborhood hot-pixel clamping ("Star Eater" & dark-subtraction distortion), and restored lossless linear hardware `packed-14` bit-packing across both Lossless Compressed and Uncompressed modes at all shutter speeds (via repurposed *Color space* `PID 0x0526` with effective `sRGB` locked at `PID 0x130A = 0`);
- **Long-Exposure & Interval Automation**: Added resident M-mode `60"~600"` timed shutter speeds alongside a true post-exposure wait intervalometer with dynamic end day/time prediction;
- **New-Body Native Features Already Ported & Camera-Verified**:
  1. **In-Camera Night Vision Pure-Red Display** — reverse-engineered from **Nikon Z8 / Z9 / Zf / Z6III `d11: Warm display colors`**, hosted on `Setup Menu -> Astro red display` (`PID 0x1111`) driving VGC Channel 1 (rear LCD + OLED EVF) pure-red output and pure-red hardware framing grids with zero RAW/JPEG/HDMI contamination (see [NIGHT_VISION_RED_DISPLAY_ARCHITECTURE_EN.md](NIGHT_VISION_RED_DISPLAY_ARCHITECTURE_EN.md));
  2. **Standby & Mode-Switch Focus Position Retention (`ML_LENS` v3)** — matching newer bodies' cross-standby focus retention via `Setup Menu -> Save focus position` (`PID 0x4523`) and `PID 0x460B` per-cycle token gating across native and third-party fly-by-wire Z-mount lenses (see [STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md](STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md)).

Beyond those two shipped capabilities, newer Nikon Z bodies (**Z9, Z8, Zf C1.00–C3.01, Z6III, Z5II**) introduced several additional factory features tailored for dark-sky framing, pixel-accurate star focusing, long-exposure progress visibility, and focus-ring lockouts. This document consolidates all remaining unported factory astrophotography features into a single prioritized **TODO Roadmap** for the original Nikon Z6.

---

## 2. Unified Porting TODO Matrix

Items are ranked into three tiers by **field astrophotography utility × reverse-engineering feasibility on Z6 C3.80 hardware (ARM/Thumb main RTOS + VGC display backend + `LensInfo` subsystem)**:

| TODO ID | Tier & Priority | Target Capability | Reference Newer Nikon Z Feature & Anchor | Current Original Z6 (`Modified26`) State | Primary Engineering Entry Point & Safety Boundary | Status |
| :---: | :---: | :--- | :--- | :--- | :--- | :---: |
| **`TODO-01`** | **Tier 1 · P1** | **Starlight View**<br>*(星光视图)* | Z9 / Z8 / Zf (`d10`) / Z6III<br>`eDSID 0x027b` (`StarlightView`) | Only standard `d8` (*Apply settings to live view* = Off); LiveView frame rate stays high with short integration, burying Milky Way structure and foregrounds in noise | Extend Photo Lv sensor frame integration time (~10–15 fps accumulation) + dedicated Lv shadow-lift LUT + extended low-light contrast-AF floor; **strictly isolated from still-capture RAW exposure/gain paths** | `[ ] Queued` |
| **`TODO-02`** | **Tier 1 · P1** | **`400%` 1:4 Pixel-Accurate LiveView Zoom + Zoom-Gated Peaking & Max-Aperture Lv** | Z8 / Z9 / Zf C3.00 (`a12` Focus peaking only during zoom, `a13` Maximum aperture Lv) / Z6III | Caps at `200%` zoom; full-screen focus peaking clutters noisy night skies; stopping down darkens LiveView star visibility | Extend VGC LiveView scaler crop step table (`50% -> 100% -> 200% -> 400%` nearest-neighbor point-replicated zoom for Bahtinov diffraction spikes); gate peaking overlay on `zoom_level > 0` and hold wide-open aperture during Lv | `[ ] Queued` |
| **`TODO-03`** | **Tier 1 · P1** | **Real-Time Long-Exposure Countdown (Top OLED Sub-Display First) & `720"` / `900"` Speeds** | Z8 / Zf (`d7: Extended shutter speeds (M)`) / Z6III<br>`60s–900s` + elapsed/remaining timer | Provides `60"~600"` timed speeds, but stops short of `900"` and shows no live countdown once the shutter opens | Append `720"` (12 min) and `900"` (15 min) to 1/3-EV shutter & millisecond timer tables; drive the **top OLED sub-display** with 1 Hz remaining-seconds updates (zero backlight glare, zero rear-LCD thermal amp glow) | `[ ] Queued` |
| **`TODO-04`** | **Tier 1 · P2** | **One-Button Manual Focus Bookmark & Instant Recall**<br>*(Save & Recall Focus Position)* | Z8 / Z9 / Zf / Z6III<br>Custom control *Save / Recall focus position* | `PID 0x4523` auto-retains focus across power/standby cycles, but lacks on-demand recall after refocusing on a close foreground | Reuse `LensInfo.c` focus-recall slot `PID 0x460C` (`[0xC18D4110 + 0x2C]` 16B) and `Cmd 0x48` (`0x1007B85A`) mapped during `Modified26` work to bookmark true stellar infinity and jump back via a custom button | `[ ] Queued` |
| **`TODO-05`** | **Tier 2 · P2** | **Manual Focus Ring Soft-Lock & Linear Focus Throw**<br>*(MF Ring Lock & Rotation Range)* | Z8 / Z9 / Zf / Z6III<br>Custom `f`-menu *Focus ring rotation range* & focus lock | Attaching dew-heater straps or rotating mist/star filters easily nudges focus-by-wire rings; velocity-sensitive MF curves hinder sub-millimeter infinity tuning | Gate manual focus-ring encoder deltas in `MLLENS` / `LensInfo` when MF Soft-Lock is engaged (eliminating gaffer tape); audit Z-mount lens linear-throw capability descriptors | `[ ] Queued` |
| **`TODO-06`** | **Tier 2 · P3** | **Independent Ultra-Dim Night-Vision Red Brightness**<br>*(Warm Display Brightness)* | Z8 / Z9 / Zf<br>`eDSID 0x027d` (`WarmDisplayColorBrightness`) | `PID 0x1111` `LumaRed` applies a `0.234×` digital attenuation, but physical panel backlight stays shared with daytime color mode | Hook Manager A panel/EVF brightness evaluation (`0x1024784c`) so `PID 0x1111 == 1` automatically selects a dedicated Bortle 1–2 minimum backlight level and `0` restores the daytime brightness setting | `[ ] Queued` |
| **`TODO-07`** | **Tier 2/3 · P3** | **Extended `5s` / `10s` Exposure Delay Mode & Pixel-Shift High-Res Assessment** | Zf C2.00 (`d5`) / Z8 (`d6`) Exposure delay; Zf / Z8 / Z6III Pixel shift (`NEFX`) | Stock `d5` Exposure delay caps at `3s`; no multi-frame IBIS pixel-shift shooting | Evaluate extending persistent `d5` delay steps to `5s / 10s` (damping mount vibrations without self-timer standby resets); document `RX62N` VR coprocessor protocol boundaries for future Pixel Shift research | `[ ] Long-Term` |

---

## 3. Detailed Technical Specifications & Reverse-Engineering Entry Points

### 3.1 `TODO-01`: Starlight View
- **Field Bottleneck**: Under Bortle 1–3 skies or narrowband/light-pollution filters, disabling stock `d8: Apply settings to live view` on the original Z6 still keeps sensor LiveView readout at standard frame rates, starving each preview frame of photons and forcing blind high-ISO test shots just to frame nebulae or landscapes.
- **New-Body Reference Truth**: Disassembly of Nikon Z8 C3.12 (`eDSID 0x027b`) confirms that *Starlight View* combines **longer sensor readout integration intervals in Photo LiveView** (~10–15 fps frame accumulation) with a dedicated shadow-lifting display LUT and slower, higher-sensitivity contrast-AF sampling.
- **Z6 Implementation & Safety Contract**:
  1. Locate the C3.80 Photo LiveView exposure/frame-rate governor and pre-VGC preview tone curve;
  2. Ensure orthogonal composability with both `PID 0x1111` (Astro Red Display) and `PID 0x0526` (Astro RAW);
  3. **Hard Boundary**: Releasing the shutter for still capture must revert 100% to the user's M-mode shutter/ISO and unmodified linear RAW readout, producing bit-identical NEF statistics compared to Starlight View Off.

### 3.2 `TODO-02`: `400%` Pixel-Accurate LiveView Zoom + Zoom-Gated Peaking & Max-Aperture Lv
- **Field Bottleneck**: On fast wide-angle astro lenses (14mm / 16mm / 20mm), Z6's `200%` maximum LiveView zoom renders faint stars as 1–2 screen pixels, limiting Bahtinov-mask spike centering precision. Meanwhile, enabling Focus Peaking floods the `100%` composition view with false high-ISO noise highlights.
- **Z6 Implementation Notes**:
  1. **`400%` Nearest-Neighbor Zoom**: Inspect the LiveView zoom step table and VGC main-plane input crop registers (`0x20144200..0x20144260`) to add a `400%` step using crisp integer pixel replication rather than bilinear blur;
  2. **Focus Peaking Only During Zoom (Zf `a12`)**: Gate peaking overlay activation on `zoom_level > 0` so full-frame composition stays clean while zooming in automatically highlights star/foreground edges;
  3. **Maximum Aperture Lv (Zf `a13`)**: Keep the physical lens diaphragm wide open during LiveView framing/focusing even when stopped down by 0.5–1 EV for coma control, stopping down only upon shutter release.

### 3.3 `TODO-03`: Real-Time Long-Exposure Countdown (Top OLED Sub-Display) & `720"` / `900"` Speeds
- **Field Bottleneck**: While `Modified26` provides built-in `60"~600"` M-mode exposures, the camera displays no remaining-time readout during exposure, and narrowband deep-sky setups frequently benefit from `720"` (12-minute) and `900"` (15-minute) sub-exposures.
- **Unique Z6 Hardware Advantage**:
  1. Unlike the Zf and Z6III, the original Z6 features a **dedicated top monochrome OLED sub-display** isolated on the top plate well away from the CMOS sensor;
  2. Updating remaining exposure seconds (`599s -> 0s`) at 1 Hz on the top OLED sub-display during `>= 60"` (and Bulb/Time) exposures provides zero-glare dark-sky feedback while keeping the rear LCD completely off to prevent sensor thermal amp glow;
  3. Audit remaining opcode table slots in the M-mode extended shutter v2 implementation ([04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER_EN.md](04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER_EN.md)) to append `720"` (`720,000 ms`) and `900"` (`900,000 ms`).

### 3.4 `TODO-04`: One-Button Manual Focus Bookmark & Instant Recall
- **Field Bottleneck**: Nightscape workflows often alternate between infinity star trackers and close-range (`1.5m–3m`) foreground focus stacks; re-acquiring Bahtinov infinity focus in the dark after shooting foregrounds wastes valuable clear-sky time.
- **Existing `Modified26` Foundation**: Our `LensInfo.c` standby-focus reverse engineering ([STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md](STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md)) already mapped:
  - Runtime power-cycle focus buffer `PID 0x460B` (`RAM 0xC24E2B94`, pointer `[0xC18D4138]`);
  - The adjacent **16-byte focus-recall slot `PID 0x460C`** (`[0xC18D4110 + 0x2C]`, cleared alongside `0x10162D24`);
  - Live focus query `0x1015E84E`, 8-byte lens ID query `0x1015D3E2`, and absolute focus restore command builder `Cmd 0x48` (`0x1007B85A`).
- **Implementation Path**: Bind custom-button callbacks to snapshot `(lens_id, focus_pos)` into a dedicated bookmark slot and issue `Cmd 0x48` upon verifying matching `lens_id`.

### 3.5 `TODO-05`: Manual Focus Ring Soft-Lock & Linear Focus Throw
- **Field Bottleneck**: Wrapping dew heaters or threading star/diffusion filters onto fly-by-wire lenses after focusing frequently bumps the focus ring; nonlinear velocity-coupled rings also jump unpredictably near infinity.
- **Z6 Implementation Notes**:
  1. **MF Ring Soft-Lock**: Intercept manual focus-ring encoder delta packets inside `MLLENS` / `LensInfo` so manual ring nudges are ignored while locked, without interfering with shutter actuation, aperture control, or `PID 0x4523` standby focus restore;
  2. **Linear Focus Throw**: Check whether C3.80's Z-mount lens communication layer already exposes linear rotation-range opcodes for compatible S-Line and third-party lenses.

### 3.6 `TODO-06`: Independent Ultra-Dim Night-Vision Red Brightness
- **Field Bottleneck**: Daytime menu inspection requires moderate-to-high LCD brightness, whereas pristine Bortle 1–2 dark skies benefit from minimum panel backlight whenever red mode is active.
- **Z6 Implementation Notes**: Mirroring Z8 `eDSID 0x027d`, intercept Manager A backlight/EVF brightness evaluation so `PID 0x1111 == 1` (*On (Astro Red)*) automatically applies a dedicated ultra-low dark-sky backlight level, seamlessly restoring the user's daytime brightness setting when `PID 0x1111 == 0`.

### 3.7 `TODO-07`: `5s` / `10s` Exposure Delay Extension & Pixel-Shift Boundary Assessment
- **Extended Exposure Delay (`5s` / `10s`)**: Unlike the Self-Timer (which resets to Off after standby or power-off), Custom Setting **`d5: Exposure delay mode`** persists across standby and power cycles, but stock C3.80 caps at `3s`. Adding `5s` and `10s` options allows long-focal-length star-tracker rigs to settle completely after shutter press.
- **Pixel-Shift High-Resolution Shooting Boundary**: Newer bodies (Zf / Z8 / Z6III) step the IBIS voice-coil stage in `0.5`- or `1.0`-pixel increments across 4/8/16/32 raw frames (`NEFX`). On the original Z6, 5-axis IBIS is closed-loop controlled by a separate **`RX62N` microcontroller** (`nikonvr` domain). Driving deterministic sub-pixel offsets requires cross-MCU IPC reverse engineering and carries higher hardware risk than main-RTOS features; it is therefore classified as a **Tier 3 long-term research item** that will never block Tier 1 / Tier 2 deliveries.

---

## 4. Engineering Discipline & Release Sign-Off Gates

Every item in this TODO roadmap must satisfy the repository's five mandatory release gates before entering a numbered production firmware:

1. **Single-Variable Isolated Prototyping**: Develop and validate one TODO capability per experimental branch/cave allocation (`Free Hole B` retains **`1,940` bytes** of contiguous zero-filled headroom at `0x1002E76C..0x1002EF00`, alongside additional read-only alignment holes); never bundle unverified features into production builds;
2. **Zero-Side-Effect Default Contract**: With any new toggle set to `0` (`Off`) or after *Reset all settings*, camera behavior must remain 100% identical to Stock C3.80 / `Modified26`;
3. **Unicorn Native Instruction Matrix**: Pass positive state-machine matrices, negative old-build rejection gates, register/APSR conservation checks, and the full `437`-case RAW pipeline regression suite;
4. **`z6-qemu` Dual-Profile Emulation & Offline Updater Audit**: Pass GUI menu/LiveView framebuffer scanout probes plus single-module updater file and flash-sector scheduler audits;
5. **Physical Nikon Z6 Hardware Sign-Off**: Confirm real-camera operation and 100% uncontaminated NEF RAW pixel output before promoting evidence JSONs to `docs/evidence/` and tagging a new release.
