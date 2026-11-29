# Tools & Reproducible Build Guide

> 🌐 **Language / 语言**: **[简体中文](TOOLS.md)** | **English** · 🏠 [Back to Main README](../README_EN.md)

All core firmware building, container unpacking, and repository hygiene tools in this repository are written using the **Python 3.10+ standard library only**. They run directly from the repository root without connecting to a camera, never touch hardware directly, and bundle zero proprietary binaries or precomputed third-party XOR tables in the Git source tree.

> [!TIP]
> **Zero-Python One-Click Option (Recommended for Photographers)**: Out of respect for firmware copyright boundaries, **neither this Git repository nor GitHub Releases distribute proprietary `.bin` / `.BIN` firmware binaries**. No Python is needed: download official `Z_6_0380.bin` from Nikon, then double-click the single-file offline browser patcher **[`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html)** in the repo root (or [`Start-Windows-OneClick-Patcher.bat`](../Start-Windows-OneClick-Patcher.bat), or the standalone Windows GUI **`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`** from **[GitHub Releases (`v3.80-modified26`)](https://github.com/sedirk/nikon-z-astro-firmware/releases/tag/v3.80-modified26)**) to synthesize and verify `EG162080.BIN` locally in ~1 second.

---

## 1. Zero-Python One-Click GUI Patchers (For All Photographers)

Two zero-dependency local patchers share the exact same deduplicated patch payload (`117` `Modified26` spans, `112` `Modified24` subset spans, and `511` structural zero-sample offsets) and produce 100% byte-identical firmware binaries:

| One-Click Tool | Location & Size | SHA-256 Digest | Platform & Key Features |
| :--- | :--- | :--- | :--- |
| **`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`** | GitHub Releases (`v3.80-modified26`) (`87,040` B) | `7061b1afeabd48bb2ce505079fbcfc7182a2b7046a0960504d54e546f3e56783` | Portable Windows 10/11 native GUI (built with inbox .NET Framework 4.x), auto-detects `Z_6_0380.bin` in `Downloads` / `Desktop`, writes directly to memory card root with read-back verification, and supports `--self-test <Z_6_0380.bin>` |
| **[`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html)** | Repo root & GitHub Releases (`67,904` B) | `1dd842040593f881dce42e99b2fa09c83490aa8e542a40d4f38fc8a2aa387ef3` | Cross-platform offline single-file HTML app (Windows / macOS / Linux); double-click in Edge/Chrome/Safari/Firefox with zero SmartScreen prompts |
| **[`Start-Windows-OneClick-Patcher.bat`](../Start-Windows-OneClick-Patcher.bat)** | Repo root | — | One-click Windows launcher for repo clones: launches `.exe`, compiles on the fly in ~1s via inbox `csc.exe` if absent, or falls back to the offline `.html` app |

To regenerate both one-click patchers from the pinned JSON recipes and compile `.exe` locally:

```powershell
python tools/oneclick/build_oneclick_patchers.py
```

---

## 2. Reproducible Python CLI Build & Integrity Verification (For Developers)

Pass your legally obtained official Nikon Z6 C3.80 firmware file `Z_6_0380.bin` (SHA-256: `ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54`) to the standalone builder to stage the full firmware directory (including `01_MODIFIED26/EG162080.BIN`, `02_STOCK_C380_ROLLBACK/EG162080.BIN`, and offline `verify.py`) and a deterministic local `.zip` archive:

```powershell
# Build and package deterministic local .zip archive (Python 3.10+ standard library only)
python tools/build_modified26.py --stock path\to\Z_6_0380.bin --output-dir outputs\Nikon-Z6-C380-Modified26-Astro-Firmware --zip

# Run standalone read-only verification on a built kit directory (size, SHA-256, CRC-16/XMODEM, all 117 patch opcode invariants)
python tools/build_modified26.py --verify outputs\Nikon-Z6-C380-Modified26-Astro-Firmware
```

If you have the optional disassembly verifier installed (`pip install capstone`), pass `--rebuild-from-source` to re-emit every Thumb assembly patch from the source generators in `tools/fw/` and cross-check byte-for-byte against the pinned [`patches/z6-c380-modified26-astro-raw-red-srgb-focus-600s.json`](../patches/z6-c380-modified26-astro-raw-red-srgb-focus-600s.json):

```powershell
python tools/build_modified26.py --stock path\to\Z_6_0380.bin --rebuild-from-source --force
```

---

## 3. Core Public Modules

| Script Path | Dependencies | Purpose |
| :--- | :--- | :--- |
| [`tools/oneclick/build_oneclick_patchers.py`](../tools/oneclick/build_oneclick_patchers.py) | Python 3.10+ stdlib (optional Windows inbox `csc.exe`) | Packs the unified patch/mask-recovery payload from pinned JSON recipes and reproducibly generates [`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html), [`tools/oneclick/NikonZ6AstroPatcherWin.cs`](../tools/oneclick/NikonZ6AstroPatcherWin.cs), and the portable Windows `.exe` |
| [`tools/build_modified26.py`](../tools/build_modified26.py) | Python 3.10+ stdlib (optional `capstone` for `--rebuild-from-source`) | Unpacks official `Z_6_0380.bin`, verifies ROM property table slots (`PID 0x0526`, `PID 0x1111`, `PID 0x130A`, `PID 0x4523`, `PID 0x460B`), applies 117 patch spans (14 Astro RAW & hardware bit-packer hooks, `PID 0x0526` UI switch, 7 `PID 0x1111` VGC Channel 1 Night Vision Red hooks, 5 `PID 0x4523` `"ML_LENS"` standby focus retention spans, post-exposure interval timer, and `60"~600"` M-mode shutter speeds), recomputes CRC-16/XMODEM (`0xdd4d`), proves exact byte-reversal back to Stock C3.80, and atomically stages `01_MODIFIED26/EG162080.BIN` + `02_STOCK_C380_ROLLBACK/EG162080.BIN` (plus deterministic `--zip`) |
| [`tools/fw/z6_focus_standby_v3.py`](../tools/fw/z6_focus_standby_v3.py) / [`z6_night_vision_red.py`](../tools/fw/z6_night_vision_red.py) / [`prepare_modified26_lab.py`](../tools/fw/prepare_modified26_lab.py) | Python 3.10+ stdlib, `capstone` | Emits the Standby Focus cave (`0x1002E650`), Night Vision Red cave (`0x1002E1B0`), 36-language UTF-16LE string pool, and all 117 firmware edits directly from Thumb assembly generators, running instruction-boundary, branch-target, and cave-capacity audits |
| [`tools/fw/package_modified26_kit.py`](../tools/fw/package_modified26_kit.py) / [`verify_modified26_kit.py`](../tools/fw/verify_modified26_kit.py) | Python 3.10+ stdlib | Multi-slot (2/3/4/5/8-slot) researcher kit staging and independent offline multi-invariant verification utilities |
| [`tools/fw/probe_modified26_native.py`](../tools/fw/probe_modified26_native.py) | `unicorn`, `capstone`, `numpy` (optional `rawpy` when `samples/` is present) | Runs offline native ARM/Thumb verification on a clean clone from `Z_6_0380.bin` alone (13 standby save-hook cases, 14 `ML_LENS` wake/consume/clear & `Cmd 0x48` end-to-end restore cases, 26 VGC CSC channel-isolation cases, 12 hardware grid cases, 648 36-language UI string checks, 437 categorized RAW pipeline cases, 28 `0x100A34D0` register/NZCV checks, and 24.5 MP software packing round-trip) |
| [`tools/fw/probe_modified26_updater.py`](../tools/fw/probe_modified26_updater.py) / [`qemu_modified26_probe.py`](../tools/fw/qemu_modified26_probe.py) | `unicorn` / WSL `z6-qemu` | Runs 9 single-module camera updater file checks + 5 offline flash-scheduler passes, plus dual-phase full-machine QEMU verification (live RTOS `PID 0x4523` toggling, 4 `LensInfo.c` hooks, Stock C3.80 `F_LENS` parity, and red-grid framebuffer scanout) |
| [`tools/fw/z6_c380_container.py`](../tools/fw/z6_c380_container.py) | Python 3.10+ stdlib | Dynamically recovers the **three 256-byte XOR mask tables (column, row, block)** at runtime from structural zero-padding offsets ([`tools/fw/z6_c380_zero_samples.json`](../tools/fw/z6_c380_zero_samples.json)) inside the user's `Z_6_0380.bin` via spanning-tree differential recovery, extracting `eg1620_038000.bi` |
| [`tools/verify_repo_hygiene.py`](../tools/verify_repo_hygiene.py) | Python 3.10+ stdlib + `git` | Automated public repository gate: checks `.gitignore` tracking compliance, forbidden directories/extensions, file size caps, host-path sanitization, UTF-8/JSON validity, Markdown relative links, LaTeX escaping, evidence-to-doc numerical consistency, and (`--check-history`) full Git commit tree history |
| [`tools/analyze_z6.py`](../tools/analyze_z6.py) | Python 3.10+ stdlib | Statically parses official `Z_6_0380.bin`, extracts decoded modules via `z6_c380_container.py`, and writes a local static analysis summary |
| [`tools/evidence/build_sample_catalog.py`](../tools/evidence/build_sample_catalog.py) | `numpy`, `rawpy` | Regenerates the 130-frame [`docs/SAMPLE_EVIDENCE_CATALOG.json`](../docs/SAMPLE_EVIDENCE_CATALOG.json) when local `samples/` NEF archives are present |
| [`tools/evidence/build_m23_audit_metrics.py`](../tools/evidence/build_m23_audit_metrics.py) | `numpy`, `rawpy` | Recomputes [`docs/evidence/m23_audit_metrics.json`](../docs/evidence/m23_audit_metrics.json) full-frame `packed-14` parity, row-band continuity, frozen-112 hot-pixel retention, and pairwise dark noise metrics from local `samples/` |

Run the repository hygiene & consistency gate locally:

```powershell
python tools/verify_repo_hygiene.py --check-history
```

---

## 4. Historical Release & Research Scripts (Reproducibility Archive)

`tools/`, `tools/fw/`, and `tools/evidence/` also retain reproducible builders for earlier public releases ([`tools/build_modified24.py`](../tools/build_modified24.py), [`tools/build_modified23.py`](../tools/build_modified23.py), [`tools/build_modified22.py`](../tools/build_modified22.py), [`tools/evidence/build_m22_audit_metrics.py`](../tools/evidence/build_m22_audit_metrics.py)) alongside Unicorn/QEMU exploratory scripts from earlier research stages (see [`CHANGELOG_EN.md`](CHANGELOG_EN.md)).

> [!NOTE]
> Directories referenced by historical exploratory scripts (`outputs/`, `analysis/`, `references/`, `manifests/`, `work/`) are local laboratory caches excluded by [`.gitignore`](../.gitignore) and [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md); building or verifying the current production firmware requires only `tools/build_modified26.py`.
