# Third-Party Notices & Licensing

> 🌐 **Language / 语言**: **[简体中文 (README)](README.md)** | **[English (README_EN)](README_EN.md)**

Original software, patch recipes, build/verification scripts, and technical documentation in this repository are licensed under the **GNU General Public License v3.0 or later (`SPDX-License-Identifier: GPL-3.0-or-later`)**.

Third-party reference projects, mathematical format specifications, and proprietary camera firmware remain under the copyrights and licenses of their respective owners and are **not** relicensed by the root [LICENSE](LICENSE) file.

---

## 1. Project Copyright & License Scope

**Nikon Z6 C3.80 Astro Firmware (`Modified26`)**  
Copyright (C) 2026 SEDIRK and contributors.  
SPDX-License-Identifier: `GPL-3.0-or-later`

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the verbatim [LICENSE](LICENSE) file for the full text of the GNU General Public License v3.0.

**Covered Original Material**:
- Standalone clean-room one-click patchers, builders & verification tools (`Nikon-Z6-C380-Astro-OneClick-Patcher.html`, `Start-Windows-OneClick-Patcher.bat`, `tools/oneclick/*`, `tools/build_modified26.py`, `tools/verify_repo_hygiene.py`, `tools/fw/*`, `tools/evidence/*`);
- Patch recipes (`patches/*.json`), quantitative audit datasets (`docs/evidence/*.json`, `docs/SAMPLE_EVIDENCE_CATALOG.json`), and project documentation (`README.md`, `README_EN.md`, `docs/**`).

---

## 2. Included Adapted Open-Source Method (MIT License)

### 2.1 Z30 Firmware Extensions (`RealCaCl2/z30-firmware-extensions`)
- **Affected File**: `tools/fw/z6_c380_container.py` (spanning-tree known-zero offset XOR mask recovery algorithm, adapted to Nikon Z6 C3.80 structural padding offsets in `tools/fw/z6_c380_zero_samples.json`).
- **Upstream Repository**: https://github.com/RealCaCl2/z30-firmware-extensions (reference commit `59ec38699ba248419508be85ae60e2a61b0b26fc`).
- **Upstream License**: MIT License (permissive, compatible with `GPL-3.0-or-later`; excludes the four upstream sound files governed by WLCL, which are neither used nor distributed here).
- **Required MIT Copyright & Permission Notice**:

```text
MIT License

Copyright (c) 2026 Z30 Firmware Extensions contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 3. Research Citations & Non-Distributed Upstream Projects

The following external projects and literature informed historical reverse-engineering research. Their source repositories, web pages, and binaries are excluded from this public repository (`.gitignore` excludes `references/`):

### 3.1 Wonder-Lantern & Camera QEMU Simulators (`z6-qemu` / `z7-qemu` / `z9-qemu`)
- **References**: https://github.com/WonderLantern / https://github.com/vic2349/Wonder-Lantern
- **Upstream Licenses**:
  - Camera QEMU emulation repositories (`z6-qemu`, `z7-qemu`, `z9-qemu`): **GNU General Public License v2.0 (`GPL-2.0-only` / `GPL-2.0-or-later`)** and **LGPL-2.1-or-later**, Copyright (C) Fabrice Bellard, the QEMU Project contributors, and respective camera simulator contributors.
  - Wonder-Lantern custom shutter-sound repository: **Wonder-Lantern Community License (WLCL)**, Copyright (C) 2026 Wonder Lantern contributors (non-commercial restriction).
- **Boundary Statement**: No Wonder-Lantern WLCL code, audio assets, or QEMU source archives are linked into or distributed with this project. All ARM/Thumb ISP hooks, property-table gates, VGC display CSC/grid routines, standby focus retention hooks, hardware bit-packer routines, 600s shutter tables, and interval-timer routines were independently developed.

### 3.2 Nikon Hacker Community (`nikon-firmware-tools` / `Nikon-Patch`)
- **References**: https://simeonpilgrim.com/nikon-patch/nikon-patch.html / https://github.com/simeonpilgrim/nikon-firmware-tools
- **Boundary Statement**: Historical DSLR dark-current research and container documentation served as background literature. `tools/build_modified26.py`, `tools/analyze_z6.py`, and all `tools/fw/*` utilities use the clean-room `z6_c380_container.py` mask-recovery module and do **not** read, import, or redistribute `FirmwareUtils.java` or `FirmwareDecoder.java`.

### 3.3 Mark Shelley Astrophotography Research
- **References**: https://www.markshelley.co.uk/Astronomy/concentric_ring_diagnosis.html and related articles listed in [docs/SOURCES.md](docs/SOURCES.md).
- **Boundary Statement**: Cited as scientific literature for histogram comb and flat-field concentric ring diagnostics. Full HTML articles remain copyright Mark Shelley and are not redistributed in the public tree.

---

## 4. Trademark & Proprietary Firmware Disclaimer

- **Trademarks**: "Nikon", "NIKKOR", "Z6", and "EXPEED" are registered trademarks of Nikon Corporation. This project is an independent open-source research initiative and is **neither affiliated with, sponsored by, nor endorsed by Nikon Corporation**.
- **Firmware-Free Repository & GitHub Releases**: Proprietary firmware binaries (`Z_6_0380.bin`, `eg1620_038000.bi`, `EG162080.BIN`), ROM images, and camera-extracted calibration dumps (`CAL38`, `ID35`) are **never hosted or distributed** in either the Git source tree or GitHub Releases (enforced via `.gitignore` and `tools/verify_repo_hygiene.py`). GitHub Releases distribute only clean-room local patcher programs (`Nikon-Z6-C380-Astro-OneClick-Patcher.exe` and `Nikon-Z6-C380-Astro-OneClick-Patcher.html`, licensed under `GPL-3.0-or-later`); Nikon's underlying base firmware remains the exclusive property of Nikon Corporation.
- **Zero-Python One-Click & Reproducible Local Synthesis**: Users obtain official `Z_6_0380.bin` directly from the [Nikon Download Center](https://downloadcenter.nikonimglib.com/en/download/fw/557.html) and synthesize the verified `EG162080.BIN` locally on their own machine using either the zero-Python one-click patchers ([GitHub Releases](https://github.com/sedirk/nikon-z-astro-firmware/releases) / `Nikon-Z6-C380-Astro-OneClick-Patcher.html`) or `tools/build_modified26.py`.
