#!/usr/bin/env python3
"""Build zero-Python one-click local firmware patchers for Nikon Z6 C3.80 (`Modified26` / `Modified24`).

Generates:
  1. `Nikon-Z6-C380-Astro-OneClick-Patcher.html` (100% offline single-file browser patcher)
  2. `tools/oneclick/NikonZ6AstroPatcherWin.cs` (self-contained C# 5 WinForms GUI + CLI self-test source)
  3. `outputs/oneclick-release/` release bundle (`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`,
     `Nikon-Z6-C380-Astro-OneClick-Patcher.html`, `SHA256SUMS.txt`, `build_receipt.json`)

Contains ZERO proprietary Nikon firmware code or resources: embeds only clean-room structural
zero-padding offsets (`z6_c380_zero_samples.json`) and open-source patch deltas (`Modified26`
and `Modified24` recipes).

SPDX-License-Identifier: GPL-3.0-or-later
"""
from __future__ import annotations

if not __debug__:
    raise RuntimeError("build_oneclick_patchers.py must not be executed with Python -O/-OO.")

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parents[1]

BASE_ADDRESS = 0x10020000
CONTAINER_SIZE = 34_923_366
CONTAINER_SHA256 = "ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54"
STOCK_EG_SIZE = 33_502_842
STOCK_EG_SHA256 = "1e6348d58750e67372d0a8e363932c57ee9c04d0eb8f62803bcd19812df0d25c"

ZERO_SAMPLES_JSON = REPO_ROOT / "tools/fw/z6_c380_zero_samples.json"
M26_RECIPE_JSON = REPO_ROOT / "patches/z6-c380-modified26-astro-raw-red-srgb-focus-600s.json"
M24_RECIPE_JSON = REPO_ROOT / "patches/z6-c380-modified24-astro-raw-red-srgb-600s.json"

HTML_TEMPLATE_PATH = THIS_DIR / "patcher_template.html"
CS_TEMPLATE_PATH = THIS_DIR / "patcher_win_template.cs"

OUT_HTML_ROOT = REPO_ROOT / "Nikon-Z6-C380-Astro-OneClick-Patcher.html"
OUT_CS_EMBEDDED = THIS_DIR / "NikonZ6AstroPatcherWin.cs"
OUT_RELEASE_DIR = REPO_ROOT / "outputs/oneclick-release"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_compact_bundle() -> tuple[dict, list[tuple[int, int, str, str, bool]]]:
    zero_spec = json.loads(ZERO_SAMPLES_JSON.read_text(encoding="utf-8"))
    m26 = json.loads(M26_RECIPE_JSON.read_text(encoding="utf-8"))
    m24 = json.loads(M24_RECIPE_JSON.read_text(encoding="utf-8"))

    zero_anchor = int(zero_spec["zero_anchor"])
    zero_samples = [int(x) for x in zero_spec["samples"]]
    if zero_anchor != 14848 or len(zero_samples) != 511:
        raise ValueError(f"Unexpected zero sample spec: anchor={zero_anchor}, count={len(zero_samples)}")

    m24_map: dict[int, tuple[str, str]] = {}
    for row in m24["edits"]:
        addr = int(row["address"], 16)
        off = addr - BASE_ADDRESS
        m24_map[off] = (row["before"].lower(), row["after"].lower())

    if len(m24_map) != 112:
        raise ValueError(f"Expected 112 Modified24 edits, got {len(m24_map)}")

    m26_sorted = sorted(m26["edits"], key=lambda r: int(r["address"], 16))
    if len(m26_sorted) != 117:
        raise ValueError(f"Expected 117 Modified26 edits, got {len(m26_sorted)}")

    js_edits: list[list[object]] = []
    cs_edits: list[tuple[int, int, str, str, bool]] = []
    prev_end = 0
    matched_m24 = 0

    for row in m26_sorted:
        addr = int(row["address"], 16)
        off = addr - BASE_ADDRESS
        bef_hex = row["before"].lower()
        aft_hex = row["after"].lower()
        if len(bef_hex) != len(aft_hex) or (len(aft_hex) % 2) != 0:
            raise ValueError(f"Invalid hex length at {row['address']}")
        span_len = len(aft_hex) // 2
        if off < prev_end or off + span_len > STOCK_EG_SIZE - 2:
            raise ValueError(f"Overlapping or out-of-range edit at {row['address']}")
        prev_end = off + span_len

        in_m24 = off in m24_map
        if in_m24:
            if m24_map[off] != (bef_hex, aft_hex):
                raise ValueError(f"Modified24 vs Modified26 mismatch at {row['address']}")
            matched_m24 += 1

        all_zero = bef_hex == ("00" * span_len)
        js_bef: int | str = span_len if all_zero else bef_hex
        js_edits.append([off, js_bef, aft_hex, 1 if in_m24 else 0])
        cs_edits.append((off, span_len if all_zero else 0, "" if all_zero else bef_hex, aft_hex, in_m24))

    if matched_m24 != 112:
        raise ValueError(f"Modified24 is not an exact subset of Modified26 (matched {matched_m24}/112)")

    flash_guide = (
        "Nikon Z6 (C3.80) Astro Firmware Local Flash Kit\r\n"
        "================================================\r\n"
        "1. Format an XQD / CFexpress card in-camera first.\r\n"
        "2. Copy ONLY ONE EG162080.BIN (from 01_MODIFIED26/ or 01_MODIFIED24/) to the card TOP-LEVEL ROOT.\r\n"
        "3. Insert a FULLY CHARGED battery -> Setup Menu -> Firmware version -> Update.\r\n"
        "4. Revert anytime using 02_STOCK_C380_ROLLBACK/EG162080.BIN.\r\n"
    )

    bundle = {
        "container_size": CONTAINER_SIZE,
        "container_sha256": CONTAINER_SHA256,
        "stock_size": STOCK_EG_SIZE,
        "stock_sha256": STOCK_EG_SHA256,
        "zero_anchor": zero_anchor,
        "zero_samples": zero_samples,
        "variants": {
            "m26": {
                "sha256": m26["modified26_sha256"],
                "crc16_hqx": m26["crc16_hqx"],
                "total_edits": 117,
                "slot_dir": "01_MODIFIED26",
                "kit_name": "Nikon-Z6-C380-Modified26-Astro-Firmware",
            },
            "m24": {
                "sha256": m24["modified24_sha256"],
                "crc16_hqx": m24["crc16_hqx"],
                "total_edits": 112,
                "slot_dir": "01_MODIFIED24",
                "kit_name": "Nikon-Z6-C380-Modified24-Astro-Firmware",
            },
        },
        "flash_guide": flash_guide,
        "edits": js_edits,
    }
    return bundle, cs_edits


def render_html(bundle: dict) -> str:
    tpl = HTML_TEMPLATE_PATH.read_text(encoding="utf-8")
    placeholder = "__PATCHER_BUNDLE_JSON__"
    if placeholder not in tpl:
        raise ValueError(f"Missing {placeholder} in {HTML_TEMPLATE_PATH}")
    bundle_json = json.dumps(bundle, separators=(",", ":"), ensure_ascii=True)
    return tpl.replace(placeholder, bundle_json, 1)


def render_csharp(bundle: dict, cs_edits: list[tuple[int, int, str, str, bool]]) -> str:
    tpl = CS_TEMPLATE_PATH.read_text(encoding="utf-8")
    for ph in ("__CS_ZERO_ANCHOR__", "__CS_ZERO_SAMPLES__", "__CS_EDITS__"):
        if ph not in tpl:
            raise ValueError(f"Missing {ph} in {CS_TEMPLATE_PATH}")

    samples = bundle["zero_samples"]
    sample_lines: list[str] = []
    for i in range(0, len(samples), 16):
        chunk = ", ".join(str(v) for v in samples[i : i + 16])
        sample_lines.append("            " + chunk + ",")
    samples_cs = "\n".join(sample_lines).lstrip()

    edit_lines: list[str] = []
    for off, zero_len, bef_hex, aft_hex, in_m24 in cs_edits:
        bool_lit = "true" if in_m24 else "false"
        edit_lines.append(
            f'            new EditSpan({off}, {zero_len}, "{bef_hex}", "{aft_hex}", {bool_lit}),'
        )
    edits_cs = "\n".join(edit_lines).lstrip()

    out = tpl.replace("__CS_ZERO_ANCHOR__", str(bundle["zero_anchor"]), 1)
    out = out.replace("__CS_ZERO_SAMPLES__", samples_cs, 1)
    out = out.replace("__CS_EDITS__", edits_cs, 1)
    return out


def find_csc_compiler() -> Path | None:
    if os.name != "nt":
        return None
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = [
        sys_root / r"Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        sys_root / r"Microsoft.NET\Framework\v4.0.30319\csc.exe",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def main() -> int:
    if not __debug__:
        raise RuntimeError("build_oneclick_patchers.py must not be executed with Python -O/-OO.")

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--release-dir",
        type=Path,
        default=OUT_RELEASE_DIR,
        help="Output directory for gitignored GitHub Release assets (.exe + .html + SHA256SUMS.txt)",
    )
    args = ap.parse_args()

    bundle, cs_edits = build_compact_bundle()
    html_text = render_html(bundle)
    cs_text = render_csharp(bundle, cs_edits)

    OUT_HTML_ROOT.write_text(html_text, encoding="utf-8", newline="\n")
    OUT_CS_EMBEDDED.write_text(cs_text, encoding="utf-8", newline="\n")

    rel_dir = args.release_dir.resolve()
    rel_dir.mkdir(parents=True, exist_ok=True)
    rel_html = rel_dir / OUT_HTML_ROOT.name
    shutil.copyfile(OUT_HTML_ROOT, rel_html)

    rel_exe = rel_dir / "Nikon-Z6-C380-Astro-OneClick-Patcher.exe"
    csc = find_csc_compiler()
    compiled_exe = False
    if csc is not None:
        cmd = [
            str(csc),
            "/nologo",
            "/optimize+",
            "/target:winexe",
            "/r:System.dll",
            "/r:System.Drawing.dll",
            "/r:System.Windows.Forms.dll",
            f"/out:{rel_exe}",
            str(OUT_CS_EMBEDDED),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"csc.exe failed (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
            )
        compiled_exe = True

    sums_lines: list[str] = []
    if compiled_exe and rel_exe.is_file():
        sums_lines.append(f"{sha256_file(rel_exe)}  {rel_exe.name}")
    sums_lines.append(f"{sha256_file(rel_html)}  {rel_html.name}")
    (rel_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8", newline="\n")

    receipt = {
        "status": "PASS",
        "html_patcher": {
            "name": OUT_HTML_ROOT.name,
            "size_bytes": OUT_HTML_ROOT.stat().st_size,
            "sha256": sha256_file(OUT_HTML_ROOT),
        },
        "csharp_source": {
            "rel_path": "tools/oneclick/NikonZ6AstroPatcherWin.cs",
            "size_bytes": OUT_CS_EMBEDDED.stat().st_size,
            "sha256": sha256_file(OUT_CS_EMBEDDED),
        },
        "windows_exe": (
            {
                "name": rel_exe.name,
                "size_bytes": rel_exe.stat().st_size,
                "sha256": sha256_file(rel_exe),
            }
            if compiled_exe and rel_exe.is_file()
            else None
        ),
        "embedded_m26_sha256": bundle["variants"]["m26"]["sha256"],
        "embedded_m24_sha256": bundle["variants"]["m24"]["sha256"],
        "embedded_edits": len(bundle["edits"]),
        "zero_samples": len(bundle["zero_samples"]),
    }
    (rel_dir / "build_receipt.json").write_text(
        json.dumps(receipt, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps(receipt, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
