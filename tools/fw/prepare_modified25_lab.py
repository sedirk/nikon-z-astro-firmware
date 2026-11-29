#!/usr/bin/env python3
"""Prepare and audit the Modified25 firmware candidate and tracked JSON recipe.

SPDX-License-Identifier: GPL-3.0-or-later

Combines all 116 non-overlapping patch spans against official Nikon Z6 C3.80
(`eg1620_038000.bi`, SHA-256 `1e6348d5...`):
  1. Astro Direct RAW & sRGB Dual-Layer Color Space Architecture (`18` spans).
  2. Astro Red Night-Vision Display (`7` spans in Free Hole B `0x1002E1B0..0x1002E648` & display/UI hooks).
  3. P3 Standby Focus Retention for Fly-by-Wire Lenses (`4` spans: `484 B` cave in Free Hole B
     `0x1002E650..0x1002E834` + `1` 4-byte `BL` hook at `0x10064514` + `2` 4-byte `B.W` hooks
     at `0x101332BC`, `0x10133352`):
     - Controlled by native Setup Menu `Save focus position` (`PID 0x4523`, `RAM 0xC24E2AB4`,
       `rom_default = 0`, menu `row_id = 0x1E4D`) and runtime 16-byte focus buffer `[0xC18D4138]`
       (`PID 0x460B`, `RAM 0xC24E2B94`, `buf[0..6]` focus record + `buf[15]` per-cycle validity flag);
     - Standby Entry Pre-Transition Hook (`0x10064514` in `StandbyEntry` before `0x1016110E(1, 2)`):
       resets `buf[15] = 0`, atomically refreshes `buf[0..6]` + `buf[15] = 1` while `[0xC18D4096]`
       is still in `{1, 3}` when `PID 0x4523 == 1`, `0x101CB734(0x294) == 0`, and `Tag 0x1018 == 0`;
     - Standby Wake Main & Retry Hooks (`0x10133352` in `WakeExit_1013330A`, `0x101332BC` in
       `Step35_Callback_1013326A`): when `Tag 0x103D != 1`, per-cycle `buf[15] == 1`, and native
       `CanRestoreSavedFocus` (`0x10162BAA`) returns `1`, consumes `buf[15] = 0` and routes
       `BootSeq` to `step 0x55 -> step 0x07` (`0x10162C1A`).
  4. Post-Exposure Interval Timer & Dynamic Exposure-Aware End Day/Time (`3` spans).
  5. Extended Manual Shutter Speeds `60s..600s` v2 (`84` spans).
  6. Verifies bit-for-bit SHA-256 reproducibility of Modified19..Modified24.
"""
from __future__ import annotations

if not __debug__:
    raise RuntimeError(
        "prepare_modified25_lab.py must not be executed with Python -O/-OO "
        "(imported builders and emitters rely on debug checks)."
    )

import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from prepare_modified22_lab import STOCK_SHA  # noqa: E402
from prepare_modified23_lab import M22_SHA, sha, update_crc  # noqa: E402
from prepare_modified24_lab import (  # noqa: E402
    M23_CRC,
    M23_SHA,
    M24_CRC,
    M24_SHA,
    audit_m24_image,
    collect_m24_edits,
)
from z6_c380_container import load_stock_eg_module  # noqa: E402
from z6_focus_standby_v2 import (  # noqa: E402
    ADDR_P3_FOCUS_CAVE,
    ADDR_P3_FOCUS_CAVE_LIMIT,
    build_all_p3_focus_spans,
    verify_pid4523_rom_truth,
)
from z6_m600_tables import BASE, SIZE  # noqa: E402

ROOT = THIS_DIR.parents[1]
M25_SHA = "965392bbf42fbbb8521c4651b48c174baf79ddb5c2a72fdf367afe07930e5bed"
M25_CRC = "0xca4e"
DEFAULT_LAB_OUT = ROOT / "analysis/modified25-release-2026-11-25/lab-build"
DEFAULT_RECIPE_REL = "patches/z6-c380-modified25-astro-raw-red-srgb-focus-600s.json"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def build_m24_bytes_from_stock(
    stock: bytes,
) -> tuple[bytes, bytes, list[dict], list[dict], dict[str, int], dict[str, int]]:
    m23_bytes, m23_edits, m24_edits, m23_syms, red_syms = collect_m24_edits(stock)
    m24_buf = bytearray(stock)
    for ed in m24_edits:
        addr = int(ed["address"], 16)
        off = addr - BASE
        before = bytes.fromhex(ed["before"])
        after = bytes.fromhex(ed["after"])
        require(m24_buf[off : off + len(before)] == before, f"M24 before mismatch at {addr:#x}")
        m24_buf[off : off + len(after)] = after
    m24_crc = f"0x{update_crc(m24_buf)}"
    m24_bytes = bytes(m24_buf)
    require(sha(m24_bytes) == M24_SHA, f"M24 reproducibility broken: {sha(m24_bytes)} != {M24_SHA}")
    require(m24_crc == M24_CRC, f"M24 CRC mismatch: {m24_crc} != {M24_CRC}")
    return m23_bytes, m24_bytes, m23_edits, m24_edits, m23_syms, red_syms


def collect_m25_edits(
    stock: bytes,
) -> tuple[bytes, bytes, list[dict], list[dict], list[dict], dict[str, int], dict[str, int], dict[str, int]]:
    """Return (m23_bytes, m24_bytes, m23_edits, m24_edits, combined_116_edits, m23_syms, red_syms, focus_syms)."""
    m23_bytes, m24_bytes, m23_edits, m24_edits, m23_syms, red_syms = build_m24_bytes_from_stock(stock)
    focus_spans, focus_syms = build_all_p3_focus_spans(m24_bytes)

    focus_edits: list[dict] = []
    for addr, grp, new_b, desc in focus_spans:
        off = addr - BASE
        require(0 <= off and off + len(new_b) <= SIZE - 2, f"P3 Focus span out of bounds at {addr:#x}")
        old_stock = stock[off : off + len(new_b)]
        old_m24 = m24_bytes[off : off + len(new_b)]
        require(
            old_stock == old_m24,
            f"P3 Focus span {grp} ({addr:#x}) collides with Modified24 bytes",
        )
        focus_edits.append(
            {
                "group": grp,
                "address": f"0x{addr:08x}",
                "before": old_stock.hex(),
                "after": new_b.hex(),
                "description": desc,
            }
        )

    combined = sorted(m24_edits + focus_edits, key=lambda item: int(item["address"], 16))
    return m23_bytes, m24_bytes, m23_edits, m24_edits, combined, m23_syms, red_syms, focus_syms


def audit_m25_image(
    stock: bytes,
    m23_bytes: bytes,
    m24_bytes: bytes,
    m25_bytes: bytes,
    m23_edits: list[dict],
    m24_edits: list[dict],
    combined_edits: list[dict],
    m23_syms: dict[str, int],
    red_syms: dict[str, int],
    focus_syms: dict[str, int],
) -> dict:
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    s_off = ADDR_P3_FOCUS_CAVE - BASE
    e_off = focus_syms["cave_end"] - BASE
    insns = list(cs.disasm(m25_bytes[s_off:e_off], ADDR_P3_FOCUS_CAVE))
    decoded = sum(i.size for i in insns)
    require(
        decoded == (e_off - s_off),
        f"p3_standby_focus_cave disassembly incomplete: {decoded} != {e_off - s_off}",
    )
    for i in insns:
        if i.size == 4:
            hw1, hw2 = struct.unpack_from("<HH", i.bytes, 0)
            if hw1 == 0xE8BD:
                require(
                    (hw2 & 0xC000) != 0xC000,
                    f"Unpredictable POP {{.., lr, pc}} at {i.address:#x} in p3_standby_focus_cave",
                )

    focus_hook_spans = [
        ed
        for ed in combined_edits
        if ed["group"].startswith("p3_standby_") and ed["group"] != "p3_standby_focus_cave"
    ]
    interior_addrs: set[int] = set()
    for ed in focus_hook_spans:
        addr = int(ed["address"], 16)
        span_len = len(bytes.fromhex(ed["after"]))
        for ia in range(addr + 2, addr + span_len, 2):
            interior_addrs.add(ia)

    cs_skip = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs_skip.skipdata = True
    interior_hits: list[str] = []
    for ed in focus_hook_spans:
        addr = int(ed["address"], 16)
        w_lo = max(BASE, (addr - 0x4000) & ~3)
        w_hi = min(BASE + 0x600000, addr + 0x4000)
        for ins in cs_skip.disasm(m24_bytes[w_lo - BASE : w_hi - BASE], w_lo):
            if ins.mnemonic.startswith(("b", "cbz", "cbnz")) and "#" in ins.op_str:
                try:
                    tgt = int(ins.op_str.split("#")[-1].strip(), 16)
                except ValueError:
                    continue
                if tgt in interior_addrs:
                    interior_hits.append(f"{ins.address:#x}->{tgt:#x} ({ins.mnemonic} {ins.op_str})")
    require(not interior_hits, f"P3 Focus interior hook branch collision(s): {interior_hits}")

    for ed in m24_edits:
        addr = int(ed["address"], 16)
        after = bytes.fromhex(ed["after"])
        got = m25_bytes[addr - BASE : addr - BASE + len(after)]
        require(got == after, f"Modified24 edit at {addr:#x} ({ed['group']}) altered in Modified25")

    m24_audit = audit_m24_image(
        stock, m23_bytes, m25_bytes, m23_edits, m24_edits, m23_syms, red_syms
    )
    pid4523_truth = verify_pid4523_rom_truth(stock)
    legacy_repro = dict(m24_audit["legacy_reproducibility_m19_through_m23"])
    legacy_repro["m24_sha256"] = sha(m24_bytes)

    return {
        "p3_focus_cave_base": f"0x{ADDR_P3_FOCUS_CAVE:08x}",
        "p3_focus_cave_end": f"0x{focus_syms['cave_end']:08x}",
        "p3_focus_cave_limit": f"0x{ADDR_P3_FOCUS_CAVE_LIMIT:08x}",
        "p3_focus_cave_instructions": len(insns),
        "p3_focus_cave_total_bytes": focus_syms["cave_end"] - ADDR_P3_FOCUS_CAVE,
        "p3_focus_cave_free_headroom_bytes": ADDR_P3_FOCUS_CAVE_LIMIT - focus_syms["cave_end"],
        "p3_focus_interior_branch_collisions": len(interior_hits),
        "pid_0x4523_rom_truth": pid4523_truth,
        "modified24_112_edits_intact": True,
        "astro_red_cave_base": m24_audit["astro_red_cave_base"],
        "astro_red_cave_code_end": m24_audit["astro_red_cave_code_end"],
        "astro_red_cave_end": m24_audit["astro_red_cave_end"],
        "astro_red_cave_limit": m24_audit["astro_red_cave_limit"],
        "astro_red_cave_instructions": m24_audit["astro_red_cave_instructions"],
        "astro_red_cave_code_bytes": m24_audit["astro_red_cave_code_bytes"],
        "astro_red_cave_total_bytes": m24_audit["astro_red_cave_total_bytes"],
        "astro_red_interior_branch_collisions": m24_audit["astro_red_interior_branch_collisions"],
        "astro_red_glyph_coverage": m24_audit["astro_red_glyph_coverage"],
        "astro_red_overridden_ui_string_ids": m24_audit["astro_red_overridden_ui_string_ids"],
        "pid_0x1111_rom_truth": m24_audit["pid_0x1111_rom_truth"],
        "modified23_105_edits_intact": m24_audit["modified23_105_edits_intact"],
        "astro_raw_and_interval_audit": m24_audit["astro_raw_and_interval_audit"],
        "legacy_reproducibility_m19_through_m24": legacy_repro,
    }


def main() -> None:
    if not __debug__:
        raise RuntimeError("prepare_modified25_lab.py must not be executed with Python -O/-OO.")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--stock",
        type=Path,
        default=None,
        help="Path to official Z_6_0380.bin or decoded eg1620_038000.bi",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_LAB_OUT,
        help="Lab build output directory (inside gitignored analysis/)",
    )
    ap.add_argument(
        "--write-patch-recipe",
        action="store_true",
        help=f"Write/update tracked JSON patch recipe at {DEFAULT_RECIPE_REL}",
    )
    args = ap.parse_args()

    out_dir = args.output.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    stock = load_stock_eg_module(args.stock, ROOT)
    require(len(stock) == SIZE, f"Stock size mismatch: {len(stock)} != {SIZE}")
    require(sha(stock) == STOCK_SHA, "Stock SHA-256 mismatch")

    (
        m23_bytes,
        m24_bytes,
        m23_edits,
        m24_edits,
        combined_edits,
        m23_syms,
        red_syms,
        focus_syms,
    ) = collect_m25_edits(stock)

    m25_buf = bytearray(stock)
    spans_sorted: list[tuple[int, int, int, str]] = []
    delta_vs_stock = 0
    for ed in combined_edits:
        addr = int(ed["address"], 16)
        off = addr - BASE
        b_before = bytes.fromhex(ed["before"])
        b_after = bytes.fromhex(ed["after"])
        require(m25_buf[off : off + len(b_before)] == b_before, f"Before mismatch at {addr:#x}")
        m25_buf[off : off + len(b_after)] = b_after
        delta_vs_stock += sum(1 for a, b in zip(b_before, b_after) if a != b)
        spans_sorted.append((off, off + len(b_after), addr, ed["group"]))

    spans_sorted.sort(key=lambda item: item[0])
    for idx in range(len(spans_sorted) - 1):
        require(
            spans_sorted[idx][1] <= spans_sorted[idx + 1][0],
            f"Span overlap between {spans_sorted[idx][2]:#x} ({spans_sorted[idx][3]}) "
            f"and {spans_sorted[idx + 1][2]:#x} ({spans_sorted[idx + 1][3]})",
        )

    m25_crc = f"0x{update_crc(m25_buf)}"
    m25_bytes = bytes(m25_buf)
    m25_sha = sha(m25_bytes)
    require(m25_sha == M25_SHA, f"Modified25 SHA-256 mismatch: {m25_sha} != {M25_SHA}")
    require(m25_crc == M25_CRC, f"Modified25 CRC-16 mismatch: {m25_crc} != {M25_CRC}")

    rev_to_m24 = bytearray(m25_bytes)
    focus_only_edits = [ed for ed in combined_edits if ed["group"].startswith("p3_standby_")]
    require(len(focus_only_edits) == 4, f"Expected 4 P3 Focus spans, got {len(focus_only_edits)}")
    delta_vs_m24 = 0
    for ed in focus_only_edits:
        addr = int(ed["address"], 16)
        off = addr - BASE
        b_before = bytes.fromhex(ed["before"])
        b_after = bytes.fromhex(ed["after"])
        delta_vs_m24 += sum(1 for a, b in zip(b_before, b_after) if a != b)
        rev_to_m24[off : off + len(b_before)] = b_before
    update_crc(rev_to_m24)
    require(bytes(rev_to_m24) == m24_bytes, "Reversibility from Modified25 back to Modified24 failed")

    rev_to_stock = bytearray(m25_bytes)
    for ed in combined_edits:
        addr = int(ed["address"], 16)
        off = addr - BASE
        b_before = bytes.fromhex(ed["before"])
        rev_to_stock[off : off + len(b_before)] = b_before
    update_crc(rev_to_stock)
    require(bytes(rev_to_stock) == stock, "Reversibility from Modified25 back to Stock C3.80 failed")

    audit_res = audit_m25_image(
        stock,
        m23_bytes,
        m24_bytes,
        m25_bytes,
        m23_edits,
        m24_edits,
        combined_edits,
        m23_syms,
        red_syms,
        focus_syms,
    )

    cand_bi = out_dir / "modified25-candidate.bi"
    cand_bi.write_bytes(m25_bytes)

    astro_ui_cnt = sum(
        1
        for ed in combined_edits
        if ed["group"].startswith(("m23_astro", "m23_color", "m23_ui", "modified9_"))
    )
    astro_red_cnt = sum(1 for ed in combined_edits if ed["group"].startswith("astro_red_"))
    p3_focus_cnt = len(focus_only_edits)
    iv_cnt = sum(1 for ed in combined_edits if ed["group"].startswith("m23_interval"))
    m600_cnt = sum(1 for ed in combined_edits if ed["group"].startswith("m600_"))
    require(
        (astro_ui_cnt, astro_red_cnt, p3_focus_cnt, iv_cnt, m600_cnt, len(combined_edits))
        == (18, 7, 4, 3, 84, 116),
        f"Unexpected Modified25 edit distribution: "
        f"astro_ui={astro_ui_cnt}, astro_red={astro_red_cnt}, p3_focus={p3_focus_cnt}, iv={iv_cnt}, m600={m600_cnt}",
    )

    manifest = {
        "candidate": "modified25-astro-raw-red-display-standby-focus-pid0526-pid1111-pid4523-srgb-600s-v1",
        "status": "preflash-verified-candidate",
        "design": (
            "Astro Direct RAW & sRGB Lock (Photo Menu Color space PID 0x0526 + PID 0x130A=0 + "
            "4ch Q12 1.0000x unity gain @ 0x10122CBC + 0x100A34D0 Uncompressed Format-3 Hardware "
            "Bit-Packer Fix) + Astro Red Night-Vision Display (Setup Menu Information display "
            "PID 0x1111 default=0 Off, Free Hole B 0x1002E1B0 Mode 2A LumaRed Q14 [12288, 0..0], "
            "VGC Ch1 0x20144000 LCD/EVF backend isolation, Ch0 HDMI clean passthrough, stateless "
            "frame-sync 0x102435AE, Layer-4 grid G/B mask 0x10244154, DISP Light-on-dark lock "
            "0x1040E7D8/0x1043A1E0, chained 36-lang UI @ 0x104C013C) + Standby Focus Retention "
            "for Fly-by-Wire Lenses (Setup Menu Save focus position PID 0x4523 default=0 Off, "
            "PID 0x460B runtime 16B focus buffer [0xC18D4138] + buf[15] per-cycle gate, Free Hole B "
            "0x1002E650 pre-transition standby save @ 0x10064514 + main/retry standby wake "
            "CanRestoreSavedFocus 0x10162BAA -> step 0x55 -> step 0x07 @ "
            "0x10133352/0x101332BC) + Post-Exposure Interval Timer (0x101FF392) + Dynamic Interval "
            "End Day/Time (0x1049C26C) + Permanent 60s-600s v2"
        ),
        "base_stock_sha256": STOCK_SHA,
        "modified22_sha256": M22_SHA,
        "modified23_sha256": M23_SHA,
        "modified23_crc16_hqx": M23_CRC,
        "modified24_sha256": M24_SHA,
        "modified24_crc16_hqx": M24_CRC,
        "modified25_sha256": m25_sha,
        "crc16_hqx": m25_crc,
        "size_bytes": len(m25_bytes),
        "total_edits": len(combined_edits),
        "astro_ui_edits": astro_ui_cnt,
        "astro_red_edits": astro_red_cnt,
        "p3_standby_focus_edits": p3_focus_cnt,
        "interval_timer_edits": iv_cnt,
        "m600_v2_edits": m600_cnt,
        "byte_deltas_vs_modified24": delta_vs_m24,
        "byte_deltas_vs_stock": delta_vs_stock,
        "astro_raw_and_interval_cave_symbols": {k: f"0x{v:08x}" for k, v in m23_syms.items()},
        "astro_red_cave_symbols": {k: f"0x{v:08x}" for k, v in red_syms.items()},
        "p3_standby_focus_cave_symbols": {k: f"0x{v:08x}" for k, v in focus_syms.items()},
        "audit": audit_res,
        "edits": combined_edits,
    }
    manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    manifest_path = out_dir / "modified25-manifest.json"
    manifest_path.write_bytes(manifest_text.encode("utf-8"))

    patch_recipe = ROOT / DEFAULT_RECIPE_REL
    if args.write_patch_recipe:
        patch_recipe.parent.mkdir(parents=True, exist_ok=True)
        patch_recipe.write_bytes(manifest_text.encode("utf-8"))
    elif patch_recipe.is_file():
        tracked_recipe = json.loads(patch_recipe.read_text(encoding="utf-8"))
        require(
            tracked_recipe["modified25_sha256"] == m25_sha and tracked_recipe["edits"] == combined_edits,
            "Generated Modified25 edits diverged from tracked patch recipe",
        )

    print(
        f"MODIFIED25 READY | SHA256={m25_sha} | CRC={m25_crc} | "
        f"Edits={len(combined_edits)} ({astro_ui_cnt}+{astro_red_cnt}+{p3_focus_cnt}+{iv_cnt}+{m600_cnt}) | "
        f"FocusCave={audit_res['p3_focus_cave_total_bytes']}B "
        f"(free {audit_res['p3_focus_cave_free_headroom_bytes']}B in Free Hole B)"
    )


if __name__ == "__main__":
    main()
