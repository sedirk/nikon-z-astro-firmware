#!/usr/bin/env python3
"""Unicorn native ARM Thumb verification for Nikon Z6 C3.80 Modified25.

SPDX-License-Identifier: GPL-3.0-or-later

Executes real Modified25 ARM Thumb instructions inside Unicorn against official
Stock C3.80 (`eg1620_038000.bi`), verifying:
  1. Binary, CRC-16/XMODEM (`0xca4e`), SHA-256, and negative gates (rejecting
     Stock C3.80, Modified23, and Modified24 binaries);
  2. Full Modified23 & Modified24 baseline regressions (14-site Astro RAW dynamic
     gating, `PID 0x130A` sRGB lock, Auto ISO Stock parity, uncompressed 14/12-bit
     bit-packer + LibRaw roundtrip, Interval Timer & End Day/Time, and all 5
     Astro Red Night-Vision Display suites across 36 languages);
  3. P3 Standby Focus Retention native instruction tests:
     - `PID 0x4523` (`0xC24E2AB4`) & `PID 0x460B` (`0xC24E2B94`, 16B) ROM truth,
       native `GetProperty` / `LensInfo_GetProp` (`0x1017039E`), and Setup Menu
       `0x1E4D` set/clear callbacks (`0x104D1428` / `0x104D1432`);
     - Full-path native execution from `StandbyEntry` (`0x100644E4` -> `0x10064514`
       -> `tramp_standby_save` @ `0x1002E650` -> `0x1016110E(1, 2)`) BEFORE
       `[0xC18D4096]` is overwritten with `2`, verifying atomic `buf[0..6]` +
       `buf[15] = 1` commit on v1/v3 packets and `buf[15] = 0` reset + cold-boot
       `buf[0..6]` preservation on every guard/error/checksum rejection;
     - Multi-branch native execution of `WakeExit_1013330A` (`0x10133352`) and
       `Step35_Callback_1013326A` (`0x101332BC`), including stale-focus rejection
       after failed standby capture (`buf[15] == 0`) while keeping cold-boot
       `Step55_Callback` (`0x10132396`) restore intact, plus full E2E roundtrip.
"""
from __future__ import annotations

if not __debug__:
    raise RuntimeError(
        "probe_modified25_native.py must not be executed with Python -O/-OO "
        "(imported probe helpers rely on debug assertions)."
    )

import argparse
import binascii
import gc
import json
from pathlib import Path
import struct
import sys

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_SP,
)

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from prepare_modified22_lab import STOCK_SHA, collect_m22_edits, sha  # noqa: E402
from prepare_modified24_lab import M23_SHA, M24_SHA, update_crc  # noqa: E402
from prepare_modified25_lab import (  # noqa: E402
    DEFAULT_LAB_OUT,
    M25_SHA,
    collect_m25_edits,
)
from probe_modified20_native import (  # noqa: E402
    run_interval_endtime_tests,
    run_interval_timer_tests,
)
from probe_modified22_native import (  # noqa: E402
    _init_data_and_c24_ram,
    _reset_rig,
    run_all_13_hook_site_tests,
    run_color_space_130a_lock_and_auto_iso_restore_tests,
)
from probe_modified23_native import (  # noqa: E402
    run_bitpack_and_libraw_roundtrip_tests,
    run_site14_a34d0_hook_tests,
    run_uncompressed_raw_pipeline_matrix,
)
from probe_modified24_native import (  # noqa: E402
    run_chained_36_language_ui_tests,
    run_disp_dark_theme_lock_tests,
    run_pid1111_property_and_menu_cb_tests,
    run_stateless_frame_sync_tests,
    run_vgc_csc_and_grid_isolation_tests,
    validate_m24_binary,
)
from probe_raw_candidates import BASE, RAM, STACK, Rig  # noqa: E402
from z6_c380_container import STOCK_EG_SIZE, load_stock_eg_module  # noqa: E402
from z6_focus_standby_v2 import (  # noqa: E402
    ADDR_P3_FOCUS_CAVE,
    FN_LENSINFO_GET_PROP,
    HOOK_STANDBY_ENTRY_SAVE,
    HOOK_WAKE_EXIT_MAIN,
    HOOK_WAKE_EXIT_RETRY,
    LENSINFO_LINE_4523,
    PID_SAVE_FOCUS_POS,
    RAM_LENS_CONN_FLAG_B3,
    RAM_LENS_ERR_STATE,
    RAM_LENS_PROTO_VER_B6,
    RAM_LENS_STATUS_CTX,
    RAM_PROP_4523,
    RAM_PROP_460B,
    RAM_SAVED_FOCUS_PTR,
    ROM_STR_LENSINFO_C,
    STANDBY_SAVED_OK_OFFSET,
    verify_pid4523_rom_truth,
)

ROOT = THIS_DIR.parents[1]
DEFAULT_PROBE_OUT = ROOT / "analysis/modified25-release-2026-11-25/probe_modified25_native_result.json"
P3_FOCUS_CAVE_PREFIX_HEX = "70b58eb044f23814ccf28d14d4f80050"
FN_STANDBY_ENTRY = 0x100644E4
FN_DISCONN_SEQ_START = 0x10136BDE

# Scratch RAM arenas inside Rig's mapped 0x50000000..0x50060000 region
ARENA_SAVED_FOCUS_16B = RAM_PROP_460B
ARENA_RINGBUF_BASE = RAM + 0x19000
ARENA_LENS_DESC_SLOT0 = RAM + 0x26000
ARENA_LENS_DESC_SLOT1E = RAM + 0x26200
ARENA_STANDBY_REQ = RAM + 0x26400
ARENA_WAKE_ARG = RAM + 0x26500
ARENA_STEP07_STATE = RAM + 0x26600


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _apply_edits(stock: bytes, edits: list[dict]) -> bytes:
    buf = bytearray(stock)
    for ed in edits:
        off = int(ed["address"], 16) - BASE
        after = bytes.fromhex(ed["after"])
        buf[off : off + len(after)] = after
    update_crc(buf)
    return bytes(buf)


def validate_m25_binary(blob: bytes, expected_sha: str | None = None) -> dict:
    require(len(blob) == STOCK_EG_SIZE, f"Unexpected binary size: {len(blob)}")
    measured = validate_m24_binary(blob, expected_sha=None)
    require(
        blob[ADDR_P3_FOCUS_CAVE - BASE : ADDR_P3_FOCUS_CAVE - BASE + 16]
        == bytes.fromhex(P3_FOCUS_CAVE_PREFIX_HEX),
        "P3 Standby Focus cave header missing at 0x1002E650",
    )
    for h_addr, exp_hex in (
        (HOOK_STANDBY_ENTRY_SAVE, "caf79cf8"),
        (HOOK_WAKE_EXIT_RETRY, "fbf698ba"),
        (HOOK_WAKE_EXIT_MAIN, "fbf62bba"),
        (0x10136C5C, "15206870"),
    ):
        got = blob[h_addr - BASE : h_addr - BASE + 4]
        require(got == bytes.fromhex(exp_hex), f"Unexpected bytes at {h_addr:#x}: {got.hex()}")
    if expected_sha is not None:
        require(
            measured["sha256"] == expected_sha,
            f"Candidate SHA-256 {measured['sha256']} != expected {expected_sha}",
        )
    return measured


def _build_42b_lens_status_pkt(
    focus_pos_s32: int,
    flags_b6: int = 0x0C,
    seq_b1: int = 0x01,
    corrupt_checksum: bool = False,
) -> bytes:
    pkt = bytearray(42)
    pkt[0] = 0x55
    pkt[1] = seq_b1 & 0xFF
    pkt[2:6] = struct.pack("<i", focus_pos_s32)
    pkt[6] = flags_b6 & 0xFF
    chk = (-sum(pkt[:41])) & 0xFF
    if corrupt_checksum:
        chk ^= 0x01
    pkt[41] = chk
    return bytes(pkt)


def _wbytes(rig: Rig, addr: int, data: bytes) -> None:
    rig.uc.mem_write(addr, data)


def _rbytes(rig: Rig, addr: int, n: int) -> bytes:
    return bytes(rig.uc.mem_read(addr, n))


def _configure_lens_runtime(
    rig: Rig,
    *,
    pid4523: int = 1,
    saved_ptr: int = ARENA_SAVED_FOCUS_16B,
    saved_init_16b: bytes = b"\x00" * 16,
    dbg_flag_294: int = 0,
    lens_id_u16: int = 0x4A19,
    lens_id_hi_u16: int = 0x0102,
    tag_1018: int = 0,
    tag_103d: int = 0,
    conn_flag: int = 1,
    proto_ver: int = 1,
    v3_flag_b0: int = 0,
    err_state: int = 0,
    periodic_active: int = 1,
    boot_mode: tuple[int, int] = (2, 1),
    r4_dirty: int = 0,
    pkt_bytes: bytes | None = None,
) -> None:
    _wbytes(rig, RAM_PROP_4523, struct.pack("<I", pid4523))
    _wbytes(rig, RAM_SAVED_FOCUS_PTR, struct.pack("<I", saved_ptr))
    if saved_ptr:
        require(len(saved_init_16b) == 16, "saved_init_16b must be 16 bytes")
        _wbytes(rig, saved_ptr, saved_init_16b)

    # Native 0x101CB734(0x294) mutex-initialized flag & debug byte table
    _wbytes(rig, 0xC18812B4, struct.pack("<I", 1))
    _wbytes(rig, 0xC20AA7C8 + 0x294, bytes([dbg_flag_294 & 0xFF]))

    # StandbyEntry (0x100644E4) state gate [0xC18D405C + 1] != 2 & request struct
    _wbytes(rig, 0xC18D405C, b"\x00\x00\x00\x00")
    req = bytearray(0x28)
    struct.pack_into("<I", req, 0x0C, 0)
    req[0x10] = 0x33
    struct.pack_into("<I", req, 0x14, ARENA_STANDBY_REQ + 0x20)
    req[0x20] = 0x44
    _wbytes(rig, ARENA_STANDBY_REQ, bytes(req))

    # Lens descriptor table lookup used by 0x100C3648(slot)
    desc0 = bytearray(0x40)
    struct.pack_into("<H", desc0, 1, lens_id_u16)
    struct.pack_into("<H", desc0, 0x19, lens_id_hi_u16)
    desc0[9] = 0x80 if tag_1018 else 0x00
    _wbytes(rig, ARENA_LENS_DESC_SLOT0, bytes(desc0))
    _wbytes(rig, 0xC2813140 + 0 * 4, b"\x00\x00\x00\x00")
    _wbytes(rig, 0xC18DB630 + 0 * 24 + 0x0C, struct.pack("<I", ARENA_LENS_DESC_SLOT0))

    desc1e = bytearray(0x20)
    desc1e[2] = 0x01 if tag_103d else 0x00
    _wbytes(rig, ARENA_LENS_DESC_SLOT1E, bytes(desc1e))
    _wbytes(rig, 0xC2813140 + 0x1E * 4, b"\x00\x00\x00\x00")
    _wbytes(rig, 0xC18DB630 + 0x1E * 24 + 0x0C, struct.pack("<I", ARENA_LENS_DESC_SLOT1E))

    # Lens connection & protocol context at 0xC18D4090..0xC18D4160
    _wbytes(rig, RAM_LENS_CONN_FLAG_B3, bytes([conn_flag & 0xFF]))
    _wbytes(rig, RAM_LENS_PROTO_VER_B6, bytes([proto_ver & 0xFF]))
    _wbytes(rig, 0xC18D4090 + 0x4E, bytes([v3_flag_b0 & 0xFF, 0x00]))
    _wbytes(rig, RAM_LENS_ERR_STATE, struct.pack("<I", err_state))
    _wbytes(rig, RAM_LENS_STATUS_CTX + 0x24, struct.pack("<I", periodic_active))

    # Boot mode context read by GetBootMode (0x1015FC8C -> 0xC18D4110 + 0x48 = 0xC18D4158)
    _wbytes(rig, 0xC18D4158, struct.pack("<BBHI", boot_mode[0] & 0xFF, boot_mode[1] & 0xFF, 0, 0))

    # WakeExit_1013330A zero-checks [0xC28081B0 + 0x08..0x14]
    _wbytes(rig, 0xC28081B0, b"\x00" * 0x24)
    if r4_dirty:
        _wbytes(rig, 0xC28081B0 + 0x08, struct.pack("<I", r4_dirty))

    # Ringbuffer descriptor at 0xC18FAAA8 (+0x0C = base, +0x01 = DMA ch 0)
    _wbytes(rig, 0xC18FAAA8 + 1, b"\x00")
    _wbytes(rig, 0xC18FAAA8 + 0x0C, struct.pack("<I", ARENA_RINGBUF_BASE))
    _wbytes(rig, ARENA_RINGBUF_BASE, b"\x00" * 0x100)
    _wbytes(rig, ARENA_RINGBUF_BASE + 0xA3E6, b"\x00" * 64)
    if pkt_bytes is not None:
        require(len(pkt_bytes) == 42, "Lens status packet must be 42 bytes")
        _wbytes(rig, ARENA_RINGBUF_BASE, pkt_bytes)

def run_pid4523_property_and_menu_cb_tests(m25: bytes, stock: bytes, snap: dict) -> dict:
    truth = verify_pid4523_rom_truth(stock)
    rig = Rig(m25, snap)
    try:
        _init_data_and_c24_ram(rig)
        _reset_rig(rig)

        read_addrs: list[int] = []

        def _on_mem_read(uc, access, address, size, value, user_data):
            if 0xC24E2800 <= address < 0xC24E2C00:
                read_addrs.append(address)

        h_mr = rig.uc.hook_add(UC_HOOK_MEM_READ, _on_mem_read)
        out_slot = RAM + 0x4200
        _wbytes(rig, RAM_PROP_4523, struct.pack("<I", 0))
        res0 = rig.call(FN_LENSINFO_GET_PROP, [PID_SAVE_FOCUS_POS, ROM_STR_LENSINFO_C, LENSINFO_LINE_4523])
        require((int(res0["registers"]["r0"], 16) & 0xFF) == 0, "PID 0x4523 default expected 0")
        require(read_addrs == [RAM_PROP_4523], f"Unexpected RAM reads for PID 0x4523: {read_addrs}")

        read_addrs.clear()
        _wbytes(rig, RAM_PROP_4523, struct.pack("<I", 1))
        res1 = rig.call(FN_LENSINFO_GET_PROP, [PID_SAVE_FOCUS_POS, ROM_STR_LENSINFO_C, LENSINFO_LINE_4523])
        require((int(res1["registers"]["r0"], 16) & 0xFF) == 1, "PID 0x4523 enabled expected 1")
        require(read_addrs == [RAM_PROP_4523], f"Unexpected RAM reads for PID 0x4523=1: {read_addrs}")

        _wbytes(rig, out_slot, struct.pack("<I", 0xDEADBEEF))
        res_gp = rig.call(0x100700A0, [PID_SAVE_FOCUS_POS, out_slot])
        require(
            int(res_gp["registers"]["r0"], 16) == 1
            and struct.unpack("<I", _rbytes(rig, out_slot, 4))[0] == 1,
            "Native GetProperty(0x4523) failed",
        )
        rig.uc.hook_del(h_mr)

        captured_sets: list[tuple[int, int]] = []

        def _stub_ui_set_prop(uc, address, size, user_data):
            if address == 0x10409240:
                pid = uc.reg_read(UC_ARM_REG_R0)
                val = uc.reg_read(UC_ARM_REG_R1)
                captured_sets.append((pid, val))
                uc.reg_write(UC_ARM_REG_R0, 1)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        h_set = rig.uc.hook_add(UC_HOOK_CODE, _stub_ui_set_prop, begin=0x10409240, end=0x10409244)
        rig.call(0x104D1428, [])
        rig.call(0x104D1432, [])
        rig.uc.hook_del(h_set)
        require(
            captured_sets == [(0x4523, 1), (0x4523, 0)],
            f"Setup menu row 0x1E4D callbacks mismatch: {captured_sets}",
        )
        return {
            **truth,
            "lensinfo_get_prop_0x1017039e_verified": True,
            "menu_row_0x1e4d_set_callbacks_verified": True,
        }
    finally:
        rig.uc = None
        del rig
        gc.collect()


def run_p3_standby_save_hook_tests(stock: bytes, m25: bytes, snap: dict) -> dict:
    rig_s = Rig(stock, snap)
    rig_p = Rig(m25, snap)
    dma_rem = {"val": 0x51F3}  # 0xA410 - 2*0x51F3 = 42 bytes (1 packet at ringbuf_base)
    disconn_calls: list[tuple[bytes, int]] = []

    def _stub_standby_callees(uc, address, size, user_data):
        if address == 0x100D2B78:
            uc.reg_write(UC_ARM_REG_R0, dma_rem["val"])
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == FN_DISCONN_SEQ_START:
            arg_sp = bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0), 16))
            cb_fn = uc.reg_read(UC_ARM_REG_R1)
            disconn_calls.append((arg_sp, cb_fn))
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def _exec_standby_entry(rig: Rig) -> bytes:
        disconn_calls.clear()
        _reset_rig(rig)
        rig.call(FN_STANDBY_ENTRY, [ARENA_STANDBY_REQ])
        require(len(disconn_calls) == 1, f"Expected 1 DisconnSeq_Start call, got {len(disconn_calls)}")
        arg_sp, cb_fn = disconn_calls[0]
        require(
            arg_sp[0] == 1 and arg_sp[1] == 0x44 and arg_sp[12] == 0x33 and cb_fn == 0x10064471,
            f"StandbyEntry DisconnSeq_Start args corrupted: sp={arg_sp.hex()} cb={cb_fn:#x}",
        )
        # Verify displaced 0x1016110E(1, 2) executed and transitioned protocol byte -> 2
        require(_rbytes(rig, RAM_LENS_CONN_FLAG_B3, 1) == b"\x01", "0x1016110E failed to set [0xC18D4093]=1")
        require(_rbytes(rig, RAM_LENS_PROTO_VER_B6, 1) == b"\x02", "0x1016110E failed to set [0xC18D4096]=2")
        ptr = struct.unpack("<I", _rbytes(rig, RAM_SAVED_FOCUS_PTR, 4))[0]
        return _rbytes(rig, ptr, 16) if ptr else b""

    try:
        _init_data_and_c24_ram(rig_s)
        _init_data_and_c24_ram(rig_p)
        for active_rig in (rig_s, rig_p):
            for addr in (0x100D2B78, FN_DISCONN_SEQ_START):
                active_rig.uc.hook_add(UC_HOOK_CODE, _stub_standby_callees, begin=addr, end=addr + 4)

        middle_8b = bytes.fromhex("aa55bb66cc778899")
        prior_15b = bytes.fromhex("194aa086010001") + middle_8b
        pkt_v1_pos1 = _build_42b_lens_status_pkt(0x000186A0, flags_b6=0x0C)  # b7=1, b8=1, b9=0 -> dir=1

        # 1. Stock C3.80 control from full StandbyEntry (0x100644E4): leaves buf untouched
        sentinel = b"\x11" * 16
        _configure_lens_runtime(rig_s, pid4523=1, saved_init_16b=sentinel, pkt_bytes=pkt_v1_pos1)
        got_stk = _exec_standby_entry(rig_s)
        require(got_stk == sentinel, "Stock unexpectedly modified saved focus buffer")

        # 2. Modified25 PID 0x4523 == 0 (Off): clears per-cycle buf[15]=0, preserves buf[0..14]
        _configure_lens_runtime(
            rig_p, pid4523=0, saved_init_16b=prior_15b + b"\x01", pkt_bytes=pkt_v1_pos1
        )
        got_off = _exec_standby_entry(rig_p)
        require(
            got_off == prior_15b + b"\x00",
            f"PID 0x4523 == 0 mismatch: got {got_off.hex()}",
        )

        # 3. Modified25 PID 0x4523 == 1, Protocol v1 via full StandbyEntry BEFORE [0xC18D4096]->2
        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            saved_init_16b=b"\x00" * 7 + middle_8b + b"\x00",
            lens_id_u16=0x4A19,
            proto_ver=1,
            pkt_bytes=pkt_v1_pos1,
        )
        got_v1_a = _exec_standby_entry(rig_p)
        require(
            got_v1_a == prior_15b + b"\x01",
            f"v1 (b7=1) full StandbyEntry save mismatch: {got_v1_a.hex()}",
        )

        # 4. Modified25 PID 0x4523 == 1, Protocol v1, b7=0 -> uses b9=1, negative focus -800 (0xFFFFFCE0)
        pkt_v1_neg = _build_42b_lens_status_pkt(-800, flags_b6=0x02)  # b7=0, b8=0, b9=1 -> dir=1
        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            saved_init_16b=b"\x00" * 16,
            lens_id_u16=0x3322,
            proto_ver=1,
            pkt_bytes=pkt_v1_neg,
        )
        got_v1_b = _exec_standby_entry(rig_p)
        require(
            got_v1_b == bytes.fromhex("2233e0fcffff01") + b"\x00" * 8 + b"\x01",
            f"v1 (b7=0, neg pos) mismatch: {got_v1_b.hex()}",
        )

        # 5. Modified25 PID 0x4523 == 1, Protocol v3 (0x1015E728) via full StandbyEntry BEFORE [0xC18D4096]->2
        pkt_v3 = _build_42b_lens_status_pkt(0x00023456, flags_b6=0x00)
        mid_v3 = bytes.fromhex("deadbeef12345678")
        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            saved_init_16b=b"\x00" * 7 + mid_v3 + b"\x00",
            lens_id_u16=0x7B2C,
            proto_ver=3,
            v3_flag_b0=1,
            pkt_bytes=pkt_v3,
        )
        got_v3 = _exec_standby_entry(rig_p)
        require(
            got_v3 == bytes.fromhex("2c7b5634020000") + mid_v3 + b"\x01",
            f"v3 full StandbyEntry save mismatch: {got_v3.hex()}",
        )

        # 6..13. Negative/fault guards must clear buf[15]=0 while preserving cold-boot buf[0..14]
        guard_cases = [
            ("null_saved_ptr", {"saved_ptr": 0, "pkt_bytes": pkt_v1_pos1}),
            ("dbg_flag_0x294_active", {"dbg_flag_294": 1, "pkt_bytes": pkt_v1_pos1}),
            ("tag_1018_retaining_lens", {"tag_1018": 1, "pkt_bytes": pkt_v1_pos1}),
            ("lens_disconnected_b3_zero", {"conn_flag": 0, "pkt_bytes": pkt_v1_pos1}),
            ("lens_err_state_one", {"err_state": 1, "pkt_bytes": pkt_v1_pos1}),
            ("periodic_status_inactive", {"periodic_active": 0, "pkt_bytes": pkt_v1_pos1}),
            (
                "corrupt_42b_packet_checksum",
                {"pkt_bytes": _build_42b_lens_status_pkt(0x00099999, corrupt_checksum=True)},
            ),
            ("unsupported_proto_ver_2", {"proto_ver": 2, "pkt_bytes": pkt_v1_pos1}),
        ]
        for label, kw in guard_cases:
            _configure_lens_runtime(rig_p, pid4523=1, saved_init_16b=prior_15b + b"\x01", **kw)
            got_guard = _exec_standby_entry(rig_p)
            if kw.get("saved_ptr", ARENA_SAVED_FOCUS_16B) != 0:
                require(
                    got_guard == prior_15b + b"\x00",
                    f"Guard case {label} failed buf[0..14] preserve / buf[15]=0 reset: {got_guard.hex()}",
                )

        # 14. Empty DMA ringbuffer (dma_rem == 0x5208 -> points to unpopulated end)
        dma_rem["val"] = 0x5208
        _configure_lens_runtime(
            rig_p, pid4523=1, saved_init_16b=prior_15b + b"\x01", pkt_bytes=pkt_v1_pos1
        )
        got_empty_rb = _exec_standby_entry(rig_p)
        require(
            got_empty_rb == prior_15b + b"\x00",
            f"Empty DMA ringbuffer failed buf[0..14] preserve / buf[15]=0 reset: {got_empty_rb.hex()}",
        )

        return {
            "standby_save_matrix_cases": 14,
            "full_standby_entry_0x100644e4_driven": True,
            "pre_transition_proto_capture_before_0x1016110e_verified": True,
            "stock_non_save_reproduced": True,
            "pid_0x4523_off_zero_side_effect": True,
            "proto_v1_and_v3_verified": True,
            "atomic_preserve_and_cycle_flag_reset_on_error_verified": True,
            "register_and_stack_frame_integrity_verified": True,
        }
    finally:
        rig_s.uc = None
        rig_p.uc = None
        del rig_s, rig_p
        gc.collect()


def run_p3_standby_wake_and_restore_e2e_tests(stock: bytes, m25: bytes, snap: dict) -> dict:
    rig_s = Rig(stock, snap)
    rig_p = Rig(m25, snap)
    transitions: list[int] = []
    delays_ms: list[int] = []
    tx_cmds: list[tuple[bytes, int, int]] = []

    def _install_seq_hooks(rig: Rig) -> None:
        def _on_code(uc, address, size, user_data):
            if address == 0x10131C6A:
                transitions.append(uc.reg_read(UC_ARM_REG_R0) & 0xFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x100D2B78:
                uc.reg_write(UC_ARM_REG_R0, 0x51F3)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x1015D76E:
                # Native Tag 0x103D == 1 helper: return 0 -> step 0x36
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x10170CCA:
                delays_ms.append(uc.reg_read(UC_ARM_REG_R0))
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x10134A3C:
                cmd_ptr = uc.reg_read(UC_ARM_REG_R0)
                seq_id = uc.reg_read(UC_ARM_REG_R1) & 0xFF
                cb_ptr = uc.reg_read(UC_ARM_REG_R2)
                tx_cmds.append((bytes(uc.mem_read(cmd_ptr, 11)), seq_id, cb_ptr))
                uc.reg_write(UC_ARM_REG_R0, 1)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == FN_DISCONN_SEQ_START:
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        for addr in (0x10131C6A, 0x100D2B78, 0x1015D76E, 0x10170CCA, 0x10134A3C, FN_DISCONN_SEQ_START):
            rig.uc.hook_add(UC_HOOK_CODE, _on_code, begin=addr, end=addr + 4)
    def _run_wake_main(rig: Rig) -> int:
        transitions.clear()
        sp_init = STACK + 0xF000 - 0x20
        rig.uc.reg_write(UC_ARM_REG_SP, sp_init)
        rig.uc.reg_write(UC_ARM_REG_R4, 0xC28081B0)
        rig.uc.reg_write(UC_ARM_REG_R5, 1)
        rig.uc.emu_start(0x1013333C | 1, 0x10133374, count=200_000)
        require(rig.uc.reg_read(UC_ARM_REG_SP) == sp_init, "SP unbalanced in WakeExit_Main")
        require(len(transitions) == 1, f"Expected 1 step transition in WakeExit_Main, got {transitions}")
        return transitions[0]

    def _run_wake_retry(rig: Rig) -> int:
        transitions.clear()
        sp_top = STACK + 0xF000
        ret_stop = 0x53000000
        # Step35_Callback pushed {r2, r3, r4, lr} before reaching 0x101332A6
        sp_frame = sp_top - 16
        _wbytes(rig, sp_frame, struct.pack("<4I", 0, 0, 0xABCD1234, ret_stop | 1))
        rig.uc.reg_write(UC_ARM_REG_SP, sp_frame)
        rig.uc.emu_start(0x101332A6 | 1, ret_stop, count=200_000)
        require(rig.uc.reg_read(UC_ARM_REG_SP) == sp_top, "SP unbalanced in WakeExit_Retry")
        require(len(transitions) == 1, f"Expected 1 step transition in WakeExit_Retry, got {transitions}")
        return transitions[0]

    try:
        _init_data_and_c24_ram(rig_s)
        _init_data_and_c24_ram(rig_p)
        _install_seq_hooks(rig_s)
        _install_seq_hooks(rig_p)

        saved_viltrox_ok = bytes.fromhex("194aa086010001") + b"\x00" * 8 + b"\x01"
        saved_viltrox_stale = bytes.fromhex("194aa086010001") + b"\x00" * 8 + b"\x00"
        pkt_zero = _build_42b_lens_status_pkt(0x00000000, flags_b6=0x00)

        wake_scenarios = [
            # (label, rig, kw, expected_step)
            ("stock_standby_loss", rig_s, {"pid4523": 1, "saved_init_16b": saved_viltrox_ok}, 0x5F),
            ("m25_standby_restore_on", rig_p, {"pid4523": 1, "saved_init_16b": saved_viltrox_ok}, 0x55),
            ("m25_stale_record_without_cycle_save", rig_p, {"pid4523": 1, "saved_init_16b": saved_viltrox_stale}, 0x5F),
            ("m25_pid4523_off", rig_p, {"pid4523": 0, "saved_init_16b": saved_viltrox_ok}, 0x5F),
            ("m25_lens_swapped_id_mismatch", rig_p, {"pid4523": 1, "lens_id_u16": 0x9988, "saved_init_16b": saved_viltrox_ok}, 0x5F),
            ("m25_hotplug_mount_blocked", rig_p, {"pid4523": 1, "boot_mode": (1, 1), "saved_init_16b": saved_viltrox_ok}, 0x5F),
            ("m25_tag1018_retaining_lens", rig_p, {"pid4523": 1, "tag_1018": 1, "saved_init_16b": saved_viltrox_ok}, 0x5F),
            ("m25_null_saved_buf", rig_p, {"pid4523": 1, "saved_ptr": 0}, 0x5F),
            ("stock_nikon_tag103d_native", rig_s, {"pid4523": 1, "tag_103d": 1, "r4_dirty": 1, "saved_init_16b": saved_viltrox_ok}, 0x36),
            ("m25_nikon_tag103d_native", rig_p, {"pid4523": 1, "tag_103d": 1, "r4_dirty": 1, "saved_init_16b": saved_viltrox_ok}, 0x36),
        ]

        wake_case_count = 0
        for label, active_rig, kw, exp_step in wake_scenarios:
            _configure_lens_runtime(active_rig, pkt_bytes=pkt_zero, **kw)
            active_rig.blocks.clear()
            got_main = _run_wake_main(active_rig)
            require(got_main == exp_step, f"WakeExit_Main [{label}]: got {got_main:#x}, expected {exp_step:#x}")
            if active_rig is rig_p and kw.get("saved_ptr", ARENA_SAVED_FOCUS_16B) != 0 and kw.get("tag_103d", 0) == 0:
                require(
                    _rbytes(active_rig, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == b"\x00",
                    f"WakeExit_Main [{label}] did not clear/keep buf[15]==0",
                )
            if kw.get("tag_103d") == 1:
                require(
                    not any(0x1002E650 <= int(b, 16) < 0x1002E834 for b in active_rig.blocks),
                    f"P3 cave unexpectedly entered on Tag 0x103D == 1 ({label})",
                )
            boot_ctx = _rbytes(active_rig, 0xC18D4158, 2)
            exp_bm = kw.get("boot_mode", (2, 1))
            require(
                boot_ctx == bytes([exp_bm[0], exp_bm[1]]),
                f"Global boot_mode 0xC18D4158 mutated during {label}: {boot_ctx.hex()}",
            )
            wake_case_count += 1

            _configure_lens_runtime(active_rig, pkt_bytes=pkt_zero, **kw)
            active_rig.blocks.clear()
            got_retry = _run_wake_retry(active_rig)
            require(got_retry == exp_step, f"WakeExit_Retry [{label}]: got {got_retry:#x}, expected {exp_step:#x}")
            if active_rig is rig_p and kw.get("saved_ptr", ARENA_SAVED_FOCUS_16B) != 0 and kw.get("tag_103d", 0) == 0:
                require(
                    _rbytes(active_rig, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == b"\x00",
                    f"WakeExit_Retry [{label}] did not clear/keep buf[15]==0",
                )
            if kw.get("tag_103d") == 1:
                require(
                    not any(0x1002E650 <= int(b, 16) < 0x1002E834 for b in active_rig.blocks),
                    f"P3 cave unexpectedly entered on retry Tag 0x103D == 1 ({label})",
                )
            wake_case_count += 1

        # P1-2 Regression: older same-lens record (0x000186A0) + rejected standby packet (0x00023456)
        # must NOT authorize stale standby wake restore, yet must leave buf[0..6] intact for cold boot.
        bad_pkt = _build_42b_lens_status_pkt(0x00023456, flags_b6=0x0C, corrupt_checksum=True)
        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            saved_init_16b=saved_viltrox_ok,
            lens_id_u16=0x4A19,
            proto_ver=1,
            boot_mode=(2, 1),
            pkt_bytes=bad_pkt,
        )
        _reset_rig(rig_p)
        rig_p.call(FN_STANDBY_ENTRY, [ARENA_STANDBY_REQ])
        buf_after_failed_save = _rbytes(rig_p, ARENA_SAVED_FOCUS_16B, 16)
        require(
            buf_after_failed_save[:7] == bytes.fromhex("194aa086010001")
            and buf_after_failed_save[STANDBY_SAVED_OK_OFFSET] == 0,
            f"Failed standby capture did not preserve buf[0..6] & clear buf[15]: {buf_after_failed_save.hex()}",
        )
        _wbytes(rig_p, ARENA_RINGBUF_BASE, pkt_zero)
        require(_run_wake_main(rig_p) == 0x5F, "Stale focus falsely restored on WakeExit_Main after failed capture")
        require(_run_wake_retry(rig_p) == 0x5F, "Stale focus falsely restored on WakeExit_Retry after failed capture")

        # Stock cold-boot path (boot_mode=(0, 1) -> Step55_Callback 0x10132396) still restores buf[0..6]
        _wbytes(rig_p, 0xC18D4158, struct.pack("<BBHI", 0, 1, 0, 0))
        transitions.clear()
        _wbytes(rig_p, ARENA_WAKE_ARG, b"\x00\x01\x00\x00")
        rig_p.call(0x10132396, [0, ARENA_WAKE_ARG])
        require(transitions == [0x07], f"Cold-boot Step55_Callback failed to preserve restore: {transitions}")

        # Full End-to-End Roundtrip via real StandbyEntry (0x100644E4):
        #   (A) Before standby: lens focused at star infinity 0x000186A0 (100,000 steps), proto_ver=1
        pkt_star_inf = _build_42b_lens_status_pkt(0x000186A0, flags_b6=0x0C)
        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            saved_init_16b=b"\x00" * 16,
            lens_id_u16=0x4A19,
            proto_ver=1,
            boot_mode=(2, 1),
            pkt_bytes=pkt_star_inf,
        )
        _reset_rig(rig_p)
        rig_p.call(FN_STANDBY_ENTRY, [ARENA_STANDBY_REQ])
        require(_rbytes(rig_p, RAM_LENS_PROTO_VER_B6, 1) == b"\x02", "E2E StandbyEntry did not set proto=2")
        saved_after_sleep = _rbytes(rig_p, ARENA_SAVED_FOCUS_16B, 16)
        require(
            saved_after_sleep[:7] == bytes.fromhex("194aa086010001")
            and saved_after_sleep[STANDBY_SAVED_OK_OFFSET] == 1,
            f"E2E StandbyEntry save failed: {saved_after_sleep.hex()}",
        )

        #   (B) Standby power-down resets fly-by-wire lens MCU position to 0x00000000
        _wbytes(rig_p, ARENA_RINGBUF_BASE, pkt_zero)

        #   (C) WakeExit_Main routes to step 0x55 and consumes buf[15] -> 0
        step_after_wake = _run_wake_main(rig_p)
        require(step_after_wake == 0x55, f"E2E wake expected 0x55, got {step_after_wake:#x}")
        require(
            _rbytes(rig_p, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == b"\x00",
            "E2E wake did not consume buf[15]",
        )
        require(
            _run_wake_main(rig_p) == 0x5F,
            "Consumed buf[15] unexpectedly authorized a second wake restore without standby save",
        )

        #   (D) Step55_Callback (0x10132396) verifies CanRestoreSavedFocus == 1 and routes to step 0x07
        transitions.clear()
        _wbytes(rig_p, ARENA_WAKE_ARG, b"\x00\x01\x00\x00")
        rig_p.call(0x10132396, [0, ARENA_WAKE_ARG])
        require(transitions == [0x07], f"E2E Step55_Callback expected [0x07], got {transitions}")

        #   (E) Step07_Restore (0x101351A8) delays 3ms, builds 11B focus restore packet, and sends via 0x10134A3C
        delays_ms.clear()
        tx_cmds.clear()
        _wbytes(rig_p, ARENA_STEP07_STATE, b"\x2A\x00\x00\x00")
        sp_step07 = STACK + 0xF000 - 0x40
        rig_p.uc.reg_write(UC_ARM_REG_SP, sp_step07)
        rig_p.uc.reg_write(UC_ARM_REG_R4, ARENA_STEP07_STATE)
        rig_p.uc.emu_start(0x101351A8 | 1, 0x101351BE, count=200_000)
        require(delays_ms == [3], f"Expected 3ms pre-restore delay, got {delays_ms}")
        require(len(tx_cmds) == 1, f"Expected 1 lens restore SPI TX, got {len(tx_cmds)}")
        cmd_11b, seq_id, cb_ptr = tx_cmds[0]
        restored_pos = struct.unpack_from("<i", cmd_11b, 0)[0]
        require(
            restored_pos == 0x000186A0
            and cmd_11b[4] == 0xFF
            and cmd_11b[5] == 0x3F
            and cmd_11b[9] in (0, 2)
            and seq_id == 0x2A
            and cb_ptr == 0x101349DF,
            f"Unexpected 11B focus restore command: {cmd_11b.hex()} seq={seq_id:#x} cb={cb_ptr:#x}",
        )

        return {
            "wake_gate_matrix_cases": wake_case_count,
            "main_and_retry_wake_paths_verified": True,
            "stale_focus_after_failed_capture_blocked": True,
            "cold_boot_step55_restore_preserved": True,
            "lens_swap_and_hotplug_blocked": True,
            "nikon_tag103d_and_tag1018_bypassed": True,
            "boot_mode_0xc18d4158_unmutated": True,
            "e2e_standby_save_wake_step55_step07_verified": True,
            "e2e_restored_focus_pos": restored_pos,
            "e2e_restore_cmd_11b_hex": cmd_11b.hex(),
        }
    finally:
        rig_s.uc = None
        rig_p.uc = None
        del rig_s, rig_p
        gc.collect()


def main() -> None:
    if not __debug__:
        raise RuntimeError("probe_modified25_native.py must not be executed with Python -O/-OO.")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stock", type=Path, default=None)
    ap.add_argument(
        "--candidate",
        type=Path,
        default=None,
        help="Optional explicit path to built Modified25 .bi/.BIN (must exist if provided)",
    )
    ap.add_argument("--output", type=Path, default=DEFAULT_PROBE_OUT)
    args = ap.parse_args()

    stock_bytes = load_stock_eg_module(args.stock, ROOT)
    require(sha(stock_bytes) == STOCK_SHA, "Stock EG SHA-256 mismatch")

    m22_edits, _ = collect_m22_edits(stock_bytes)
    m22_bytes = _apply_edits(stock_bytes, m22_edits)

    m23_bytes, m24_bytes, _, _, combined_116_edits, _, _, _ = collect_m25_edits(stock_bytes)
    expected_m25_bytes = _apply_edits(stock_bytes, combined_116_edits)
    expected_m25_sha = sha(expected_m25_bytes)
    require(expected_m25_sha == M25_SHA, f"Modified25 synthesis SHA mismatch: {expected_m25_sha}")

    default_lab_cand = DEFAULT_LAB_OUT / "modified25-candidate.bi"
    default_rel_cand = ROOT / "outputs/Nikon-Z6-C380-Modified25-Astro-Firmware/01_MODIFIED25/EG162080.BIN"
    if args.candidate is not None:
        cand_path = args.candidate.resolve()
        if not cand_path.is_file():
            raise FileNotFoundError(f"Explicit --candidate file does not exist: {cand_path.name}")
        m25_bytes = cand_path.read_bytes()
        candidate_source = "explicit_candidate_file"
    elif default_lab_cand.is_file():
        m25_bytes = default_lab_cand.read_bytes()
        candidate_source = "lab_build_candidate_bi"
    elif default_rel_cand.is_file():
        m25_bytes = default_rel_cand.read_bytes()
        candidate_source = "release_kit_eg162080_bin"
    else:
        m25_bytes = expected_m25_bytes
        candidate_source = "synthesized_from_stock_and_emitters"
    measured = validate_m25_binary(m25_bytes, expected_m25_sha)

    neg_gates: dict[str, bool] = {}
    for label, bad_blob in (
        ("modified24_rejected", m24_bytes),
        ("modified23_rejected", m23_bytes),
        ("stock_rejected", stock_bytes),
    ):
        rejected = False
        try:
            validate_m25_binary(bad_blob)
        except ValueError:
            rejected = True
        require(rejected, f"Negative gate failed: {label}")
        neg_gates[label] = True

    snap: dict = {}
    blobs_for_m22 = {"m22": m25_bytes, "m20": m25_bytes, "stock": stock_bytes}

    m23_cs_iso = run_color_space_130a_lock_and_auto_iso_restore_tests(m25_bytes, stock_bytes, snap)
    m23_hooks13 = run_all_13_hook_site_tests(blobs_for_m22, snap)
    m23_hook14 = run_site14_a34d0_hook_tests(m25_bytes, snap)
    m23_matrix = run_uncompressed_raw_pipeline_matrix(m25_bytes, m22_bytes, stock_bytes)
    m23_pack = run_bitpack_and_libraw_roundtrip_tests()
    m23_iv = run_interval_timer_tests(blobs_for_m22)
    m23_end = run_interval_endtime_tests(blobs_for_m22)

    pid1111_res = run_pid1111_property_and_menu_cb_tests(m25_bytes, snap)
    vgc_iso_res = run_vgc_csc_and_grid_isolation_tests(stock_bytes, m25_bytes, snap)
    sync_res = run_stateless_frame_sync_tests(m25_bytes, snap)
    disp_res = run_disp_dark_theme_lock_tests(stock_bytes, m25_bytes, snap)
    ui_res = run_chained_36_language_ui_tests(stock_bytes, m25_bytes, snap)

    pid4523_res = run_pid4523_property_and_menu_cb_tests(m25_bytes, stock_bytes, snap)
    standby_save_res = run_p3_standby_save_hook_tests(stock_bytes, m25_bytes, snap)
    standby_wake_res = run_p3_standby_wake_and_restore_e2e_tests(stock_bytes, m25_bytes, snap)

    report = {
        "status": "PASS",
        "candidate": "modified25-astro-raw-red-display-standby-focus-pid0526-pid1111-pid4523-srgb-600s-v1",
        "candidate_source": candidate_source,
        "measured_candidate_sha256": measured["sha256"],
        "measured_candidate_crc16_hqx": measured["crc16_hqx"],
        "measured_candidate_size_bytes": measured["size_bytes"],
        "base_modified24_sha256": M24_SHA,
        "base_modified23_sha256": M23_SHA,
        "negative_gates": neg_gates,
        "modified23_baseline_regression": {
            **m23_cs_iso,
            **m23_hooks13,
            **m23_hook14,
            **m23_matrix,
            **m23_pack,
            **m23_iv,
            **m23_end,
        },
        "astro_red_display_tests": {
            "pid_0x1111_and_menu_callbacks": pid1111_res,
            "vgc_ch1_vs_ch0_hdmi_isolation": vgc_iso_res,
            "stateless_single_frame_sync": sync_res,
            "disp_shooting_info_dark_lock": disp_res,
            "chained_36_language_ui_strings": ui_res,
        },
        "p3_standby_focus_tests": {
            "pid_0x4523_and_menu_callbacks": pid4523_res,
            "standby_disconnect_atomic_save": standby_save_res,
            "standby_wake_and_restore_e2e": standby_wake_res,
        },
    }

    out_p = args.output.resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes((json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    print(
        f"MODIFIED25 NATIVE PROBE PASS | SHA256={measured['sha256']} | CRC={measured['crc16_hqx']} | "
        f"SaveCases={standby_save_res['standby_save_matrix_cases']} | "
        f"WakeCases={standby_wake_res['wake_gate_matrix_cases']} | "
        f"RAW_Matrix={m23_matrix['raw_pipeline_matrix_cases']} | "
        f"UI_Strings={ui_res['total_string_checks']}"
    )


if __name__ == "__main__":
    main()
