#!/usr/bin/env python3
"""Unicorn native ARM Thumb verification for Nikon Z6 C3.80 Modified26.

SPDX-License-Identifier: GPL-3.0-or-later

Executes real Modified26 ARM Thumb instructions inside Unicorn against official
Stock C3.80 (`eg1620_038000.bi`), verifying:
  1. Binary, CRC-16/XMODEM (`0xdd4d`), SHA-256 (`2a7faa0c...`), Stock parity of
     superseded `F_LENS` sites, and negative gates (rejecting Stock C3.80,
     Modified23, Modified24, and Modified25 binaries);
  2. Full Modified23 & Modified24 baseline regressions (14-site Astro RAW dynamic
     gating, `PID 0x130A` sRGB lock, Auto ISO Stock parity, uncompressed 14/12-bit
     bit-packer + LibRaw roundtrip, Interval Timer & End Day/Time, and all 5
     Astro Red Night-Vision Display suites across 36 languages);
  3. P3 Standby Focus Retention v3 (`"ML_LENS"` + `LensInfo.c` 4-Hook) native tests:
     - `PID 0x4523` (`0xC24E2AB4`), `PID 0x460B` (`0xC24E2B94`, 16B), and `"ML_LENS"`
       ROM descriptor (`0x114728DC` -> `0x10232E3E` / `0x10232EFA`) truth, native
       `GetProperty` / `LensInfo_GetProp` (`0x1017039E`), and Setup Menu `0x1E4D`
       set/clear callbacks (`0x104D1428` / `0x104D1432`);
     - Native execution of `SavePowerOffFocusPos` (`0x10162C8C` -> Hook `0x10162CA0`
       -> `tramp_save_focus_pos` @ `0x1002E650`): `PID 0x4523 == 0` 100% Stock parity,
       `PID 0x4523 == 1` capture across Playback/pre-standby (`[0xC18D4159] == 0`),
       `ML_LENS` `IPC_Case02` Photo (`(1, 1)`), Movie (`(1, 2)`), Protocol v1/v3,
       5-attempt `2ms` retry loop (`0x10170CCA`), and non-destructive preservation
       of `buf[0..6]` + `buf[15] = 0xA5` when an already-unpowered second disconnect
       occurs;
     - Native execution of `CanRestoreSavedFocus` (`0x10162BAA` -> Hook `0x10162BCE`),
       `BuildSavedFocusRestoreCmd` (`0x10162C1A` -> Hook `0x10162C2A` token consume),
       `ClearFocusRecallAndSlotBuf` (`0x10162D24` + `DisconnEntry` `0x10136BDE`
       hot-unmount `req[0] = 2`), and a full end-to-end `ML_LENS` standby cycle
       (`SavePowerOffFocusPos` -> lens reset to `0` -> `IPC_Case02` `0x101C1E8C`
       `{1, 1}` -> `Step 0x0A` `0x10132396` -> `Step 0x07` `0x101351A8` `Cmd 0x48`).
"""
from __future__ import annotations

if not __debug__:
    raise RuntimeError(
        "probe_modified26_native.py must not be executed with Python -O/-OO "
        "(imported probe helpers rely on debug assertions)."
    )

import argparse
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
    UC_ARM_REG_SP,
)

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from prepare_modified22_lab import STOCK_SHA, collect_m22_edits, sha  # noqa: E402
from prepare_modified24_lab import M23_SHA, M24_SHA, update_crc  # noqa: E402
from prepare_modified26_lab import (  # noqa: E402
    DEFAULT_LAB_OUT,
    M26_SHA,
    collect_m26_edits,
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
from z6_focus_standby_v3 import (  # noqa: E402
    ADDR_P3_FOCUS_CAVE,
    FN_DELAY_MS,
    FN_LENSINFO_GET_PROP,
    HOOK_CAN_RESTORE_GATE,
    HOOK_CLEAR_FOCUS_TOKEN,
    HOOK_CONSUME_RESTORE_TOKEN,
    HOOK_SAVE_FOCUS_POS,
    LENSINFO_LINE_4523,
    PID_SAVE_FOCUS_POS,
    RAM_LENSINFO_CTX,
    RAM_PROP_4523,
    RAM_PROP_460B,
    RAM_SAVED_FOCUS_PTR,
    ROM_STR_LENSINFO_C,
    STANDBY_SAVED_OK_OFFSET,
    STANDBY_VALID_MAGIC,
    verify_pid4523_rom_truth,
)

ROOT = THIS_DIR.parents[1]
DEFAULT_PROBE_OUT = ROOT / "analysis/modified26-release-2026-11-25/probe_modified26_native_result.json"
P3_FOCUS_CAVE_PREFIX_HEX = "44f223504cf27031c1f2150145f2a412"

FN_CAN_RESTORE_SAVED_FOCUS = 0x10162BAA
FN_BUILD_RESTORE_CMD = 0x10162C1A
FN_SAVE_POWEROFF_FOCUS_POS = 0x10162C8C
FN_CLEAR_FOCUS_BUF = 0x10162D24
FN_DISCONN_ENTRY = 0x10136BDE
FN_IPC_CASE02 = 0x101C1E8C

RAM_LENS_CONN_FLAG_B3 = 0xC18D4093
RAM_LENS_PROTO_VER_B6 = 0xC18D4096
RAM_LENS_ERR_STATE = 0xC18D4124
RAM_LENS_STATUS_CTX = 0xC28073B0

# Scratch RAM arenas inside Rig's mapped 0x50000000..0x50060000 region
ARENA_SAVED_FOCUS_16B = RAM_PROP_460B
ARENA_SLOT_460C_16B = RAM + 0x25F00
ARENA_RINGBUF_BASE = RAM + 0x19000
ARENA_LENS_DESC_SLOT0 = RAM + 0x26000
ARENA_LENS_DESC_SLOT1E = RAM + 0x26200
ARENA_CMD48_OUT = RAM + 0x26400
ARENA_WAKE_ARG = RAM + 0x26500
ARENA_STEP07_STATE = RAM + 0x26600
ARENA_DISCONN_REQ = RAM + 0x26700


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


def validate_m26_binary(blob: bytes, expected_sha: str | None = None) -> dict:
    require(len(blob) == STOCK_EG_SIZE, f"Unexpected binary size: {len(blob)}")
    measured = validate_m24_binary(blob, expected_sha=None)
    require(
        blob[ADDR_P3_FOCUS_CAVE - BASE : ADDR_P3_FOCUS_CAVE - BASE + 16]
        == bytes.fromhex(P3_FOCUS_CAVE_PREFIX_HEX),
        "P3 Standby Focus v3 cave header missing at 0x1002E650",
    )
    for h_addr, exp_hex in (
        (HOOK_CAN_RESTORE_GATE, "cbf69dbd"),
        (HOOK_CONSUME_RESTORE_TOKEN, "cbf687bd"),
        (HOOK_SAVE_FOCUS_POS, "cbf6d6bc"),
        (HOOK_CLEAR_FOCUS_TOKEN, "cbf612bd"),
        # Superseded Modified25 F_LENS sites must remain 100% Stock C3.80
        (0x10064514, "fcf0fbfd"),
        (0x101332BC, "5f2006e0"),
        (0x10133352, "5f200ce0"),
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
    slot_460c_ptr: int = ARENA_SLOT_460C_16B,
    slot_460c_init_16b: bytes = b"\xEE" * 16,
    dbg_flag_294: int = 0,
    lens_id_u16: int = 0x4A19,
    lens_id_hi_u16: int = 0x0102,
    tag_1018: int = 0,
    conn_flag: int = 1,
    proto_ver: int = 1,
    v3_flag_b0: int = 0,
    err_state: int = 0,
    periodic_active: int = 1,
    boot_mode: tuple[int, int] = (1, 1),
    pkt_bytes: bytes | None = None,
) -> None:
    _wbytes(rig, RAM_PROP_4523, struct.pack("<I", pid4523))
    _wbytes(rig, RAM_SAVED_FOCUS_PTR, struct.pack("<I", saved_ptr))
    if saved_ptr:
        require(len(saved_init_16b) == 16, "saved_init_16b must be 16 bytes")
        _wbytes(rig, saved_ptr, saved_init_16b)

    _wbytes(rig, RAM_LENSINFO_CTX + 0x2C, struct.pack("<I", slot_460c_ptr))
    _wbytes(rig, RAM_LENSINFO_CTX + 0x30, struct.pack("<I", 0))
    if slot_460c_ptr:
        _wbytes(rig, slot_460c_ptr, slot_460c_init_16b)

    # Native 0x101CB734(0x294) mutex-initialized flag & debug byte table
    _wbytes(rig, 0xC18812B4, struct.pack("<I", 1))
    _wbytes(rig, 0xC20AA7C8 + 0x294, bytes([dbg_flag_294 & 0xFF]))

    # Lens descriptor table lookup used by 0x100C3648(slot) -> 0x1015D2F6 / 0x1015D3E2
    desc0 = bytearray(0x40)
    struct.pack_into("<H", desc0, 1, lens_id_u16)
    struct.pack_into("<H", desc0, 0x19, lens_id_hi_u16)
    desc0[9] = 0x80 if tag_1018 else 0x00
    _wbytes(rig, ARENA_LENS_DESC_SLOT0, bytes(desc0))
    _wbytes(rig, 0xC2813140 + 0 * 4, b"\x00\x00\x00\x00")
    _wbytes(rig, 0xC18DB630 + 0 * 24 + 0x0C, struct.pack("<I", ARENA_LENS_DESC_SLOT0))

    desc1e = bytearray(0x20)
    _wbytes(rig, ARENA_LENS_DESC_SLOT1E, bytes(desc1e))
    _wbytes(rig, 0xC2813140 + 0x1E * 4, b"\x00\x00\x00\x00")
    _wbytes(rig, 0xC18DB630 + 0x1E * 24 + 0x0C, struct.pack("<I", ARENA_LENS_DESC_SLOT1E))

    # Lens connection & protocol context at 0xC18D4090..0xC18D4160
    _wbytes(rig, RAM_LENS_CONN_FLAG_B3, bytes([conn_flag & 0xFF]))
    _wbytes(rig, RAM_LENS_PROTO_VER_B6, bytes([proto_ver & 0xFF]))
    _wbytes(rig, 0xC18D4090 + 0x4E, bytes([v3_flag_b0 & 0xFF, 0x00]))
    _wbytes(rig, RAM_LENS_ERR_STATE, struct.pack("<I", err_state))
    _wbytes(rig, RAM_LENS_STATUS_CTX + 0x24, struct.pack("<I", periodic_active))

    # Boot mode context read by GetBootMode (0x1015FC8C -> 0xC18D4158..0xC18D4159)
    _wbytes(rig, 0xC18D4158, struct.pack("<BBHI", boot_mode[0] & 0xFF, boot_mode[1] & 0xFF, 0, 0))

    # Ringbuffer descriptor at 0xC18FAAA8 (+0x0C = base, +0x01 = DMA ch 0)
    _wbytes(rig, 0xC18FAAA8 + 1, b"\x00")
    _wbytes(rig, 0xC18FAAA8 + 0x0C, struct.pack("<I", ARENA_RINGBUF_BASE))
    _wbytes(rig, ARENA_RINGBUF_BASE, b"\x00" * 0x100)
    _wbytes(rig, ARENA_RINGBUF_BASE + 0xA3E6, b"\x00" * 64)
    if pkt_bytes is not None:
        require(len(pkt_bytes) == 42, "Lens status packet must be 42 bytes")
        _wbytes(rig, ARENA_RINGBUF_BASE, pkt_bytes)


def run_pid4523_property_and_menu_cb_tests(m26: bytes, stock: bytes, snap: dict) -> dict:
    truth = verify_pid4523_rom_truth(stock)
    rig = Rig(m26, snap)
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


def run_p3_save_poweroff_focus_hook_tests(stock: bytes, m26: bytes, snap: dict) -> dict:
    rig_s = Rig(stock, snap)
    rig_p = Rig(m26, snap)
    dma_rem = {"val": 0x51F3}  # 0xA410 - 2*0x51F3 = 42 bytes (1 packet at ringbuf_base)
    delays_ms: list[int] = []
    retry_fix_cb = {"fn": None}

    def _stub_save_callees(uc, address, size, user_data):
        if address == 0x100D2B78:
            uc.reg_write(UC_ARM_REG_R0, dma_rem["val"])
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif address == FN_DELAY_MS:
            delays_ms.append(uc.reg_read(UC_ARM_REG_R0))
            if retry_fix_cb["fn"] is not None:
                retry_fix_cb["fn"](len(delays_ms))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def _exec_save_fn(rig: Rig) -> bytes:
        delays_ms.clear()
        _reset_rig(rig)
        rig.call(FN_SAVE_POWEROFF_FOCUS_POS, [])
        ptr = struct.unpack("<I", _rbytes(rig, RAM_SAVED_FOCUS_PTR, 4))[0]
        return _rbytes(rig, ptr, 16) if ptr else b""

    try:
        _init_data_and_c24_ram(rig_s)
        _init_data_and_c24_ram(rig_p)
        for active_rig in (rig_s, rig_p):
            for addr in (0x100D2B78, FN_DELAY_MS):
                active_rig.uc.hook_add(UC_HOOK_CODE, _stub_save_callees, begin=addr, end=addr + 4)

        middle_8b = bytes.fromhex("aa55bb66cc778899")
        prior_15b = bytes.fromhex("194aa086010001") + middle_8b
        pkt_v1_pos1 = _build_42b_lens_status_pkt(0x000186A0, flags_b6=0x0C)  # dir=1
        pkt_v1_neg = _build_42b_lens_status_pkt(-800, flags_b6=0x02)  # 0xFFFFFCE0, b7=0 -> b9=bit1=1 -> dir=1
        pkt_v3 = _build_42b_lens_status_pkt(0x00023456, flags_b6=0x00)
        case_count = 0

        # 1. PID 0x4523 == 0 (Menu Off), Playback/pre-standby boot_mode=(0, 0):
        #    clears buf[15]=0 and follows 100% Stock skip path @ 0x10162CA4
        _configure_lens_runtime(
            rig_s, pid4523=0, boot_mode=(0, 0), saved_init_16b=prior_15b + b"\x00", pkt_bytes=pkt_v1_pos1
        )
        _configure_lens_runtime(
            rig_p, pid4523=0, boot_mode=(0, 0), saved_init_16b=prior_15b + bytes([STANDBY_VALID_MAGIC]), pkt_bytes=pkt_v1_pos1
        )
        got_s_off0 = _exec_save_fn(rig_s)
        got_p_off0 = _exec_save_fn(rig_p)
        require(got_s_off0 == prior_15b + b"\x00" and got_p_off0 == got_s_off0, "PID 0x4523==0 (0,0) Stock parity mismatch")
        case_count += 1

        # 2. PID 0x4523 == 0 (Menu Off), Photo cold power-off boot_mode=(0, 1):
        #    clears buf[15]=0 and matches Stock C3.80 byte-for-byte
        _configure_lens_runtime(
            rig_s, pid4523=0, boot_mode=(0, 1), saved_init_16b=b"\x00" * 7 + middle_8b + b"\x00", pkt_bytes=pkt_v1_pos1
        )
        _configure_lens_runtime(
            rig_p, pid4523=0, boot_mode=(0, 1), saved_init_16b=b"\x00" * 7 + middle_8b + bytes([STANDBY_VALID_MAGIC]), pkt_bytes=pkt_v1_pos1
        )
        got_s_off1 = _exec_save_fn(rig_s)
        got_p_off1 = _exec_save_fn(rig_p)
        require(
            got_s_off1 == bytes.fromhex("194aa086010001") + middle_8b + b"\x00" and got_p_off1 == got_s_off1,
            f"PID 0x4523==0 (0,1) Stock parity mismatch: stk={got_s_off1.hex()} m26={got_p_off1.hex()}",
        )
        case_count += 1

        # 3. Root-cause fix: Playback / Msg 0x0B transition sets [0xC18D4159] = 0 -> boot_mode=(0, 0).
        #    Stock C3.80 skips saving completely; Modified26 (PID 0x4523 == 1) captures buf[0..6] + buf[15] = 0xA5!
        sentinel_zero = b"\x00" * 7 + middle_8b + b"\x00"
        _configure_lens_runtime(rig_s, pid4523=1, boot_mode=(0, 0), saved_init_16b=sentinel_zero, pkt_bytes=pkt_v1_pos1)
        _configure_lens_runtime(rig_p, pid4523=1, boot_mode=(0, 0), saved_init_16b=sentinel_zero, pkt_bytes=pkt_v1_pos1)
        got_s_pb = _exec_save_fn(rig_s)
        got_p_pb = _exec_save_fn(rig_p)
        require(got_s_pb == sentinel_zero, "Stock unexpectedly saved focus when [0xC18D4159] == 0")
        require(
            got_p_pb == bytes.fromhex("194aa086010001") + middle_8b + bytes([STANDBY_VALID_MAGIC]),
            f"Modified26 Playback/pre-standby save failed: {got_p_pb.hex()}",
        )
        case_count += 1

        # 4. Active ML_LENS Photo mode (1, 1) & Movie mode (1, 2) with negative focus pos (v1) and Protocol v3
        for bm in ((1, 1), (1, 2)):
            _configure_lens_runtime(
                rig_p,
                pid4523=1,
                boot_mode=bm,
                saved_init_16b=b"\x00" * 16,
                lens_id_u16=0x3322,
                proto_ver=1,
                pkt_bytes=pkt_v1_neg,
            )
            got_neg = _exec_save_fn(rig_p)
            require(
                got_neg == bytes.fromhex("2233e0fcffff01") + b"\x00" * 8 + bytes([STANDBY_VALID_MAGIC]),
                f"Mode {bm} negative focus save mismatch: {got_neg.hex()}",
            )
            case_count += 1

        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            boot_mode=(0, 0),
            saved_init_16b=b"\x00" * 7 + middle_8b + b"\x00",
            lens_id_u16=0x7B2C,
            proto_ver=3,
            v3_flag_b0=1,
            pkt_bytes=pkt_v3,
        )
        got_v3 = _exec_save_fn(rig_p)
        require(
            got_v3 == bytes.fromhex("2c7b5634020000") + middle_8b + bytes([STANDBY_VALID_MAGIC]),
            f"Protocol v3 save mismatch: {got_v3.hex()}",
        )
        case_count += 1

        # 5. Transient busy / checksum retry loop: fails first 2 polls, succeeds on poll #3 after two 2ms delays
        bad_pkt = _build_42b_lens_status_pkt(0x000186A0, flags_b6=0x0C, corrupt_checksum=True)
        _configure_lens_runtime(
            rig_p, pid4523=1, boot_mode=(0, 0), saved_init_16b=b"\x00" * 16, lens_id_u16=0x4A19, pkt_bytes=bad_pkt
        )

        def _heal_on_second_delay(delay_idx: int) -> None:
            if delay_idx == 2:
                _wbytes(rig_p, ARENA_RINGBUF_BASE, pkt_v1_pos1)

        retry_fix_cb["fn"] = _heal_on_second_delay
        got_retry = _exec_save_fn(rig_p)
        retry_fix_cb["fn"] = None
        require(delays_ms == [2, 2], f"Expected two 2ms retry delays, got {delays_ms}")
        require(
            got_retry == bytes.fromhex("194aa086010001") + b"\x00" * 8 + bytes([STANDBY_VALID_MAGIC]),
            f"Retry commit mismatch: {got_retry.hex()}",
        )
        case_count += 1

        # 6..11. Non-destructive preservation on already-unpowered second disconnect or fault:
        #        Unlike Stock 0x10162CBE..0x10162CC4 (which wipes buf[2..5] to 0 before polling),
        #        Modified26 preserves both buf[0..6] and buf[15]=0xA5 if 0x1015E84E fails all 5 retries!
        armed_record = prior_15b + bytes([STANDBY_VALID_MAGIC])
        fault_cases = [
            ("unpowered_conn_flag_zero", {"conn_flag": 0, "pkt_bytes": pkt_v1_pos1}),
            ("lens_err_state_one", {"err_state": 1, "pkt_bytes": pkt_v1_pos1}),
            ("periodic_status_inactive", {"periodic_active": 0, "pkt_bytes": pkt_v1_pos1}),
            ("dbg_flag_0x294_active", {"dbg_flag_294": 1, "pkt_bytes": pkt_v1_pos1}),
            ("corrupt_42b_checksum_all_retries", {"pkt_bytes": bad_pkt}),
            ("null_saved_ptr", {"saved_ptr": 0, "pkt_bytes": pkt_v1_pos1}),
        ]
        for label, kw in fault_cases:
            _configure_lens_runtime(rig_p, pid4523=1, boot_mode=(0, 0), saved_init_16b=armed_record, **kw)
            got_fault = _exec_save_fn(rig_p)
            if kw.get("saved_ptr", ARENA_SAVED_FOCUS_16B) != 0:
                require(delays_ms == [2, 2, 2, 2, 2], f"Fault case {label} expected 5x 2ms retries, got {delays_ms}")
                require(
                    got_fault == armed_record,
                    f"Fault case {label} destructively altered saved record: {got_fault.hex()}",
                )
            case_count += 1

        return {
            "save_hook_matrix_cases": case_count,
            "pid4523_off_stock_parity": True,
            "playback_and_pre_standby_mode0_captured": True,
            "protocol_v1_and_v3_verified": True,
            "five_attempt_2ms_retry_verified": True,
            "non_destructive_unpowered_disconnect_verified": True,
        }
    finally:
        rig_s.uc = None
        rig_p.uc = None
        del rig_s, rig_p
        gc.collect()


def run_p3_ml_lens_wake_consume_clear_and_e2e_tests(stock: bytes, m26: bytes, snap: dict) -> dict:
    rig_s = Rig(stock, snap)
    rig_p = Rig(m26, snap)
    transitions: list[int] = []
    delays_ms: list[int] = []
    tx_cmds: list[tuple[bytes, int, int]] = []
    ipc_payloads: list[bytes] = []

    def _install_seq_hooks(rig: Rig) -> None:
        def _on_code(uc, address, size, user_data):
            if address == 0x10131C6A:
                transitions.append(uc.reg_read(UC_ARM_REG_R0) & 0xFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x100D2B78:
                uc.reg_write(UC_ARM_REG_R0, 0x51F3)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == FN_DELAY_MS:
                delays_ms.append(uc.reg_read(UC_ARM_REG_R0))
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x10134A3C:
                cmd_ptr = uc.reg_read(UC_ARM_REG_R0)
                seq_id = uc.reg_read(UC_ARM_REG_R1) & 0xFF
                cb_ptr = uc.reg_read(UC_ARM_REG_R2)
                tx_cmds.append((bytes(uc.mem_read(cmd_ptr, 11)), seq_id, cb_ptr))
                uc.reg_write(UC_ARM_REG_R0, 1)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x1006335E:
                # IPC send helper called by IPC_Case02 (0x101C1E8C): msg struct at R0, payload ptr at [R0 + 0x14]
                msg_ptr = uc.reg_read(UC_ARM_REG_R0)
                pay_ptr = struct.unpack("<I", bytes(uc.mem_read(msg_ptr + 0x14, 4)))[0]
                pay_8b = bytes(uc.mem_read(pay_ptr, 8))
                ipc_payloads.append(pay_8b)
                # Mirror ReleaseStateControl case 0x02 -> MountEntry -> 0x1015FC78 writing [0xC18D4158..59]
                uc.mem_write(0xC18D4158, pay_8b[:2])
                uc.reg_write(UC_ARM_REG_R0, 1)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address in (0x10136B72, 0x10161128, 0x10136B64, 0x1015E842, 0x1013242A):
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        for addr in (
            0x10131C6A,
            0x100D2B78,
            FN_DELAY_MS,
            0x10134A3C,
            0x1006335E,
            0x10136B72,
            0x10161128,
            0x10136B64,
            0x1015E842,
            0x1013242A,
        ):
            rig.uc.hook_add(UC_HOOK_CODE, _on_code, begin=addr, end=addr + 4)

    def _call_can_restore(rig: Rig) -> int:
        _reset_rig(rig)
        res = rig.call(FN_CAN_RESTORE_SAVED_FOCUS, [])
        return int(res["registers"]["r0"], 16) & 0xFF

    try:
        _init_data_and_c24_ram(rig_s)
        _init_data_and_c24_ram(rig_p)
        _install_seq_hooks(rig_s)
        _install_seq_hooks(rig_p)

        saved_armed = bytes.fromhex("194aa086010001") + b"\x00" * 8 + bytes([STANDBY_VALID_MAGIC])
        saved_cold_no_tok = bytes.fromhex("194aa086010001") + b"\x00" * 9
        pkt_zero = _build_42b_lens_status_pkt(0x00000000, flags_b6=0x00)

        gate_scenarios = [
            # (label, rig, kw, expected_ret)
            ("stock_mllens_ipc_case02_blocked", rig_s, {"boot_mode": (1, 1), "saved_init_16b": saved_armed}, 0),
            ("m26_mllens_ipc_case02_authorized", rig_p, {"boot_mode": (1, 1), "saved_init_16b": saved_armed}, 1),
            ("stock_movie_wake_blocked", rig_s, {"boot_mode": (1, 2), "saved_init_16b": saved_armed}, 0),
            ("m26_movie_wake_authorized", rig_p, {"boot_mode": (1, 2), "saved_init_16b": saved_armed}, 1),
            ("m26_movie_cold_with_token_authorized", rig_p, {"boot_mode": (0, 2), "saved_init_16b": saved_armed}, 1),
            ("m26_movie_cold_without_token_blocked", rig_p, {"boot_mode": (0, 2), "saved_init_16b": saved_cold_no_tok}, 0),
            ("stock_cold_boot_photo_ok", rig_s, {"boot_mode": (0, 1), "saved_init_16b": saved_cold_no_tok}, 1),
            ("m26_cold_boot_photo_preserved", rig_p, {"boot_mode": (0, 1), "saved_init_16b": saved_cold_no_tok}, 1),
            ("m26_mllens_wake_without_token_blocked", rig_p, {"boot_mode": (1, 1), "saved_init_16b": saved_cold_no_tok}, 0),
            ("m26_playback_wake_deferred", rig_p, {"boot_mode": (1, 0), "saved_init_16b": saved_armed}, 0),
            ("m26_pid4523_off_blocked", rig_p, {"pid4523": 0, "boot_mode": (1, 1), "saved_init_16b": saved_armed}, 0),
            ("m26_tag1018_nikon_retaining_lens_blocked", rig_p, {"tag_1018": 1, "boot_mode": (1, 1), "saved_init_16b": saved_armed}, 0),
            ("m26_lens_id_mismatch_blocked", rig_p, {"lens_id_u16": 0x9988, "boot_mode": (1, 1), "saved_init_16b": saved_armed}, 0),
            ("m26_null_saved_buf_blocked", rig_p, {"saved_ptr": 0, "boot_mode": (1, 1)}, 0),
        ]

        wake_case_count = 0
        for label, active_rig, kw, exp_ret in gate_scenarios:
            _configure_lens_runtime(active_rig, pkt_bytes=pkt_zero, **kw)
            got_ret = _call_can_restore(active_rig)
            require(got_ret == exp_ret, f"CanRestoreSavedFocus [{label}]: got {got_ret}, expected {exp_ret}")
            wake_case_count += 1

        # Verify Playback wake (1, 0) preserves buf[15] == 0xA5 so returning to Photo (1, 1) restores focus
        _configure_lens_runtime(rig_p, boot_mode=(1, 0), saved_init_16b=saved_armed, pkt_bytes=pkt_zero)
        require(_call_can_restore(rig_p) == 0, "Playback wake unexpectedly authorized restore")
        require(
            _rbytes(rig_p, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == bytes([STANDBY_VALID_MAGIC]),
            "Playback wake prematurely consumed buf[15] token",
        )
        _wbytes(rig_p, 0xC18D4158, struct.pack("<BBHI", 1, 1, 0, 0))
        require(_call_can_restore(rig_p) == 1, "Returning from Playback to Photo failed to authorize restore")

        # Verify Hook 3 (BuildSavedFocusRestoreCmd 0x10162C1A) consumes buf[15] -> 0 while building Cmd 0x48
        _configure_lens_runtime(rig_p, boot_mode=(1, 1), saved_init_16b=saved_armed, pkt_bytes=pkt_zero)
        _wbytes(rig_p, ARENA_CMD48_OUT, b"\x00" * 16)
        _reset_rig(rig_p)
        rig_p.call(FN_BUILD_RESTORE_CMD, [ARENA_CMD48_OUT])
        cmd_built = _rbytes(rig_p, ARENA_CMD48_OUT, 11)
        require(
            struct.unpack_from("<i", cmd_built, 0)[0] == 0x000186A0
            and cmd_built[4] == 0xFF
            and cmd_built[5] == 0x3F
            and _rbytes(rig_p, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == b"\x00",
            f"BuildSavedFocusRestoreCmd failed to build Cmd 0x48 or consume token: {cmd_built.hex()}",
        )
        require(
            _call_can_restore(rig_p) == 0,
            "Consumed buf[15] token falsely authorized a second ML_LENS wake restore",
        )

        # Verify Hook 4 (ClearFocusRecallAndSlotBuf 0x10162D24) via hot-unmount DisconnEntry (0x10136BDE, req[0]=2)
        _configure_lens_runtime(rig_p, boot_mode=(1, 1), saved_init_16b=saved_armed, pkt_bytes=pkt_zero)
        disconn_req = bytearray(16)
        disconn_req[0] = 2  # Hot lens unmount
        disconn_req[1] = 0
        _wbytes(rig_p, ARENA_DISCONN_REQ, bytes(disconn_req))
        _wbytes(rig_p, 0xC20AA7C8 + 0x294, b"\x01")  # Take short 0x10136C2E exit after 0x10136C1E call
        _reset_rig(rig_p)
        rig_p.uc.reg_write(UC_ARM_REG_R0, ARENA_DISCONN_REQ)
        rig_p.uc.emu_start(FN_DISCONN_ENTRY | 1, 0x10136C36, count=100_000)
        require(
            _rbytes(rig_p, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == b"\x00"
            and _rbytes(rig_p, ARENA_SLOT_460C_16B, 16) == b"\x00" * 16,
            "Hot-unmount DisconnEntry (0x10136C1E -> 0x10162D24) failed to clear buf[15] and PID 0x460C",
        )
        _wbytes(rig_p, 0xC20AA7C8 + 0x294, b"\x00")
        require(_call_can_restore(rig_p) == 0, "Hot-remount after hot-unmount falsely authorized focus restore")

        # Full End-to-End Native ML_LENS Standby Cycle:
        #   (A) Focus at star infinity +100,000 (0x000186A0), enter pre-standby mode (0, 0), run SavePowerOffFocusPos
        pkt_star_inf = _build_42b_lens_status_pkt(0x000186A0, flags_b6=0x0C)
        _configure_lens_runtime(
            rig_p,
            pid4523=1,
            boot_mode=(0, 0),
            saved_init_16b=b"\x00" * 16,
            lens_id_u16=0x4A19,
            proto_ver=1,
            pkt_bytes=pkt_star_inf,
        )
        _reset_rig(rig_p)
        rig_p.call(FN_SAVE_POWEROFF_FOCUS_POS, [])
        saved_after_sleep = _rbytes(rig_p, ARENA_SAVED_FOCUS_16B, 16)
        require(
            saved_after_sleep[:7] == bytes.fromhex("194aa086010001")
            and saved_after_sleep[STANDBY_SAVED_OK_OFFSET] == STANDBY_VALID_MAGIC,
            f"E2E Step 0x12 SavePowerOffFocusPos failed: {saved_after_sleep.hex()}",
        )

        #   (B) Fly-by-wire lens power rail cycles off -> lens MCU resets focus position to 0
        _wbytes(rig_p, ARENA_RINGBUF_BASE, pkt_zero)

        #   (C) Camera wakes via ML_LENS MLLENS_Main -> IPC_Case02 (0x101C1E8C), setting [0xC18D4158..59] = {1, 1}
        ipc_payloads.clear()
        _reset_rig(rig_p)
        rig_p.call(FN_IPC_CASE02, [0])
        require(
            len(ipc_payloads) == 1
            and ipc_payloads[0][:2] == b"\x01\x01"
            and _rbytes(rig_p, 0xC18D4158, 2) == b"\x01\x01",
            f"IPC_Case02 payload mismatch: {ipc_payloads}",
        )

        #   (D) MountWakeStepMachine Step 0x0A -> RestoreDecision (0x10132396) routes to Step 0x07
        transitions.clear()
        _wbytes(rig_p, ARENA_WAKE_ARG, b"\x00\x01\x00\x00")
        _reset_rig(rig_p)
        rig_p.call(0x10132396, [0, ARENA_WAKE_ARG])
        require(transitions == [0x07], f"E2E RestoreDecision (0x10132396) expected [0x07], got {transitions}")

        #   (E) Step 0x07 (0x101351A8) delays 3ms, consumes buf[15]->0, and transmits 11B Cmd 0x48
        delays_ms.clear()
        tx_cmds.clear()
        _wbytes(rig_p, ARENA_STEP07_STATE, b"\x2A\x00\x00\x00")
        sp_step07 = STACK + 0xF000 - 0x40
        rig_p.uc.reg_write(UC_ARM_REG_SP, sp_step07)
        rig_p.uc.reg_write(UC_ARM_REG_R4, ARENA_STEP07_STATE)
        rig_p.uc.emu_start(0x101351A8 | 1, 0x101351BE, count=200_000)
        require(delays_ms == [3], f"Expected 3ms pre-restore delay in Step 0x07, got {delays_ms}")
        require(len(tx_cmds) == 1, f"Expected 1 lens restore SPI TX in Step 0x07, got {len(tx_cmds)}")
        cmd_11b, seq_id, cb_ptr = tx_cmds[0]
        restored_pos = struct.unpack_from("<i", cmd_11b, 0)[0]
        require(
            restored_pos == 0x000186A0
            and cmd_11b[4] == 0xFF
            and cmd_11b[5] == 0x3F
            and cmd_11b[9] in (0, 2)
            and seq_id == 0x2A
            and cb_ptr == 0x101349DF
            and _rbytes(rig_p, ARENA_SAVED_FOCUS_16B + STANDBY_SAVED_OK_OFFSET, 1) == b"\x00",
            f"Unexpected E2E Step 0x07 command or unconsumed token: {cmd_11b.hex()}",
        )

        return {
            "wake_gate_matrix_cases": wake_case_count,
            "ml_lens_ipc_case02_wake_authorized": True,
            "movie_mode_wake_authorized": True,
            "playback_wake_deferred_without_token_loss": True,
            "cold_boot_photo_restore_preserved": True,
            "cmd48_token_consume_verified": True,
            "hot_unmount_disconn_token_clear_verified": True,
            "nikon_tag1018_and_lens_swap_blocked": True,
            "e2e_mllens_standby_save_ipc02_step0a_step07_verified": True,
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
        raise RuntimeError("probe_modified26_native.py must not be executed with Python -O/-OO.")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stock", type=Path, default=None)
    ap.add_argument(
        "--candidate",
        type=Path,
        default=None,
        help="Optional explicit path to built Modified26 .bi/.BIN (must exist if provided)",
    )
    ap.add_argument("--output", type=Path, default=DEFAULT_PROBE_OUT)
    args = ap.parse_args()

    stock_bytes = load_stock_eg_module(args.stock, ROOT)
    require(sha(stock_bytes) == STOCK_SHA, "Stock EG SHA-256 mismatch")

    m22_edits, _ = collect_m22_edits(stock_bytes)
    m22_bytes = _apply_edits(stock_bytes, m22_edits)

    m23_bytes, m24_bytes, _, _, combined_117_edits, _, _, _ = collect_m26_edits(stock_bytes)
    expected_m26_bytes = _apply_edits(stock_bytes, combined_117_edits)
    expected_m26_sha = sha(expected_m26_bytes)
    require(expected_m26_sha == M26_SHA, f"Modified26 synthesis SHA mismatch: {expected_m26_sha}")

    default_lab_cand = DEFAULT_LAB_OUT / "modified26-candidate.bi"
    default_rel_cand = ROOT / "outputs/Nikon-Z6-C380-Modified26-Astro-Firmware/01_MODIFIED26/EG162080.BIN"
    if args.candidate is not None:
        cand_path = args.candidate.resolve()
        if not cand_path.is_file():
            raise FileNotFoundError(f"Explicit --candidate file does not exist: {cand_path.name}")
        m26_bytes = cand_path.read_bytes()
        candidate_source = "explicit_candidate_file"
    elif default_lab_cand.is_file():
        m26_bytes = default_lab_cand.read_bytes()
        candidate_source = "lab_build_candidate_bi"
    elif default_rel_cand.is_file():
        m26_bytes = default_rel_cand.read_bytes()
        candidate_source = "release_kit_eg162080_bin"
    else:
        m26_bytes = expected_m26_bytes
        candidate_source = "synthesized_from_stock_and_emitters"
    measured = validate_m26_binary(m26_bytes, expected_m26_sha)

    neg_blobs: list[tuple[str, bytes]] = [
        ("modified24_rejected", m24_bytes),
        ("modified23_rejected", m23_bytes),
        ("stock_rejected", stock_bytes),
    ]
    m25_recipe = ROOT / "patches/z6-c380-modified25-astro-raw-red-srgb-focus-600s.json"
    if m25_recipe.is_file():
        m25_manifest = json.loads(m25_recipe.read_text(encoding="utf-8"))
        neg_blobs.insert(0, ("modified25_rejected", _apply_edits(stock_bytes, m25_manifest["edits"])))

    neg_gates: dict[str, bool] = {}
    for label, bad_blob in neg_blobs:
        rejected = False
        try:
            validate_m26_binary(bad_blob)
        except ValueError:
            rejected = True
        require(rejected, f"Negative gate failed: {label}")
        neg_gates[label] = True

    snap: dict = {}
    blobs_for_m22 = {"m22": m26_bytes, "m20": m26_bytes, "stock": stock_bytes}

    m23_cs_iso = run_color_space_130a_lock_and_auto_iso_restore_tests(m26_bytes, stock_bytes, snap)
    m23_hooks13 = run_all_13_hook_site_tests(blobs_for_m22, snap)
    m23_hook14 = run_site14_a34d0_hook_tests(m26_bytes, snap)
    m23_matrix = run_uncompressed_raw_pipeline_matrix(m26_bytes, m22_bytes, stock_bytes)
    m23_pack = run_bitpack_and_libraw_roundtrip_tests()
    m23_iv = run_interval_timer_tests(blobs_for_m22)
    m23_end = run_interval_endtime_tests(blobs_for_m22)

    pid1111_res = run_pid1111_property_and_menu_cb_tests(m26_bytes, snap)
    vgc_iso_res = run_vgc_csc_and_grid_isolation_tests(stock_bytes, m26_bytes, snap)
    sync_res = run_stateless_frame_sync_tests(m26_bytes, snap)
    disp_res = run_disp_dark_theme_lock_tests(stock_bytes, m26_bytes, snap)
    ui_res = run_chained_36_language_ui_tests(stock_bytes, m26_bytes, snap)

    pid4523_res = run_pid4523_property_and_menu_cb_tests(m26_bytes, stock_bytes, snap)
    standby_save_res = run_p3_save_poweroff_focus_hook_tests(stock_bytes, m26_bytes, snap)
    standby_wake_res = run_p3_ml_lens_wake_consume_clear_and_e2e_tests(stock_bytes, m26_bytes, snap)

    report = {
        "status": "PASS",
        "candidate": "modified26-astro-raw-red-display-mllens-standby-focus-pid0526-pid1111-pid4523-srgb-600s-v3",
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
        "p3_standby_focus_v3_tests": {
            "pid_0x4523_and_menu_callbacks": pid4523_res,
            "save_poweroff_focus_pos_hook": standby_save_res,
            "ml_lens_wake_consume_clear_and_e2e": standby_wake_res,
        },
    }

    out_p = args.output.resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes((json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    print(
        f"MODIFIED26 NATIVE PROBE PASS | SHA256={measured['sha256']} | CRC={measured['crc16_hqx']} | "
        f"SaveCases={standby_save_res['save_hook_matrix_cases']} | "
        f"WakeCases={standby_wake_res['wake_gate_matrix_cases']} | "
        f"RAW_Matrix={m23_matrix['raw_pipeline_matrix_cases']} | "
        f"UI_Strings={ui_res['total_string_checks']}"
    )


if __name__ == "__main__":
    main()
