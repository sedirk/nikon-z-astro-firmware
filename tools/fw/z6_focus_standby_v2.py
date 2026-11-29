#!/usr/bin/env python3
"""Nikon Z6 C3.80 — P3 Standby Wake Focus Position Retention (`PID 0x4523` / `PID 0x460B`).

SPDX-License-Identifier: GPL-3.0-or-later

Implements zero-side-effect standby focus retention for fly-by-wire Z-mount lenses
(such as Viltrox AF 16mm F1.8 Z) whose lens MCU resets to optical zero (`inf`) across
camera standby power-down, layered with zero address overlap on top of Modified24:

  1. Native Setup Menu `Save focus position` (`保存对焦位置`, `PID 0x4523`,
     `RAM 0xC24E2AB4`, `rom_default = 0` @ `0x114E9718`, menu `row_id = 0x1E4D`)
     and runtime 16-byte saved-focus buffer pointer `[0xC18D4138]` (`PID 0x460B`,
     `RAM 0xC24E2B94`, `rom_default = 0x114E97F8`, stock uses `buf[0..6]`, `buf[15]`
     holds the per-standby-cycle capture validity token):
       - `PID 0x4523 == 0` (Off): 100% Stock C3.80 behavior on both standby entry and wake.
       - `PID 0x4523 == 1` (On): saves live focus position before standby state transition
         and routes standby wake into Nikon's native focus restore sequence only when the
         preceding standby entry captured a fresh valid position.
  2. Hook 1 — Pre-Transition Standby Entry Safe Focus Save (`0x10064514` in `StandbyEntry`
     `0x100644E4`, replacing `bl #0x1016110e` right before `[0xC18D4096]` is overwritten
     with `2`):
       - Unconditionally resets per-cycle `buf[15] = 0` (`standby_saved_ok = 0`) at entry
         so a failed or skipped capture can never authorize a stale focus command on wake,
         while leaving `buf[0..6]` intact for stock cold boot.
       - Verifies `PID 0x4523 == 1` (`0x1017039E`), `0x101CB734(0x294) == 0`,
         `Tag 0x1018 == 0` (`0x1015D2F6`), pre-transition `u8[0xC18D4093] == 1`,
         `u32[0xC18D4124] != 1`, `u32[0xC28073B0 + 0x24] != 0`, and pre-transition
         `u8[0xC18D4096] in {1, 3}` (never accepting `2`).
       - Validates the latest checksummed 42-byte lens status packet (`0x1008CB3A` ->
         `0x1008CBD6`), parses focus state via `0x1015E7A2` (`proto == 1`) or `0x1015E728`
         (`proto == 3`), reads 8-byte lens ID (`0x1015D3E2`), atomically commits `buf[0..6]`
         plus `buf[15] = 1`, and tail-jumps to stock `0x1016110E(1, 2)`.
  3. Hook 2 & Hook 3 — Standby Wake Native Restore Gate (`0x10133352` in `WakeExit_1013330A`
     and `0x101332BC` in `Step35_Callback_1013326A`):
       - Reached only when `Tag 0x103D != 1` (third-party lenses; Nikon lenses with
         `Tag 0x103D == 1` take the native `beq` branch without entering the trampoline).
       - Requires per-cycle `buf[15] == 1`, calls native `CanRestoreSavedFocus`
         (`0x10162BAA`), consumes `buf[15] = 0`, and transitions `BootSeq` to `step 0x55`
         (`0x10135938` -> `0x10132396` -> `step 0x07` `0x101351A8` -> `0x10162C1A` +
         `0x10134A3C` -> `0x5F`) when `CanRestoreSavedFocus() == 1`; otherwise preserves
         stock `0x5F` immediate completion.
"""
from __future__ import annotations

if not __debug__:
    raise RuntimeError(
        "z6_focus_standby_v2.py must not be executed with Python -O/-OO "
        "(imported ThumbEmitter helpers rely on debug checks)."
    )

import struct

from z6_thumb_emit import (
    COND_EQ,
    COND_NE,
    LR,
    R0,
    R1,
    R2,
    R4,
    R5,
    R6,
    SP,
    ThumbEmitter,
    encode_branch32,
)

BASE_ADDR = 0x10020000

# Free Hole B remainder after astro_red_cave (0x1002E1B0..0x1002E648):
# 0x1002E648..0x1002EF04 (2,236 zero bytes in Stock C3.80 and Modified24).
ADDR_P3_FOCUS_CAVE = 0x1002E650
ADDR_P3_FOCUS_CAVE_LIMIT = 0x1002EF00

PID_SAVE_FOCUS_POS = 0x4523
PID_RUNTIME_SAVED_FOCUS_BUF = 0x460B
RAM_PROP_4523 = 0xC24E2AB4
RAM_PROP_460B = 0xC24E2B94
STANDBY_SAVED_OK_OFFSET = 15  # Unused byte 15 of 16B PID 0x460B buffer (stock uses 0..6)

RAM_SAVED_FOCUS_PTR = 0xC18D4138  # Bound at 0x1015C2B8 to PID 0x460B (0xC24E2B94, 16 bytes)
RAM_LENS_CONN_FLAG_B3 = 0xC18D4093  # [0xC18D4090 + 3], must be 1 before 0x1016110E(1, 2)
RAM_LENS_PROTO_VER_B6 = 0xC18D4096  # [0xC18D4090 + 6], 1 -> v1 (0x1015E7A2), 3 -> v3 (0x1015E728)
RAM_LENS_ERR_STATE = 0xC18D4124  # u32, must != 1
RAM_LENS_STATUS_CTX = 0xC28073B0  # u32[+0x24] must != 0 (periodic status active)

ROM_STR_LENSINFO_C = 0x1015C370  # "LensInfo.c" literal used by 0x10162BE2
LENSINFO_LINE_4523 = 0x51A4

FN_LENSINFO_GET_PROP = 0x1017039E
FN_CHECK_DBG_FLAG = 0x101CB734
FN_SET_LENS_CONN_STATE = 0x1016110E
FN_QUERY_LENS_TAG = 0x1015D2F6
FN_GET_LENS_ID_8B = 0x1015D3E2
FN_RINGBUF_LATEST_PKT = 0x1008CB3A
FN_RINGBUF_VALID_PKT = 0x1008CBD6
FN_PARSE_FOCUS_PKT_V3 = 0x1015E728
FN_PARSE_FOCUS_PKT = 0x1015E7A2
FN_CAN_RESTORE_FOCUS = 0x10162BAA

HOOK_STANDBY_ENTRY_SAVE = 0x10064514

HOOK_WAKE_EXIT_MAIN = 0x10133352
RET_WAKE_EXIT_MAIN = 0x10133370

HOOK_WAKE_EXIT_RETRY = 0x101332BC
RET_WAKE_EXIT_RETRY = 0x101332CE


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _emit_uxtb(em: ThumbEmitter, rd: int, rm: int) -> None:
    require(0 <= rd < 8 and 0 <= rm < 8, "uxtb requires low registers r0..r7")
    em.h16(0xB2C0 | (rm << 3) | rd)


def _emit_lsrs_imm(em: ThumbEmitter, rd: int, rm: int, imm5: int) -> None:
    require(0 <= rd < 8 and 0 <= rm < 8 and 1 <= imm5 <= 31, "lsrs imm5 out of range")
    em.h16(0x0800 | (imm5 << 6) | (rm << 3) | rd)


def _align4(em: ThumbEmitter) -> None:
    if len(em.buf) % 4 != 0:
        em.nop()


def verify_pid4523_rom_truth(stock: bytes) -> dict[str, str | int | bool]:
    """Verify PID 0x4523 & PID 0x460B descriptors, NVRAM persistence, and defaults."""
    t1, t2 = struct.unpack_from("<2I", stock, 0x10070474 - BASE_ADDR)
    require(
        t1 == 0x114DD478 and t2 == 0x114D4FF8,
        f"Unexpected ROM property table roots: t1={t1:#x}, t2={t2:#x}",
    )

    grp45_addr = t1 + 0x45 * 28
    g45_words = struct.unpack_from("<7I", stock, grp45_addr - BASE_ADDR)
    grp45_size, ram45_base, def45_base = g45_words[0], g45_words[1], g45_words[2]
    bidx45, cnt45 = struct.unpack_from("<HH", stock, grp45_addr - BASE_ADDR + 0xC)
    require(
        g45_words[6] == 1 and cnt45 > 0x23,
        f"Unexpected Group 0x45 descriptor at {grp45_addr:#x}: {g45_words}, cnt={cnt45}",
    )

    desc_4523_addr = t2 + (bidx45 + 0x23) * 16
    w0_23, w1_23, w2_23, w3_23 = struct.unpack_from("<4I", stock, desc_4523_addr - BASE_ADDR)
    require(
        (w0_23 & 0xFF) == 7 and w1_23 == 4 and w2_23 == RAM_PROP_4523 and w3_23 == 0x114E9718,
        f"Unexpected PID 0x4523 descriptor at {desc_4523_addr:#x}: {(w0_23, w1_23, w2_23, w3_23)}",
    )
    def_4523 = struct.unpack_from("<I", stock, w3_23 - BASE_ADDR)[0]
    require(def_4523 == 0, f"PID 0x4523 rom_default expected 0, got {def_4523}")
    require(
        ram45_base <= RAM_PROP_4523 < ram45_base + grp45_size,
        "PID 0x4523 RAM slot outside persistent Group 0x45 NVRAM span",
    )

    grp46_addr = t1 + 0x46 * 28
    g46_words = struct.unpack_from("<7I", stock, grp46_addr - BASE_ADDR)
    grp46_size, ram46_base = g46_words[0], g46_words[1]
    bidx46, cnt46 = struct.unpack_from("<HH", stock, grp46_addr - BASE_ADDR + 0xC)
    require(
        g46_words[6] == 1 and cnt46 > 0x0B,
        f"Unexpected Group 0x46 descriptor at {grp46_addr:#x}: {g46_words}, cnt={cnt46}",
    )

    desc_460b_addr = t2 + (bidx46 + 0x0B) * 16
    w0_0b, w1_0b, w2_0b, w3_0b = struct.unpack_from("<4I", stock, desc_460b_addr - BASE_ADDR)
    require(
        (w0_0b & 0xFF) == 8 and w1_0b == 16 and w2_0b == RAM_PROP_460B and w3_0b == 0x114E97F8,
        f"Unexpected PID 0x460B descriptor at {desc_460b_addr:#x}: {(w0_0b, w1_0b, w2_0b, w3_0b)}",
    )
    def_460b = stock[w3_0b - BASE_ADDR : w3_0b - BASE_ADDR + 16]
    require(def_460b == b"\x00" * 16, f"PID 0x460B rom_default expected 16 zero bytes, got {def_460b.hex()}")
    require(
        ram46_base <= RAM_PROP_460B and RAM_PROP_460B + 16 <= ram46_base + grp46_size,
        "PID 0x460B RAM slot outside persistent Group 0x46 NVRAM span",
    )

    menu_rec = stock[0x113A6394 - BASE_ADDR : 0x113A6394 - BASE_ADDR + 28]
    sid, help_sid, sid2, flags, menu_id, icon_id, row_id = struct.unpack("<7I", menu_rec)
    require(
        sid == 0x0798 and help_sid == 0x079F and menu_id == 0x1005 and row_id == 0x1E4D,
        f"Unexpected Save focus position menu record at 0x113A6394: {(sid, help_sid, sid2, flags, menu_id, icon_id, row_id)}",
    )

    return {
        "group_0x45_descriptor": f"0x{grp45_addr:08x}",
        "group_0x45_ram_base": f"0x{ram45_base:08x}",
        "group_0x45_def_base": f"0x{def45_base:08x}",
        "group_0x45_size_bytes": grp45_size,
        "pid_0x4523_descriptor": f"0x{desc_4523_addr:08x}",
        "pid_0x4523_ram_va": f"0x{RAM_PROP_4523:08x}",
        "pid_0x4523_rom_default_va": f"0x{w3_23:08x}",
        "pid_0x4523_rom_default_value": def_4523,
        "pid_0x460b_descriptor": f"0x{desc_460b_addr:08x}",
        "pid_0x460b_ram_va": f"0x{RAM_PROP_460B:08x}",
        "pid_0x460b_size_bytes": 16,
        "standby_saved_ok_offset": STANDBY_SAVED_OK_OFFSET,
        "runtime_saved_focus_ptr_va": f"0x{RAM_SAVED_FOCUS_PTR:08x}",
        "setup_menu_row_id": f"0x{row_id:04x}",
        "nvram_persistent": True,
    }


def _emit_wake_trampoline(em: ThumbEmitter, prefix: str, ret_va: int) -> None:
    """Emit standby wake gate requiring per-cycle buf[15] == 1 & CanRestoreSavedFocus() == 1."""
    em.push(R4, LR)
    em.set_u32(R4, RAM_SAVED_FOCUS_PTR)
    em.ldr_u32(R0, R4, 0)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, f"{prefix}_no_restore")
    em.ldr_u8(R1, R0, STANDBY_SAVED_OK_OFFSET)
    em.cmp_u8(R1, 1)
    em.j_cond(COND_NE, f"{prefix}_no_restore")

    em.call_abs(FN_CAN_RESTORE_FOCUS)
    em.ldr_u32(R1, R4, 0)
    em.cmp_u8(R1, 0)
    em.j_cond(COND_EQ, f"{prefix}_no_restore")
    em.mov_u16(R2, 0)
    em.str_u8(R2, R1, STANDBY_SAVED_OK_OFFSET)

    em.cmp_u8(R0, 1)
    em.j_cond(COND_EQ, f"{prefix}_do_restore")

    em.label(f"{prefix}_no_restore")
    em.pop(R4, LR)
    em.mov_u16(R0, 0x5F)
    em.jump_abs(ret_va)

    em.label(f"{prefix}_do_restore")
    em.pop(R4, LR)
    em.mov_u16(R0, 0x55)
    em.jump_abs(ret_va)


def build_p3_focus_cave(
    cave_base: int = ADDR_P3_FOCUS_CAVE,
    cave_limit: int = ADDR_P3_FOCUS_CAVE_LIMIT,
) -> tuple[bytes, dict[str, int]]:
    """Emit the 3 P3 Standby Focus Retention trampolines into Free Hole B."""
    em = ThumbEmitter(cave_base)
    syms: dict[str, int] = {"cave_base": cave_base}

    # ------------------------------------------------------------------
    # 1. tramp_standby_save (Hooked via BL at 0x10064514 in StandbyEntry 0x100644E4)
    #    Runs BEFORE 0x1016110E(1, 2) overwrites [0xC18D4096] with 2.
    #    Stack layout after push {r4, r5, r6, lr} (16B) + sub sp, #0x38 (56B) = 72B (8B-aligned):
    #      [sp + 0x00 .. 0x1B] : 28B focus_out struct filled by 0x1015E7A2 / 0x1015E728
    #      [sp + 0x20]         : u32 tag_id (0x1018)
    #      [sp + 0x24]         : u32 tag_val_out
    #      [sp + 0x28 .. 0x2F] : 8B lens_id_out struct filled by 0x1015D3E2
    # ------------------------------------------------------------------
    syms["tramp_standby_save"] = em.pc
    em.push(R4, R5, R6, LR)
    em.sp_sub(0x38)

    # Step 0: Check runtime 16-byte buffer [0xC18D4138] != NULL and clear per-cycle buf[15] = 0
    em.set_u32(R4, RAM_SAVED_FOCUS_PTR)
    em.ldr_u32(R5, R4, 0)
    em.cmp_u8(R5, 0)
    em.j_cond(COND_NE, "standby_save_buf_ok")
    em.j_local("standby_save_done")
    em.label("standby_save_buf_ok")
    em.mov_u16(R0, 0)
    em.str_u8(R0, R5, STANDBY_SAVED_OK_OFFSET)

    # Guard 1: Setup Menu `Save focus position` (PID 0x4523) == 1
    em.mov_u16(R0, PID_SAVE_FOCUS_POS)
    em.set_u32(R1, ROM_STR_LENSINFO_C)
    em.mov_u16(R2, LENSINFO_LINE_4523)
    em.call_abs(FN_LENSINFO_GET_PROP)
    _emit_uxtb(em, R0, R0)
    em.cmp_u8(R0, 1)
    em.j_cond(COND_EQ, "standby_save_g1_ok")
    em.j_local("standby_save_done")
    em.label("standby_save_g1_ok")

    # Guard 2: 0x101CB734(0x294) == 0 (matches DisconnSeq_Start 0x10136C26 & ReadFocusPos 0x1015E888)
    em.mov_u16(R0, 0x0294)
    em.call_abs(FN_CHECK_DBG_FLAG)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "standby_save_g2_ok")
    em.j_local("standby_save_done")
    em.label("standby_save_g2_ok")

    # Guard 3: QueryLensTag(1, {0x1018}, &tag_val_out) -> tag_val_out == 0
    em.mov_u16(R0, 0x1018)
    em.str_u32(R0, SP, 0x20)
    em.mov_u16(R0, 0)
    em.str_u32(R0, SP, 0x24)
    em.mov_u16(R0, 1)
    em.add_u12(R1, SP, 0x20)
    em.add_u12(R2, SP, 0x24)
    em.call_abs(FN_QUERY_LENS_TAG)
    em.ldr_u32(R0, SP, 0x24)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "standby_save_g3_ok")
    em.j_local("standby_save_done")
    em.label("standby_save_g3_ok")

    # Guard 4: Pre-transition live lens connection, error state, status activity, & protocol {1, 3}
    em.set_u32(R0, RAM_LENS_CONN_FLAG_B3)
    em.ldr_u8(R0, R0, 0)
    em.cmp_u8(R0, 1)
    em.j_cond(COND_EQ, "standby_save_conn_ok")
    em.j_local("standby_save_done")
    em.label("standby_save_conn_ok")

    em.set_u32(R0, RAM_LENS_ERR_STATE)
    em.ldr_u32(R0, R0, 0)
    em.cmp_u8(R0, 1)
    em.j_cond(COND_EQ, "standby_save_done")

    em.set_u32(R0, RAM_LENS_STATUS_CTX)
    em.ldr_u32(R0, R0, 0x24)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "standby_save_done")

    em.set_u32(R0, RAM_LENS_PROTO_VER_B6)
    em.ldr_u8(R6, R0, 0)
    em.cmp_u8(R6, 1)
    em.j_cond(COND_EQ, "standby_save_proto_ok")
    em.cmp_u8(R6, 3)
    em.j_cond(COND_NE, "standby_save_done")
    em.label("standby_save_proto_ok")

    # Guard 5: Validate latest 42-byte lens status packet in ring buffer
    em.call_abs(FN_RINGBUF_LATEST_PKT)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "standby_save_done")
    em.mov_u16(R1, 0)
    em.call_abs(FN_RINGBUF_VALID_PKT)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "standby_save_done")
    em.mov_reg(R2, R0)

    # Parse 42-byte status packet into stack focus_out[0..27] (v1=1 -> 0x1015E7A2, v3=3 -> 0x1015E728)
    em.mov_u16(R0, 0)
    em.mov_u16(R1, 0)
    for off in range(0, 0x20, 8):
        em.strd_u32(R0, R1, SP, off)
    em.mov_reg(R0, SP)
    em.mov_reg(R1, R2)
    em.cmp_u8(R6, 1)
    em.j_cond(COND_EQ, "standby_save_parse_v1")
    em.call_abs(FN_PARSE_FOCUS_PKT_V3)
    em.j_local("standby_save_after_parse")
    em.label("standby_save_parse_v1")
    em.call_abs(FN_PARSE_FOCUS_PKT)
    em.label("standby_save_after_parse")
    em.cmp_u8(R0, 1)
    em.j_cond(COND_NE, "standby_save_done")

    # Read 8-byte current lens identifier struct into [sp + 0x28..0x2F]
    em.mov_u16(R0, 0)
    em.mov_u16(R1, 0)
    em.strd_u32(R0, R1, SP, 0x28)
    em.add_u12(R0, SP, 0x28)
    em.call_abs(FN_GET_LENS_ID_8B)

    # Reload [0xC18D4138] and atomically commit buf[0..6] + per-cycle buf[15] = 1
    em.ldr_u32(R5, R4, 0)
    em.cmp_u8(R5, 0)
    em.j_cond(COND_EQ, "standby_save_done")

    # buf[0..1] = 2-byte lens ID (matches 0x10162CB2..0x10162CBC)
    em.ldr_u32(R2, SP, 0x28)
    em.str_u8(R2, R5, 0)
    _emit_lsrs_imm(em, R2, R2, 8)
    em.str_u8(R2, R5, 1)

    # buf[2..5] = LE32 focus position (matches 0x10162CDA..0x10162CEE)
    em.ldr_u32(R1, SP, 0x00)
    em.str_u8(R1, R5, 2)
    _emit_lsrs_imm(em, R2, R1, 8)
    em.str_u8(R2, R5, 3)
    _emit_lsrs_imm(em, R2, R1, 16)
    em.str_u8(R2, R5, 4)
    _emit_lsrs_imm(em, R2, R1, 24)
    em.str_u8(R2, R5, 5)

    # buf[6] = focus_out[7] ? focus_out[8] : focus_out[9] (matches 0x10162CF0..0x10162D22)
    em.ldr_u8(R1, SP, 7)
    em.cmp_u8(R1, 0)
    em.j_cond(COND_EQ, "standby_save_use_b9")
    em.ldr_u8(R1, SP, 8)
    em.j_local("standby_save_store_dir")
    em.label("standby_save_use_b9")
    em.ldr_u8(R1, SP, 9)
    em.label("standby_save_store_dir")
    em.str_u8(R1, R5, 6)

    # Mark this standby cycle as having captured a valid live focus record
    em.mov_u16(R0, 1)
    em.str_u8(R0, R5, STANDBY_SAVED_OK_OFFSET)

    em.label("standby_save_done")
    em.sp_add(0x38)
    em.pop(R4, R5, R6, LR)
    # Displaced stock call at 0x10064514: 0x1016110E(r0=1, r1=2)
    em.mov_u16(R0, 1)
    em.mov_u16(R1, 2)
    em.jump_abs(FN_SET_LENS_CONN_STATE)

    _align4(em)

    # ------------------------------------------------------------------
    # 2. tramp_wake_exit_main (Hooked from 0x10133352..0x10133356)
    #    Displaced stock bytes: 5f20 0ce0 (movs r0, #0x5f ; b #0x10133370)
    # ------------------------------------------------------------------
    syms["tramp_wake_exit_main"] = em.pc
    _emit_wake_trampoline(em, "wake_main", RET_WAKE_EXIT_MAIN)

    _align4(em)

    # ------------------------------------------------------------------
    # 3. tramp_wake_exit_retry (Hooked from 0x101332BC..0x101332C0)
    #    Displaced stock bytes: 5f20 06e0 (movs r0, #0x5f ; b #0x101332ce)
    # ------------------------------------------------------------------
    syms["tramp_wake_exit_retry"] = em.pc
    _emit_wake_trampoline(em, "wake_retry", RET_WAKE_EXIT_RETRY)

    blob = em.finish()
    syms["cave_end"] = cave_base + len(blob)
    require(
        syms["cave_end"] <= cave_limit,
        f"P3 focus cave overflowed Free Hole B: {syms['cave_end']:#x} > {cave_limit:#x}",
    )
    return blob, syms


def build_all_p3_focus_spans(
    base_fw: bytes,
) -> tuple[list[tuple[int, str, bytes, str]], dict[str, int]]:
    """Build all 4 P3 Standby Focus Retention spans against Stock C3.80 or Modified24."""
    cave_blob, syms = build_p3_focus_cave()

    cave_off = ADDR_P3_FOCUS_CAVE - BASE_ADDR
    require(
        base_fw[cave_off : cave_off + len(cave_blob)] == b"\x00" * len(cave_blob),
        f"Free Hole B at {ADDR_P3_FOCUS_CAVE:#x}..{ADDR_P3_FOCUS_CAVE + len(cave_blob):#x} is not all-zero",
    )

    expected_hooks = (
        (
            HOOK_STANDBY_ENTRY_SAVE,
            bytes.fromhex("fcf0fbfd"),
            "StandbyEntry 0x100644E4 pre-state-transition bl #0x1016110e",
        ),
        (
            HOOK_WAKE_EXIT_MAIN,
            bytes.fromhex("5f200ce0"),
            "WakeExit_1013330A Tag 0x103D != 1 exit",
        ),
        (
            HOOK_WAKE_EXIT_RETRY,
            bytes.fromhex("5f2006e0"),
            "Step35_Callback_1013326A Tag 0x103D != 1 exit",
        ),
    )
    for addr, exp_b, label in expected_hooks:
        got_b = base_fw[addr - BASE_ADDR : addr - BASE_ADDR + len(exp_b)]
        require(
            got_b == exp_b,
            f"Unexpected original bytes at {label} ({addr:#x}): got {got_b.hex()}, expected {exp_b.hex()}",
        )

    spans: list[tuple[int, str, bytes, str]] = [
        (
            ADDR_P3_FOCUS_CAVE,
            "p3_standby_focus_cave",
            cave_blob,
            (
                f"P3 Standby Focus Retention cave ({len(cave_blob)} B in Free Hole B): "
                "pre-transition standby focus save helper (with per-cycle buf[15] validity gate) "
                "+ main/retry standby wake CanRestoreSavedFocus (0x10162BAA) -> step 0x55 gates"
            ),
        ),
        (
            HOOK_STANDBY_ENTRY_SAVE,
            "p3_standby_entry_save_hook",
            encode_branch32(HOOK_STANDBY_ENTRY_SAVE, syms["tramp_standby_save"], link=True),
            (
                "Hook StandbyEntry (0x10064514 before bl #0x1016110e): reset per-cycle buf[15]=0 "
                "and atomically refresh saved focus record [0xC18D4138] + buf[15]=1 while live "
                "protocol byte [0xC18D4096] is still in {1, 3}"
            ),
        ),
        (
            HOOK_WAKE_EXIT_RETRY,
            "p3_standby_wake_retry_hook",
            encode_branch32(HOOK_WAKE_EXIT_RETRY, syms["tramp_wake_exit_retry"], link=False),
            (
                "Hook Step35_Callback_1013326A (0x101332BC): when Tag 0x103D != 1, per-cycle "
                "buf[15] == 1, and CanRestoreSavedFocus (0x10162BAA) == 1, consume buf[15] and "
                "route BootSeq to step 0x55 -> step 0x07"
            ),
        ),
        (
            HOOK_WAKE_EXIT_MAIN,
            "p3_standby_wake_main_hook",
            encode_branch32(HOOK_WAKE_EXIT_MAIN, syms["tramp_wake_exit_main"], link=False),
            (
                "Hook WakeExit_1013330A (0x10133352): when Tag 0x103D != 1, per-cycle buf[15] == 1, "
                "and CanRestoreSavedFocus (0x10162BAA) == 1, consume buf[15] and route BootSeq to "
                "step 0x55 -> step 0x07"
            ),
        ),
    ]
    return spans, syms
