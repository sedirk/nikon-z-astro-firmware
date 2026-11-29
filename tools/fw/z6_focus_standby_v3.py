"""Nikon Z6 C3.80 — P3 Standby Wake Focus Position Retention v3 (`ML_LENS` Native Engine).

SPDX-License-Identifier: GPL-3.0-or-later

Implements zero-side-effect standby and mode-switch focus retention for fly-by-wire Z-mount
lenses (such as Viltrox AF 16mm F1.8 Z) whose lens MCU resets to optical infinity (`0`) when
the Z-mount lens power rail (`0x101FCE12`) cycles across camera standby sleep, layered with
zero address overlap on top of Modified24:

  1. Root Cause of Stock C3.80 & Modified25 Behavior on Native Z-Mount (`"ML_LENS"`):
       - Native Z-mount lenses dispatch through the `"ML_LENS"` power descriptor table at
         `0x114728DC..0x11472914` (`MLLENS_Main` `0x10232E3E` -> `MasterLensPowerCtrl_2`
         `0x101FE264` -> `IPC_Case02/03` `0x101C1E8C/0x101C1EC6` -> `ReleaseStateControl`
         `case 0x02/0x03` -> `MountEntry` `0x10063C12` -> `LensSeq_Entry` `0x10135D44`, and
         `MLLENS_PowerOff` `0x10232EFA` -> `IPC_Case05` `0x101C1F34` -> `case 0x05` ->
         `DisconnWrap` `0x100645E4` -> `DisconnEntry` `0x10136BDE` -> `Step 0x12` `0x10136A18`),
         bypassing `"F_LENS"` `case 0x06/0x07` (`0x10064514` / `0x10133352`).
       - On standby wake, `MLLENS_Main` (`0x10232E5A`) sees cached mode `[0xC207D040 + 0x41]`
         equal to active mode `r5` and invokes `IPC_Case02` (`0x101C1E8C`), which hardcodes
         `payload = {1, 1}`, setting `[0xC18D4159] = 1` and `[0xC18D4158] = 1`. Both `Step 0x02`
         and `Step 0x0B..0x12` converge to `Step 0x0A` -> `RestoreDecision` (`0x10132396`) ->
         `CanRestoreSavedFocus` (`0x10162BAA`), where stock `0x10162BD6..0x10162BDC`
         (`ldrb r0, [sp, #0xc]; cmp r0, #1; beq abort`) explicitly blocks restore whenever
         `[0xC18D4158] == 1`.
       - In addition, switching to Playback (`r5 = 2`) or processing `Msg 0x0B` (`0x1023172A`)
         sets `[0xC18D4159] = 0`, causing stock `SavePowerOffFocusPos` (`0x10162CA0`) to skip
         saving focus position or risk zeroing `buf[2..5]` before `0x1015E84E` completes.

  2. Native Engine 4-Hook Solution (`PID 0x4523` / `PID 0x460B` `[0xC18D4138]`):
       - `PID 0x4523 == 0` (Setup Menu `Save focus position` = Off, `rom_default = 0`):
         100% Stock C3.80 behavior across all power, standby, and mount paths.
       - Hook 1 (`0x10162CA0` in `SavePowerOffFocusPos` `0x10162C8C`):
         When `PID 0x4523 == 1`, captures 8-byte lens ID (`0x1015D3E2`) and live focus position
         (`0x1015E84E`, up to 5 retries with `0x10170CCA(2)`) even if `[0xC18D4159] == 0`
         (Playback/pre-standby transition), committing `buf[0..6]` plus `buf[15] = 0xA5` ONLY
         after `0x1015E84E` returns `1` so an already-unpowered second disconnect never wipes
         `buf[2..5]` to `0`.
       - Hook 2 (`0x10162BCE` in `CanRestoreSavedFocus` `0x10162BAA`):
         Preserves stock cold-boot path (`[sp, #0xd] == 1` and `[sp, #0xc] != 1`), and when
         waking in Photo/Movie mode (`[sp, #0xd] in {1, 2}`) with `[sp, #0xc] == 1` (or Movie
         mode `2`), authorizes `0x10162BDE` (`Tag 0x1018 == 0`, `PID 0x4523 == 1`, and 16-bit
         lens ID match) iff `buf[15] == 0xA5`. In Playback (`[sp, #0xd] == 0`), returns `0`
         without consuming `buf[15]` so focus restores upon returning to shooting mode.
       - Hook 3 (`0x10162C2A` in `BuildSavedFocusRestoreCmd` `0x10162C1A`):
         Consumes `buf[15] = 0` at the exact moment `Step 0x07` builds `Cmd 0x48` (`0x1007B85A`).
       - Hook 4 (`0x10162D24` in `ClearFocusRecallAndSlotBuf`):
         Clears `buf[15] = 0` across all hot-unmount (`0x10136C1E`) and error-abort (`0x10138E3E`)
         disconnects so hot-remounting the same lens while powered on never triggers an
         unintended focus jump.
"""
from __future__ import annotations

if not __debug__:
    raise RuntimeError(
        "z6_focus_standby_v3.py must not be executed with Python -O/-OO "
        "(imported ThumbEmitter helpers rely on debug checks)."
    )

import struct

from z6_thumb_emit import (
    COND_CC,
    COND_EQ,
    COND_NE,
    R0,
    R1,
    R2,
    R4,
    R5,
    R7,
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
STANDBY_VALID_MAGIC = 0xA5

RAM_LENSINFO_CTX = 0xC18D4110  # +0x28 -> PID 0x460B (16B), +0x2C -> PID 0x460C (16B)
RAM_SAVED_FOCUS_PTR = 0xC18D4138
RAM_LENS_STATUS_CTX = 0xC28073B0  # +0x24 -> periodic lens status active flag (checked by 0x1015E89E)

ROM_STR_LENSINFO_C = 0x1015C370  # "LensInfo.c" literal used by 0x10162BE2
LENSINFO_LINE_4523 = 0x51A4

FN_LENSINFO_GET_PROP = 0x1017039E
FN_GET_LENS_ID_8B = 0x1015D3E2
FN_GET_LIVE_FOCUS_POS = 0x1015E84E
FN_DELAY_MS = 0x10170CCA

HOOK_CAN_RESTORE_GATE = 0x10162BCE
RET_CAN_RESTORE_CHECK_TAG = 0x10162BDE
RET_CAN_RESTORE_DENY = 0x10162C16

HOOK_CONSUME_RESTORE_TOKEN = 0x10162C2A
RET_CONSUME_RESTORE_NEXT = 0x10162C2E

HOOK_SAVE_FOCUS_POS = 0x10162CA0
RET_SAVE_FOCUS_STOCK_OFF = 0x10162CA4
RET_SAVE_FOCUS_DONE = 0x10162D0A

HOOK_CLEAR_FOCUS_TOKEN = 0x10162D24
RET_CLEAR_FOCUS_NEXT = 0x10162D28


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
    """Verify PID 0x4523, PID 0x460B, and ML_LENS ROM descriptors against Stock C3.80."""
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
    require(
        def_460b == b"\x00" * 16,
        f"PID 0x460B rom_default expected 16 zero bytes, got {def_460b.hex()}",
    )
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

    mllens_name = stock[0x114728DC - BASE_ADDR : 0x114728DC - BASE_ADDR + 8]
    mllens_fn2, mllens_main, mllens_fn4, mllens_pwroff = struct.unpack_from(
        "<4I", stock, 0x114728E4 - BASE_ADDR
    )
    require(
        mllens_name == b"ML_LENS\x00"
        and mllens_fn2 == 0x10232E3B
        and mllens_main == 0x10232E3F
        and mllens_fn4 == 0x10232EF7
        and mllens_pwroff == 0x10232EFB,
        f"Unexpected ML_LENS descriptor @ 0x114728DC: name={mllens_name!r}, main={mllens_main:#x}, pwroff={mllens_pwroff:#x}",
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
        "standby_valid_magic": f"0x{STANDBY_VALID_MAGIC:02x}",
        "runtime_saved_focus_ptr_va": f"0x{RAM_SAVED_FOCUS_PTR:08x}",
        "setup_menu_row_id": f"0x{row_id:04x}",
        "ml_lens_descriptor_va": "0x114728dc",
        "ml_lens_main_va": "0x10232e3e",
        "ml_lens_poweroff_va": "0x10232efa",
        "nvram_persistent": True,
    }


def build_p3_focus_cave(
    cave_base: int = ADDR_P3_FOCUS_CAVE,
    cave_limit: int = ADDR_P3_FOCUS_CAVE_LIMIT,
) -> tuple[bytes, dict[str, int]]:
    """Emit the 4 ML_LENS-compatible P3 Standby Focus Retention trampolines into Free Hole B."""
    em = ThumbEmitter(cave_base)
    syms: dict[str, int] = {"cave_base": cave_base}

    # ------------------------------------------------------------------
    # 1. tramp_save_focus_pos (Hooked via B.W at 0x10162CA0 in SavePowerOffFocusPos 0x10162C8C)
    #    Context on entry:
    #      - Stock prologue executed push {r4, r5, lr} (12B) + sub sp, #0x2c (44B) -> 56B (8B-aligned)
    #      - r4 == 0xC18D4110, [r4, #0x28] == buf (already verified != 0 at 0x10162C9C)
    #      - [sp + 0x24] == [0xC18D4158], [sp + 0x25] == [0xC18D4159]
    #      - Displaced instruction: ldrb.w r0, [sp, #0x25] (9df82500)
    # ------------------------------------------------------------------
    syms["tramp_save_focus_pos"] = em.pc
    em.mov_u16(R0, PID_SAVE_FOCUS_POS)
    em.set_u32(R1, ROM_STR_LENSINFO_C)
    em.mov_u16(R2, LENSINFO_LINE_4523)
    em.call_abs(FN_LENSINFO_GET_PROP)
    _emit_uxtb(em, R0, R0)
    em.cmp_u8(R0, 1)
    em.j_cond(COND_EQ, "save_pid_enabled")

    # PID 0x4523 == 0 (Menu Off): clear buf[15] = 0 and execute 100% stock path @ 0x10162CA4
    em.ldr_u32(R0, R4, 0x28)
    em.mov_u16(R1, 0)
    em.str_u8(R1, R0, STANDBY_SAVED_OK_OFFSET)
    em.ldr_u8(R0, SP, 0x25)
    em.jump_abs(RET_SAVE_FOCUS_STOCK_OFF)

    # PID 0x4523 == 1 (Menu On): read 8B lens ID + live focus pos before touching buf[0..6]
    em.label("save_pid_enabled")
    em.mov_reg(R0, SP)
    em.call_abs(FN_GET_LENS_ID_8B)
    em.mov_u16(R5, 0)

    em.label("save_retry_loop")
    # Guard: 0x1015E84E returns 1 with zeroed out[0..0x17] when [0xC28073B0 + 0x24] == 0
    em.set_u32(R0, RAM_LENS_STATUS_CTX)
    em.ldr_u32(R0, R0, 0x24)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "save_retry_delay")
    em.mov_u16(R1, 0)
    em.str_u32(R1, SP, 8)
    em.add_u12(R0, SP, 8)
    em.mov_u16(R2, 0)
    em.call_abs(FN_GET_LIVE_FOCUS_POS)
    em.cmp_u8(R0, 1)
    em.j_cond(COND_EQ, "save_commit_record")
    em.cmp_u8(R0, 0)
    em.j_cond(COND_NE, "save_done_exit")

    em.label("save_retry_delay")
    em.mov_u16(R0, 2)
    em.call_abs(FN_DELAY_MS)
    em.adds_u3(R5, R5, 1)
    _emit_uxtb(em, R5, R5)
    em.cmp_u8(R5, 5)
    em.j_cond(COND_CC, "save_retry_loop")
    em.j_local("save_done_exit")

    em.label("save_commit_record")
    em.ldr_u32(R0, R4, 0x28)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "save_done_exit")

    # Commit 16-bit lens ID (buf[0..1])
    em.ldr_u32(R2, SP, 0)
    em.str_u8(R2, R0, 0)
    _emit_lsrs_imm(em, R2, R2, 8)
    em.str_u8(R2, R0, 1)

    # Commit 32-bit focus position (buf[2..5])
    em.ldr_u32(R1, SP, 8)
    em.str_u8(R1, R0, 2)
    _emit_lsrs_imm(em, R2, R1, 8)
    em.str_u8(R2, R0, 3)
    _emit_lsrs_imm(em, R2, R1, 16)
    em.str_u8(R2, R0, 4)
    _emit_lsrs_imm(em, R2, R1, 24)
    em.str_u8(R2, R0, 5)

    # Commit direction/flags byte (buf[6], matching stock 0x10162CF0..0x10162D22)
    em.ldr_u8(R1, SP, 0x0F)
    em.cmp_u8(R1, 0)
    em.j_cond(COND_EQ, "save_use_sp11")
    em.ldr_u8(R1, SP, 0x10)
    em.j_local("save_write_b6")
    em.label("save_use_sp11")
    em.ldr_u8(R1, SP, 0x11)
    em.label("save_write_b6")
    em.str_u8(R1, R0, 6)

    # Arm standby validity token buf[15] = 0xA5
    em.mov_u16(R1, STANDBY_VALID_MAGIC)
    em.str_u8(R1, R0, STANDBY_SAVED_OK_OFFSET)

    em.label("save_done_exit")
    em.jump_abs(RET_SAVE_FOCUS_DONE)

    _align4(em)

    # ------------------------------------------------------------------
    # 2. tramp_can_restore_gate (Hooked via B.W at 0x10162BCE in CanRestoreSavedFocus 0x10162BAA)
    #    Context on entry:
    #      - r4 == 0, r5 == 0xC18D4110, [r5, #0x28] == buf (!= 0)
    #      - [sp + 0x0c] == [0xC18D4158] (0 on cold boot, 1 on ML_LENS IPC_Case02 standby wake)
    #      - [sp + 0x0d] == [0xC18D4159] (1 Photo, 2 Movie, 0 Playback/non-shooting)
    #      - [sp + 0x1c] == Tag 0x1018
    # ------------------------------------------------------------------
    syms["tramp_can_restore_gate"] = em.pc
    em.ldr_u8(R0, SP, 0x0D)
    em.ldr_u8(R1, SP, 0x0C)
    em.cmp_u8(R0, 1)
    em.j_cond(COND_NE, "gate_check_movie")
    em.cmp_u8(R1, 1)
    em.j_cond(COND_NE, "gate_allow_stock_tail")
    em.j_local("gate_require_token")

    em.label("gate_check_movie")
    em.cmp_u8(R0, 2)
    em.j_cond(COND_NE, "gate_deny")

    em.label("gate_require_token")
    em.ldr_u32(R2, R5, 0x28)
    em.cmp_u8(R2, 0)
    em.j_cond(COND_EQ, "gate_deny")
    em.ldr_u8(R1, R2, STANDBY_SAVED_OK_OFFSET)
    em.cmp_u8(R1, STANDBY_VALID_MAGIC)
    em.j_cond(COND_NE, "gate_deny")

    em.label("gate_allow_stock_tail")
    em.jump_abs(RET_CAN_RESTORE_CHECK_TAG)

    em.label("gate_deny")
    em.jump_abs(RET_CAN_RESTORE_DENY)

    _align4(em)

    # ------------------------------------------------------------------
    # 3. tramp_consume_standby_token (Hooked via B.W at 0x10162C2A in BuildSavedFocusRestoreCmd)
    #    Context on entry:
    #      - r0 == buf ([r6, #0x28], verified != 0 at 0x10162C28), r5 == 0
    #      - Displaced bytes: 4779 801c (ldrb r7, [r0, #5] ; adds r0, r0, #2)
    # ------------------------------------------------------------------
    syms["tramp_consume_standby_token"] = em.pc
    em.str_u8(R5, R0, STANDBY_SAVED_OK_OFFSET)
    em.ldr_u8(R7, R0, 5)
    em.adds_u3(R0, R0, 2)
    em.jump_abs(RET_CONSUME_RESTORE_NEXT)

    _align4(em)

    # ------------------------------------------------------------------
    # 4. tramp_clear_standby_token (Hooked via B.W at 0x10162D24 in ClearFocusRecallAndSlotBuf)
    #    Context on entry:
    #      - Leaf/tail helper called on hot-unmount (0x10136C1E) & error-abort (0x10138E3E)
    #      - Displaced bytes: fe49 c86a (ldr r1, =0xC18D4110 ; ldr r0, [r1, #0x2c])
    # ------------------------------------------------------------------
    syms["tramp_clear_standby_token"] = em.pc
    em.set_u32(R1, RAM_LENSINFO_CTX)
    em.ldr_u32(R0, R1, 0x28)
    em.cmp_u8(R0, 0)
    em.j_cond(COND_EQ, "clear_tok_cont")
    em.mov_u16(R2, 0)
    em.str_u8(R2, R0, STANDBY_SAVED_OK_OFFSET)
    em.label("clear_tok_cont")
    em.ldr_u32(R0, R1, 0x2C)
    em.jump_abs(RET_CLEAR_FOCUS_NEXT)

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
    """Build all 5 ML_LENS P3 Standby Focus Retention spans against Stock C3.80 or Modified24."""
    cave_blob, syms = build_p3_focus_cave()

    cave_off = ADDR_P3_FOCUS_CAVE - BASE_ADDR
    require(
        base_fw[cave_off : cave_off + len(cave_blob)] == b"\x00" * len(cave_blob),
        f"Free Hole B at {ADDR_P3_FOCUS_CAVE:#x}..{ADDR_P3_FOCUS_CAVE + len(cave_blob):#x} is not all-zero",
    )

    expected_hooks = (
        (
            HOOK_CAN_RESTORE_GATE,
            bytes.fromhex("9df80d00"),
            "CanRestoreSavedFocus 0x10162BAA mode/standby gate ldrb.w r0, [sp, #0xd]",
        ),
        (
            HOOK_CONSUME_RESTORE_TOKEN,
            bytes.fromhex("4779801c"),
            "BuildSavedFocusRestoreCmd 0x10162C1A ldrb r7, [r0, #5]; adds r0, r0, #2",
        ),
        (
            HOOK_SAVE_FOCUS_POS,
            bytes.fromhex("9df82500"),
            "SavePowerOffFocusPos 0x10162C8C mode gate ldrb.w r0, [sp, #0x25]",
        ),
        (
            HOOK_CLEAR_FOCUS_TOKEN,
            bytes.fromhex("fe49c86a"),
            "ClearFocusRecallAndSlotBuf 0x10162D24 entry ldr r1, =0xC18D4110; ldr r0, [r1, #0x2c]",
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
                f"P3 Standby Focus Retention v3 cave ({len(cave_blob)} B in Free Hole B): "
                "ML_LENS non-destructive standby/power-off focus save + IPC_Case02 standby wake "
                "CanRestoreSavedFocus gate + Step07 token consumer + hot-unmount token clear"
            ),
        ),
        (
            HOOK_CAN_RESTORE_GATE,
            "p3_standby_can_restore_hook",
            encode_branch32(HOOK_CAN_RESTORE_GATE, syms["tramp_can_restore_gate"], link=False),
            (
                "Hook CanRestoreSavedFocus (0x10162BCE): preserve cold-boot path ([sp,#0xd]==1 && "
                "[sp,#0xc]!=1) and authorize ML_LENS IPC_Case02 standby wake ([sp,#0xc]==1 or Movie "
                "mode) when per-cycle token buf[15]==0xA5, Tag 0x1018==0, PID 0x4523==1, and lens ID matches"
            ),
        ),
        (
            HOOK_CONSUME_RESTORE_TOKEN,
            "p3_standby_consume_token_hook",
            encode_branch32(
                HOOK_CONSUME_RESTORE_TOKEN, syms["tramp_consume_standby_token"], link=False
            ),
            (
                "Hook BuildSavedFocusRestoreCmd (0x10162C2A in Step 0x07): consume buf[15]=0 when "
                "building native focus restore command Cmd 0x48"
            ),
        ),
        (
            HOOK_SAVE_FOCUS_POS,
            "p3_standby_save_pos_hook",
            encode_branch32(HOOK_SAVE_FOCUS_POS, syms["tramp_save_focus_pos"], link=False),
            (
                "Hook SavePowerOffFocusPos (0x10162CA0 in DisconnStepMachine Step 0x12): when "
                "PID 0x4523==1, non-destructively capture lens ID + live focus pos even across "
                "Playback/pre-standby mode transitions and arm buf[15]=0xA5 on verified read"
            ),
        ),
        (
            HOOK_CLEAR_FOCUS_TOKEN,
            "p3_standby_clear_token_hook",
            encode_branch32(HOOK_CLEAR_FOCUS_TOKEN, syms["tramp_clear_standby_token"], link=False),
            (
                "Hook ClearFocusRecallAndSlotBuf (0x10162D24): invalidate buf[15]=0 on hot-unmount "
                "(0x10136C1E) and error-abort disconnect (0x10138E3E)"
            ),
        ),
    ]
    return spans, syms
