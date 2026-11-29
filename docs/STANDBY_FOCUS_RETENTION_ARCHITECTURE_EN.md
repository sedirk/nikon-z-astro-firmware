# Standby & Mode-Switch Focus Retention Architecture on Nikon Z6 C3.80 (`Modified26`)

> 🌐 **Language / 语言**: **[简体中文](STANDBY_FOCUS_RETENTION_ARCHITECTURE.md)** | **English** · 🏠 [Back to Docs Index](README_EN.md)

## 1. Field Astrophotography Problem & Prior Investigation Recap

During deep-sky and wide-field nightscape sessions, astrophotographers carefully dial in pinpoint stellar infinity using LiveView zoom or a Bahtinov mask on fast focus-by-wire Z-mount lenses (such as the **Viltrox AF 16mm F1.8 Z**, whose true optical infinity typically sits near `~5.2 m` on the distance scale rather than the mechanical `0` end-stop). On stock **Nikon Z6 (firmware C3.80)**, an asymmetric power-management behavior breaks unattended night workflows:

1. **Cold Power-Off Retains Focus, Standby Sleep Loses It**: Even when **Setup Menu -> Save focus position** (`PID 0x4523`) is set to **`ON`**, cycling the physical power switch (`OFF -> ON`) restores the lens focus position, whereas letting the camera enter **automatic standby sleep** (*Custom Setting c3: Power off delay*) or toggling **Playback / shooting modes** cycles the Z-mount lens power rail (`0x101FCE12`), resets third-party stepping-motor lens MCUs to `0` (false optical infinity), and fails to issue the saved focus-restore command upon wake;
2. **Why Earlier `"F_LENS"` Hooks Did Not Fire on Native Z-Mount Lenses (see [STANDBY_FOCUS_LOSS_INVESTIGATION.md](STANDBY_FOCUS_LOSS_INVESTIGATION.md))**: Earlier experiments targeted `ReleaseStateControl case 0x06/0x07` along the `"F_LENS"` adapter path (`0x10064514`, `0x101332BC`, `0x10133352`, `0x10136C5C`). Full power-descriptor table analysis proved that **all direct Z-mount lenses (both Nikon NIKKOR Z and third-party native Z-mount lenses like Viltrox) dispatch exclusively through the `"ML_LENS"` power descriptor table and never execute `"F_LENS"` standby handlers**.

In `Modified26` (`v3.80-modified26`), all `"F_LENS"` addresses (`0x10064514`, `0x101332BC`, `0x10133352`, `0x10136C5C`) remain 100% identical to Stock C3.80. Instead, standby and mode-switch focus retention is implemented cleanly inside the native `LensInfo.c` focus save/restore engine via **4 targeted `B.W` hooks + a `284`-byte Thumb-2 code cave in `Free Hole B`** (implemented in [z6_focus_standby_v3.py](../tools/fw/z6_focus_standby_v3.py)).

---

## 2. `"ML_LENS"` Power State Machine & Exact Stock C3.80 Root Causes

### 2.1 Native Z-Mount `"ML_LENS"` Standby Sleep & Wake Call Chain

Disassembly of the C3.80 lens power manager and `LensInfo.c` (ROM string literal at `0x1015C370`) establishes the exact native Z-mount lifecycle across standby sleep and wake:

```mermaid
flowchart TD
    OFF["Standby Sleep / Playback Power-Down\nMLLENS_PowerOff 0x10232EFA"] --> IPC05["IPC_Case05 0x101C1F34\nReleaseStateControl case 0x05"]
    IPC05 --> DISC["DisconnWrap 0x100645E4 ->\nDisconnEntry 0x10136BDE -> Step 0x12 0x10136A18"]
    DISC --> SAVE["SavePowerOffFocusPos 0x10162C8C\n(Hook 1 @ 0x10162CA0)"]
    WAKE["Half-Press Wake / Return to Shooting\nMLLENS_Main 0x10232E3E"] --> PWR["MasterLensPowerCtrl_2 0x101FE264"]
    PWR --> IPC02["IPC_Case02 0x101C1E8C\nHardcodes payload = {1, 1}\nSets [0xC18D4159]=1, [0xC18D4158]=1"]
    IPC02 --> MNT["MountEntry 0x10063C12 ->\nLensSeq_Entry 0x10135D44 -> Step 0x0A"]
    MNT --> DEC["RestoreDecision 0x10132396 ->\nCanRestoreSavedFocus 0x10162BAA\n(Hook 2 @ 0x10162BCE)"]
    DEC --> CMD["Step 0x07 BuildSavedFocusRestoreCmd 0x10162C1A\n(Hook 3 @ 0x10162C2A) -> Cmd 0x48 0x1007B85A"]
```

### 2.2 Three Compounding Stock Firmware Blocking Mechanisms

| Failure Stage | Stock C3.80 Code Path & Condition | Resulting On-Camera Symptom |
| :--- | :--- | :--- |
| **Blocker A: Hard Standby-Wake Veto** | On standby wake, `MLLENS_Main` (`0x10232E5A`) sees cached mode `[0xC207D040 + 0x41]` equal to active mode `r5` and calls `IPC_Case02` (`0x101C1E8C`), which hardcodes `payload = {1, 1}`, setting `[0xC18D4159] = 1` and **`[0xC18D4158] = 1`**. In `CanRestoreSavedFocus` (`0x10162BAA`), `0x10162BD6..0x10162BDC` executes `ldrb r0, [sp, #0xc]; cmp r0, #1; beq abort` | Whenever `[0xC18D4158] == 1` (true on every `ML_LENS` standby wake), stock firmware unconditionally aborts `Cmd 0x48` focus restoration, permitting restore only on cold boot (`[0xC18D4158] == 0`) |
| **Blocker B: Skipped Save Across Playback / Pre-Standby** | Entering Playback (`r5 = 2`) or processing pre-standby `Msg 0x0B` (`0x1023172A`) clears `[0xC18D4159] = 0`; stock `SavePowerOffFocusPos` (`0x10162CA0`) checks `ldrb.w r0, [sp, #0x25]` (`[0xC18D4159]`) and skips saving when `0` | Reviewing an exposure in Playback before standby or pre-standby mode clearing prevents the latest focus position from being recorded into `PID 0x460B` |
| **Blocker C: Destructive Zero-Overwrite on Unpowered Disconnect** | Once lens periodic status `[0xC28073B0 + 0x24]` drops to `0`, `0x1015E84E` returns `1` with a zero-filled `out[0..0x17]` stack buffer, overwriting previously saved 32-bit focus coordinates `buf[2..5]` with `0` | A secondary unpowered disconnect wipes valid stellar infinity coordinates back to `0` |

---

## 3. ROM Property Descriptors & Per-Cycle Validity Token (`PID 0x4523` / `PID 0x460B`)

Unlike *Color space* (`PID 0x0526`) and *Information display* (`PID 0x1111`), Nikon Z6 C3.80 already ships a dedicated, localized **Setup Menu -> Save focus position** toggle backed by persistent NVRAM property descriptors, requiring zero UI string overrides:

| Property / Descriptor | ROM Descriptor VA | RAM Slot / Runtime Pointer | ROM Default & Span | Role in `Modified26` |
| :--- | :--- | :--- | :--- | :--- |
| **`PID 0x4523`**<br>(`Save focus position`) | `0x114DD348`<br>(Group `0x45` @ `0x114DDC04`, `512` B) | `RAM 0xC24E2AB4`<br>(NVRAM-persistent) | `0` @ `0x114E9718`<br>(`4` B, Setup row `0x1E4D`, `SID 0x0798`) | Master user switch: `0 = Off` executes **100% Stock C3.80 behavior**; `1 = On` enables focus retention across cold power-off, standby sleep, and Playback transitions |
| **`PID 0x460B`**<br>(`SavedFocusBuffer`) | `0x114DD418`<br>(Group `0x46` @ `0x114DDC20`) | `RAM 0xC24E2B94`<br>Runtime ptr `[0xC18D4138]`<br>(`=[0xC18D4110 + 0x28]`) | `16` zero bytes @ `0x114E97F8`<br>(`16` B NVRAM buffer) | `buf[0..1]` = 16-bit lens ID, `buf[2..5]` = 32-bit focus position, `buf[6]` = direction/protocol byte; **repurposes unused byte `buf[15]` for the per-cycle validity token `0xA5`** |
| **`"ML_LENS"` Table** | `0x114728DC..0x11472914` | Status ctx `0xC28073B0` | `MLLENS_Main = 0x10232E3E`<br>`MLLENS_PowerOff = 0x10232EFA` | Native Z-mount power handlers; `[0xC28073B0 + 0x24] != 0` guards live focus polling so unpowered disconnects never zero out `buf[2..5]` |

> [!IMPORTANT]
> **Why Per-Cycle Token `buf[15] = 0xA5` Is Essential**
> Simply removing the `[0xC18D4158] == 1` check in `CanRestoreSavedFocus` would allow stale `buf[2..5]` coordinates to cause unexpected focus jumps if the photographer manually adjusts focus and hot-remounts the same lens while powered on. Arming `buf[15] = 0xA5` exclusively upon a verified power-down read, consuming `buf[15] = 0` at `Step 0x07` (`Cmd 0x48`), and clearing `buf[15] = 0` on hot-unmount (`0x10136C1E`) and error-abort (`0x10138E3E`) enforces strict **one-save-to-one-restore** semantics.

---

## 4. The 4 `LensInfo.c` Hooks & `Free Hole B` Code Cave Layout

`Modified26` places the standby focus trampolines immediately after `astro_red_cave` (`0x1002E1B0..0x1002E648`) in `Free Hole B` at **`0x1002E650..0x1002E76C`** (`95` Thumb-2 instructions, `284` bytes, leaving **`1,940` bytes** of zero-filled headroom up to `0x1002EF00`, with `0` interior branch collisions across the firmware):

| Hook | Target Address & Function | Stock Bytes (`4` B) | Patched `B.W` | `Free Hole B` Trampoline & Exact Semantics |
| :---: | :--- | :---: | :---: | :--- |
| **Hook 1** | **`0x10162CA0`**<br>`SavePowerOffFocusPos` (`0x10162C8C`) | `9df82500`<br>(`ldrb.w r0, [sp, #0x25]`) | `cbf6d6bc` | **`tramp_save_focus_pos` (`0x1002E650`)**: Queries `0x1017039E(0x4523, "LensInfo.c", 0x51A4)`. When `PID 0x4523 == 0`, clears `buf[15] = 0` and jumps to `0x10162CA4` (100% stock path). When `== 1`, reads the 8-byte lens ID (`0x1015D3E2`) even if `[sp, #0x25] == 0` (Playback/pre-standby), guards `[0xC28073B0 + 0x24] != 0`, and polls `0x1015E84E` (up to `5` attempts × `2 ms` via `0x10170CCA`). Commits `buf[0..6]` and arms `buf[15] = 0xA5` **iff `0x1015E84E` returns `1`**, preventing unpowered disconnects from zeroing `buf[2..5]` |
| **Hook 2** | **`0x10162BCE`**<br>`CanRestoreSavedFocus` (`0x10162BAA`) | `9df80d00`<br>(`ldrb.w r0, [sp, #0xd]`) | `cbf69dbd` | **`tramp_can_restore_gate` (`0x1002E70C`)**: Preserves cold-boot Photo restore (`[sp, #0xd] == 1 && [sp, #0xc] != 1` -> `0x10162BDE`). On Photo `ML_LENS` standby wake (`[sp, #0xd] == 1 && [sp, #0xc] == 1`) or Movie wake (`[sp, #0xd] == 2`), requires `buf[15] == 0xA5` before branching to stock `0x10162BDE` (which enforces `Tag 0x1018 == 0`, `PID 0x4523 == 1`, and 16-bit lens ID match). In Playback (`[sp, #0xd] == 0`), denies restore **without clearing `buf[15]`**, deferring focus restore until the camera returns to shooting mode |
| **Hook 3** | **`0x10162C2A`**<br>`BuildSavedFocusRestoreCmd` (`0x10162C1A`) | `4779801c`<br>(`ldrb r7, [r0, #5]; adds r0, #2`) | `cbf687bd` | **`tramp_consume_standby_token` (`0x1002E73C`)**: Consumes `buf[15] = 0` (`strb r5, [r0, #15]`) at the exact moment `Step 0x07` builds the `11`-byte native focus-restore packet `Cmd 0x48` (`0x1007B85A`), then replays the displaced instructions and returns to `0x10162C2E` |
| **Hook 4** | **`0x10162D24`**<br>`ClearFocusRecallAndSlotBuf` (`0x10162D24`) | `fe49c86a`<br>(`ldr r1, =0xC18D4110; ldr r0, [r1, #0x2c]`) | `cbf612bd` | **`tramp_clear_standby_token` (`0x1002E74C`)**: Clears `buf[15] = 0` on hot-unmount (`0x10136C1E`) and lens communication error-abort (`0x10138E3E`) so hot-remounting a lens while powered on never triggers a stale focus jump |

### 4.1 Native Compatibility & Safety Invariants

1. **Zero Conflict with NIKKOR Lenses Supporting Built-In Focus Memory (`Tag 0x1018` Preserved)**: `Hook 2` routes through stock `0x10162BDE`, which checks lens capability `Tag 0x1018 == 0`. Lenses that handle focus memory internally (`Tag 0x1018 != 0`) automatically bypass body-driven `Cmd 0x48` restore;
2. **Lens-Swap Safety**: Stock `0x10162BF6..0x10162C10` verifies the mounted 16-bit lens ID against `buf[0..1]`, blocking cross-lens focus restoration if a different lens is attached during sleep;
3. **Lossless Playback Deferral**: Waking the camera into Playback (`[sp, #0xd] == 0`) leaves `buf[15] == 0xA5` intact, restoring stellar focus immediately upon half-pressing the shutter back into Photo or Movie mode.

---

## 5. Multi-Layer Automated Verification & On-Camera Closure Evidence

1. **Unicorn Native Full-Chain Matrix Probe ([evidence/probe_modified26_native_result.json](evidence/probe_modified26_native_result.json), `status = PASS`)**:
   - Rejects `Modified25`, `Modified24`, `Modified23`, and `Stock C3.80` binaries at negative gates;
   - Passes **`13`** `SavePowerOffFocusPos` hook matrix cases (`PID 0x4523 == 0` stock parity, Playback/pre-standby `[0xC18D4159] == 0` capture, protocol `v1/v3` direction-byte branches, `5 × 2 ms` retry polling, and non-destructive `[0xC28073B0 + 0x24] == 0` secondary disconnect protection);
   - Passes **`14`** `ML_LENS` wake-gate, token-consume/clear, and end-to-end restore cases (verifying focus step `100,000` across `SavePowerOffFocusPos -> IPC_Case02 -> Step 0x0A -> Step 0x07` emitting the exact `11`-byte `Cmd 0x48` payload `a0860100ff3f0000000000` while zeroing `buf[15]`, alongside full non-regression across all `437` RAW pipeline cases, `26 + 12` VGC red-display cases, and `648` 36-language UI string checks);
2. **`z6-qemu` Dual-Phase RTOS Emulation Probe ([evidence/qemu_modified26_result.json](evidence/qemu_modified26_result.json), `ok = true`)**:
   - Verifies cold-boot `PID 0x4523 == 0`, `[0xC18D4138] == 0xC24E2B94`, live instruction bytes at cave `0x1002E650` (`44f223504cf27031c1f2150145f2a412`), all 4 `LensInfo.c` hooks, 100% Stock C3.80 parity at all 4 `"F_LENS"` sites, live RTOS `PID 0x4523` toggling, and `5,109` pure-red grid scanout pixels;
3. **Offline Updater Audit & Physical Nikon Z6 Hardware Sign-Off ([evidence/modified26_updater_audit.json](evidence/modified26_updater_audit.json), `ok = true`)**:
   - Passes **`9`** single-module firmware file checks (`Stock / Modified22 / Modified23 / Modified24 <-> Modified26` upgrades/rollbacks plus `2` expected rejections for corrupted CRC and wrong filename) and **`5`** flash-sector scheduler checks;
   - **Verified on physical Nikon Z6 hardware with native Z-mount fly-by-wire optics**: with *Setup Menu -> Save focus position* enabled, focus position holds reliably across standby timer sleep/wake cycles, Playback review transitions, and cold power cycles. On-demand custom-button focus bookmark/recall building on `PID 0x460C` is tracked in [TODO_NEW_CAMERA_ASTRO_FEATURES_EN.md](TODO_NEW_CAMERA_ASTRO_FEATURES_EN.md) (`TODO-04`).
