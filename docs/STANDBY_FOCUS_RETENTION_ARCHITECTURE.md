# 初代尼康 Z6（C3.80）Z 卡口线控镜头待机与切模式保焦架构（`Modified26`）

> 🌐 **语言 / Language**: **简体中文** | **[English](STANDBY_FOCUS_RETENTION_ARCHITECTURE_EN.md)** · 🏠 [返回文档索引](README.md)

## 1. 野外天文痛点与前序排查复盘

在深空与广域星野延时拍摄现场，摄影师通常使用巴蒂诺夫面具（Bahtinov Mask）或实时取景放大，将大光圈广角线控步进马达镜头（Focus-by-Wire，典型代表如 **唯卓仕 Viltrox AF 16mm F1.8 Z**，真实无穷远星点合焦读数通常落在 `~5.2 m` 附近而非物理限位端点）精确微调至亚毫米级合焦点。然而在初代 **Nikon Z6（基础固件 C3.80）** 原厂固件下存在一项严重破坏暗夜工作流的机制缺陷：

1. **冷启动关机重启正常，待机休眠唤醒必丢焦**：即使已在「**设定菜单 -> 保存对焦位置（Save focus position）**」（`PID 0x4523`）中设为 **开启（`ON`）**，通过拨动机身物理电源开关 `OFF -> ON` 重启时镜头能够恢复对焦位置；但只要机身因**待机定时器（c3：电源关闭延迟）超时自动休眠**并半按快门唤醒，或经历**回放（Playback）/ 取景模式切换**导致卡口镜头电源轨（`0x101FCE12`）断电重上电，副厂线控镜头的内置 MCU 就会复位至物理零点（假无限远 `0`），机身却拒绝下发保存的对焦恢复指令，导致整夜拍摄全部脱焦报废；
2. **前序 `"F_LENS"` 路径失配根因（参见 [STANDBY_FOCUS_LOSS_INVESTIGATION.md](STANDBY_FOCUS_LOSS_INVESTIGATION.md)）**：早期探索曾围绕转接环/F 卡口路径 `"F_LENS"` 的 `ReleaseStateControl case 0x06/0x07`（`0x10064514`、`0x101332BC`、`0x10133352`、`0x10136C5C`）尝试补丁，但全固件电源描述符表逆向证实：**所有原生 Z 卡口镜头（含尼康 Z 原厂与唯卓仕等 Z 卡口直连镜头）均由独立的 `"ML_LENS"` 电源描述符表调度，根本不经过 `"F_LENS"` 分支**。

在 `Modified26`（`v3.80-modified26`）中，我们彻底保持 `"F_LENS"` 相关地址（`0x10064514`、`0x101332BC`、`0x10133352`、`0x10136C5C`）与原厂 C3.80 字节 100% 一致，转而在 `LensInfo.c` 原生对焦保存/恢复状态机内部以 **4 处精准跳板 + `Free Hole B` 代码洞（`284` 字节）** 实现了零副作用的待机与模式切换保焦架构（详见源码发射器 [z6_focus_standby_v3.py](../tools/fw/z6_focus_standby_v3.py)）。

---

## 2. `"ML_LENS"` 电源状态机与原厂 C3.80 待机丢焦精确根因

### 2.1 Z 卡口 `"ML_LENS"` 休眠断电与唤醒重挂载全链路

通过反汇编 C3.80 镜头电源管理器与 `LensInfo.c`（字符串字面量位于 `0x1015C370`），原生 Z 卡口镜头的休眠与唤醒控制流如下：

```mermaid
flowchart TD
    OFF["待机休眠 / 切回放断电\nMLLENS_PowerOff 0x10232EFA"] --> IPC05["IPC_Case05 0x101C1F34\nReleaseStateControl case 0x05"]
    IPC05 --> DISC["DisconnWrap 0x100645E4 ->\nDisconnEntry 0x10136BDE -> Step 0x12 0x10136A18"]
    DISC --> SAVE["SavePowerOffFocusPos 0x10162C8C\n(Hook 1 @ 0x10162CA0)"]
    WAKE["半按快门唤醒 / 切回拍摄\nMLLENS_Main 0x10232E3E"] --> PWR["MasterLensPowerCtrl_2 0x101FE264"]
    PWR --> IPC02["IPC_Case02 0x101C1E8C\n硬编码 payload = {1, 1}\n置 [0xC18D4159]=1, [0xC18D4158]=1"]
    IPC02 --> MNT["MountEntry 0x10063C12 ->\nLensSeq_Entry 0x10135D44 -> Step 0x0A"]
    MNT --> DEC["RestoreDecision 0x10132396 ->\nCanRestoreSavedFocus 0x10162BAA\n(Hook 2 @ 0x10162BCE)"]
    DEC --> CMD["Step 0x07 BuildSavedFocusRestoreCmd 0x10162C1A\n(Hook 3 @ 0x10162C2A) -> Cmd 0x48 0x1007B85A"]
```

### 2.2 原厂固件阻断待机恢复的三重机制缺陷

| 故障环节 | 原厂 C3.80 代码位置与逻辑 | 导致的实机失效现象 |
| :--- | :--- | :--- |
| **缺陷 A：唤醒标志硬拦截** | 待机唤醒时 `MLLENS_Main`（`0x10232E5A`）检测到缓存模式 `[0xC207D040 + 0x41]` 与当前活动模式 `r5` 相同，调用 `IPC_Case02`（`0x101C1E8C`）硬编码下发 `payload = {1, 1}`，将 `[0xC18D4159] = 1` 且 **`[0xC18D4158] = 1`**。随后 `CanRestoreSavedFocus`（`0x10162BAA`）在 `0x10162BD6..0x10162BDC` 执行 `ldrb r0, [sp, #0xc]; cmp r0, #1; beq abort` | 只要 `[0xC18D4158] == 1`（所有 `ML_LENS` 待机唤醒必命中），原厂无条件跳过 `Cmd 0x48` 对焦恢复，仅允许冷启动（`[0xC18D4158] == 0`）恢复 |
| **缺陷 B：切回放与预休眠漏存** | 切换至回放模式（`r5 = 2`）或进入休眠前处理 `Msg 0x0B`（`0x1023172A`）会先将 `[0xC18D4159]` 清零为 `0`；原厂 `SavePowerOffFocusPos`（`0x10162CA0`）检查 `ldrb.w r0, [sp, #0x25]`（即 `[0xC18D4159]`），见 `0` 直接跳过保存 | 拍摄中途按回放键审片再待机、或预休眠先清模式标志时，最新合焦步数根本未写入 `PID 0x460B` 缓冲区 |
| **缺陷 C：断电二次断开破坏缓存** | 当镜头电源轨已关断或周期状态标志 `[0xC28073B0 + 0x24] == 0` 时，原厂对焦读取函数 `0x1015E84E` 会返回 `1` 但将输出栈帧 `out[0..0x17]` 填全 `0`，覆盖掉此前成功保存的 32-bit 焦点坐标 `buf[2..5]` | 二次断开回调把原本正确的星点焦点坐标洗成 `0`（无穷远端止点），唤醒后反而被强制推回零点 |

---

## 3. 属性描述符真值与单周期有效令牌设计（`PID 0x4523` / `PID 0x460B`）

与「色空间」（`PID 0x0526`）和「信息显示」（`PID 0x1111`）不同，尼康 Z6 C3.80 原厂「**设定菜单 -> 保存对焦位置**」本身就具备现成的 UI 菜单项与 NVRAM 持久化属性槽位，无需改写任何菜单字符串即可原生驱动：

| 属性 / 结构体 | 描述符地址 | RAM 槽位 / 指针 | ROM 默认值与尺寸 | 在 `Modified26` 中的角色 |
| :--- | :--- | :--- | :--- | :--- |
| **`PID 0x4523`**<br>(`Save focus position`) | `0x114DD348`<br>(Group `0x45` @ `0x114DDC04`，`512` B) | `RAM 0xC24E2AB4`<br>(NVRAM 持久化) | `0` @ `0x114E9718`<br>(`4` B，菜单行 `0x1E4D`，`SID 0x0798`) | 用户总开关：`0 = 关闭` 时 **100% 执行原厂 C3.80 原始分支**；`1 = 开启` 时同时激活冷启动关机保焦与待机/切模式保焦 |
| **`PID 0x460B`**<br>(`SavedFocusBuffer`) | `0x114DD418`<br>(Group `0x46` @ `0x114DDC20`) | `RAM 0xC24E2B94`<br>运行期指针 `[0xC18D4138]`<br>(`=[0xC18D4110 + 0x28]`) | 全 `0` @ `0x114E97F8`<br>(`16` B NVRAM 缓冲区) | `buf[0..1]` 存 16-bit 镜头 ID，`buf[2..5]` 存 32-bit 焦点步数，`buf[6]` 存协议方向标志；**复用原厂闲置的第 16 字节 `buf[15]` 存放单周期有效令牌 `0xA5`** |
| **`"ML_LENS"` 描述符** | `0x114728DC..0x11472914` | 状态上下文 `0xC28073B0` | `MLLENS_Main = 0x10232E3E`<br>`MLLENS_PowerOff = 0x10232EFA` | 原生 Z 卡口镜头上下电入口；通过 `[0xC28073B0 + 0x24] != 0` 门控确保仅在镜头周期状态字活跃时读取实时焦点 |

> [!IMPORTANT]
> **为什么必须引入单周期令牌 `buf[15] = 0xA5`？**
> 若直接粗暴删除 `CanRestoreSavedFocus` 中对 `[0xC18D4158] == 1` 的拦截，则在开机状态下用户手动拧动对焦环或拔插更换同一支镜头时，残留的历史 `buf[2..5]` 会触发意外焦点跳变。通过仅在真实断电保存成功时武装 `buf[15] = 0xA5`、在 `Step 0x07` 构造 `Cmd 0x48` 恢复包瞬间清零 `buf[15] = 0`，并在开机热拔插（`0x10136C1E`）与通信异常中止（`0x10138E3E`）时强制作废令牌，实现了严格的**一次休眠对应一次恢复（One-Save-One-Restore）**闭环。

---

## 4. `LensInfo.c` 4 处精准跳板与 `Free Hole B` 代码洞布局

`Modified26` 将待机保焦机器码紧接在夜视红光洞穴（`0x1002E1B0..0x1002E648`）之后的 `Free Hole B` 零填充区 **`0x1002E650..0x1002E76C`**（共 `95` 条 Thumb-2 指令、`284` 字节，距洞穴上限 `0x1002EF00` 仍保留 **`1,940` 字节**安全余量，全固件内部跳转碰撞数为 `0`）：

| 编号 | 原厂钩子地址与所属函数 | 原始指令 (`4` B) | 注入跳转 (`B.W`) | `Free Hole B` 跳板入口与核心逻辑 |
| :---: | :--- | :---: | :---: | :--- |
| **Hook 1** | **`0x10162CA0`**<br>`SavePowerOffFocusPos` (`0x10162C8C`) | `9df82500`<br>(`ldrb.w r0, [sp, #0x25]`) | `cbf6d6bc` | **`tramp_save_focus_pos` (`0x1002E650`)**：调用 `0x1017039E(0x4523, "LensInfo.c", 0x51A4)` 读取开关。若 `PID 0x4523 == 0`，清零 `buf[15] = 0` 并回跳 `0x10162CA4` 执行 100% 原厂逻辑；若 `== 1`，即使 `[sp, #0x25] == 0`（回放/预休眠）也先读取 8 字节镜头 ID（`0x1015D3E2`），并在校验 `[0xC28073B0 + 0x24] != 0` 前提下调用 `0x1015E84E` 读取实时焦点（最多重试 `5` 次，每次间隔 `2 ms` `0x10170CCA`）。**仅当 `0x1015E84E` 返回 `1` 时**原子提交 `buf[0..6]` 并置 `buf[15] = 0xA5`，彻底杜绝已断电二次断开将 `buf[2..5]` 覆盖为 `0` |
| **Hook 2** | **`0x10162BCE`**<br>`CanRestoreSavedFocus` (`0x10162BAA`) | `9df80d00`<br>(`ldrb.w r0, [sp, #0xd]`) | `cbf69dbd` | **`tramp_can_restore_gate` (`0x1002E70C`)**：当拍照冷启动（`[sp, #0xd] == 1` 且 `[sp, #0xc] != 1`）时直接放行至原厂尾部 `0x10162BDE`；当拍照 `ML_LENS` 待机唤醒（`[sp, #0xd] == 1, [sp, #0xc] == 1`）或视频模式（`[sp, #0xd] == 2`）时，核验 `buf[15] == 0xA5` 后放行至原厂 `0x10162BDE` 继续校验尼康原厂内置记忆标签 `Tag 0x1018 == 0`、`PID 0x4523 == 1` 及 16-bit 镜头 ID 匹配；若唤醒在纯回放模式（`[sp, #0xd] == 0`），返回 `0` 暂缓恢复且**保留 `buf[15] == 0xA5` 不消耗**，待用户半按快门切回拍摄模式时立即恢复焦点 |
| **Hook 3** | **`0x10162C2A`**<br>`BuildSavedFocusRestoreCmd` (`0x10162C1A`) | `4779801c`<br>(`ldrb r7, [r0, #5]; adds r0, #2`) | `cbf687bd` | **`tramp_consume_standby_token` (`0x1002E73C`)**：在 `Step 0x07` 实际提取 `buf[2..6]` 组装 `11` 字节镜头对焦恢复指令包 `Cmd 0x48`（`0x1007B85A`）的精确时刻，执行 `strb r5, [r0, #15]` 将 `buf[15]` 清零消费，随后重放原指令回跳 `0x10162C2E` |
| **Hook 4** | **`0x10162D24`**<br>`ClearFocusRecallAndSlotBuf` (`0x10162D24`) | `fe49c86a`<br>(`ldr r1, =0xC18D4110; ldr r0, [r1, #0x2c]`) | `cbf612bd` | **`tramp_clear_standby_token` (`0x1002E74C`)**：在开机带电拧下镜头热拔插（`0x10136C1E`）及镜头通信错误中止（`0x10138E3E`）时同步清零 `buf[15] = 0`，确保带电重装镜头不会触发过期焦点恢复 |

### 4.1 原厂兼容与安全边界保障

1. **尼康原厂自带断电记忆镜头零冲突（`Tag 0x1018` 守卫保留）**：`Hook 2` 放行后统一汇入原厂 `0x10162BDE` 检查 `[sp, #0x1c]`（镜头能力标签 `Tag 0x1018`）。对于固件原生支持镜头内部 NVRAM 保焦的尼康原厂 Z 镜头（`Tag 0x1018 != 0`），原厂尾部自动让位给镜头自身恢复机制，绝不重复发送冲突指令；
2. **更换不同镜头零误触发**：原厂 `0x10162BF6..0x10162C10` 严格比对当前挂载镜头的 16-bit ID 与 `buf[0..1]`，休眠期间更换其他镜头唤醒时自动拒绝旧焦点步数；
3. **回放审片延迟恢复无损衔接**：待机期间按回放键（Playback）唤醒相机查看照片时，`[sp, #0xd] == 0` 使镜头暂不抢占动作但保留 `buf[15] = 0xA5`；一旦半按快门返回拍照或视频取景，焦点自动恢复至休眠前精确步数。

---

## 5. 多层自动化验证与物理真机闭环证据

1. **Unicorn 原生指令集全链路矩阵验证（[evidence/probe_modified26_native_result.json](evidence/probe_modified26_native_result.json)，`status = PASS`）**：
   - 通过 `Modified25` / `Modified24` / `Modified23` / `Stock C3.80` 四重负例二进制拒绝门禁；
   - 通过 **`13` 组** `SavePowerOffFocusPos` 保存钩子矩阵用例（覆盖 `PID 0x4523 == 0` 原厂一致性、回放与预休眠 `[0xC18D4159] == 0` 捕获、镜头协议 `v1/v3` 方向字节分支、`5 × 2 ms` 状态等待重试，以及 `[0xC28073B0 + 0x24] == 0` 二次断电非破坏性保护）；
   - 通过 **`14` 组** `ML_LENS` 待机唤醒门控、令牌消费/清除与端到端闭环用例（实测模拟焦点步数 `100,000` 经 `SavePowerOffFocusPos -> IPC_Case02 -> Step 0x0A -> Step 0x07` 完整生成 `11` 字节 `Cmd 0x48` 恢复载荷 `a0860100ff3f0000000000` 并原子清零 `buf[15]`，同时完整保留 `437` 组 RAW 管线、`26 + 12` 组 VGC 红光隔离及 `648` 项 36 语言字符串零回归）；
2. **`z6-qemu` 整机 RTOS 双阶段探针验证（[evidence/qemu_modified26_result.json](evidence/qemu_modified26_result.json)，`ok = true`）**：
   - 冷启动实测 `PID 0x4523 == 0`、`[0xC18D4138] == 0xC24E2B94`，在线核验 `0x1002E650` 洞穴首部（`44f223504cf27031c1f2150145f2a412`）、4 处 `LensInfo.c` 跳板及 4 处未改动的 `"F_LENS"` 原厂指令字完全匹配，RTOS 运行期 `PID 0x4523` 读写切换与红光网格 `5,109` 纯红像素无回归；
3. **刷写器安全审计与物理 Nikon Z6 真机验收（[evidence/modified26_updater_audit.json](evidence/modified26_updater_audit.json)，`ok = true`）**：
   - 通过 **`9` 项**单模块升级文件预检（含 `Stock / Modified22 / Modified23 / Modified24 <-> Modified26` 双向升级回退及 `2` 项损坏 CRC / 错误文件名拒绝）与 **`5` 项**离线扇区擦写调度检查；
   - **物理 Nikon Z6 真机搭载唯卓仕 Z 卡口镜头实测通过**：开启「设定菜单 -> 保存对焦位置」后，无论机身待机超时自动休眠再半按快门唤醒、切入回放审片再返回拍摄，还是物理开关机重启，合焦距离标尺与实际星点焦点均稳定锁死在休眠前精确位置；后续一键手动对焦书签召回扩展规划已收入 [TODO_NEW_CAMERA_ASTRO_FEATURES.md](TODO_NEW_CAMERA_ASTRO_FEATURES.md)（`TODO-04`）。
