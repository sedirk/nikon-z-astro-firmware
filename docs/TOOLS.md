# 工具与构建说明 (Tools & Build Guide)

> 🌐 **语言 / Language**: **简体中文** | **[English](TOOLS_EN.md)** · 🏠 [返回项目主页](../README.md)

本仓库的核心固件构建、容器解包与仓库卫生校验工具均基于 **Python 3.10+ 标准库**编写，在项目根目录下即可直接运行，不连接相机、不直接刷写硬件，亦不在 Git 源码库中捆绑原厂二进制或第三方预计算密钥表。

> [!TIP]
> **免 Python 零门槛方案（推荐普通用户）**：为遵守固件著作权边界，本仓库与 GitHub Releases **不直接分发任何 `.bin` / `.BIN` 固件本体**。普通用户无需安装 Python，只需从尼康官网下载官方 `Z_6_0380.bin`，然后直接双击仓库根目录的离线单文件网页合成器 **[`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html)**（或双击 [`Start-Windows-OneClick-Patcher.bat`](../Start-Windows-OneClick-Patcher.bat)，或从 **[GitHub Releases (`v3.80-modified26`)](https://github.com/sedirk/nikon-z-astro-firmware/releases/tag/v3.80-modified26)** 下载独立窗口程序 **`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`**），1 秒即可在本地离线合成并多重校验 `EG162080.BIN`。

---

## 1. 免 Python 一键图形合成工具（面向所有摄影师）

本仓库提供两套共享同一份精简补丁载荷（`117` 处 `Modified26` 补丁、子集标记 `112` 处 `Modified24` 补丁及 `511` 处零填充偏移图）的零依赖本地合成器，输出逐字节 100% 一致：

| 一键工具形态 | 获取位置与大小 | SHA-256 校验值 | 适用平台与特点 |
| :--- | :--- | :--- | :--- |
| **`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`** | GitHub Releases (`v3.80-modified26`)（`87,040` B） | `7061b1afeabd48bb2ce505079fbcfc7182a2b7046a0960504d54e546f3e56783` | Windows 10/11 原生大字向导（基于系统内置 .NET Framework 4.x 编译），自动扫描「下载 / 桌面」中的 `Z_6_0380.bin`，支持一键直写存储卡并回读校验；支持 `--self-test <Z_6_0380.bin>` 命令行自检 |
| **[`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html)** | 仓库根目录 & GitHub Releases（`67,904` B） | `1dd842040593f881dce42e99b2fa09c83490aa8e542a40d4f38fc8a2aa387ef3` | Windows / macOS / Linux 通用单文件离线网页，双击用任意现代浏览器打开即可拖拽合成，无系统安全拦截提示 |
| **[`Start-Windows-OneClick-Patcher.bat`](../Start-Windows-OneClick-Patcher.bat)** | 仓库根目录 | — | Windows 源码包一键启动器：若已编译 `.exe` 则直接启动，否则调用系统内置 `csc.exe` 1 秒现场编译启动，降级自动打开离线 `.html` |

如需从补丁配方重新生成上述两套一键工具并现场编译自检：

```powershell
python tools/oneclick/build_oneclick_patchers.py
```

---

## 2. Python 命令行可复现构建与完整性校验（面向开发者）

将合法取得的尼康官方 Z6 C3.80 固件文件 `Z_6_0380.bin`（SHA-256: `ff978ffdf77c58c0b861a06e16d432d5886969f3cdd05d62f6c8e82e8a4cea54`）传入独立构建器，即可在本地生成包含增强版、原厂回退版及独立 `verify.py` 的完整刷机目录与确定性 `.zip` 归档：

```powershell
# 标准构建并打包本地确定性 .zip（仅需 Python 3.10+ 标准库）
python tools/build_modified26.py --stock path\to\Z_6_0380.bin --output-dir outputs\Nikon-Z6-C380-Modified26-Astro-Firmware --zip

# 对已生成的固件目录执行独立只读校验（尺寸、SHA-256、CRC-16/XMODEM、全部 117 处补丁机器码不变量）
python tools/build_modified26.py --verify outputs\Nikon-Z6-C380-Modified26-Astro-Firmware
```

若本地已安装反汇编校验依赖（`pip install capstone`），还可附加 `--rebuild-from-source` 参数，从 `tools/fw/` 下的 Thumb 汇编发射器现场重编译全部补丁指令并与冻结的 [`patches/z6-c380-modified26-astro-raw-red-srgb-focus-600s.json`](../patches/z6-c380-modified26-astro-raw-red-srgb-focus-600s.json) 逐字节比对：

```powershell
python tools/build_modified26.py --stock path\to\Z_6_0380.bin --rebuild-from-source --force
```

---

## 3. 核心公共模块说明

| 脚本路径 | 依赖要求 | 功能说明 |
| :--- | :--- | :--- |
| [`tools/oneclick/build_oneclick_patchers.py`](../tools/oneclick/build_oneclick_patchers.py) | Python 3.10+ 标准库（Windows 可选系统内置 `csc.exe`） | 从冻结补丁配方与零偏移样本提取压缩载荷，可复现生成根目录单文件离线网页合成器 [`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html)、嵌入式 C# 源码 [`tools/oneclick/NikonZ6AstroPatcherWin.cs`](../tools/oneclick/NikonZ6AstroPatcherWin.cs) 及 Windows 独立一键工具 `.exe` |
| [`tools/build_modified26.py`](../tools/build_modified26.py) | Python 3.10+ 标准库（`--rebuild-from-source` 可选 `capstone`） | 解包官方 `Z_6_0380.bin`、核验 ROM 属性表槽位（含 `PID 0x0526`、`PID 0x1111`、`PID 0x130A`、`PID 0x4523`、`PID 0x460B`）、注入 117 处补丁跨度（14 处直通 RAW / 硬件位打包钩子、`PID 0x0526` 无感菜单、7 处 `PID 0x1111` VGC 通道 1 夜视红光钩子、5 处 `PID 0x4523` `"ML_LENS"` 待机保焦钩子、曝光后间隔与 `60"~600"` 扩展慢门）、重算 CRC-16/XMODEM（`0xdd4d`）、执行反向回退字节恒等证明，并原子化生成 `01_MODIFIED26/EG162080.BIN`、`02_STOCK_C380_ROLLBACK/EG162080.BIN` 及本地确定性 `.zip` |
| [`tools/fw/z6_focus_standby_v3.py`](../tools/fw/z6_focus_standby_v3.py) / [`z6_night_vision_red.py`](../tools/fw/z6_night_vision_red.py) / [`prepare_modified26_lab.py`](../tools/fw/prepare_modified26_lab.py) | Python 3.10+ 标准库, `capstone` | 从源码级 Thumb 发射器生成待机保焦洞穴（`0x1002E650`）、夜视红光洞穴（`0x1002E1B0`）、36 语言字符串池与整机 117 处编辑，并执行指令边界、分支目标与代码洞容量静态审计 |
| [`tools/fw/package_modified26_kit.py`](../tools/fw/package_modified26_kit.py) / [`verify_modified26_kit.py`](../tools/fw/verify_modified26_kit.py) | Python 3.10+ 标准库 | 多槽位（2/3/4/5/8 槽）研究刷机目录封装与离线多维不变量独立核验工具 |
| [`tools/fw/probe_modified26_native.py`](../tools/fw/probe_modified26_native.py) | `unicorn`, `capstone`, `numpy`（本地存在 `samples/` 时可选 `rawpy`） | 在纯净克隆上仅凭 `Z_6_0380.bin` 执行全量原生指令级探针（13 组待机保存钩子、14 组 `ML_LENS` 待机唤醒/消费/清除与 `Cmd 0x48` 端到端闭环、26 组 VGC 通道 CSC 隔离、12 组硬件网格掩码、648 项 36 语言 UI 字符串覆盖、437 组 RAW 分类管线矩阵、28 组 `0x100A34D0` 寄存器守恒及 24.5 MP 软件位打包核验） |
| [`tools/fw/probe_modified26_updater.py`](../tools/fw/probe_modified26_updater.py) / [`qemu_modified26_probe.py`](../tools/fw/qemu_modified26_probe.py) | `unicorn` / WSL `z6-qemu` | 离线执行机身单模块升级文件检查（9 项升级/回退/损坏拒绝）与 5 项刷写扇区调度检查；以及整机 QEMU 双阶段（RTOS `PID 0x4523` 读写切换、4 处 `LensInfo.c` 跳板、`F_LENS` 原厂一致性与红光网格帧缓冲）自动化探针 |
| [`tools/fw/z6_c380_container.py`](../tools/fw/z6_c380_container.py) | Python 3.10+ 标准库 | 基于 [`tools/fw/z6_c380_zero_samples.json`](../tools/fw/z6_c380_zero_samples.json) 中的结构性零填充偏移图（生成树差分恢复算法），在运行期从用户提供的 `Z_6_0380.bin` 动态恢复三张 256 字节 XOR 掩码表（列、行、块）并解出主模块 `eg1620_038000.bi` |
| [`tools/verify_repo_hygiene.py`](../tools/verify_repo_hygiene.py) | Python 3.10+ 标准库 + `git` | 公开仓库自动化门禁：检查 `.gitignore` 跟踪合规性、禁止目录/扩展名、单文件体积上限、隐私路径脱敏、UTF-8/JSON 完整性、Markdown 相对链接可达性、LaTeX 转义规范、证据-文档数值一致性及（`--check-history`）Git 历史树纯洁性 |
| [`tools/analyze_z6.py`](../tools/analyze_z6.py) | Python 3.10+ 标准库 | 静态解析官方 `Z_6_0380.bin`，基于 `z6_c380_container.py` 解出 `firmware/decoded/` 模块并生成本地静态分析摘要 |
| [`tools/evidence/build_sample_catalog.py`](../tools/evidence/build_sample_catalog.py) | `numpy`, `rawpy` | 在本地具备 `samples/` 原始 NEF 归档的实验环境中重新生成全量 130 张样片台账 [`docs/SAMPLE_EVIDENCE_CATALOG.json`](../docs/SAMPLE_EVIDENCE_CATALOG.json) |
| [`tools/evidence/build_m23_audit_metrics.py`](../tools/evidence/build_m23_audit_metrics.py) | `numpy`, `rawpy` | 在本地具备 `samples/` 原始 NEF 归档的实验环境中重新计算 [`docs/evidence/m23_audit_metrics.json`](../docs/evidence/m23_audit_metrics.json) 全画幅 `packed-14` 核验、行带连续性、冻结 112 热像素与帧差读噪指标 |

仓库卫生与证据一致性自检命令：

```powershell
python tools/verify_repo_hygiene.py --check-history
```

---

## 4. 历史发布与研究归档脚本（仅作可复现溯源）

`tools/`、`tools/fw/` 与 `tools/evidence/` 下同时保留了历史正式版可复现脚本（[`tools/build_modified24.py`](../tools/build_modified24.py)、[`tools/build_modified23.py`](../tools/build_modified23.py)、[`tools/build_modified22.py`](../tools/build_modified22.py)、[`tools/evidence/build_m22_audit_metrics.py`](../tools/evidence/build_m22_audit_metrics.py)）及早期原型探索阶段的辅助探测、QEMU/Unicorn 回放脚本（版本演进详见 [`CHANGELOG.md`](CHANGELOG.md)）。

> [!NOTE]
> 早期研究脚本中引用的 `outputs/`、`analysis/`、`references/`、`manifests/` 与 `work/` 目录属于实验机台本地工作缓存与外部文献快照目录，已在 [`.gitignore`](../.gitignore) 与 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) 中排除，不随公开仓库分发；构建与核验当前正式版固件仅需 `tools/build_modified26.py`。
