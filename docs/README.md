# Nikon Z6 C3.80 文档索引 (Documentation Index)

> 🌐 **语言 / Language**: **简体中文** | **[English](README_EN.md)** · 🏠 [返回项目主页](../README.md)

本项目文档分为 **核心技术专题**、**测试与证据固化**、**固件下载与构建说明** 以及 **历史版本演进记录** 四大部分。

---

## 1. 核心技术专题 (Core Architecture)

| 专题文档 | 主要内容 | 覆盖功能 |
| :--- | :--- | :--- |
| **[01_ASTRO_RAW_AND_CONCENTRIC_RINGS.md](01_ASTRO_RAW_AND_CONCENTRIC_RINGS.md)** | 前端 ISP 空间校正绕过与同心彩圈消除机制 | 14 处 RAW 与硬件位打包钩子，4 通道 Q12 增益固定 4096 单位增益，消除 FFT 0.228 cyc/DN 周期性梳齿 |
| **[02_STAR_EATER_AND_DARK_CURRENT.md](02_STAR_EATER_AND_DARK_CURRENT.md)** | 空间滤波旁路与暗电流完全保留 | 旁路 `0x100C2654/7C/90` 3 处邻域热点过滤，无损压缩与未压缩下均完整保留原始热像素与极弱星点光子 |
| **[03_UI_SWITCH_AND_COLOR_SPACE_ARCHITECTURE.md](03_UI_SWITCH_AND_COLOR_SPACE_ARCHITECTURE.md)** | 借壳菜单接管与三开关正交属性架构 | 借用「色空间」`PID 0x0526`、「信息显示」`PID 0x1111` 并协同「保存对焦位置」`PID 0x4523`，锁定 `PID 0x130A = 0 (sRGB)` 与 `DISP` 黑底亮字 |
| **[04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER.md](04_EXTENDED_SHUTTER_AND_INTERVAL_TIMER.md)** | M 档 600 秒长曝光与曝光后纯等待间隔定时器 | M 档扩充 60"~600" 慢门档位，重构间隔拍摄完成回调，动态预测结束时刻 |
| **[NIGHT_VISION_RED_DISPLAY_ARCHITECTURE.md](NIGHT_VISION_RED_DISPLAY_ARCHITECTURE.md)** | 机内夜视红光显示与 VGC 通道隔离架构 | 基于 Z8 `d11` 暖色显示逆向，拦截 VGC 通道 1（`0x20144000` LCD+EVF）CSC 与硬件网格实现纯红夜视，实拍 RAW/JPEG 与外接 HDMI 零污染 |
| **[STANDBY_FOCUS_RETENTION_ARCHITECTURE.md](STANDBY_FOCUS_RETENTION_ARCHITECTURE.md)** | Z 卡口线控镜头待机与切模式保焦架构 | 剖析 `"ML_LENS"` `IPC_Case02` 待机恢复拦截根因，以 `PID 0x4523` / `PID 0x460B` 单周期令牌 `0xA5` 与 4 处 `LensInfo.c` 跳板实现跨待机/回放无损保焦 |

---

## 2. 证据与验证 (Evidence & Catalog)

- **待机保焦与整机正式版固化验证（`Modified26`）**：原生 ARM/Thumb 全链路探针 **[evidence/probe_modified26_native_result.json](evidence/probe_modified26_native_result.json)**（`13` 组断电/待机保存钩子、`14` 组 `ML_LENS` 待机唤醒/令牌消费/清除与 `Cmd 0x48` 端到端闭环、26+12 组 VGC 红光隔离、648 项 36 语言 UI 文本及 437 组 RAW 分类管线）、刷写器安全审计 **[evidence/modified26_updater_audit.json](evidence/modified26_updater_audit.json)**（9 项跨版本文件检查与 5 项扇区调度检查）与整机 QEMU 双阶段实证 **[evidence/qemu_modified26_result.json](evidence/qemu_modified26_result.json)**（`PID 0x4523` RTOS 读写切换、4 处 `LensInfo.c` 跳板、`F_LENS` 原厂一致性及 `RedGridDiffPx=5109`）。
- **夜视红光与整机正式版固化验证（`Modified24`）**：原生 ARM/Thumb 全矩阵探针 **[evidence/probe_modified24_native_result.json](evidence/probe_modified24_native_result.json)**（26 组 VGC 通道 CSC 隔离、12 组硬件网格掩码、648 项 36 语言 UI 文本及 437 组 RAW 分类管线）、刷写器安全审计 **[evidence/modified24_updater_audit.json](evidence/modified24_updater_audit.json)**（7 项文件检查与 5 项扇区调度检查）与整机 QEMU 帧缓冲实证 **[evidence/qemu_modified24_result.json](evidence/qemu_modified24_result.json)**（`MenuCSC=0x3000`、`GridOn=0x030000d8`、`RedGridDiffPx=5109`）。
- **[MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18.md](MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18.md)**：未压缩直通 RAW 硬件位打包修复（`0x100A34D0 -> 0x1002DB5C`）、437 组 Unicorn 分类矩阵与真机 `5s` / `60s` 9 张 NEF 逐像素闭环验证报告（附固化证据 **[evidence/m23_audit_metrics.json](evidence/m23_audit_metrics.json)**、**[evidence/probe_modified23_native_result.json](evidence/probe_modified23_native_result.json)** 与 **[evidence/modified23_updater_audit.json](evidence/modified23_updater_audit.json)**）。
- **[MODIFIED22_REAL_NEF_AUDIT_2026-11-17.md](MODIFIED22_REAL_NEF_AUDIT_2026-11-17.md)**：首版公开基线真机 18 张平场/暗场/偏置 NEF 逐像素审计报告（附固化证据 **[evidence/m22_audit_metrics.json](evidence/m22_audit_metrics.json)** 与 **[evidence/baseline112.json](evidence/baseline112.json)**）。
- **[images/modified22_real_camera_verification.png](images/modified22_real_camera_verification.png)**：真实相机实拍（`Astro RAW` vs `Standard`）平场直方图与傅里叶梳状纹抑制对比图。
- **[SAMPLE_EVIDENCE_CATALOG.json](SAMPLE_EVIDENCE_CATALOG.json)**：全量 130 个实机样本文件的元数据、SHA-256 与频谱测量指标。

---

## 3. 免 Python 一键合成与构建指南 (One-Click Patchers & Build Guide)

- **免 Python 一键本地合成（推荐）**：本仓库与 GitHub Releases 不直接分发原厂/修改版固件二进制。请先从尼康官网下载 `Z_6_0380.bin`，再使用 **[GitHub Releases (`v3.80-modified26`)](https://github.com/sedirk/nikon-z-astro-firmware/releases/tag/v3.80-modified26)** 中的 Windows 独立向导 **`Nikon-Z6-C380-Astro-OneClick-Patcher.exe`** 或仓库根目录离线网页版 **[`Nikon-Z6-C380-Astro-OneClick-Patcher.html`](../Nikon-Z6-C380-Astro-OneClick-Patcher.html)**（Windows 亦可双击 [`Start-Windows-OneClick-Patcher.bat`](../Start-Windows-OneClick-Patcher.bat)）一键离线合成 `EG162080.BIN` 及原厂回退固件。
- **[TOOLS.md](TOOLS.md)**：免 Python 一键合成工具、Python 标准库构建器（`python tools/build_modified26.py --stock <Z_6_0380.bin> --zip`）及仓库卫生门禁完整说明。

---

## 4. 版本更新日志与后续路线图 (Changelog & Roadmap)

- **[CHANGELOG.md](CHANGELOG.md)**：**正式发布更新日志与历次原型迭代记录**（汇总历次正式发布版本说明及早期实验阶段演进脉络）。
- **[TODO_NEW_CAMERA_ASTRO_FEATURES.md](TODO_NEW_CAMERA_ASTRO_FEATURES.md)**：**新机身原厂天文特性移植统一 TODO 路线图**（系统规划从 Z8 / Z9 / Zf / Z6III / Z5II 向初代 Z6 移植星光视图、`400%` 点对点放大、肩屏长曝倒计时与 `900"` 慢门、一键对焦书签召回、对焦环软锁止与红光专属超低亮度等 7 大模块）。
- **[NEXT_STEPS.md](NEXT_STEPS.md)**：**前序三大优先课题闭环归档**：
  - **P1（长曝未压缩直通 RAW 硬件位打包）**、**P2（机内夜视红光显示模式）** 与 **P3（Z 卡口线控镜头待机与切模式保焦）** 均已完成真机实测闭环并完整集成于当前正式版 **`Modified26`**（详见 [MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18.md](MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18.md)、[NIGHT_VISION_RED_DISPLAY_ARCHITECTURE.md](NIGHT_VISION_RED_DISPLAY_ARCHITECTURE.md)、[STANDBY_FOCUS_RETENTION_ARCHITECTURE.md](STANDBY_FOCUS_RETENTION_ARCHITECTURE.md) 及前序排查档案 [STANDBY_FOCUS_LOSS_INVESTIGATION.md](STANDBY_FOCUS_LOSS_INVESTIGATION.md)）。
- **[PROJECT_GOALS.md](PROJECT_GOALS.md)** 与 **[SOURCES.md](SOURCES.md)**：项目总体工程目标、验收准则与外部研究文献索引。
- 早期原型阶段的专题备忘与离线审查档案保留在本目录下的 `MODIFIED*.md` 与 `RAW_*.md` 文件中。

> [!NOTE]
> 历史研究档案中提及的 `outputs/`、`analysis/`、`references/` 及 `work/` 目录属于机台实验归档产物，已由 `.gitignore` 排除，不包含在公开 Git 仓库中。最终用户请使用免 Python 一键合成工具或 `tools/build_modified26.py` 基于官方 `Z_6_0380.bin` 在本地生成生产固件。
