# 后续优先攻关路线图 (Roadmap & Open Priorities)

> 🌐 **语言 / Language**: **简体中文** · 🏠 [返回项目主页](../README.md) | **[文档索引](README.md)** | **[更新日志 (Changelog)](CHANGELOG.md)**

## 1. 当前优先任务状态总览

当前正式版固件 **`Modified26`（`v3.80-modified26`）** 已完成同心彩圈抑制、通道增益加成归零（`1.0000×`）、暗电流与单像素星点保留、全快门无损压缩 / 未压缩 `packed-14` 等价直通、`PID 0x0526` / `PID 0x1111` / `PID 0x4523` 三开关正交协同、VGC 通道 1（背面 LCD + OLED EVF）纯红护眼夜视显示、原生 Z 卡口线控镜头待机休眠与切回放无损保焦、M 档 `60"~600"` 扩展慢门及曝光后纯等待间隔拍摄的真机闭环验收。前序三大核心攻关课题已全部收口：

| 优先级 | 课题名称 | 当前状态 | 核心结论摘要 | 关联报告 / 证据 |
| :---: | :--- | :--- | :--- | :--- |
| **P1** | **1. 长曝未压缩直通 RAW 硬件位打包修复** | **已真机闭环集成** | 通过 `0x100A34D0 -> 0x1002DB5C`（`tramp_a34d0`）恢复前端 `format=3`（`16-bit LE`）输入的无损硬件 `14-bit`（`42,920,960` B）/ `12-bit`（`36,780,160` B）线性位打包；真机 `5s` 与 `60s` 共 9 张 NEF 实拍与 `LibRaw 0.22.2` 逐像素 `0` 差异、预览重叠 `0` | [MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18.md](MODIFIED23_UNCOMPRESSED_ASTRO_RAW_FIX_2026-11-18.md)、[evidence/m23_audit_metrics.json](evidence/m23_audit_metrics.json) |
| **P2** | **2. 夜视红光模式（Night Vision Red Display）** | **已真机闭环集成** | 逆向提取 Z8 `d11` 暖色显示架构，在 Z6 VGC 通道 1（`0x20144000` 背面 LCD + OLED EVF）实现 `Mode 2A LumaRed`（`0x201454F0 = 0x00003000`）与硬件网格纯红掩码（`0x20145618` `G=0, B=0`），借用设定菜单「信息显示」（`PID 0x1111`）并锁定 `DISP` 黑底亮字；RAW/JPEG/HDMI 零污染 | [NIGHT_VISION_RED_DISPLAY_ARCHITECTURE.md](NIGHT_VISION_RED_DISPLAY_ARCHITECTURE.md)、[evidence/probe_modified24_native_result.json](evidence/probe_modified24_native_result.json)、[evidence/qemu_modified24_result.json](evidence/qemu_modified24_result.json) |
| **P3** | **3. 对焦位置待机记忆（Standby Focus Retention）** | **已真机闭环发布 (`v3.80-modified26`)** | 查明原生 Z 卡口镜头均走 `"ML_LENS"` 电源表且 `IPC_Case02` 置 `[0xC18D4158]=1` 硬拦截恢复；通过 `LensInfo.c` 4 处跳板（`0x10162CA0`、`0x10162BCE`、`0x10162C2A`、`0x10162D24`）+ `Free Hole B`（`0x1002E650`）洞穴联动原生「保存对焦位置」（`PID 0x4523`）与 `PID 0x460B` 单周期令牌 `buf[15]=0xA5`，通过 Unicorn `13+14` 组、QEMU 与唯卓仕真机闭环 | [STANDBY_FOCUS_RETENTION_ARCHITECTURE.md](STANDBY_FOCUS_RETENTION_ARCHITECTURE.md)、[evidence/probe_modified26_native_result.json](evidence/probe_modified26_native_result.json)、[evidence/qemu_modified26_result.json](evidence/qemu_modified26_result.json) |

---

## 2. 下一阶段扩展路线图：移植新机身（Z8 / Z9 / Zf / Z6III / Z5II）原厂天文功能

随着初代 Z6 基础 RAW 科学直通、夜视红光、600s 慢门与待机保焦在 `Modified26` 全面收口，后续功能演进已统一整编为独立中英文 TODO 路线图文档 **[TODO_NEW_CAMERA_ASTRO_FEATURES.md](TODO_NEW_CAMERA_ASTRO_FEATURES.md)**（英文版 **[TODO_NEW_CAMERA_ASTRO_FEATURES_EN.md](TODO_NEW_CAMERA_ASTRO_FEATURES_EN.md)**），分三梯队推进：

1. **第一梯队（高确定性、纯 ARM 控制流与 UI 增强）**：
   - **`TODO-01`**：星光视图（Starlight View `d10`，极限暗场实时取景增亮至 `-9 EV` 级并对焦峰值适配）；
   - **`TODO-02`**：实时取景 **`400%`（超点对点）** 星点放大档位、放大自动峰值对焦与最大光圈实时取景（`a12` / `a13`）；
   - **`TODO-03`**：长曝光肩屏（Top OLED）与取景器实时剩余秒数倒计时，并扩展 M 档慢门至 **`720"` / `900"`（15 分钟，`d7`）**。
2. **第二梯队（依托 `Modified26` `LensInfo.c` 保焦基础设施）**：
   - **`TODO-04`**：自定义按键一键保存 / 一键召回无穷远手动合焦书签（Focus Position Bookmark & Recall）；
   - **`TODO-05`**：手动对焦环软锁止（防误触）与自定义线性对焦环行程映射。
3. **第三梯队（深层显示调光与跨处理器边界评估）**：
   - **`TODO-06`**：红光夜视模式自动联动专属超低屏幕/EVF 背光档位（`eDSID 0x027d`）；
   - **`TODO-07`**：天文防震超长曝光延迟（`5s` / `10s`，扩展 `d5`）及 `RX62N` IBIS 协处理器像素位移边界可行性评估。

---

## 3. 历史阶段档案指引

历次固件正式发布与早期原型迭代记录已独立归档至 **[CHANGELOG.md](CHANGELOG.md)**，单轮专项审查与实拍报告保留在 `docs/MODIFIED*.md` 与 `docs/RAW_*.md` 中供技术溯源。
