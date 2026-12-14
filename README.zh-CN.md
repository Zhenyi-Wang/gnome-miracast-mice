# GNOME Miracast MICE (`gnome-miracast-mice`) — GNOME 右上角控制中心 MS-MICE 无线投屏

[English](README.md) | **简体中文**

> [!IMPORTANT]
> **纯 AI 开发声明 / AI-Developed Project Notice**
>
> 本项目由 **纯 AI 辅助/主导开发**（从 MS-MICE 协议逆向排雷、DTLS 媒体加密、WFD LPCM 音频注入到 GNOME Shell 控制中心扩展均在 AI 协同下完成并真机验证）。
>
> **作者本人精力与底层排障能力有限，无法为各位用户提供一对一技术支持或保证及时响应 Issue。**
> 如果你在使用或适配自己设备时遇到问题，请务必按以下步骤自助解决：
> 1. 先阅读本仓库的 [`docs/pitfalls-and-notes.zh-CN.md`](docs/pitfalls-and-notes.zh-CN.md)（汇总了大量已踩过的真机硬坑与协议细节）；
> 2. 收集你的运行日志（`journalctl --user -u micecast.service -n 200`）；
> 3. **把本仓库代码、[`docs/`](docs/) 目录下的文档和你的报错日志直接发给你常用的 AI 助手，让 AI 帮你定位与修复**；
> 4. 如果你成功修复或适配了新设备，非常欢迎直接提交 Pull Request！

## 特性

- **双语界面自动适配**：GNOME 控制中心扩展与后台服务根据系统语言自动切换中文 / 英文界面。
- **原生集成 GNOME 45–48 右上角控制中心（Quick Settings）**：与 Wi-Fi / 蓝牙同级入口，原生弹出 8 位 PIN 输入框，全程无需终端。
- **完整的 MS-MICE 安全投屏链路**：支持局域网/企业网有线与无线网络下的 `SESSION_REQUEST` → `DTLS 1.2 (AES-GCM)` → `PIN_CHALLENGE` → `SOURCE_READY` → 反向 `RTSP M1–M7` → 标准空 body `M16` 长连心跳 → 每包一条 DTLS application-data 记录封装的加密 RTP。
- **多屏选择 + 虚拟扩展屏 + 不断线热切**：
  - 连接前可在菜单直接选择 **虚拟扩展屏（推荐）** 或任意物理显示器（`屏幕 1`、`屏幕 2`…，经 `org.gnome.Mutter.DisplayConfig` 动态枚举）；
  - 使用虚拟扩展屏连接后，支持在控制中心菜单一键 **实时热切「扩展 ↔ 镜像」**，无需断线、无需重输 PIN。
- **动态分辨率 / 帧率选择 + 自定义输入**：
  - 自动解码设备 M3 `wfd2_video_formats` 能力位图并持久化缓存，菜单只展示设备实际支持的渐进式分辨率/帧率；
  - 支持 `自动`、设备支持列表选择、以及手动填写任意 `宽x高@帧率` 与视频码率（kbps）。
- **AMD/Intel VA-API 硬件编码 + 0ms 事件驱动媒体转发**：自动探测 `/dev/dri/renderD128` 启用 `vah264enc`，无硬编时自动回退 `x264enc`。
- **WFD LPCM 系统音频同步**：内置轻量级 MPEG-TS PMT 补丁与 WFD LPCM (`stream_type=0x83`, `PID 0x1100`, `A0 06 00 11`) 注入器，兼容仅支持 `LPCM 00000002 00` 的企业投屏盒，同时支持支持 AAC 的接收器。

## 当前限制与已知边界（Limitations）

在使用前请务必了解以下明确限制，避免无效折腾：

1. **仅限 GNOME Wayland 桌面**：
   - 仅支持 **GNOME Shell 45–48（Wayland / Mutter）**；强依赖 `org.gnome.Mutter.ScreenCast` 与 `org.gnome.Mutter.DisplayConfig` D-Bus 接口，**不支持 KDE Plasma、Hyprland、Sway 或纯 X11**。
2. **仅支持局域网 MS-MICE，不支持 Wi-Fi Direct (P2P)**：
   - 仅实现 Miracast over Infrastructure（局域网/企业网 TCP 7250 + RTSP 7236 + UDP RTP）；**不实现 Wi-Fi Direct P2P 直连**。电脑与投屏接收器必须在同一互通的局域网内，且防火墙允许目标回连本机 TCP `7236` 端口。
3. **真机验证设备范围有限**：
   - 目前仅在支持 **8 位数字 PIN + DTLS 1.2 AES-GCM + 整包 DTLS RTP + WFD LPCM** 的常见企业级 MS-MICE 接收器固件（如 Reflector/AirScreen 协议栈）上完成完整真机验证。
   - 其他品牌电视/投影仪/无 PIN 明文接收器（如部分三星、LG、微软无线显示适配器）在 RTSP 扩展头、DTLS 加密或音频封装上可能存在差异，需自行测试适配。
4. **音频与硬件编码限制**：
   - 仅支持 LPCM 的设备固定走 `48kHz / 16-bit / 2ch` WFD LPCM（通过 `parec` 采集系统默认输出设备的 `.monitor`），暂不支持单应用音频隔离或独立音量控制。
   - 硬件编码目前仅自动适配 Linux VA-API（检测到 `/dev/dri/renderD*` 与 `vah264enc` 插件时启用）；NVIDIA 显卡或未安装 VA-API GStreamer 插件时会自动安全回退软件 `x264enc`（高分辨率下 CPU 占用较高）。
5. **延迟与功能边界**：
   - 端到端延迟主要受接收器自身解码/JitterBuffer 缓冲制约（实测约 1–1.5 秒，与 Windows 同链路基本一致），适合办公演示与观影，**不适合高实时性动作/FPS 游戏**。
   - 暂不支持 **HDCP 2.x**（受 DRM 保护的流媒体）与 **UIBC**（大屏反向触控/键鼠回传）。
   - 连接中仅支持虚拟扩展屏的 **扩展 ↔ 镜像** 热切换；修改分辨率/帧率、音频开关或切换物理屏需断开后下次连接生效。
   - Wayland 会话首次安装 GNOME 扩展后，需**注销并重新登录一次**才能在右上角控制中心显示。

## 快速安装与启用

### 依赖要求
- GNOME Shell 45 / 46 / 47 / 48（Wayland / Mutter）
- `gcc`, `libssl-dev` (OpenSSL 3.x), `python3`, `python3-dbus`, `python3-gi`
- `gstreamer1.0-tools`（含 `pipewiresrc`, `vah264enc` 或 `x264enc`, `mpegtsmux`, `rtpmp2tpay`）
- `parec` (`pulseaudio-utils`)、`avahi-browse`（可选，用于局域网 mDNS 自动发现）

### 一键安装
```bash
bash scripts/install.sh
```
安装脚本会自动完成：
1. 编译 `engine/` → `build/mice-engine`；
2. 安装并启动用户级 D-Bus 守护进程 `systemctl --user enable --now micecast.service`；
3. 安装并启用 GNOME Shell 扩展 `micecast@local`（Wayland 下如未立即出现，注销重新登录一次即可在右上角控制中心看到 **「无线投屏」**）。

## 文档与经验沉淀

- [`docs/architecture.zh-CN.md`](docs/architecture.zh-CN.md)：三层解耦架构说明（C 引擎 / D-Bus 守护进程 / GNOME Shell 扩展）
- [`docs/pitfalls-and-notes.zh-CN.md`](docs/pitfalls-and-notes.zh-CN.md)：真机踩坑录（30s 断线、PipeWire 静默连摄像头、CEA/VESA 位序、WFD LPCM `0x07` 字节错位、断开退出与热切等完整排雷记录）

## 开源许可与致谢

本项目采用 [MIT License](LICENSE) 开源。

本项目全部代码均独立编写，未拷贝第三方 GPL/专有代码；在协议研究与实现过程中参考了以下公开规范与开源社区的协议分析思路，特此致谢：
- Microsoft 公开规范 `[MS-MICE]` (Miracast over Infrastructure Connection Establishment Protocol) 与 `[MS-WFDPE]`
- Wi-Fi Alliance 公开规范 `Miracast® Specification v2.3`
- 开源社区关于 Miracast / MS-MICE / Mutter ScreenCast 的公开讨论与项目经验（包括 `ext-miracast`、`gnome-network-displays`、`castaway`、`luch`、`mira` 等）
