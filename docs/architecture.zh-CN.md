# MiceCast 架构说明

[English](architecture.md) | **简体中文**

MiceCast 采用三层解耦设计，确保底层协议引擎、桌面会话管理与 UI 各自独立，便于后续独立升级或替换底层引擎。

```
┌──────────────────────────────────────────────────────────┐
│  GNOME Shell Extension (micecast@local, ESM JS)          │
│  右上角 Quick Settings 快捷开关 + 下拉菜单 + 原生弹窗       │
│  · 设备列表 / 添加 IP                                     │
│  · 画面源选择 (虚拟扩展屏 / 屏幕1 / 屏幕2...)              │
│  · 动态分辨率列表 (基于设备M3/屏幕实际支持) + 自定义输入     │
│  · 音频开关 / 连接中热切 扩展↔镜像 / 原生 8位 PIN 弹窗      │
└──────────────────────────┬───────────────────────────────┘
                           │ Session D-Bus (org.micecast.Service)
┌──────────────────────────▼───────────────────────────────┐
│  User Daemon (daemon/micecast_daemon.py, systemd --user) │
│  · Mutter DisplayConfig 枚举物理屏与模式 / 热切镜像与扩展    │
│  · Mutter ScreenCast 创建并保活 PipeWire 视频节点           │
│  · avahi-browse 发现设备 + ~/.config/micecast/config.json │
│  · 解码 M3 位图缓存设备实际支持分辨率 / 管理 engine 生命周期 │
└──────────────────────────┬───────────────────────────────┘
                           │ Process + EVENT:* stdout + PIN file
┌──────────────────────────▼───────────────────────────────┐
│  Core Engine (engine/mice_engine.c -> build/mice-engine) │
│  · MS-MICE TCP 7250 (SESSION_REQUEST / DTLS1.2 / PIN)    │
│  · Reverse RTSP TCP 7236 (M1–M7 + 标准空 body M16)        │
│  · 0ms select 事件驱动 DTLS 整包 RTP 加密中继              │
│  · WFD LPCM MPEG-TS 注入器 (PMT 0x83 + PES 0xBD + parec)  │
│  · GStreamer 子进程 (pipewiresrc → vah264enc/x264 → TS)   │
└──────────────────────────────────────────────────────────┘
```

## 关键接口（Session D-Bus `org.micecast.Service`）

- `GetStateJson(scan_mdns: bool) -> string`：返回当前状态、设备列表、物理/虚拟屏列表及动态计算的可用分辨率列表。
- `Connect(ip: string, device_name: string)`：建立 ScreenCast 会话并拉起 `mice-engine`。
- `SubmitPin(pin: string)`：写入临时 PIN 文件，引擎读取后立刻删除。
- `SetDisplayMode(mode: "extend" | "mirror")`：通过 `org.gnome.Mutter.DisplayConfig.ApplyMonitorsConfig` 不断线热切换显示布局。
- `UpdatePrefs(target_screen, resolution, audio, bitrate)`：保存偏好并实时更新可选分辨率列表。
- `Disconnect()`：向 `mice-engine` 发 `SIGTERM`，发送 RTSP `TEARDOWN` 并清理 GStreamer / `parec` / ScreenCast 会话。
