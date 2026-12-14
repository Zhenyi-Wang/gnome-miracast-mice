# MiceCast Architecture

**English** | [简体中文](architecture.zh-CN.md)

MiceCast uses a clean three-layer architecture separating protocol transport/media, GNOME session management, and Shell UI:

```
┌──────────────────────────────────────────────────────────┐
│  GNOME Shell Extension (micecast@local, ESM JS)          │
│  Quick Settings Toggle + Scrollable Menu + Modal Dialogs │
│  · Auto-discovered (mDNS) & saved display list           │
│  · Display source selector (Virtual / Display 1 / 2...)  │
│  · Dynamic receiver-supported resolutions + custom input │
│  · Audio switch / Live Extend↔Mirror / 8-digit PIN modal │
└──────────────────────────┬───────────────────────────────┘
                           │ Session D-Bus (org.micecast.Service)
┌──────────────────────────▼───────────────────────────────┐
│  User Daemon (daemon/micecast_daemon.py, systemd --user) │
│  · Mutter DisplayConfig monitor enum & live hot-switch   │
│  · Mutter ScreenCast session lifecycle (PipeWire node)   │
│  · Pure-Python UDP mDNS + ~/.config/micecast/config.json │
│  · M3 capability decoding/caching & engine supervision   │
└──────────────────────────┬───────────────────────────────┘
                           │ Subprocess + EVENT:* + PIN file
┌──────────────────────────▼───────────────────────────────┐
│  Core Engine (engine/mice_engine.c -> build/mice-engine) │
│  · MS-MICE TCP 7250 (SESSION_REQUEST / DTLS1.2 / PIN)    │
│  · Reverse RTSP TCP 7236 (M1–M7 + empty-body M16)        │
│  · 0ms select() event-driven DTLS RTP media relay        │
│  · WFD LPCM MPEG-TS injector (PMT 0x83 + PES 0xBD)       │
│  · GStreamer pipeline (pipewiresrc → VA-API/x264 → TS)   │
└──────────────────────────────────────────────────────────┘
```

## Session D-Bus API (`org.micecast.Service`)

- `GetStateJson(scan_mdns: bool) -> string`: Returns full state, devices, monitors, and dynamically computed supported resolutions.
- `Connect(ip: string, device_name: string)`: Creates a Mutter ScreenCast session and launches `mice-engine`.
- `SubmitPin(pin: string)`: Passes the 8-digit PIN via a temporary file deleted immediately on read.
- `SetDisplayMode(mode: "extend" | "mirror")`: Hot-switches display layout via `org.gnome.Mutter.DisplayConfig.ApplyMonitorsConfig` without tearing down the cast session.
- `UpdatePrefs(target_screen, resolution, audio, bitrate)`: Persists preferences and recalculates available resolutions.
- `Disconnect()`: Sends `SIGTERM` to `mice-engine`, which transmits RTSP `TEARDOWN` + encrypted MS-MICE `STOP_PROJECTION (0x02)` and cleanly tears down GStreamer, `parec`, and ScreenCast.
