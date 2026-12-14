# GNOME Miracast MICE (`gnome-miracast-mice`) — MS-MICE Wireless Display for GNOME Quick Settings

**English** | [简体中文](README.zh-CN.md)

> [!IMPORTANT]
> **AI-Developed Project Notice**
>
> This project is **purely AI-developed** (from MS-MICE protocol debugging, DTLS media encryption, and WFD LPCM audio injection to the GNOME Shell Quick Settings extension, all implemented and verified on real hardware with AI).
>
> **The author has limited time and cannot provide 1-on-1 technical support or guarantee prompt issue responses.**
> If you encounter issues or need to adapt it to another receiver:
> 1. Read [`docs/pitfalls-and-notes.md`](docs/pitfalls-and-notes.md) first (it documents every major real-hardware pitfall we hit and solved);
> 2. Collect your service logs (`journalctl --user -u micecast.service -n 200`);
> 3. **Feed this repository, the `docs/` notes, and your logs directly to your AI coding assistant to troubleshoot and fix**;
> 4. Pull Requests for bug fixes and new device compatibility are very welcome!

## Features

- **Native GNOME 45–48 Quick Settings Integration**: Lives alongside Wi-Fi & Bluetooth in the top-right panel, with a native modal dialog for 8-digit PIN entry and automatic English / Chinese UI based on your system locale.
- **Full MS-MICE Encrypted Pipeline**: Supports `SESSION_REQUEST` → `DTLS 1.2 (AES-GCM)` → `PIN_CHALLENGE` → `SOURCE_READY` → reverse `RTSP M1–M7` → standard empty-body `M16` keep-alive → whole-packet DTLS application-data RTP encapsulation → clean `TEARDOWN` + `STOP_PROJECTION (0x02)` disconnect.
- **Multi-Display Source & Live Extend ↔ Mirror Hot-Switching**:
  - Choose between a **Virtual Display (recommended)** or any physical monitor (`Display 1`, `Display 2`, … dynamically queried from `org.gnome.Mutter.DisplayConfig`);
  - When connected via Virtual Display, switch live between **Extend** and **Mirror** without disconnecting or re-entering the PIN.
- **Dynamic Receiver-Backed Resolutions & Custom Input**:
  - Automatically decodes and caches each receiver's M3 `wfd2_video_formats` capability bitmap so the menu only lists modes actually supported by the receiver;
  - Supports **Auto**, picking from supported modes, or entering a custom `WxH@FPS` & bitrate (kbps).
- **Zero-Dependency Local Discovery + Saved Devices**: Built-in pure-Python UDP mDNS (`_display._tcp.local`) discovery with optional `avahi-browse` fallback and manual IP entry for networks that block mDNS multicast.
- **VA-API Hardware Encoding & WFD LPCM System Audio**:
  - Auto-detects Linux VA-API (`vah264enc`) when available and safely falls back to `x264enc`;
  - Built-in MPEG-TS PMT patcher + WFD LPCM (`stream_type=0x83`, `PID 0x1100`, `A0 06 00 11`) injector for receivers that only support `LPCM 00000002 00`, plus AAC support when advertised.

## Limitations & Known Boundaries

Please review these limitations before installing:

1. **GNOME Wayland Only**:
   - Supports **GNOME Shell 45–48 (Wayland / Mutter)** only. Strongly relies on `org.gnome.Mutter.ScreenCast` and `org.gnome.Mutter.DisplayConfig` D-Bus APIs; **KDE Plasma, Hyprland, Sway, and X11 are not supported**.
2. **MS-MICE (Infrastructure LAN) Only — No Wi-Fi Direct (P2P)**:
   - Implements Miracast over Infrastructure (TCP 7250 + reverse RTSP TCP 7236 + UDP RTP) over a reachable LAN / enterprise network. **Wi-Fi Direct P2P is not implemented.** Your firewall must allow the receiver to connect back to TCP port `7236`.
3. **Tested Receiver Scope**:
   - Verified end-to-end on enterprise MS-MICE receivers supporting **8-digit PIN + DTLS 1.2 AES-GCM + whole-packet DTLS RTP + WFD LPCM** (e.g., Reflector/AirScreen-class stacks).
   - Other TVs, projectors, or PIN-less / plaintext receivers may have RTSP or encryption quirks requiring minor adaptation.
4. **Audio & Hardware Encoding**:
   - LPCM streaming captures your default output sink's `.monitor` via `parec` at fixed `48 kHz / 16-bit / stereo` (no per-app audio routing yet).
   - Hardware encoding auto-enables only when both `/dev/dri/renderD*` and GStreamer's `vah264enc` are present; NVIDIA GPUs or systems without VA-API GStreamer plugins automatically fall back to software `x264enc`.
5. **Latency & Feature Scope**:
   - End-to-end latency is largely bounded by the receiver's internal MPEG-TS jitter/decoder buffer (~1–1.5 s, comparable to Windows on the same link) — fine for presentations, desktop work, and video, **not suitable for competitive low-latency gaming**.
   - **HDCP 2.x** (DRM-protected content) and **UIBC** (touch/keyboard back-channel) are not implemented.
   - Live hot-switching applies to Extend ↔ Mirror in Virtual Display mode; changing resolution, audio toggle, or switching to a physical monitor takes effect on the next connection.
   - On Wayland, first-time GNOME Shell extension installation requires logging out and back in once.

## Quick Install

### Prerequisites
- GNOME Shell 45 / 46 / 47 / 48 (Wayland / Mutter)
- `gcc`, `libssl-dev` (OpenSSL 3.x), `python3`, `python3-dbus`, `python3-gi`
- `gstreamer1.0-tools` (with `pipewiresrc`, `vah264enc` or `x264enc`, `mpegtsmux`, `rtpmp2tpay`)
- `parec` (`pulseaudio-utils`)

### Install
```bash
bash scripts/install.sh
```
This script will:
1. Compile `engine/` → `build/mice-engine`;
2. Install and start the user systemd D-Bus service (`systemctl --user enable --now micecast.service`);
3. Symlink and enable the GNOME Shell extension `micecast@local` (log out and back in once on Wayland to load it in the top-right Quick Settings menu).

## Documentation

- [`docs/architecture.md`](docs/architecture.md) ([简体中文](docs/architecture.zh-CN.md)): Three-layer architecture (C engine / D-Bus daemon / GNOME Shell extension)
- [`docs/pitfalls-and-notes.md`](docs/pitfalls-and-notes.md) ([简体中文](docs/pitfalls-and-notes.zh-CN.md)): Real-hardware pitfalls and protocol field notes (30 s timeout fix, PipeWire `path=` vs `target-object=` webcam fallback, CEA/VESA bitmaps, WFD LPCM `0x07` PES header length, clean disconnect, Mutter hot-switching)

## License & Acknowledgments

Released under the [MIT License](LICENSE).

All code in this repository is written independently without copying third-party GPL or proprietary code. Protocol design and debugging benefited from public specifications and open-source community research:
- Microsoft open specifications `[MS-MICE]` and `[MS-WFDPE]`
- Wi-Fi Alliance `Miracast® Specification v2.3`
- Open-source Miracast / MS-MICE / Mutter ScreenCast community notes and projects (`ext-miracast`, `gnome-network-displays`, `castaway`, `luch`, `mira`, etc.)
