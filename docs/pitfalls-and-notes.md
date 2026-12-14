# Real-Hardware Pitfalls & Protocol Field Notes

**English** | [简体中文](pitfalls-and-notes.zh-CN.md)

This document records the concrete protocol, PipeWire, GStreamer, and GNOME Shell pitfalls encountered and resolved during end-to-end real-hardware testing (MS-MICE receivers with 8-digit PIN + DTLS 1.2 + WFD LPCM, GNOME 47/48 Wayland, PipeWire 1.4.2, GStreamer 1.26.2). When troubleshooting on another receiver, share this document alongside your logs with an AI assistant.

---

## 1. MS-MICE Media Encryption: Whole-Packet DTLS Records
- **Symptom**: DTLS 1.2 handshake, PIN challenge, and RTSP M1–M7 all succeed, but sending plaintext RTP results in a black screen.
- **Root Cause**: `[MS-MICE]` §3.2.5.7 requires encrypting RTP using the DTLS key without spelling out the framing. Real-hardware testing confirmed that **each full RTP datagram (12B header + 7×188B TS = 1328B) must be encrypted via `SSL_write()` on the same negotiated DTLS `SSL` object into a single DTLS application-data record (`ContentType=23`)** and sent to the sink's UDP `client_port`.
- **Rule**: Never fork or share a live DTLS write state across threads/processes; reusing GCM nonces or record sequence numbers breaks decryption immediately.

## 2. ~30-Second Forced Disconnects
- **Symptom**: Streaming stops reliably at ~28–30 seconds with a sink `TEARDOWN` or dropped TCP connections.
- **Root Cause**: Sending a non-standard `wfd_ping` body inside `GET_PARAMETER` returned `200 OK` on the receiver but **did not reset its `Session: ...;timeout=30` timer**.
- **Fix**: Send a **standard empty-body Miracast v2.3 §6.4.16 M16 `GET_PARAMETER`** carrying `CSeq:` and `Session:` (no `Content-Type`, `Content-Length`, or body) every 10 seconds.

## 3. PipeWire 1.4.2 + Mutter ScreenCast: `target-object=<node_id>` Silently Falls Back to Webcam (`-22`)
- **Symptom**: Mutter ScreenCast creates PipeWire node `id=95`, yet `pipewiresrc target-object=95` fails with `error set output format: -22 (Invalid argument)` when constraining resolution.
- **Root Cause**: `PipeWireStreamAdded` emits **`object.id`**, whereas `pipewiresrc`'s `target-object` matches **`object.serial`** or `node.name`. Passing `object.id` misses the Mutter node and **silently falls back to the default video source (USB webcam `YUY2 1280x720 10/1`)**, which rejects arbitrary target resolutions.
- **Fix**: Use **`pipewiresrc path=<object.id>`** (or resolve `object.serial` via `pw-cli info <id>`). No `xdg-desktop-portal` dialog or `fd=` is required when talking directly to `org.gnome.Mutter.ScreenCast`.

## 4. Mutter Session Lifetime & Still-Desktop Keepalive
- **Session lifetime**: The D-Bus connection owning the `org.gnome.Mutter.ScreenCast.Session` must stay alive for the entire stream; exiting destroys the PipeWire node immediately.
- **Damage-driven frames**: Mutter only emits frames on screen damage. Always combine `pipewiresrc do-timestamp=true keepalive-time=1000` with downstream `videorate` so still desktops do not stall MPEG-TS PCR or encoders.

## 5. CEA / VESA Bitmap Index Mismatches
- Per Miracast v2.3 Table 34: CEA `bit 5` (`0x20`) is `1280x720p30`, `bit 6` (`0x40`) is `1280x720p60`, `bit 7` (`0x80`) is `1920x1080p30`, and `bit 8` (`0x100`) is `1920x1080p60`.
- Always parse M3 bitmaps and generate M4 hex masks programmatically (`1ULL << bit`) instead of hand-coding magic hex strings.

## 6. Stuttering, Frame Drops & Encoding Latency
- **Event-driven relay**: Polling UDP media packets on a 20 ms RTSP `select()` timeout with a 64-packet batch cap fragments large I-frames across multiple 20 ms ticks. Always include the local UDP relay fd in the same `select()` loop (0 ms wakeup) and drain up to 512 packets per cycle.
- **Hardware encoding + no `leaky` queue**: Single-slice software `x264enc` paired with `queue max-size-buffers=1 leaky=downstream` aggressively drops desktop frames under motion. Prefer VA-API (`vapostproc ! vah264enc rate-control=cbr b-frames=0`) when available and avoid `leaky` drop queues.
- **Do not starve VBV**: Receivers advertising `microsoft_latency_management_capability: none` hold ~1 s of internal playback buffering regardless of sender VBV; shrinking `x264enc vbv-buf-capacity` to 100 ms ruins I-frame text clarity without lowering latency.

## 7. WFD LPCM Audio Silence: PMT Padding & `PES_header_data_length` Off-by-2
- Many enterprise receivers only advertise `LPCM 00000002 00` (no AAC), and standard GStreamer lacks a WFD LPCM (`stream_type=0x83`, `A0 06 00 11`) packetizer.
- **GStreamer PMT tail-packing**: `mpegtsmux` places the PMT section at the very end of the 188-byte TS packet preceded by a long adaptation field (`0xFF` stuffing). To append the 9-byte WFD LPCM descriptor (`83 f1 00 f0 04 83 02 46 3f`), shrink the adaptation field by 9 bytes, `memmove` the PMT left by 9 bytes, append the descriptor, and recompute MPEG-2 CRC32.
- **`PES_header_data_length` MUST be `0x07`**: Per Miracast v2.3 §4.2.2, the 2 stuffing bytes (`0xFF 0xFF`) following the 5-byte PTS belong to the PES optional header before the 4-byte WFD private header (`A0 06 00 11`). Setting `PES_header_data_length = 0x05` shifts the private header by 2 bytes (`FF FF A0 06`), causing the receiver to silently drop every audio frame.

## 8. Clean Disconnect, Mutter Hot-Switch & GNOME 48 Quick Settings
- **Frozen last frame on disconnect**: Send RTSP `TEARDOWN` using the negotiated `wfd_presentation_URL` (`rtsp://<local_ip>/wfd1.0/streamid=0`), briefly wait for the response, and then transmit an encrypted MS-MICE **`STOP_PROJECTION (0x02)`** (Friendly Name + Source ID TLVs) over TCP 7250 followed by `shutdown(fd, SHUT_WR)` and a short drain sleep so the receiver exits cleanly to standby.
- **Mutter `ApplyMonitorsConfig` mirroring**: All monitors inside one logical monitor must share identical logical dimensions. Before mirroring, save the primary monitor's native mode & scale and temporarily switch it to match the virtual display's resolution (e.g., `1920x1080`), restoring the native mode/scale on switching back to Extend or disconnecting.
- **GNOME 48 Quick Settings UI**:
  - Defer `removeAll()` menu rebuilds via `GLib.idle_add` outside `PopupMenuItem.activate` stacks to avoid `Object PopupMenuItem has been already disposed`.
  - Avoid nesting `PopupSubMenuMenuItem` inside an outer `St.ScrollView` (its inner scroll view swallows wheel events); use flat accordion headers overriding `activate()` without calling `super.activate()` inside a single `St.ScrollView` with `overlay_scrollbars: false`.
