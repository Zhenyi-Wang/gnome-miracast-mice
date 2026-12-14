# 真机踩坑录与协议实战经验（Pitfalls & Field Notes）

[English](pitfalls-and-notes.md) | **简体中文**

本文档记录我们在真机（支持 8 位 PIN + DTLS 1.2 + WFD LPCM 的 MS-MICE 投屏接收器、GNOME 47/48 Wayland、PipeWire 1.4.2、GStreamer 1.26.2）联调过程中实际踩过并彻底定位的硬坑。遇到问题时，建议把本文件与日志一并交给 AI 排查。

---

## 1. MS-MICE 媒体加密：`[MS-MICE]` 规范没写清楚 RTP 怎么加密
- **现象**：DTLS 1.2 握手与 PIN 验证全部通过，RTSP M1–M7 全绿，但明文 RTP 发过去大屏黑屏。
- **真相**：MS-MICE 3.2.5.7 只说“All RTP packets MUST be encrypted using the DTLS Encryption Key”，但未写明帧格式。真机实测验证：**每条完整 RTP 包（含 12B 头 + 7×188B TS = 1328B）直接通过同一条已握手的 OpenSSL `SSL` 对象 `SSL_write`，封装为 1 条独立的 DTLS application-data record（ContentType=23）发往 Sink 的 UDP `client_port`**，接收器可正常解密出画。
- **注意**：严禁复制或跨线程共享活着的 DTLS write state，否则 GCM nonce / record sequence number 复用会直接导致解密失败。

## 2. 约 30 秒必断线（原以为是“每 10MB 断线”）
- **现象**：推流 28–30 秒后，Sink 突然发 `TEARDOWN` 或直接断开 RTSP 与 TCP 7250。
- **根因**：此前 M16 keepalive 发了非标准 body `wfd_ping\r\n`，Sink 虽然回了 `200 OK`，但**没有重置它的 `Session: ...;timeout=30` 计时器**，导致 30 秒准时掐断。
- **解法**：按 Miracast v2.3 §6.4.16 发送 **空 body 的 `GET_PARAMETER`**（带 `CSeq:` 和 `Session:`，不带 `Content-Type`/`Content-Length`/body），间隔设 10 秒。实测立刻跨过 30 秒，稳定连播 120s+ / 130MB+ 零断线。

## 3. GNOME Wayland + PipeWire 1.4.2：`pipewiresrc target-object=<node_id>` 静默连上摄像头报 `-22`
- **现象**：Mutter ScreenCast 正常返回 PipeWire 节点 `id=95`（`media.class=Stream/Output/Video`），但 `gst-launch-1.0 pipewiresrc target-object=95` 在约束分辨率 `1024x768` 时报 `error set output format: -22 (Invalid argument)`。
- **根因**：`PipeWireStreamAdded` 给的是 **`object.id`**，而 PipeWire 1.4.2 的 `target-object` 匹配的是 **`object.serial`**（例如 `370`）或 `node.name`。传 `95` 找不到对应 serial，`pipewiresrc` **静默回退连接了系统默认视频源（USB 摄像头 `YUY2 1280x720 10/1`）**，摄像头不支持 `1024x768` 才报 `-22`！
- **解法**：使用 **`pipewiresrc path=<object.id>`**（或先从 `pw-cli info <id>` 查出 `object.serial` 再传给 `target-object=`）。无需走 `xdg-desktop-portal` 弹窗，也不需要 `fd=`。

## 4. Mutter ScreenCast 必须保持 D-Bus 会话存活 + 静止桌面防断流
- **坑 A**：创建 `org.gnome.Mutter.ScreenCast` 会话的进程一旦退出或关闭 D-Bus 连接，Mutter 会立刻销毁 PipeWire 节点，导致 `pipewiresrc` EOS。必须由常驻守护进程保活 `Session`。
- **坑 B**：Mutter 是 damage-driven（画面不动不出帧），必须在 `pipewiresrc` 加 `do-timestamp=true keepalive-time=1000` 并配合下游 `videorate`，防止静止桌面断流。

## 5. CEA / VESA 位序混淆导致黑屏
- **现象**：误把 CEA `bit 5`（`0x000000000020`）当成 `1920x1080@60`，声明后大屏黑屏。
- **正确位序**（Miracast v2.3 Table 34）：
  - CEA `bit 5` (`0x0020`) = `1280x720 p30`
  - CEA `bit 6` (`0x0040`) = `1280x720 p60`
  - CEA `bit 7` (`0x0080`) = `1920x1080 p30`
  - CEA `bit 8` (`0x0100`) = `1920x1080 p60`
- **教训**：绝不手写十六进制魔数，必须由 M3 解码后的 `(table, bit)` 通过 `1ULL << bit` 自动生成 M4 位图，且只推设备 M3 实际置位的模式。

## 6. 画面卡顿、跳帧与编码画质
- **坑 A（20ms 轮询阻塞媒体转发）**：如果 RTSP 循环的 `select()` 只监听 RTSP TCP socket、靠 20ms 超时轮询去读本地 UDP 媒体口且单轮上限 64 包，大 I 帧会被拆成多轮等待，造成严重抖动与丢包。**解法**：`select()` 同时监听 RTSP fd 与 UDP 媒体 fd（0ms 立即唤醒），单轮上限提至 512 包。
- **坑 B（软编单核 + `leaky` 队列狂丢帧）**：`x264enc` 在 `option-string=slices=1` 单核软编 `1680x1050` 时稍慢于实时，若上游加了 `queue max-size-buffers=1 leaky=downstream` 会疯狂丢帧。**解法**：优先启用 AMD/Intel VA-API 硬编（`vapostproc ! vah264enc rate-control=cbr b-frames=0`）并移除 `leaky` 丢帧队列。
- **坑 C（`vbv-buf-capacity=100` 毁画质不降延迟）**：这台接收器 M3 声明 `microsoft_latency_management_capability: none`，约 1s 播放缓冲在接收器内部（与 Windows 同等）；强压 `x264enc vbv-buf-capacity=100` 无法降延迟，反而把 I 帧压成马赛克。

## 7. WFD LPCM 音频无声：GStreamer PMT 填充与 `PES_header_data_length` 1 字节错位
- **背景**：许多企业投屏盒在 M3 `wfd2_audio_codecs` 中**只声明 `LPCM 00000002 00`（不支持 AAC）**，而 GStreamer 默认没有 WFD LPCM (`stream_type=0x83`, `A0 06 00 11`) 打包插件。
- **坑 A（GStreamer PMT 尾部对齐）**：GStreamer `mpegtsmux` 把 PMT 放在 188B TS 包的**最末尾**，前面用超长的 Adaptation Field (`0xFF` stuffing) 填满，直接往 PMT 尾部追加 9 字节 `83 f1 00 f0 04 83 02 46 3f` 会因空间不足失败。**解法**：将 Adaptation Field 长度减 9 字节，把 PMT section 左移 9 字节再追加并重算 MPEG-2 CRC32。
- **坑 B（`PES_header_data_length` 必须包含 2 字节 stuffing）**：Miracast v2.3 §4.2.2 规定 WFD LPCM PES 头在 5 字节 PTS 后有 2 字节 `0xFF 0xFF` stuffing，紧接着才是 4 字节 WFD Private Header `A0 06 00 11`。这 2 字节 stuffing **计入 `PES_header_data_length`**，因此该字段必须是 **`0x07`**（不是 `0x05`！写成 `0x05` 会导致接收器把 `FF FF A0 06` 当成 Private Header 而静默丢弃全部音频帧）。

## 8. 关于延迟与 Wi-Fi Direct 对比
- 在同一台设备、同一网络下重启进 Windows 对比，`Win + K` 的延迟与本工具基本一致，说明剩余延迟主要来自接收器本身的 MPEG-TS 解码缓冲。
- Linux 下本机无线后端为 `iwd 3.8`（缺乏完善的 P2P 管理），如无明确收益不建议为了 Wi-Fi Direct 替换系统无线后端。

## 9. 断开后大屏定格最后一帧、热切镜像失败与 GNOME 菜单溢出
- **断开后大屏卡死最后一帧**：只发 RTSP `TEARDOWN rtsp://localhost/wfd1.0` 且立刻关闭连接不够。必须使用 `wfd_presentation_URL`（`rtsp://<my_ip>/wfd1.0/streamid=0`）发 RTSP `TEARDOWN` 并短暂等待响应，随后在 MS-MICE TCP 7250 通道上发送经过同一 DTLS 会话加密的 **`STOP_PROJECTION (0x02)`**（含 `Friendly Name TLV` + `Source ID TLV`），再 `shutdown(fd, SHUT_WR)` 等待 flush，大屏才会立即退出回到待机界面。
- **Mutter `ApplyMonitorsConfig` 热切镜像**：同一逻辑显示器内的物理屏与虚拟屏必须具备相同分辨率（如将 `2560x1600` 内屏临时匹配切换到 `1920x1080` 再与 `Meta-0 (1920x1080)` 合并）；切回扩展或断开时自动恢复内屏原生模式与缩放比例。
- **GNOME 48 Quick Settings 扩展避坑**：
  1. 在 `PopupMenuItem.activate` 回调栈内同步调用 `removeAll()` 会触发 `Object PopupMenuItem has been already disposed` 并丢弃点击事件；必须通过 `GLib.idle_add` 延迟合并重建，且连接中打开菜单不要触发会异步销毁菜单的 mDNS 重绘。
  2. Quick Settings 菜单内容需包裹在限高 `St.ScrollView`（`max-height: 360px` + `vscrollbar_policy: AUTOMATIC`）内，避免子菜单展开超出屏幕后无法滚动。
