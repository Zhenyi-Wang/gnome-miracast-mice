#!/usr/bin/env python3
"""MiceCast Session D-Bus Daemon (org.micecast.Service).

Manages:
- MS-MICE device discovery (mDNS _display._tcp) + saved devices & cached M3 capabilities
- Dynamic physical monitor & supported mode enumeration via Mutter DisplayConfig
- Mutter ScreenCast session lifecycle (RecordMonitor / RecordVirtual)
- Live Mirror <-> Extend switching without disconnecting (DisplayConfig.ApplyMonitorsConfig)
- mice-engine lifecycle, structured EVENT parsing, and PIN handoff
"""

import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

BUS_NAME = "org.micecast.Service"
OBJ_PATH = "/org/micecast/Service"
IFACE = "org.micecast.Service"

SC_BUS = "org.gnome.Mutter.ScreenCast"
SC_PATH = "/org/gnome/Mutter/ScreenCast"
DC_BUS = "org.gnome.Mutter.DisplayConfig"
DC_PATH = "/org/gnome/Mutter/DisplayConfig"

CONFIG_DIR = Path.home() / ".config" / "micecast"
CONFIG_FILE = CONFIG_DIR / "config.json"


def _is_zh_locale() -> bool:
    for key in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        val = os.environ.get(key, "").lower()
        if val:
            return val.startswith("zh")
    return False


IS_ZH = _is_zh_locale()


def _tr(zh: str, en: str) -> str:
    return zh if IS_ZH else en

# Miracast v2.3 Table 34 (CEA) & Table 35 (VESA) progressive modes
CEA_MODES = {
    0: (640, 480, 60),
    1: (720, 480, 60),
    3: (720, 576, 50),
    5: (1280, 720, 30),
    6: (1280, 720, 60),
    7: (1920, 1080, 30),
    8: (1920, 1080, 60),
    10: (1280, 720, 25),
    11: (1280, 720, 50),
    12: (1920, 1080, 25),
    13: (1920, 1080, 50),
    15: (1280, 720, 24),
    16: (1920, 1080, 24),
}

VESA_MODES = {
    0: (800, 600, 30),
    1: (800, 600, 60),
    2: (1024, 768, 30),
    3: (1024, 768, 60),
    4: (1152, 864, 30),
    5: (1152, 864, 60),
    6: (1280, 768, 30),
    7: (1280, 768, 60),
    8: (1280, 800, 30),
    9: (1280, 800, 60),
    10: (1360, 768, 30),
    11: (1360, 768, 60),
    12: (1366, 768, 30),
    13: (1366, 768, 60),
    14: (1280, 1024, 30),
    15: (1280, 1024, 60),
    16: (1400, 1050, 30),
    17: (1400, 1050, 60),
    18: (1440, 900, 30),
    19: (1440, 900, 60),
    20: (1600, 900, 30),
    21: (1600, 900, 60),
    22: (1600, 1200, 30),
    23: (1600, 1200, 60),
    24: (1680, 1024, 30),
    25: (1680, 1024, 60),
    26: (1680, 1050, 30),
    27: (1680, 1050, 60),
    28: (1920, 1200, 30),
    29: (1920, 1200, 60),
}


def decode_wfd_modes(cea_mask: int, vesa_mask: int):
    """Return sorted unique list of 'WxH@FPS' strings supported by M3 bitmaps."""
    seen = set()
    modes = []
    for bit, (w, h, fps) in CEA_MODES.items():
        if cea_mask & (1 << bit):
            seen.add((w, h, fps))
    for bit, (w, h, fps) in VESA_MODES.items():
        if vesa_mask & (1 << bit):
            seen.add((w, h, fps))
    for w, h, fps in sorted(seen, key=lambda x: (x[0] * x[1], x[2]), reverse=True):
        modes.append(f"{w}x{h}@{fps}")
    return modes


def locate_engine_bin() -> str:
    env = os.environ.get("MICECAST_ENGINE_BIN")
    if env and os.access(env, os.X_OK):
        return env
    here = Path(__file__).resolve().parent.parent
    cands = [
        here / "build" / "mice-engine",
        Path.home() / ".local" / "bin" / "mice-engine",
        Path("/usr/local/bin/mice-engine"),
    ]
    for c in cands:
        if c.exists() and os.access(c, os.X_OK):
            return str(c)
    return str(here / "build" / "mice-engine")


def locate_gst_launch() -> str:
    env = os.environ.get("MSMICE_GST_BIN")
    if env and os.access(env, os.X_OK):
        return env
    import shutil
    found = shutil.which("gst-launch-1.0")
    if found:
        return found
    for c in ("/usr/bin/gst-launch-1.0", "/usr/local/bin/gst-launch-1.0"):
        if os.access(c, os.X_OK):
            return c
    return "gst-launch-1.0"


def detect_gst_encoder(gst_launch_bin: str) -> str:
    """Return 'va' only if both a DRI render node and GStreamer vah264enc plugin exist."""
    import glob
    if not glob.glob("/dev/dri/renderD*"):
        return "x264"
    inspect_bin = gst_launch_bin.replace("gst-launch-1.0", "gst-inspect-1.0")
    try:
        r = subprocess.run([inspect_bin, "vah264enc"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
        if r.returncode == 0:
            return "va"
    except Exception:
        pass
    return "x264"


def get_default_audio_monitor() -> str:
    try:
        out = subprocess.run(
            ["pactl", "get-default-sink"],
            capture_output=True, text=True, timeout=2
        ).stdout.strip()
        if out:
            return f"{out}.monitor"
    except Exception:
        pass
    return ""


def load_config():
    default = {
        "devices": [],
        "target_screen": "virtual",
        "resolution": "auto",
        "audio": True,
        "bitrate": 8000,
    }
    if not CONFIG_FILE.exists():
        return default
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        for k, v in default.items():
            data.setdefault(k, v)
        return data
    except Exception:
        return default


def save_config(cfg):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def _video_nodes():
    try:
        out = subprocess.run(["pw-dump"], capture_output=True, text=True, timeout=3).stdout
        data = json.loads(out)
    except Exception:
        return set()
    ids = set()
    for o in data:
        if o.get("type") != "PipeWire:Interface:Node":
            continue
        cls = o.get("info", {}).get("props", {}).get("media.class", "")
        if cls == "Stream/Output/Video":
            ids.add(int(o["id"]))
    return ids


class MiceCastService(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, OBJ_PATH)
        self.bus = bus
        self.cfg = load_config()
        self.lock = threading.Lock()

        self.state = "idle"  # idle | connecting | waiting_pin | connected
        self.device_ip = ""
        self.device_name = ""
        self.active_screen = "virtual"
        self.display_mode = "extend"  # extend | mirror
        self.active_stream = ""
        self.last_error = ""
        self._saved_primary_mode = None  # (conn, mode_id, scale) saved before mirror

        self._sc_session = None
        self._engine_proc = None
        self._pin_file = None
        self._run_dir = None

    @dbus.service.signal(IFACE, signature="s")
    def StateChanged(self, state_json):
        pass

    @dbus.service.signal(IFACE, signature="ss")
    def PinRequired(self, ip, name):
        pass

    def _emit_state(self):
        payload = self._build_state_json()
        GLib.idle_add(self.StateChanged, payload)

    def _query_monitors(self):
        """Enumerate physical monitors + their actual supported modes via Mutter DisplayConfig."""
        monitors_out = []
        try:
            dc = dbus.Interface(self.bus.get_object(DC_BUS, DC_PATH), DC_BUS)
            _serial, monitors, logical_monitors, _props = dc.GetCurrentState()
            for idx, m in enumerate(monitors, start=1):
                spec, modes, props = m
                connector = str(spec[0])
                vendor = str(spec[1])
                product = str(spec[2])
                display_name = str(props.get("display-name", "")) or f"{vendor} {product}".strip() or connector
                is_builtin = bool(props.get("is-builtin", False))

                mode_set = set()
                cur_w, cur_h, cur_fps = 1920, 1080, 60
                for md in modes:
                    _mid, w, h, refresh, _pscale, _scales, mprops = md
                    fps = int(round(float(refresh)))
                    if fps in (24, 25, 30, 50, 60) or fps > 0:
                        mode_set.add((int(w), int(h), fps))
                    if mprops.get("is-current", False):
                        cur_w, cur_h, cur_fps = int(w), int(h), fps

                # Keep clean sorted modes (prefer 60/30fps and practical resolutions)
                sorted_modes = [
                    f"{w}x{h}@{fps}"
                    for (w, h, fps) in sorted(mode_set, key=lambda x: (x[0] * x[1], x[2]), reverse=True)
                ]
                monitors_out.append({
                    "id": connector,
                    "label": _tr(f"屏幕 {idx}: {display_name} ({connector})", f"Display {idx}: {display_name} ({connector})"),
                    "connector": connector,
                    "is_builtin": is_builtin,
                    "is_virtual": connector.startswith("Meta-") or "Virtual" in display_name,
                    "current": f"{cur_w}x{cur_h}@{cur_fps}",
                    "width": cur_w,
                    "height": cur_h,
                    "modes": sorted_modes[:16],
                })
        except Exception:
            pass

        # Filter out transient virtual monitor from physical list; add our virtual option at top
        physical = [m for m in monitors_out if not m["is_virtual"]]
        virtual_entry = {
            "id": "virtual",
            "label": _tr("虚拟扩展屏（推荐，支持热切镜像/扩展）", "Virtual Display (Recommended, supports live Extend/Mirror)"),
            "connector": "virtual",
            "is_builtin": False,
            "is_virtual": True,
            "current": "1920x1080@30",
            "width": 1920,
            "height": 1080,
            "modes": self._get_device_supported_modes(),
        }
        return [virtual_entry] + physical

    def _get_device_supported_modes(self, ip: str = ""):
        target_ip = ip or self.device_ip
        dev = None
        for d in self.cfg.get("devices", []):
            if d["ip"] == target_ip:
                dev = d
                break
        if dev is None and self.cfg.get("devices"):
            dev = self.cfg["devices"][0]
        if dev and (dev.get("cea_mask") or dev.get("vesa_mask")):
            modes = decode_wfd_modes(int(dev.get("cea_mask", 0)), int(dev.get("vesa_mask", 0)))
            if modes:
                return modes
        return ["1920x1080@30", "1680x1050@30", "1280x800@60", "1280x720@60", "1280x720@30", "1024x768@30"]

    def _discover_mdns_devices(self):
        """Discover MS-MICE (_display._tcp.local) devices via pure-Python UDP mDNS + optional avahi-browse."""
        by_ip = {}

        # 1. Pure-Python mDNS (zero external CLI dependency)
        try:
            import socket, struct

            def encode_name(name):
                return b"".join(bytes([len(p)]) + p.encode("utf-8") for p in name.split(".")) + b"\x00"

            def decode_name(buf, off):
                labels = []
                jumped = False
                orig_off = off
                for _ in range(64):
                    if off >= len(buf):
                        break
                    length = buf[off]
                    if length == 0:
                        off += 1
                        break
                    if (length & 0xC0) == 0xC0:
                        if off + 1 >= len(buf):
                            break
                        ptr = ((length & 0x3F) << 8) | buf[off + 1]
                        if not jumped:
                            orig_off = off + 2
                            jumped = True
                        off = ptr
                    else:
                        off += 1
                        labels.append(buf[off:off + length].decode("utf-8", errors="ignore"))
                        off += length
                return ".".join(labels), (orig_off if jumped else off)

            q = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + encode_name("_display._tcp.local") + struct.pack("!HH", 12, 0x8001)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(0.8)
            sock.sendto(q, ("224.0.0.251", 5353))
            deadline = time.time() + 0.8
            srv_hosts = {}
            host_ips = {}
            while time.time() < deadline:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                if len(data) < 12:
                    continue
                _tid, _fl, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
                off = 12
                for _ in range(qd):
                    _, off = decode_name(data, off)
                    off += 4
                for _ in range(an + ns + ar):
                    if off >= len(data):
                        break
                    rname, off = decode_name(data, off)
                    if off + 10 > len(data):
                        break
                    rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                    off += 10
                    rdata_off = off
                    if rtype == 12 and "_display._tcp" in rname.lower():
                        inst, _ = decode_name(data, rdata_off)
                        friendly = inst.split("._display._tcp")[0]
                        srv_hosts.setdefault(inst.lower(), [None, friendly])
                    elif rtype == 33 and rdlen >= 6:
                        target, _ = decode_name(data, rdata_off + 6)
                        friendly = rname.split("._display._tcp")[0]
                        srv_hosts[rname.lower()] = [target.lower(), friendly]
                    elif rtype == 1 and rdlen == 4:
                        ip = ".".join(str(b) for b in data[rdata_off:rdata_off + 4])
                        host_ips[rname.lower()] = ip
                    off += rdlen
            sock.close()
            for _inst, (host, friendly) in srv_hosts.items():
                ip = host_ips.get(host) if host else None
                if ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                    by_ip[ip] = {"ip": ip, "name": friendly or ip, "discovered": True}
        except Exception:
            pass

        # 2. Optional avahi-browse fallback if installed
        try:
            p = subprocess.run(
                ["avahi-browse", "-rt", "-p", "_display._tcp"],
                capture_output=True, text=True, timeout=1.2
            )
            for line in p.stdout.splitlines():
                if not line.startswith("="):
                    continue
                parts = line.split(";")
                if len(parts) >= 8 and parts[2] == "IPv4":
                    name = parts[3].replace("\\032", " ")
                    ip = parts[7]
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) and ip not in by_ip:
                        by_ip[ip] = {"ip": ip, "name": name or ip, "discovered": True}
        except Exception:
            pass
        return list(by_ip.values())

    def _merged_devices(self, scan_mdns=False):
        by_ip = {}
        for d in self.cfg.get("devices", []):
            by_ip[d["ip"]] = dict(d, saved=True)
        if scan_mdns:
            for d in self._discover_mdns_devices():
                if d["ip"] not in by_ip:
                    by_ip[d["ip"]] = dict(d, saved=False)
        return list(by_ip.values())

    def _compute_available_resolutions(self, monitors):
        """Return actual supported resolutions for the currently selected screen & target device."""
        target = self.cfg.get("target_screen", "virtual")
        dev_modes = self._get_device_supported_modes()
        if target == "virtual":
            return dev_modes
        mon = next((m for m in monitors if m["id"] == target), None)
        if not mon:
            return dev_modes
        # Prefer resolutions supported by device (since WFD Sink must accept them),
        # prioritizing those whose aspect ratio or dimensions fit the selected physical screen.
        src_ar = mon["width"] / max(mon["height"], 1)
        def sort_key(s):
            m = re.match(r"(\d+)x(\d+)@(\d+)", s)
            if not m:
                return (999, 0, 0)
            w, h, fps = int(m.group(1)), int(m.group(2)), int(m.group(3))
            ar_diff = abs((w / h) - src_ar) / src_ar
            same_ar = 0 if ar_diff < 0.04 else 1
            return (same_ar, -(w * h), -fps)
        return sorted(dev_modes, key=sort_key)

    def _build_state_json(self, scan_mdns=False):
        monitors = self._query_monitors()
        devices = self._merged_devices(scan_mdns=scan_mdns)
        res_list = self._compute_available_resolutions(monitors)
        return json.dumps({
            "state": self.state,
            "device_ip": self.device_ip,
            "device_name": self.device_name,
            "target_screen": self.cfg.get("target_screen", "virtual"),
            "active_screen": self.active_screen,
            "display_mode": self.display_mode,
            "resolution": self.cfg.get("resolution", "auto"),
            "audio": bool(self.cfg.get("audio", True)),
            "bitrate": int(self.cfg.get("bitrate", 8000)),
            "active_stream": self.active_stream,
            "error": self.last_error,
            "devices": devices,
            "monitors": monitors,
            "supported_resolutions": res_list,
        }, ensure_ascii=False)

    @dbus.service.method(IFACE, in_signature="b", out_signature="s")
    def GetStateJson(self, scan_mdns):
        return self._build_state_json(scan_mdns=bool(scan_mdns))

    @dbus.service.method(IFACE, in_signature="ss", out_signature="s")
    def AddDevice(self, ip, name):
        ip = str(ip).strip()
        name = str(name).strip() or ip
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
            return json.dumps({"ok": False, "error": _tr("无效的 IPv4 地址", "Invalid IPv4 address")})
        with self.lock:
            devs = [d for d in self.cfg.get("devices", []) if d["ip"] != ip]
            devs.insert(0, {"ip": ip, "name": name})
            self.cfg["devices"] = devs
            save_config(self.cfg)
        self._emit_state()
        return json.dumps({"ok": True})

    @dbus.service.method(IFACE, in_signature="s", out_signature="s")
    def RemoveDevice(self, ip):
        ip = str(ip).strip()
        with self.lock:
            self.cfg["devices"] = [d for d in self.cfg.get("devices", []) if d["ip"] != ip]
            save_config(self.cfg)
        self._emit_state()
        return json.dumps({"ok": True})

    @dbus.service.method(IFACE, in_signature="ssbi", out_signature="s")
    def UpdatePrefs(self, target_screen, resolution, audio, bitrate):
        with self.lock:
            if target_screen:
                self.cfg["target_screen"] = str(target_screen)
            if resolution:
                self.cfg["resolution"] = str(resolution)
            self.cfg["audio"] = bool(audio)
            if int(bitrate) >= 500:
                self.cfg["bitrate"] = int(bitrate)
            save_config(self.cfg)
        self._emit_state()
        return json.dumps({"ok": True})

    def _start_screencast(self, target_screen: str):
        sc = dbus.Interface(self.bus.get_object(SC_BUS, SC_PATH), SC_BUS)
        session_path = sc.CreateSession(dbus.Dictionary({}, signature="sv"))
        session = dbus.Interface(
            self.bus.get_object(SC_BUS, session_path),
            "org.gnome.Mutter.ScreenCast.Session"
        )
        if target_screen == "virtual":
            session.RecordVirtual(
                dbus.Dictionary({"is-platform": dbus.Boolean(True), "cursor-mode": dbus.UInt32(1)}, signature="sv")
            )
        else:
            session.RecordMonitor(
                target_screen,
                dbus.Dictionary({"cursor-mode": dbus.UInt32(1)}, signature="sv")
            )
        before = _video_nodes()
        session.Start()
        deadline = time.time() + 5.0
        node_id = None
        while time.time() < deadline:
            diff = _video_nodes() - before
            if diff:
                node_id = max(diff)
                break
            time.sleep(0.15)
        if node_id is None:
            try:
                session.Stop()
            except Exception:
                pass
            raise RuntimeError(_tr("Mutter ScreenCast 未在 PipeWire 中创建视频节点", "Mutter ScreenCast did not expose a PipeWire video node"))
        return session, node_id

    def _cleanup_session(self):
        if self.display_mode == "mirror" and self._saved_primary_mode is not None:
            try:
                self._restore_primary_monitor()
            except Exception:
                pass
        self._saved_primary_mode = None
        proc = self._engine_proc
        self._engine_proc = None
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        sc = self._sc_session
        self._sc_session = None
        if sc is not None:
            try:
                sc.Stop()
            except Exception:
                pass
        if self._pin_file and os.path.exists(self._pin_file):
            try:
                os.remove(self._pin_file)
            except Exception:
                pass
        self._pin_file = None
        if self._run_dir and os.path.isdir(self._run_dir):
            import shutil
            shutil.rmtree(self._run_dir, ignore_errors=True)
        self._run_dir = None

    def _watch_engine(self, proc, ip):
        try:
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if line.startswith("EVENT:WAIT_PIN "):
                    self.state = "waiting_pin"
                    self._emit_state()
                    GLib.idle_add(self.PinRequired, ip, self.device_name or ip)
                elif line.startswith("EVENT:M3_NAME "):
                    fname = line.split("EVENT:M3_NAME ", 1)[1].strip()
                    if fname:
                        with self.lock:
                            for d in self.cfg.get("devices", []):
                                if d["ip"] == ip and (not d.get("name") or d["name"] == ip):
                                    d["name"] = f"{fname} ({ip})"
                                    self.device_name = d["name"]
                            save_config(self.cfg)
                        self._emit_state()
                elif line.startswith("EVENT:M3_VIDEO "):
                    m = re.search(r"cea=0x([0-9a-fA-F]+)\s+vesa=0x([0-9a-fA-F]+)", line)
                    if m:
                        cea = int(m.group(1), 16)
                        vesa = int(m.group(2), 16)
                        with self.lock:
                            updated = False
                            for d in self.cfg.get("devices", []):
                                if d["ip"] == ip:
                                    d["cea_mask"] = cea
                                    d["vesa_mask"] = vesa
                                    updated = True
                            if not updated:
                                self.cfg.setdefault("devices", []).insert(0, {
                                    "ip": ip, "name": self.device_name or ip,
                                    "cea_mask": cea, "vesa_mask": vesa
                                })
                            save_config(self.cfg)
                        self._emit_state()
                elif line.startswith("EVENT:PIN_REJECTED"):
                    self.last_error = _tr("PIN 校验未通过，请重试", "PIN rejected by display, please retry")
                elif line.startswith("EVENT:STREAMING "):
                    self.state = "connected"
                    self.active_stream = line.split("EVENT:STREAMING ", 1)[1].strip()
                    self.last_error = ""
                    self._emit_state()
                elif line.startswith("EVENT:STOPPED "):
                    reason = line.split("EVENT:STOPPED ", 1)[1].strip()
                    if reason not in ("user_disconnect", "sink_teardown", "timeout"):
                        self.last_error = _tr(f"会话结束: {reason}", f"Session ended: {reason}")
        finally:
            rc = proc.wait()
            with self.lock:
                if self._engine_proc is proc:
                    if rc != 0 and not self.last_error:
                        rc_map = {
                            2: _tr("无法连接设备或 DTLS 握手失败", "Failed to connect or DTLS handshake failed"),
                            4: _tr("未输入 PIN 或等待 PIN 超时", "PIN entry timed out or cancelled"),
                            6: _tr("等待设备 PIN 响应超时", "Timed out waiting for PIN response"),
                            8: _tr("PIN 码错误，设备已拒绝", "Incorrect PIN rejected by receiver"),
                            9: _tr("媒体推流进程异常退出", "Media streaming pipeline exited unexpectedly"),
                            10: _tr("RTSP 控制连接中断", "RTSP control connection lost"),
                        }
                        self.last_error = rc_map.get(rc, _tr(f"投屏进程异常退出 (exit={rc})", f"Engine exited unexpectedly (exit={rc})"))
                    self._cleanup_session()
                    self.state = "idle"
                    self.active_stream = ""
                    self._emit_state()

    @dbus.service.method(IFACE, in_signature="ss", out_signature="s")
    def Connect(self, ip, device_name):
        ip = str(ip).strip()
        device_name = str(device_name).strip() or ip
        with self.lock:
            self._cleanup_session()
            self.last_error = ""
            self.device_ip = ip
            self.device_name = device_name
            self.state = "connecting"
            target_screen = self.cfg.get("target_screen", "virtual")
            self.active_screen = target_screen
            self.display_mode = "extend" if target_screen == "virtual" else "mirror"
            self._saved_primary_mode = None
            res = self.cfg.get("resolution", "auto")
            audio = bool(self.cfg.get("audio", True))
            bitrate = int(self.cfg.get("bitrate", 8000))

            try:
                sc_session, node_id = self._start_screencast(target_screen)
                self._sc_session = sc_session
            except Exception as e:
                self.state = "idle"
                self.last_error = _tr(f"屏幕捕获启动失败: {e}", f"Failed to start screen capture: {e}")
                self._emit_state()
                return json.dumps({"ok": False, "error": self.last_error})

            run_dir = tempfile.mkdtemp(prefix="micecast-")
            self._run_dir = run_dir
            self._pin_file = os.path.join(run_dir, "pin")

            gst_bin = locate_gst_launch()
            env = os.environ.copy()
            env["MICE_PIN_FILE"] = self._pin_file
            env["MSMICE_RES"] = res
            env["MSMICE_AUDIO"] = "1" if audio else "0"
            env["MSMICE_BITRATE"] = str(bitrate)
            env["MSMICE_GST_BIN"] = gst_bin
            env["MSMICE_ENC"] = os.environ.get("MSMICE_ENC") or detect_gst_encoder(gst_bin)
            env["MSMICE_SRC"] = (
                f"pipewiresrc path={node_id} min-buffers=2 always-copy=false "
                f"do-timestamp=true keepalive-time=1000 ! videoconvert ! videoscale ! videorate"
            )
            if audio:
                mon = get_default_audio_monitor()
                if mon:
                    env["MSMICE_AUDIO_SRC"] = mon

            monitors = self._query_monitors()
            if target_screen == "virtual":
                env["MSMICE_SRC_W"] = "1920"
                env["MSMICE_SRC_H"] = "1080"
            else:
                m = next((x for x in monitors if x["id"] == target_screen), None)
                if m:
                    env["MSMICE_SRC_W"] = str(m["width"])
                    env["MSMICE_SRC_H"] = str(m["height"])

            engine_bin = locate_engine_bin()
            try:
                proc = subprocess.Popen(
                    [engine_bin, ip],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    env=env,
                )
            except Exception as e:
                self._cleanup_session()
                self.state = "idle"
                self.last_error = _tr(f"无法启动投屏引擎 ({engine_bin}): {e}", f"Failed to start engine ({engine_bin}): {e}")
                self._emit_state()
                return json.dumps({"ok": False, "error": self.last_error})

            self._engine_proc = proc
            threading.Thread(target=self._watch_engine, args=(proc, ip), daemon=True).start()
        self._emit_state()
        return json.dumps({"ok": True})

    @dbus.service.method(IFACE, in_signature="s", out_signature="s")
    def SubmitPin(self, pin):
        pin = re.sub(r"\s+", "", str(pin))
        if not pin:
            return json.dumps({"ok": False, "error": _tr("PIN 码不能为空", "PIN cannot be empty")})
        with self.lock:
            if not self._pin_file:
                return json.dumps({"ok": False, "error": _tr("当前不在等待 PIN 状态", "Not waiting for PIN")})
            Path(self._pin_file).write_text(pin + "\n", encoding="utf-8")
        return json.dumps({"ok": True})

    @dbus.service.method(IFACE, in_signature="", out_signature="s")
    def Disconnect(self):
        with self.lock:
            self._cleanup_session()
            self.state = "idle"
            self.active_stream = ""
            self.last_error = ""
        self._emit_state()
        return json.dumps({"ok": True})

    def _restore_primary_monitor(self):
        if not self._saved_primary_mode:
            return
        p_conn, p_mid, p_scale = self._saved_primary_mode
        dc = dbus.Interface(self.bus.get_object(DC_BUS, DC_PATH), DC_BUS)
        serial, _monitors, _logicals, _props = dc.GetCurrentState()
        logical_cfg = dbus.Array([
            dbus.Struct((
                dbus.Int32(0), dbus.Int32(0), dbus.Double(p_scale), dbus.UInt32(0), dbus.Boolean(True),
                dbus.Array([
                    dbus.Struct((dbus.String(p_conn), dbus.String(p_mid), dbus.Dictionary({}, signature="sv")), signature=None),
                ], signature="(ssa{sv})")
            ), signature=None)
        ], signature="(iiduba(ssa{sv}))")
        dc.ApplyMonitorsConfig(dbus.UInt32(serial), dbus.UInt32(1), logical_cfg, dbus.Dictionary({}, signature="sv"))

    @dbus.service.method(IFACE, in_signature="s", out_signature="s")
    def SetDisplayMode(self, mode):
        """Hot-switch between 'extend' and 'mirror' via Mutter DisplayConfig without disconnecting."""
        mode = str(mode).lower()
        if mode not in ("extend", "mirror"):
            return json.dumps({"ok": False, "error": _tr("模式仅支持 extend 或 mirror", "Mode must be 'extend' or 'mirror'")})
        try:
            dc = dbus.Interface(self.bus.get_object(DC_BUS, DC_PATH), DC_BUS)
            serial, monitors, logical_monitors, _props = dc.GetCurrentState()
            if len(monitors) < 2:
                return json.dumps({"ok": False, "error": _tr("当前仅检测到一块显示器，需使用虚拟扩展屏连接后才能热切", "Only one display detected; connect with Virtual Display to hot-switch")})

            phys = None
            virt = None
            for m in monitors:
                spec, modes, props = m
                conn = str(spec[0])
                dname = str(props.get("display-name", ""))
                is_v = conn.startswith("Meta-") or "Virtual" in dname
                if is_v and virt is None:
                    virt = m
                elif not is_v and phys is None:
                    phys = m
            if phys is None or virt is None:
                phys, virt = monitors[0], monitors[1]

            def get_current_mode(mon):
                for md in mon[1]:
                    if md[6].get("is-current", False):
                        return str(md[0]), int(md[1]), int(md[2]), float(md[4])
                md = mon[1][0]
                return str(md[0]), int(md[1]), int(md[2]), float(md[4])

            def get_current_scale(conn):
                for lm in logical_monitors:
                    for mref in lm[5]:
                        if str(mref[0]) == conn:
                            return float(lm[2])
                return 1.0

            p_conn = str(phys[0][0])
            v_conn = str(virt[0][0])
            p_mid, p_w, p_h, _p_pscale = get_current_mode(phys)
            v_mid, v_w, v_h, _v_pscale = get_current_mode(virt)
            p_cur_scale = get_current_scale(p_conn)

            if mode == "mirror":
                if self._saved_primary_mode is None:
                    self._saved_primary_mode = (p_conn, p_mid, p_cur_scale)

                # Match physical monitor to virtual monitor's resolution (required by Mutter for mirror)
                matched_p_mid = None
                best_fps = -1.0
                for md in phys[1]:
                    if int(md[1]) == v_w and int(md[2]) == v_h and float(md[3]) > best_fps:
                        matched_p_mid = str(md[0])
                        best_fps = float(md[3])
                if not matched_p_mid:
                    best_diff = 1e18
                    for md in phys[1]:
                        diff = abs(int(md[1]) - v_w) + abs(int(md[2]) - v_h)
                        if diff < best_diff:
                            best_diff = diff
                            matched_p_mid = str(md[0])

                logical_cfg = dbus.Array([
                    dbus.Struct((
                        dbus.Int32(0), dbus.Int32(0), dbus.Double(1.0), dbus.UInt32(0), dbus.Boolean(True),
                        dbus.Array([
                            dbus.Struct((dbus.String(p_conn), dbus.String(matched_p_mid), dbus.Dictionary({}, signature="sv")), signature=None),
                            dbus.Struct((dbus.String(v_conn), dbus.String(v_mid), dbus.Dictionary({}, signature="sv")), signature=None),
                        ], signature="(ssa{sv})")
                    ), signature=None)
                ], signature="(iiduba(ssa{sv}))")
            else:
                use_p_mid = p_mid
                use_p_scale = p_cur_scale
                use_p_w = p_w
                if self._saved_primary_mode and self._saved_primary_mode[0] == p_conn:
                    use_p_mid = self._saved_primary_mode[1]
                    use_p_scale = self._saved_primary_mode[2]
                    for md in phys[1]:
                        if str(md[0]) == use_p_mid:
                            use_p_w = int(md[1])
                            break
                    self._saved_primary_mode = None

                p_logical_w = int(round(use_p_w / max(use_p_scale, 1.0)))
                logical_cfg = dbus.Array([
                    dbus.Struct((
                        dbus.Int32(0), dbus.Int32(0), dbus.Double(use_p_scale), dbus.UInt32(0), dbus.Boolean(True),
                        dbus.Array([
                            dbus.Struct((dbus.String(p_conn), dbus.String(use_p_mid), dbus.Dictionary({}, signature="sv")), signature=None),
                        ], signature="(ssa{sv})")
                    ), signature=None),
                    dbus.Struct((
                        dbus.Int32(p_logical_w), dbus.Int32(0), dbus.Double(1.0), dbus.UInt32(0), dbus.Boolean(False),
                        dbus.Array([
                            dbus.Struct((dbus.String(v_conn), dbus.String(v_mid), dbus.Dictionary({}, signature="sv")), signature=None),
                        ], signature="(ssa{sv})")
                    ), signature=None),
                ], signature="(iiduba(ssa{sv}))")

            dc.ApplyMonitorsConfig(dbus.UInt32(serial), dbus.UInt32(1), logical_cfg, dbus.Dictionary({}, signature="sv"))
            self.display_mode = mode
            self.last_error = ""
            self._emit_state()
            return json.dumps({"ok": True})
        except Exception as e:
            err = _tr(f"热切模式失败: {e}", f"Failed to switch display mode: {e}")
            self.last_error = err
            self._emit_state()
            return json.dumps({"ok": False, "error": err})


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    _name = dbus.service.BusName(BUS_NAME, bus)
    svc = MiceCastService(bus)
    loop = GLib.MainLoop()

    def on_sig(*_):
        svc.Disconnect()
        loop.quit()

    signal.signal(signal.SIGTERM, on_sig)
    signal.signal(signal.SIGINT, on_sig)
    loop.run()


if __name__ == "__main__":
    main()
