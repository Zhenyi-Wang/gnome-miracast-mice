#!/usr/bin/env python3
"""Offline verification for MiceCast daemon logic (no real Miracast sink required)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "daemon"))
import micecast_daemon as md


def main():
    # 1. Verify M3 WFD bitmap decoding using synthetic standard WFA CEA/VESA bitmasks
    # CEA: bit5(720p30) | bit7(1080p30); VESA: bit2(1024x768@30) | bit8(1280x800@30) | bit26(1680x1050@30)
    cea_sample = (1 << 5) | (1 << 7)
    vesa_sample = (1 << 2) | (1 << 8) | (1 << 26)
    modes = md.decode_wfd_modes(cea_sample, vesa_sample)
    assert "1920x1080@30" in modes, f"missing 1080p30 in {modes}"
    assert "1920x1080@60" not in modes, f"unexpected 1080p60 in {modes}"
    assert "1680x1050@30" in modes, f"missing 1680x1050@30 in {modes}"
    assert "1280x800@30" in modes, f"missing 1280x800@30 in {modes}"
    print(f"  ok   M3 decode: {len(modes)} progressive modes ({modes})")

    # 2. Verify engine binary & gst-launch discovery
    eng = md.locate_engine_bin()
    gst = md.locate_gst_launch()
    assert Path(eng).exists(), f"missing engine binary: {eng}"
    print(f"  ok   engine={eng}")
    print(f"  ok   gst={gst}")

    # 3. Verify live D-Bus service if running
    import dbus
    bus = dbus.SessionBus()
    obj = bus.get_object(md.BUS_NAME, md.OBJ_PATH)
    iface = dbus.Interface(obj, md.IFACE)
    st = json.loads(str(iface.GetStateJson(False)))
    assert st["state"] == "idle", f"unexpected state: {st['state']}"
    assert len(st["monitors"]) >= 2, f"expected virtual + physical monitor, got {st['monitors']}"
    assert len(st["supported_resolutions"]) >= 5, f"expected dynamic modes, got {st['supported_resolutions']}"
    print(f"  ok   D-Bus GetStateJson: state={st['state']}, monitors={[m['id'] for m in st['monitors']]}")
    print(f"  ok   Dynamic resolutions (top 6): {st['supported_resolutions'][:6]}")


if __name__ == "__main__":
    main()
