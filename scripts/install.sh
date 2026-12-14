#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXT_UUID="micecast@local"
EXT_DST="$HOME/.local/share/gnome-shell/extensions/$EXT_UUID"
UNIT_DIR="$HOME/.config/systemd/user"

echo "[1/4] 编译 mice-engine..."
make -C "$ROOT/engine"

echo "[2/4] 安装用户级 D-Bus 守护进程 (micecast.service)..."
mkdir -p "$UNIT_DIR"
sed "s|@INSTALL_ROOT@|$ROOT|g" "$ROOT/daemon/micecast.service" > "$UNIT_DIR/micecast.service"
if [ -n "${MSMICE_GST_BIN:-}" ] && [ -x "${MSMICE_GST_BIN}" ]; then
    mkdir -p "$UNIT_DIR/micecast.service.d"
    printf '[Service]\nEnvironment="MSMICE_GST_BIN=%s"\n' "$MSMICE_GST_BIN" > "$UNIT_DIR/micecast.service.d/gst-bin.conf"
elif ! command -v gst-launch-1.0 >/dev/null 2>&1; then
    echo "[!] 警告: PATH 中未找到 gst-launch-1.0，请安装 gstreamer1.0-tools 或传入 MSMICE_GST_BIN=/path/to/gst-launch-1.0"
fi
chmod +x "$ROOT/daemon/micecast_daemon.py"
systemctl --user daemon-reload
systemctl --user enable --now micecast.service

echo "[3/4] 安装 GNOME Shell 扩展 ($EXT_UUID)..."
mkdir -p "$HOME/.local/share/gnome-shell/extensions"
rm -rf "$EXT_DST"
ln -s "$ROOT/gnome-extension/$EXT_UUID" "$EXT_DST"

echo "[4/4] 尝试启用 GNOME Shell 扩展..."
if command -v gnome-extensions >/dev/null 2>&1; then
    gnome-extensions enable "$EXT_UUID" || echo "[!] 提示: Wayland 会话首次安装扩展可能需要注销并重新登录后才能在右上角生效。"
fi

echo "[✓] 安装完成！"
echo "    - 后台服务状态: systemctl --user status micecast.service"
echo "    - 查看日志:     journalctl --user -u micecast.service -f"
