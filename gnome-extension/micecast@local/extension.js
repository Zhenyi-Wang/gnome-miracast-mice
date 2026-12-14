import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';
import Clutter from 'gi://Clutter';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

const BUS_NAME = 'org.micecast.Service';
const OBJ_PATH = '/org/micecast/Service';
const IFACE_XML = `
<node>
  <interface name="org.micecast.Service">
    <method name="GetStateJson">
      <arg type="b" direction="in" name="scan_mdns"/>
      <arg type="s" direction="out" name="state_json"/>
    </method>
    <method name="AddDevice">
      <arg type="s" direction="in" name="ip"/>
      <arg type="s" direction="in" name="name"/>
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <method name="RemoveDevice">
      <arg type="s" direction="in" name="ip"/>
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <method name="UpdatePrefs">
      <arg type="s" direction="in" name="target_screen"/>
      <arg type="s" direction="in" name="resolution"/>
      <arg type="b" direction="in" name="audio"/>
      <arg type="i" direction="in" name="bitrate"/>
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <method name="Connect">
      <arg type="s" direction="in" name="ip"/>
      <arg type="s" direction="in" name="device_name"/>
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <method name="SubmitPin">
      <arg type="s" direction="in" name="pin"/>
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <method name="Disconnect">
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <method name="SetDisplayMode">
      <arg type="s" direction="in" name="mode"/>
      <arg type="s" direction="out" name="result_json"/>
    </method>
    <signal name="StateChanged">
      <arg type="s" name="state_json"/>
    </signal>
    <signal name="PinRequired">
      <arg type="s" name="ip"/>
      <arg type="s" name="name"/>
    </signal>
  </interface>
</node>`;

const IS_ZH = GLib.get_language_names().some(l => l.toLowerCase().startsWith('zh'));

const STRINGS = IS_ZH ? {
    title: '无线投屏',
    headerTitle: '无线投屏 (MiceCast)',
    headerSub: 'MS-MICE · 支持 PIN / 扩展屏 / 声音',
    notConnected: '未连接',
    daemonNotRunning: '后台服务未启动',
    daemonOfflineItem: '后台服务 micecast.service 未启动（点击重试）',
    dbusInitFailed: 'D-Bus 初始化失败',
    modeMirrorShort: '镜像',
    modeExtendShort: '扩展',
    connectedPrefix: '已连接',
    waitingPin: '等待输入 8 位 PIN…',
    connectingPrefix: '正在连接',
    failedPrefix: '失败',
    castFailedTitle: '无线投屏失败',
    modeSwitchFailedTitle: '无线投屏模式切换失败',
    unknownError: '未知错误',
    cancel: '取消',
    confirm: '确定',
    pinTitle: '输入大屏 8 位 PIN 码',
    pinSub: (name, ip) => `正在连接 ${name} (${ip})，请输入大屏显示的 8 位数字密码`,
    pinPlaceholder: '8 位数字 PIN',
    pinErrEmpty: '请输入大屏显示的 PIN 码，或点击「取消」退出',
    pinErrFormat: 'PIN 码应为数字（通常为 8 位），请重新输入',
    addDevTitle: '添加投屏设备',
    addDevSub: '输入设备 IPv4 地址及备注名称',
    addDevIpPlaceholder: '设备 IP（例如 192.168.1.100）',
    addDevNamePlaceholder: '备注名称（可选，如 客厅电视 / 投影仪）',
    addDevErrIp: '请输入有效的 IPv4 地址（例如 192.168.1.100）',
    customResTitle: '自定义分辨率 / 帧率与码率',
    customResSub: '格式：宽x高@帧率（例如 1920x1080@30）；留空或填 auto 恢复自动',
    customResPlaceholder: '宽x高@帧率（如 1920x1080@30）',
    customBrPlaceholder: '视频码率 kbps（如 8000）',
    customResErr: '格式应为 宽x高@帧率（例如 1920x1080@30）',
    modeExtendItem: '扩展屏模式（独立第二块屏幕）',
    modeMirrorItem: '镜像模式（复制主屏内容）',
    disconnectItem: '断开当前投屏',
    cancelConnectItem: '取消连接',
    availableDisplays: '可用无线显示器（点击连接）',
    noDevices: '未自动发现设备（若局域网屏蔽 mDNS，请手动添加 IP）',
    discoveredTag: ' [自动发现]',
    rescanItem: '↻ 重新搜索局域网显示器',
    addDevItem: '＋ 手动添加显示器 IP…',
    screenSourcePrefix: '投屏画面源',
    resolutionPrefix: '分辨率/帧率',
    autoLabel: '自动',
    autoDetail: '自动（按设备实际支持与屏幕比例）',
    customResItem: (br) => `自定义分辨率/帧率与码率… (${br} kbps)`,
    audioToggle: '同步系统声音 (WFD LPCM)',
} : {
    title: 'Wireless Display',
    headerTitle: 'Wireless Display (MiceCast)',
    headerSub: 'MS-MICE · PIN / Extend / Audio',
    notConnected: 'Disconnected',
    daemonNotRunning: 'Service not running',
    daemonOfflineItem: 'micecast.service is not running (click to retry)',
    dbusInitFailed: 'D-Bus init failed',
    modeMirrorShort: 'Mirror',
    modeExtendShort: 'Extend',
    connectedPrefix: 'Connected',
    waitingPin: 'Waiting for 8-digit PIN…',
    connectingPrefix: 'Connecting to',
    failedPrefix: 'Error',
    castFailedTitle: 'Wireless Display Failed',
    modeSwitchFailedTitle: 'Display Mode Switch Failed',
    unknownError: 'Unknown error',
    cancel: 'Cancel',
    confirm: 'OK',
    pinTitle: 'Enter 8-Digit Display PIN',
    pinSub: (name, ip) => `Connecting to ${name} (${ip}). Enter the 8-digit PIN shown on the display.`,
    pinPlaceholder: '8-digit PIN',
    pinErrEmpty: 'Please enter the PIN shown on screen, or click Cancel.',
    pinErrFormat: 'PIN must be numeric (typically 8 digits).',
    addDevTitle: 'Add Wireless Display',
    addDevSub: 'Enter the receiver IPv4 address and an optional name',
    addDevIpPlaceholder: 'IP Address (e.g. 192.168.1.100)',
    addDevNamePlaceholder: 'Name (optional, e.g. Living Room TV)',
    addDevErrIp: 'Please enter a valid IPv4 address (e.g. 192.168.1.100).',
    customResTitle: 'Custom Resolution / FPS & Bitrate',
    customResSub: 'Format: WxH@FPS (e.g. 1920x1080@30); leave empty or "auto" for automatic',
    customResPlaceholder: 'WxH@FPS (e.g. 1920x1080@30)',
    customBrPlaceholder: 'Video bitrate in kbps (e.g. 8000)',
    customResErr: 'Use WxH@FPS format (e.g. 1920x1080@30).',
    modeExtendItem: 'Extend Mode (Independent second display)',
    modeMirrorItem: 'Mirror Mode (Duplicate primary display)',
    disconnectItem: 'Disconnect',
    cancelConnectItem: 'Cancel Connection',
    availableDisplays: 'Available Displays (Click to Connect)',
    noDevices: 'No displays found via mDNS (add an IP manually below)',
    discoveredTag: ' [mDNS]',
    rescanItem: '↻ Rescan Local Network',
    addDevItem: '＋ Add Display by IP…',
    screenSourcePrefix: 'Display Source',
    resolutionPrefix: 'Resolution / FPS',
    autoLabel: 'Auto',
    autoDetail: 'Auto (Match receiver M3 & aspect ratio)',
    customResItem: (br) => `Custom Resolution / Bitrate… (${br} kbps)`,
    audioToggle: 'Stream System Audio (WFD LPCM)',
};

const MiceCastProxy = Gio.DBusProxy.makeProxyWrapper(IFACE_XML);

const InputModalDialog = GObject.registerClass(
class InputModalDialog extends ModalDialog.ModalDialog {
    _init({title, subtitle, placeholder, initialText = '', secondPlaceholder = null, secondInitial = '', validate = null, onConfirm, onCancel}) {
        super._init({styleClass: 'prompt-dialog'});
        this._validate = validate;
        this._onConfirm = onConfirm;
        this._onCancel = onCancel;

        const box = new St.BoxLayout({vertical: true, style_class: 'prompt-dialog-main-layout'});
        this.contentLayout.add_child(box);

        box.add_child(new St.Label({text: title, style_class: 'prompt-dialog-header'}));
        if (subtitle) {
            box.add_child(new St.Label({text: subtitle, style_class: 'micecast-dialog-hint'}));
        }

        this._entry = new St.Entry({
            hint_text: placeholder,
            text: initialText,
            can_focus: true,
            style_class: 'micecast-dialog-entry',
        });
        box.add_child(this._entry);

        this._entry2 = null;
        if (secondPlaceholder !== null) {
            this._entry2 = new St.Entry({
                hint_text: secondPlaceholder,
                text: secondInitial,
                can_focus: true,
                style_class: 'micecast-dialog-entry',
            });
            box.add_child(this._entry2);
        }

        this._errorLabel = new St.Label({text: '', style_class: 'micecast-dialog-error', visible: false});
        box.add_child(this._errorLabel);

        this._entry.clutter_text.connect('activate', () => this._submit());
        if (this._entry2) {
            this._entry2.clutter_text.connect('activate', () => this._submit());
        }

        this.setButtons([
            {
                label: STRINGS.cancel,
                action: () => {
                    this.close();
                    if (this._onCancel) this._onCancel();
                },
                key: Clutter.KEY_Escape,
            },
            {
                label: STRINGS.confirm,
                action: () => this._submit(),
                default: true,
            },
        ]);
        this.setInitialKeyFocus(this._entry);
    }

    _submit() {
        const v1 = this._entry.get_text().trim();
        const v2 = this._entry2 ? this._entry2.get_text().trim() : '';
        if (this._validate) {
            const errMsg = this._validate(v1, v2);
            if (errMsg) {
                this._errorLabel.set_text(errMsg);
                this._errorLabel.show();
                this._entry.grab_key_focus();
                return;
            }
        }
        this.close();
        if (this._onConfirm) this._onConfirm(v1, v2);
    }
});

const AccordionHeaderItem = GObject.registerClass(
class AccordionHeaderItem extends PopupMenu.PopupBaseMenuItem {
    _init(text, onToggle) {
        super._init({reactive: true, can_focus: true});
        this._onToggle = onToggle;
        this._label = new St.Label({text, y_align: Clutter.ActorAlign.CENTER});
        this.add_child(this._label);
    }

    activate(_event) {
        if (this._onToggle) this._onToggle();
    }
});

const MiceCastToggle = GObject.registerClass(
class MiceCastToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({
            title: STRINGS.title,
            subtitle: STRINGS.notConnected,
            iconName: 'video-display-symbolic',
            toggleMode: false,
        });

        this.menu.setHeader('video-display-symbolic', STRINGS.headerTitle, STRINGS.headerSub);

        this._scrollContainer = new PopupMenu.PopupMenuSection();
        this._scrollView = new St.ScrollView({
            style_class: 'micecast-scroll',
            hscrollbar_policy: St.PolicyType.NEVER,
            vscrollbar_policy: St.PolicyType.AUTOMATIC,
            overlay_scrollbars: false,
            x_expand: true,
        });
        this._bodySection = new PopupMenu.PopupMenuSection();
        this._scrollView.set_child(this._bodySection.actor);
        this._scrollContainer.actor.add_child(this._scrollView);
        this.menu.addMenuItem(this._scrollContainer);

        this._state = null;
        this._proxy = null;
        this._pinDialog = null;
        this._rebuildIdleId = 0;
        this._destroyed = false;
        this._expandedGroup = null;
        this._lastNotifiedError = '';

        this.connect('clicked', () => this._onPrimaryClick());
        this.menu.connect('open-state-changed', (_menu, isOpen) => {
            if (isOpen) {
                const shouldScan = !this._state || this._state.state === 'idle';
                if (shouldScan) this._refreshState(true);
            }
        });

        this._initProxy();
    }

    _initProxy() {
        try {
            this._proxy = new MiceCastProxy(
                Gio.DBus.session,
                BUS_NAME,
                OBJ_PATH,
                (proxy, error) => {
                    if (this._destroyed) return;
                    if (error) {
                        this.subtitle = STRINGS.daemonNotRunning;
                        this._scheduleOfflineMenu();
                        return;
                    }
                    this._stateSig = proxy.connectSignal('StateChanged', (_p, _s, [jsonStr]) => {
                        this._applyStateJson(jsonStr);
                    });
                    this._pinSig = proxy.connectSignal('PinRequired', (_p, _s, [ip, name]) => {
                        this._openPinDialog(ip, name);
                    });
                    this._refreshState(false);
                }
            );
        } catch (_e) {
            this.subtitle = STRINGS.dbusInitFailed;
            this._scheduleOfflineMenu();
        }
    }

    _refreshState(scanMdns) {
        if (!this._proxy || this._destroyed) return;
        this._proxy.GetStateJsonRemote(scanMdns, (res, err) => {
            if (this._destroyed) return;
            if (err || !res) {
                this.subtitle = STRINGS.daemonNotRunning;
                this._scheduleOfflineMenu();
                return;
            }
            this._applyStateJson(res[0]);
        });
    }

    _applyStateJson(jsonStr) {
        if (this._destroyed) return;
        try {
            this._state = JSON.parse(jsonStr);
        } catch (_e) {
            return;
        }
        const st = this._state;
        this.checked = (st.state === 'connected');

        if (st.state === 'connected') {
            const modeTag = st.display_mode === 'mirror' ? STRINGS.modeMirrorShort : STRINGS.modeExtendShort;
            this.subtitle = st.active_stream
                ? `${modeTag} · ${st.active_stream.split(' ')[0]}`
                : `${STRINGS.connectedPrefix} ${st.device_name || st.device_ip}`;
            this._lastNotifiedError = '';
        } else if (st.state === 'waiting_pin') {
            this.subtitle = STRINGS.waitingPin;
        } else if (st.state === 'connecting') {
            this.subtitle = `${STRINGS.connectingPrefix} ${st.device_name || st.device_ip}…`;
        } else {
            if (this._pinDialog) {
                this._pinDialog.close();
                this._pinDialog = null;
            }
            this.subtitle = st.error ? `${STRINGS.failedPrefix}: ${st.error}` : STRINGS.notConnected;
            if (st.error && st.error !== this._lastNotifiedError) {
                this._lastNotifiedError = st.error;
                Main.notifyError(STRINGS.castFailedTitle, st.error);
            }
        }
        this._scheduleRebuild();
    }

    _scheduleRebuild() {
        if (this._destroyed) return;
        if (this._rebuildIdleId) {
            GLib.source_remove(this._rebuildIdleId);
            this._rebuildIdleId = 0;
        }
        this._rebuildIdleId = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
            this._rebuildIdleId = 0;
            if (!this._destroyed) this._rebuildMenu();
            return GLib.SOURCE_REMOVE;
        });
    }

    _scheduleOfflineMenu() {
        if (this._destroyed) return;
        if (this._rebuildIdleId) {
            GLib.source_remove(this._rebuildIdleId);
            this._rebuildIdleId = 0;
        }
        this._rebuildIdleId = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
            this._rebuildIdleId = 0;
            if (!this._destroyed) {
                this._bodySection.removeAll();
                const item = new PopupMenu.PopupMenuItem(STRINGS.daemonOfflineItem);
                item.connect('activate', () => this._refreshState(true));
                this._bodySection.addMenuItem(item);
            }
            return GLib.SOURCE_REMOVE;
        });
    }

    _onPrimaryClick() {
        if (!this._proxy || !this._state) {
            this._refreshState(true);
        }
        this.menu.open();
    }

    _openPinDialog(ip, name) {
        if (this._pinDialog) {
            this._pinDialog.close();
            this._pinDialog = null;
        }
        this._pinDialog = new InputModalDialog({
            title: STRINGS.pinTitle,
            subtitle: STRINGS.pinSub(name, ip),
            placeholder: STRINGS.pinPlaceholder,
            validate: (pin) => {
                const digits = pin.replace(/\s+/g, '');
                if (!digits) return STRINGS.pinErrEmpty;
                if (!/^\d{4,12}$/.test(digits)) return STRINGS.pinErrFormat;
                return null;
            },
            onConfirm: (pin) => {
                this._pinDialog = null;
                if (this._proxy) {
                    this._proxy.SubmitPinRemote(pin, () => {});
                }
            },
            onCancel: () => {
                this._pinDialog = null;
                if (this._proxy) this._proxy.DisconnectRemote(() => {});
            },
        });
        this._pinDialog.open();
    }

    _openAddDeviceDialog() {
        const dlg = new InputModalDialog({
            title: STRINGS.addDevTitle,
            subtitle: STRINGS.addDevSub,
            placeholder: STRINGS.addDevIpPlaceholder,
            secondPlaceholder: STRINGS.addDevNamePlaceholder,
            validate: (ip) => {
                if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return STRINGS.addDevErrIp;
                return null;
            },
            onConfirm: (ip, name) => {
                if (ip && this._proxy) {
                    this._proxy.AddDeviceRemote(ip, name || ip, () => {});
                }
            },
        });
        dlg.open();
    }

    _openCustomResDialog() {
        const st = this._state || {};
        const dlg = new InputModalDialog({
            title: STRINGS.customResTitle,
            subtitle: STRINGS.customResSub,
            placeholder: STRINGS.customResPlaceholder,
            initialText: st.resolution && st.resolution !== 'auto' ? st.resolution : '1920x1080@30',
            secondPlaceholder: STRINGS.customBrPlaceholder,
            secondInitial: String(st.bitrate || 8000),
            validate: (resText) => {
                if (!resText || resText === 'auto') return null;
                if (!/^\d{3,4}x\d{3,4}(@\d{2,3})?$/.test(resText)) return STRINGS.customResErr;
                return null;
            },
            onConfirm: (resText, brText) => {
                if (!this._proxy || !this._state) return;
                const res = resText || 'auto';
                const br = parseInt(brText, 10) || this._state.bitrate || 8000;
                this._proxy.UpdatePrefsRemote(
                    this._state.target_screen || 'virtual',
                    res,
                    Boolean(this._state.audio),
                    br,
                    () => {}
                );
            },
        });
        dlg.open();
    }

    _setDisplayMode(mode) {
        if (!this._proxy) return;
        this._proxy.SetDisplayModeRemote(mode, (res, err) => {
            if (err) {
                Main.notifyError(STRINGS.modeSwitchFailedTitle, String(err));
                return;
            }
            try {
                const parsed = JSON.parse(res[0]);
                if (!parsed.ok) {
                    Main.notifyError(STRINGS.modeSwitchFailedTitle, parsed.error || STRINGS.unknownError);
                }
            } catch (_e) {}
        });
    }

    _toggleGroup(name) {
        this._expandedGroup = (this._expandedGroup === name) ? null : name;
        this._scheduleRebuild();
    }

    _rebuildMenu() {
        this._bodySection.removeAll();
        const st = this._state;
        if (!st) return;

        if (st.state !== 'idle') {
            const statusText = st.state === 'connected'
                ? `${STRINGS.connectedPrefix}: ${st.device_name || st.device_ip} (${st.active_stream || ''})`
                : (st.state === 'waiting_pin' ? `${STRINGS.waitingPin} (${st.device_name})` : `${STRINGS.connectingPrefix} ${st.device_name}…`);
            this._bodySection.addMenuItem(new PopupMenu.PopupMenuItem(statusText, {reactive: false}));

            if (st.state === 'connected' && (st.active_screen === 'virtual' || !st.active_screen)) {
                const extItem = new PopupMenu.PopupMenuItem(STRINGS.modeExtendItem);
                extItem.setOrnament(st.display_mode === 'extend' ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
                extItem.connect('activate', () => this._setDisplayMode('extend'));
                this._bodySection.addMenuItem(extItem);

                const mirItem = new PopupMenu.PopupMenuItem(STRINGS.modeMirrorItem);
                mirItem.setOrnament(st.display_mode === 'mirror' ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
                mirItem.connect('activate', () => this._setDisplayMode('mirror'));
                this._bodySection.addMenuItem(mirItem);
            }

            const discLabel = st.state === 'connected' ? STRINGS.disconnectItem : STRINGS.cancelConnectItem;
            const discItem = new PopupMenu.PopupMenuItem(discLabel);
            discItem.connect('activate', () => this._proxy.DisconnectRemote(() => {}));
            this._bodySection.addMenuItem(discItem);
            this._bodySection.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        }

        this._bodySection.addMenuItem(new PopupMenu.PopupMenuItem(STRINGS.availableDisplays, {reactive: false}));
        const devices = st.devices || [];
        if (devices.length === 0) {
            this._bodySection.addMenuItem(new PopupMenu.PopupMenuItem(STRINGS.noDevices, {reactive: false}));
        } else {
            for (const dev of devices) {
                const isCur = st.state !== 'idle' && st.device_ip === dev.ip;
                const tag = dev.discovered ? STRINGS.discoveredTag : '';
                const item = new PopupMenu.PopupMenuItem(`${dev.name || dev.ip}${tag}`);
                item.setOrnament(isCur ? PopupMenu.Ornament.DOT : PopupMenu.Ornament.NONE);
                item.connect('activate', () => {
                    this._proxy.ConnectRemote(dev.ip, dev.name || dev.ip, () => {});
                });
                this._bodySection.addMenuItem(item);
            }
        }

        const scanItem = new PopupMenu.PopupMenuItem(STRINGS.rescanItem);
        scanItem.connect('activate', () => this._refreshState(true));
        this._bodySection.addMenuItem(scanItem);

        const addDevItem = new PopupMenu.PopupMenuItem(STRINGS.addDevItem);
        addDevItem.connect('activate', () => this._openAddDeviceDialog());
        this._bodySection.addMenuItem(addDevItem);

        this._bodySection.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const curMon = (st.monitors || []).find(m => m.id === st.target_screen);
        const scrArrow = this._expandedGroup === 'screen' ? '▾' : '▸';
        const curMonShort = curMon ? curMon.label.split('（')[0].split('(')[0].trim() : st.target_screen;
        const scrHeader = new AccordionHeaderItem(
            `${scrArrow} ${STRINGS.screenSourcePrefix}: ${curMonShort}`,
            () => this._toggleGroup('screen')
        );
        this._bodySection.addMenuItem(scrHeader);

        if (this._expandedGroup === 'screen') {
            for (const mon of (st.monitors || [])) {
                const mItem = new PopupMenu.PopupMenuItem(`${mon.label} [${mon.current}]`, {
                    style_class: 'micecast-subitem',
                });
                mItem.setOrnament(mon.id === st.target_screen ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
                mItem.connect('activate', () => {
                    this._proxy.UpdatePrefsRemote(mon.id, st.resolution || 'auto', Boolean(st.audio), st.bitrate || 8000, () => {});
                });
                this._bodySection.addMenuItem(mItem);
            }
        }

        const resArrow = this._expandedGroup === 'res' ? '▾' : '▸';
        const resHeader = new AccordionHeaderItem(
            `${resArrow} ${STRINGS.resolutionPrefix}: ${st.resolution === 'auto' ? STRINGS.autoLabel : st.resolution}`,
            () => this._toggleGroup('res')
        );
        this._bodySection.addMenuItem(resHeader);

        if (this._expandedGroup === 'res') {
            const autoItem = new PopupMenu.PopupMenuItem(STRINGS.autoDetail, {
                style_class: 'micecast-subitem',
            });
            autoItem.setOrnament(st.resolution === 'auto' ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
            autoItem.connect('activate', () => {
                this._proxy.UpdatePrefsRemote(st.target_screen || 'virtual', 'auto', Boolean(st.audio), st.bitrate || 8000, () => {});
            });
            this._bodySection.addMenuItem(autoItem);

            const supported = (st.supported_resolutions || []).slice(0, 12);
            for (const r of supported) {
                const rItem = new PopupMenu.PopupMenuItem(r, {style_class: 'micecast-subitem'});
                rItem.setOrnament(st.resolution === r ? PopupMenu.Ornament.CHECK : PopupMenu.Ornament.NONE);
                rItem.connect('activate', () => {
                    this._proxy.UpdatePrefsRemote(st.target_screen || 'virtual', r, Boolean(st.audio), st.bitrate || 8000, () => {});
                });
                this._bodySection.addMenuItem(rItem);
            }

            const customItem = new PopupMenu.PopupMenuItem(STRINGS.customResItem(st.bitrate || 8000), {
                style_class: 'micecast-subitem',
            });
            customItem.connect('activate', () => this._openCustomResDialog());
            this._bodySection.addMenuItem(customItem);
        }

        const audioSwitch = new PopupMenu.PopupSwitchMenuItem(STRINGS.audioToggle, Boolean(st.audio));
        audioSwitch.connect('toggled', (_item, state) => {
            this._proxy.UpdatePrefsRemote(st.target_screen || 'virtual', st.resolution || 'auto', Boolean(state), st.bitrate || 8000, () => {});
        });
        this._bodySection.addMenuItem(audioSwitch);
    }

    destroy() {
        this._destroyed = true;
        if (this._rebuildIdleId) {
            GLib.source_remove(this._rebuildIdleId);
            this._rebuildIdleId = 0;
        }
        if (this._pinDialog) {
            this._pinDialog.close();
            this._pinDialog = null;
        }
        if (this._proxy) {
            if (this._stateSig) this._proxy.disconnectSignal(this._stateSig);
            if (this._pinSig) this._proxy.disconnectSignal(this._pinSig);
            this._proxy = null;
        }
        super.destroy();
    }
});

const MiceCastIndicator = GObject.registerClass(
class MiceCastIndicator extends QuickSettings.SystemIndicator {
    _init() {
        super._init();
        this._toggle = new MiceCastToggle();
        this.quickSettingsItems.push(this._toggle);
    }

    destroy() {
        this.quickSettingsItems.forEach(item => item.destroy());
        super.destroy();
    }
});

export default class MiceCastExtension extends Extension {
    enable() {
        this._indicator = new MiceCastIndicator();
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        if (this._indicator) {
            this._indicator.destroy();
            this._indicator = null;
        }
    }
}
