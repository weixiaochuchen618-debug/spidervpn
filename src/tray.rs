//! 托盘常驻与五态视觉反馈：让「关了窗口还连着」这件事既可靠又一目了然。
//!
//! 视觉完全沿用定稿原版蜘蛛 Logo（#0F1A38 深蓝圆底 + zMaster16 六腿轮廓）：
//! - Master    ：#FFFFFF（主窗口/任务栏）
//! - Connected ：#22C55E（已连接且出口与保护均已核验）
//! - Busy      ：#F5A524（连接 / 切换 / 断开过渡态）
//! - Idle      ：#98A2B3（未连接待机）
//! - Fault     ：#98A2B3 + 右上角白环「!」（出口未核验 / 代理接管旁路 / 保护异常）
//!
//! 红线：托盘「退出」必须走完整断开（停引擎 → 还原代理），与关窗退出同一条路径。

use tray_icon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

/// 菜单主项文案。保留既有契约常量，避免调用方或测试漂移。
pub const MENU_SHOW: &str = "显示窗口";
pub const MENU_CONNECT: &str = "连接";
pub const MENU_DISCONNECT: &str = "断开";
pub const MENU_SWITCH_LINES: &str = "切换线路";
pub const MENU_QUIT: &str = "退出";

pub const TOOLTIP_IDLE: &str = "Spider VPN";

const TRAY_ICON_SIZE: u32 = 32;
const WINDOW_ICON_SIZE: u32 = 64;

const RGBA_MASTER_32: &[u8] = include_bytes!("../assets/icons/tray-master-32.rgba");
const RGBA_CONNECTED_32: &[u8] = include_bytes!("../assets/icons/tray-connected-32.rgba");
const RGBA_BUSY_32: &[u8] = include_bytes!("../assets/icons/tray-busy-32.rgba");
const RGBA_IDLE_32: &[u8] = include_bytes!("../assets/icons/tray-idle-32.rgba");
const RGBA_FAULT_32: &[u8] = include_bytes!("../assets/icons/tray-fault-32.rgba");
const RGBA_WINDOW_64: &[u8] = include_bytes!("../assets/icons/app-window-64.rgba");

/// 托盘五态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Master,
    Connected,
    Busy,
    Idle,
    Fault,
}

/// 托盘菜单中的一条可选线路摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayLineItem {
    pub id: String,
    pub label: String,
    pub active: bool,
}

/// 托盘/菜单产生的一条命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Show,
    Connect,
    Disconnect,
    SwitchLine(String),
    Quit,
}

/// 关窗时到底做什么。抽成纯函数，窗口回调里只做转发。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnClose {
    /// 断开 + 退出（历史默认行为）。
    DisconnectAndExit,
    /// 只隐藏窗口，连接保持。
    HideToTray,
    /// 保留任务栏入口与连接。
    MinimizeToTaskbar,
    /// 有部署在跑、又没有托盘：必须留住窗口说明原因。
    RefuseAndShowDialog,
}

pub fn close_decision(close_to_tray: bool, tray_available: bool, deploying: bool) -> OnClose {
    if deploying {
        return if tray_available {
            OnClose::HideToTray
        } else {
            OnClose::RefuseAndShowDialog
        };
    }
    on_close(close_to_tray, tray_available)
}

pub fn on_close(close_to_tray: bool, tray_available: bool) -> OnClose {
    match (close_to_tray, tray_available) {
        (true, true) => OnClose::HideToTray,
        (true, false) => OnClose::MinimizeToTaskbar,
        (false, _) => OnClose::DisconnectAndExit,
    }
}

pub fn tray_or_none<F>(factory: F) -> Option<Tray>
where
    F: FnOnce() -> Result<Tray, String>,
{
    match factory() {
        Ok(t) => Some(t),
        Err(e) => {
            eprintln!("托盘不可用：{e}");
            None
        }
    }
}

/// 主窗口任务栏/标题栏使用的 64×64 RGBA 图标像素（原版深蓝圆底白蛛）。
pub fn window_icon_rgba() -> Vec<u8> {
    RGBA_WINDOW_64.to_vec()
}

pub fn tray_icon_rgba(state: TrayState) -> &'static [u8] {
    match state {
        TrayState::Master => RGBA_MASTER_32,
        TrayState::Connected => RGBA_CONNECTED_32,
        TrayState::Busy => RGBA_BUSY_32,
        TrayState::Idle => RGBA_IDLE_32,
        TrayState::Fault => RGBA_FAULT_32,
    }
}

fn build_icon_for(state: TrayState) -> Result<Icon, String> {
    Icon::from_rgba(tray_icon_rgba(state).to_vec(), TRAY_ICON_SIZE, TRAY_ICON_SIZE)
        .map_err(|e| e.to_string())
}

/// 根据宿主唯一真相快照推导托盘五态，绝不乐观报绿。
pub fn derive_tray_state(snap: &serde_json::Value) -> TrayState {
    let st = &snap["State"];
    let busy = st["Busy"].as_bool().unwrap_or(false) || !st["Operation"].is_null();
    if busy {
        return TrayState::Busy;
    }
    let running = st["Running"].as_bool().unwrap_or(false);
    if !running {
        return TrayState::Idle;
    }
    let state_name = st["State"].as_str().unwrap_or("");
    let verified = st["ExitEvidence"]["Verified"].as_bool().unwrap_or(false);
    let guard = st["Guard"].as_str().unwrap_or("Unknown");
    let trade_programs = st["TradeProgramCount"].as_i64().unwrap_or(0);
    let guard_breach = guard == "Unprotected" || (trade_programs > 0 && guard != "Protected");

    if state_name == "Fault" || !verified || guard_breach {
        TrayState::Fault
    } else {
        TrayState::Connected
    }
}

/// 根据快照与托盘状态生成悬浮提示文案。
pub fn tooltip_for_snapshot(snap: &serde_json::Value, state: TrayState) -> String {
    let st = &snap["State"];
    let line = st["TradeName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| st["NodeName"].as_str().filter(|s| !s.is_empty()))
        .unwrap_or("");
    match state {
        TrayState::Connected => {
            if line.is_empty() {
                "Spider VPN · 已连接".to_string()
            } else {
                format!("Spider VPN · 已连接（{line}）")
            }
        }
        TrayState::Busy => "Spider VPN · 处理中".to_string(),
        TrayState::Fault => "Spider VPN · 需要注意".to_string(),
        TrayState::Idle | TrayState::Master => TOOLTIP_IDLE.to_string(),
    }
}

/// 从快照抽取托盘「切换线路」子菜单条目。
pub fn tray_lines_from_snapshot(snap: &serde_json::Value) -> Vec<TrayLineItem> {
    let st = &snap["State"];
    let running = st["Running"].as_bool().unwrap_or(false);
    let active_id = st["ActiveLineId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| st["PreferredLineId"].as_str())
        .unwrap_or("");

    st["Lines"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let id = item["Id"].as_str()?.trim();
                    if id.is_empty() {
                        return None;
                    }
                    let name = item["Name"].as_str().unwrap_or(id).trim();
                    let label = if name.is_empty() {
                        id.to_string()
                    } else {
                        name.to_string()
                    };
                    let in_use = running && item["Readiness"]["State"].as_str() == Some("InUse");
                    Some(TrayLineItem {
                        id: id.to_string(),
                        label,
                        active: in_use || (!running && id == active_id),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub struct Tray {
    /// 必须持有：drop 会把图标从通知区摘掉。
    _icon: TrayIcon,
    show: MenuItem,
    connect: MenuItem,
    disconnect: MenuItem,
    lines_menu: Submenu,
    quit: MenuItem,
    line_items: Vec<(String, CheckMenuItem)>,
    last_state: TrayState,
    last_tooltip: String,
    last_lines_sig: String,
    last_can_connect: Option<bool>,
    last_can_disconnect: Option<bool>,
}

impl Tray {
    pub fn new() -> Result<Tray, String> {
        let menu = Menu::new();
        let show = MenuItem::new(MENU_SHOW, true, None);
        let connect = MenuItem::new(MENU_CONNECT, true, None);
        let disconnect = MenuItem::new(MENU_DISCONNECT, false, None);
        let lines_menu = Submenu::new(MENU_SWITCH_LINES, false);
        let empty_hint = MenuItem::new("尚未配置线路", false, None);
        let _ = lines_menu.append(&empty_hint);
        let quit = MenuItem::new(MENU_QUIT, true, None);

        let sep1 = PredefinedMenuItem::separator();
        let sep2 = PredefinedMenuItem::separator();
        menu.append_items(&[
            &show,
            &sep1,
            &connect,
            &disconnect,
            &lines_menu,
            &sep2,
            &quit,
        ])
        .map_err(|e| format!("托盘菜单创建失败：{e}"))?;

        let initial_state = TrayState::Idle;
        let icon = build_icon_for(initial_state).map_err(|e| format!("托盘图标生成失败：{e}"))?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(icon)
            .with_tooltip(TOOLTIP_IDLE)
            // 左键不弹菜单：左键留给「显示窗口」，右键才是菜单。
            .with_menu_on_left_click(false)
            .build()
            .map_err(|e| format!("托盘图标创建失败：{e}"))?;

        Ok(Tray {
            _icon: tray,
            show,
            connect,
            disconnect,
            lines_menu,
            quit,
            line_items: Vec::new(),
            last_state: initial_state,
            last_tooltip: TOOLTIP_IDLE.to_string(),
            last_lines_sig: String::new(),
            last_can_connect: None,
            last_can_disconnect: None,
        })
    }

    /// 更新提示，并让 Windows 确认图标仍在通知区。
    pub fn set_tooltip(&mut self, text: &str) -> bool {
        if self._icon.set_tooltip(Some(text)).is_ok() {
            self.last_tooltip = text.to_string();
            true
        } else {
            false
        }
    }

    /// 重新发送当前托盘提示以探测通知区图标是否依然有效（不覆盖连接状态提示）。
    pub fn ping_tooltip(&self) -> bool {
        self._icon.set_tooltip(Some(&self.last_tooltip)).is_ok()
    }

    /// 根据当前快照同步五态图标、悬浮提示、连接/断开可用态及线路子菜单。
    pub fn sync_snapshot(&mut self, snap: &serde_json::Value) {
        let next_state = derive_tray_state(snap);
        if next_state != self.last_state {
            if let Ok(icon) = build_icon_for(next_state) {
                if self._icon.set_icon(Some(icon)).is_ok() {
                    self.last_state = next_state;
                }
            }
        }
        let next_tip = tooltip_for_snapshot(snap, next_state);
        if next_tip != self.last_tooltip && self._icon.set_tooltip(Some(&next_tip)).is_ok() {
            self.last_tooltip = next_tip;
        }

        let st = &snap["State"];
        let busy = st["Busy"].as_bool().unwrap_or(false);
        let running = st["Running"].as_bool().unwrap_or(false);
        let items = tray_lines_from_snapshot(snap);

        let can_connect = !busy && !running && !items.is_empty();
        if self.last_can_connect != Some(can_connect) {
            self.connect.set_enabled(can_connect);
            self.last_can_connect = Some(can_connect);
        }

        let can_disconnect = !busy && running;
        if self.last_can_disconnect != Some(can_disconnect) {
            self.disconnect.set_enabled(can_disconnect);
            self.last_can_disconnect = Some(can_disconnect);
        }

        let sig = format!(
            "{busy}|{}",
            items
                .iter()
                .map(|i| format!("{}:{}:{}", i.id, i.label, i.active))
                .collect::<Vec<_>>()
                .join(";")
        );
        if sig != self.last_lines_sig {
            while self.lines_menu.remove_at(0).is_some() {}
            self.line_items.clear();

            if items.is_empty() {
                self.lines_menu.set_enabled(false);
                let empty = MenuItem::new("尚未配置线路", false, None);
                let _ = self.lines_menu.append(&empty);
            } else {
                self.lines_menu.set_enabled(!busy);
                for item in &items {
                    let menu_item = CheckMenuItem::with_id(
                        format!("tray-line:{}", item.id),
                        &item.label,
                        !busy,
                        item.active,
                        None,
                    );
                    if self.lines_menu.append(&menu_item).is_ok() {
                        self.line_items.push((item.id.clone(), menu_item));
                    }
                }
            }
            self.last_lines_sig = sig;
        }
    }

    /// 取走这一轮攒下的命令。
    pub fn poll(&self) -> Vec<Cmd> {
        let mut out = Vec::new();
        while let Ok(ev) = tray_icon::TrayIconEvent::receiver().try_recv() {
            if let tray_icon::TrayIconEvent::Click {
                button: tray_icon::MouseButton::Left,
                button_state: tray_icon::MouseButtonState::Up,
                ..
            } = ev
            {
                out.push(Cmd::Show);
            }
        }
        while let Ok(ev) = tray_icon::menu::MenuEvent::receiver().try_recv() {
            let id = ev.id();
            if id == self.show.id() {
                out.push(Cmd::Show);
            } else if id == self.connect.id() {
                out.push(Cmd::Connect);
            } else if id == self.disconnect.id() {
                out.push(Cmd::Disconnect);
            } else if id == self.quit.id() {
                out.push(Cmd::Quit);
            } else if let Some((line_id, _)) =
                self.line_items.iter().find(|(_, item)| item.id() == id)
            {
                out.push(Cmd::SwitchLine(line_id.clone()));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_behaviour_has_exactly_one_rule() {
        assert_eq!(on_close(true, true), OnClose::HideToTray);
        assert_eq!(on_close(false, true), OnClose::DisconnectAndExit);
        assert_eq!(on_close(false, false), OnClose::DisconnectAndExit);
    }

    #[test]
    fn no_tray_keeps_the_taskbar_entry_when_enabled() {
        assert_eq!(on_close(true, false), OnClose::MinimizeToTaskbar);
    }

    #[test]
    fn a_running_deployment_decides_the_close_action() {
        assert_eq!(close_decision(true, false, true), OnClose::RefuseAndShowDialog);
        assert_eq!(close_decision(false, true, true), OnClose::HideToTray);
        assert_eq!(close_decision(true, true, true), OnClose::HideToTray);

        for close_to_tray in [true, false] {
            for tray in [true, false] {
                assert_eq!(
                    close_decision(close_to_tray, tray, false),
                    on_close(close_to_tray, tray),
                );
            }
        }
        assert_eq!(close_decision(false, true, false), OnClose::DisconnectAndExit);
    }

    #[test]
    fn tray_factory_failure_is_not_fatal() {
        let t = tray_or_none(|| Err("桩：没有桌面会话".to_string()));
        assert!(t.is_none());
        assert_eq!(on_close(true, t.is_some()), OnClose::MinimizeToTaskbar);
    }

    #[test]
    fn all_five_tray_and_window_icons_match_expected_geometry_and_palettes() {
        let win = window_icon_rgba();
        assert_eq!(win.len(), (WINDOW_ICON_SIZE * WINDOW_ICON_SIZE * 4) as usize);
        assert_eq!(win[3], 0, "64×64 窗口图标四角必须透明");

        for st in [
            TrayState::Master,
            TrayState::Connected,
            TrayState::Busy,
            TrayState::Idle,
            TrayState::Fault,
        ] {
            assert!(build_icon_for(st).is_ok(), "{st:?} 托盘图标必须能生成");
            let rgba = tray_icon_rgba(st);
            assert_eq!(rgba.len(), (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize);
            assert_eq!(rgba[3], 0, "{st:?} 四角必须透明");
            // (16, 4) 处应在深蓝圆盘 #0F1A38 内
            let rim = ((4 * 32 + 16) * 4) as usize;
            assert_eq!(
                &rgba[rim..rim + 3],
                &[0x0f, 0x1a, 0x38],
                "{st:?} 必须沿用原版 #0F1A38 深蓝圆盘底板"
            );
        }

        // Fault 右上角告警徽标像素必须与 Idle 不同
        let idle = tray_icon_rgba(TrayState::Idle);
        let fault = tray_icon_rgba(TrayState::Fault);
        assert_ne!(idle, fault, "告警态必须绘制右上角白环感叹号徽标");
    }

    #[test]
    fn tray_state_derivation_never_optimistically_shows_connected_when_unverified() {
        assert_eq!(
            derive_tray_state(&serde_json::json!({"State": {"Busy": true, "Running": false}})),
            TrayState::Busy
        );
        assert_eq!(
            derive_tray_state(&serde_json::json!({"State": {"Busy": false, "Running": false}})),
            TrayState::Idle
        );
        assert_eq!(
            derive_tray_state(&serde_json::json!({
                "State": {
                    "Busy": false,
                    "Running": true,
                    "State": "Connected",
                    "Guard": "Protected",
                    "TradeProgramCount": 1,
                    "ExitEvidence": {"Verified": false}
                }
            })),
            TrayState::Fault,
            "出口未核验时绝不能亮绿标"
        );
        assert_eq!(
            derive_tray_state(&serde_json::json!({
                "State": {
                    "Busy": false,
                    "Running": true,
                    "State": "Connected",
                    "Guard": "Unprotected",
                    "TradeProgramCount": 1,
                    "ExitEvidence": {"Verified": true}
                }
            })),
            TrayState::Fault,
            "保护破坏时绝不能亮绿标"
        );
        assert_eq!(
            derive_tray_state(&serde_json::json!({
                "State": {
                    "Busy": false,
                    "Running": true,
                    "State": "Connected",
                    "Guard": "Protected",
                    "TradeProgramCount": 1,
                    "ExitEvidence": {"Verified": true}
                }
            })),
            TrayState::Connected
        );
    }

    #[test]
    fn menu_items_preserve_expected_labels() {
        assert_eq!(MENU_SHOW, "显示窗口");
        assert_eq!(MENU_CONNECT, "连接");
        assert_eq!(MENU_DISCONNECT, "断开");
        assert_eq!(MENU_SWITCH_LINES, "切换线路");
        assert_eq!(MENU_QUIT, "退出");
    }
}
