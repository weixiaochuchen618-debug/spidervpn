use std::cell::Cell;
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::Instant;

use windows_sys::core::w;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, DrawTextW, EndPaint, FillRect, GetStockObject, GetSysColor, GetSysColorBrush,
    InvalidateRect, SelectObject, SetBkMode, SetTextColor, BLACK_BRUSH, COLOR_WINDOW,
    COLOR_WINDOWTEXT, DEFAULT_GUI_FONT, DT_CENTER, DT_END_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, HDC,
    PAINTSTRUCT, TRANSPARENT, WHITE_BRUSH,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{SetFocus, VK_ESCAPE, VK_RETURN};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::ipc::mobile::Qr;

const CLASS: windows_sys::core::PCWSTR = w!("SpiderVPN.MobileQr");
const TIMER: usize = 1;
const BACK: usize = 1;

/// Replaces the WebView in the main window while a private QR code is visible.
pub(super) struct Panel {
    window: Rc<Cell<HWND>>,
    owner: HWND,
    previous_affinity: Option<u32>,
}

struct Content {
    window: Rc<Cell<HWND>>,
    back: HWND,
    qr: Qr,
    capture_protected: bool,
}

fn client_rect(hwnd: HWND) -> RECT {
    let mut area = RECT::default();
    // SAFETY: This is called on the thread that owns the window.
    unsafe { GetClientRect(hwnd, &mut area) };
    area
}

impl Panel {
    pub fn show(owner: HWND, qr: Qr) -> Result<Self, ()> {
        static REGISTERED: OnceLock<bool> = OnceLock::new();
        if qr.deadline <= Instant::now() {
            return Err(());
        }
        // SAFETY: All calls are on the owning GUI thread. The module handle and class
        // name outlive both the window and its window procedure.
        unsafe {
            let instance = GetModuleHandleW(null());
            if !*REGISTERED.get_or_init(|| {
                let class = WNDCLASSW {
                    lpfnWndProc: Some(window_proc),
                    hInstance: instance,
                    hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                    lpszClassName: CLASS,
                    ..Default::default()
                };
                RegisterClassW(&class) != 0
            }) {
                return Err(());
            }
            let area = client_rect(owner);
            let hwnd = CreateWindowExW(
                0,
                CLASS,
                w!("手机接入"),
                WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                0,
                0,
                area.right,
                area.bottom,
                owner,
                null_mut(),
                instance,
                null(),
            );
            if hwnd.is_null() {
                return Err(());
            }
            let mut panel = Self {
                window: Rc::new(Cell::new(hwnd)),
                owner,
                previous_affinity: None,
            };
            let bounds = Layout::new(area, qr.size).back;
            let back = CreateWindowExW(
                0,
                w!("BUTTON"),
                w!("返回设备列表"),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                bounds.left,
                bounds.top,
                bounds.right - bounds.left,
                bounds.bottom - bounds.top,
                hwnd,
                BACK as HMENU,
                instance,
                null(),
            );
            if back.is_null() {
                return Err(());
            }
            SendMessageW(
                back,
                WM_SETFONT,
                GetStockObject(DEFAULT_GUI_FONT) as usize,
                0,
            );
            SetWindowSubclass(back, Some(back_proc), BACK, hwnd as usize);

            // Display affinity applies to the top-level window. Set it before showing
            // the QR and restore the previous value when the panel is gone.
            let mut previous = WDA_NONE;
            GetWindowDisplayAffinity(owner, &mut previous);
            let capture_protected = SetWindowDisplayAffinity(owner, WDA_EXCLUDEFROMCAPTURE) != 0;
            panel.previous_affinity = capture_protected.then_some(previous);
            let content = Box::new(Content {
                window: panel.window.clone(),
                back,
                qr,
                capture_protected,
            });
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(content) as isize);
            if SetTimer(hwnd, TIMER, 1_000, None) == 0 {
                return Err(());
            }
            ShowWindow(hwnd, SW_SHOW);
            SetFocus(back);
            Ok(panel)
        }
    }

    pub fn is_open(&self) -> bool {
        !self.window.get().is_null()
    }

    pub fn resize(&self) {
        let hwnd = self.window.get();
        if self.is_open() {
            let area = client_rect(self.owner);
            // SAFETY: Both HWNDs belong to this GUI thread.
            unsafe { MoveWindow(hwnd, 0, 0, area.right, area.bottom, 1) };
        }
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        // SAFETY: The window procedure clears the handle on WM_NCDESTROY.
        unsafe {
            if self.is_open() {
                DestroyWindow(self.window.get());
            }
            if let Some(previous) = self.previous_affinity {
                SetWindowDisplayAffinity(self.owner, previous);
            }
        }
    }
}

unsafe extern "system" fn back_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass: usize,
    parent: usize,
) -> LRESULT {
    // SAFETY: Both HWNDs belong to this GUI thread and the subclass lives with the button.
    unsafe {
        if msg == WM_KEYDOWN && (wparam == VK_ESCAPE as usize || wparam == VK_RETURN as usize) {
            PostMessageW(parent as HWND, WM_CLOSE, 0, 0);
            return 0;
        }
        if msg == WM_NCDESTROY {
            RemoveWindowSubclass(hwnd, Some(back_proc), subclass);
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: GWLP_USERDATA holds exactly one Box pointer while Content is live. Windows
    // calls this procedure on the GUI thread. Clear the pointer before freeing its value.
    unsafe {
        let content = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Content;
        match msg {
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_COMMAND
                if wparam == BACK && !content.is_null() && lparam == (*content).back as isize =>
            {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
                0
            }
            WM_SIZE if !content.is_null() => {
                let bounds = Layout::new(client_rect(hwnd), (*content).qr.size).back;
                MoveWindow(
                    (*content).back,
                    bounds.left,
                    bounds.top,
                    bounds.right - bounds.left,
                    bounds.bottom - bounds.top,
                    1,
                );
                InvalidateRect(hwnd, null(), 0);
                0
            }
            WM_ERASEBKGND => 1,
            WM_TIMER if wparam == TIMER && !content.is_null() => {
                if (*content).qr.deadline <= Instant::now() {
                    DestroyWindow(hwnd);
                } else {
                    let layout = Layout::new(client_rect(hwnd), (*content).qr.size);
                    InvalidateRect(hwnd, &layout.countdown, 0);
                }
                0
            }
            WM_PAINT if !content.is_null() => {
                paint(hwnd, &*content);
                0
            }
            WM_NCDESTROY if !content.is_null() => {
                KillTimer(hwnd, TIMER);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let content = Box::from_raw(content);
                content.window.set(null_mut());
                drop(content);
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

struct Layout {
    instruction: RECT,
    code: RECT,
    countdown: RECT,
    back: RECT,
    capture_note: RECT,
    scale: i32,
}

impl Layout {
    fn new(area: RECT, modules: i32) -> Self {
        // Four light modules on each side, with an integer pixel size for crisp edges.
        let padded = modules + 8;
        let scale = (area.right - 24).min(area.bottom - 160).clamp(0, 400) / padded;
        let size = padded * scale;
        let top = ((area.bottom - size - 136) / 2).max(4);
        let centered = |width: i32, top: i32, height: i32| {
            let left = (area.right - width) / 2;
            RECT {
                left,
                top,
                right: left + width,
                bottom: top + height,
            }
        };
        let text_width = (area.right - 24).max(0);
        let code = centered(size, top + 34, size);
        let countdown = centered(text_width, code.bottom + 7, 24);
        let back = centered(140.min(text_width), countdown.bottom + 6, 34);
        Self {
            instruction: centered(text_width, top, 28),
            code,
            countdown,
            back,
            capture_note: centered(text_width, back.bottom + 6, 25),
            scale,
        }
    }
}

unsafe fn paint(hwnd: HWND, content: &Content) {
    // SAFETY: GDI state is borrowed only between BeginPaint and EndPaint.
    unsafe {
        let mut painting = PAINTSTRUCT::default();
        let dc = BeginPaint(hwnd, &mut painting);
        if dc.is_null() {
            return;
        }
        let dirty = painting.rcPaint;
        FillRect(dc, &dirty, GetSysColorBrush(COLOR_WINDOW));
        let qr = &content.qr;
        let left = qr.deadline.saturating_duration_since(Instant::now());
        if !left.is_zero() {
            let layout = Layout::new(client_rect(hwnd), qr.size);
            let font = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
            let instruction = if layout.scale > 0 {
                "在 WireGuard 中选择「从二维码创建」，扫码后启用隧道。"
            } else {
                "请放大窗口以显示二维码。"
            };
            if overlaps(dirty, layout.instruction) {
                draw_text(dc, instruction, layout.instruction);
            }
            if layout.scale > 0 && overlaps(dirty, layout.code) {
                let scale = layout.scale;
                FillRect(dc, &layout.code, GetStockObject(WHITE_BRUSH));
                let x0 = layout.code.left + 4 * scale;
                let y0 = layout.code.top + 4 * scale;
                let black = GetStockObject(BLACK_BRUSH);
                for (index, module) in qr.modules.iter().enumerate() {
                    if *module == 1 {
                        let x = x0 + (index as i32 % qr.size) * scale;
                        let y = y0 + (index as i32 / qr.size) * scale;
                        FillRect(
                            dc,
                            &RECT {
                                left: x,
                                top: y,
                                right: x + scale,
                                bottom: y + scale,
                            },
                            black,
                        );
                    }
                }
            }
            if overlaps(dirty, layout.countdown) {
                let seconds = left.as_secs() + u64::from(left.subsec_nanos() > 0);
                draw_text(
                    dc,
                    &format!("二维码将在 {seconds} 秒后关闭"),
                    layout.countdown,
                );
            }
            if !content.capture_protected && overlaps(dirty, layout.capture_note) {
                draw_text(
                    dc,
                    "当前 Windows 未能启用防截屏，请在私密环境下扫码。",
                    layout.capture_note,
                );
            }
            SelectObject(dc, font);
        }
        EndPaint(hwnd, &painting);
    }
}

fn overlaps(a: RECT, b: RECT) -> bool {
    a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
}

unsafe fn draw_text(dc: HDC, value: &str, mut bounds: RECT) {
    let wide: Vec<u16> = value.encode_utf16().collect();
    // SAFETY: The paint DC and UTF-16 buffer are valid for the duration of the call.
    unsafe {
        DrawTextW(
            dc,
            wide.as_ptr(),
            wide.len() as i32,
            &mut bounds,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows_sys::Win32::Graphics::Gdi::{GetUpdateRect, ValidateRect};
    use zeroize::Zeroizing;

    #[test]
    fn mobile_qr_stays_in_its_parent_and_only_invalidates_countdown_on_tick() {
        // SAFETY: All handles stay on this test thread. The transparent, disabled
        // owner lets Windows track invalidation without showing or activating the fixture.
        unsafe {
            let owner = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE,
                w!("STATIC"),
                null(),
                WS_OVERLAPPEDWINDOW | WS_DISABLED,
                0,
                0,
                860,
                680,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            assert!(!owner.is_null());
            assert_ne!(SetLayeredWindowAttributes(owner, 0, 0, LWA_ALPHA), 0);
            ShowWindow(owner, SW_SHOWNOACTIVATE);
            let qr = Qr {
                size: 49,
                modules: Zeroizing::new(vec![0; 49 * 49]),
                deadline: Instant::now() + Duration::from_secs(30),
            };
            let panel = Panel::show(owner, qr).expect("create native QR panel");
            let handle = panel.window.get();
            let style = GetWindowLongPtrW(handle, GWL_STYLE) as u32;
            let parent = GetParent(handle);
            let area = client_rect(handle);
            let owner_area = client_rect(owner);
            let layout = Layout::new(area, 49);

            ValidateRect(handle, null());
            SendMessageW(handle, WM_TIMER, TIMER, 0);
            let mut dirty = RECT::default();
            let invalidated = GetUpdateRect(handle, &mut dirty, 0);
            SendMessageW(handle, WM_CLOSE, 0, 0);
            let closed = !panel.is_open();
            drop(panel);
            DestroyWindow(owner);

            assert_eq!(parent, owner);
            assert_eq!(style & (WS_CHILD | WS_POPUP), WS_CHILD);
            assert_eq!(
                (area.right, area.bottom),
                (owner_area.right, owner_area.bottom)
            );
            assert_ne!(invalidated, 0);
            assert_eq!(
                (dirty.left, dirty.top, dirty.right, dirty.bottom),
                (
                    layout.countdown.left,
                    layout.countdown.top,
                    layout.countdown.right,
                    layout.countdown.bottom
                ),
            );
            assert!(!overlaps(dirty, layout.code));
            assert!(closed);
        }
    }
}
