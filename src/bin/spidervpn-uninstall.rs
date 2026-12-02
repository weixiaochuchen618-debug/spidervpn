#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HWND, INVALID_HANDLE_VALUE, LPARAM, WPARAM};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DialogBoxIndirectParamW, DLGTEMPLATE, EndDialog, GetDlgItem, GetDlgItemTextW,
    GetWindowLongPtrW, GWLP_HINSTANCE, IMAGE_ICON, LoadImageW, LR_DEFAULTSIZE, LR_SHARED, MB_DEFBUTTON2,
    MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO, MessageBoxW, PostMessageW,
    SendMessageW, SetDlgItemTextW, WM_APP, WM_CLOSE, WM_COMMAND, WM_INITDIALOG, WM_SETICON,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut core::ffi::c_void;
    fn WaitForSingleObject(handle: *mut core::ffi::c_void, milliseconds: u32) -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnableWindow(hwnd: HWND, enable: i32) -> i32;
    fn SetFocus(hwnd: HWND) -> HWND;
}

const DEFAULT_INSTALL_ROOT: &str = r"C:\SpiderVPN";
const ARP_PARENT_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const ARP_KEY_NAME: &str = "SpiderVPN";
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "SpiderVPN";

const BIN_FILES: &[&str] = &[
    "sing-box.exe",
    "WebView2Loader.dll",
    "sing-box.LICENSE.txt",
    "spidervpn-ui.exe",
    "spidervpn.exe",
];

const CMD_LAUNCHERS: &[&str] = &[
    "启动SpiderVPN.cmd",
    "以管理员身份启动SpiderVPN.cmd",
    "卸载SpiderVPN.cmd",
];

const EXTRA_ROOT_FILES: &[&str] = &[
    "Spider VPN.lnk",
    "SpiderVPN (Rust).lnk",
    "SpiderVPN.lnk",
    "start-hidden.vbs",
    "uninstall.ps1",
    "用户速查.md",
    "用户手册.md",
];

const LNK_CANDIDATES: &[&str] = &[
    "Spider VPN.lnk",
    "卸载 Spider VPN.lnk",
    "SpiderVPN (Rust).lnk",
    "SpiderVPN.lnk",
    "交易通道.lnk",
];

const ID_UNINSTALL_BTN: i32 = 1;
const ID_CANCEL_BTN: i32 = 2;
const ID_ICON: i32 = 101;
const ID_TITLE: i32 = 102;
const ID_DESC: i32 = 103;
const ID_REMOVE_DATA: i32 = 104;
const ID_CONFIRM_LABEL: i32 = 105;
const ID_CONFIRM_EDIT: i32 = 106;
const ID_STATUS: i32 = 107;

const WM_PROGRESS: u32 = WM_APP + 1;
const WM_DONE: u32 = WM_APP + 2;

const BN_CLICKED: u16 = 0;
const BM_GETCHECK: u32 = 0x00F0;
const BST_CHECKED: usize = 1;
const STM_SETICON: u32 = 0x0170;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const IDYES: i32 = 6;

const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_POPUP: u32 = 0x8000_0000;
const DS_MODALFRAME: u32 = 0x0000_0080;
const DS_SETFONT: u32 = 0x0000_0040;
const DS_CENTER: u32 = 0x0000_0800;
const SS_LEFT: u32 = 0x0000_0000;
const SS_ICON: u32 = 0x0000_0003;
const BS_PUSHBUTTON: u32 = 0x0000_0000;
const BS_DEFPUSHBUTTON: u32 = 0x0000_0001;
const BS_AUTOCHECKBOX: u32 = 0x0000_0003;
const ES_AUTOHSCROLL: u32 = 0x0080;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    root: PathBuf,
    quiet: bool,
    keep_guard: bool,
}

static DIALOG_ROOT: OnceLock<PathBuf> = OnceLock::new();
static DIALOG_KEEP_GUARD: AtomicBool = AtomicBool::new(false);
static WORKER_ACTIVE: AtomicBool = AtomicBool::new(false);
static SELF_DELETE_PENDING: AtomicBool = AtomicBool::new(false);

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn show_msg(hwnd: HWND, text: &str, title: &str, flags: u32) -> i32 {
    let w_text = wide_z(text);
    let w_title = wide_z(title);
    unsafe { MessageBoxW(hwnd, w_text.as_ptr(), w_title.as_ptr(), flags) }
}

fn parse_args<I>(iter: I, default_root: PathBuf) -> Args
where
    I: IntoIterator<Item = String>,
{
    let mut root = default_root;
    let mut quiet = false;
    let mut keep_guard = false;
    let mut args = iter.into_iter().skip(1);
    while let Some(arg) = args.next() {
        let lower = arg.to_ascii_lowercase();
        match lower.as_str() {
            "--quiet" | "--silent" | "/s" | "/quiet" => quiet = true,
            "--keep-guard" => keep_guard = true,
            "--root" => {
                if let Some(val) = args.next() {
                    if !val.trim().is_empty() {
                        root = PathBuf::from(val);
                    }
                }
            }
            _ => {}
        }
    }
    Args {
        root,
        quiet,
        keep_guard,
    }
}

fn detect_default_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if name == "bin" {
                if let Some(parent) = dir.parent() {
                    return parent.to_path_buf();
                }
            }
            if dir.join("bin").join("spidervpn.exe").is_file()
                || dir.join("data").is_dir()
                || dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("SpiderVPN"))
            {
                return dir.to_path_buf();
            }
        }
    }
    PathBuf::from(DEFAULT_INSTALL_ROOT)
}

fn is_elevated() -> Result<bool, String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!("读取当前进程权限令牌失败：{}", io::Error::last_os_error()));
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut actual = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut actual,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(format!("核验管理员权限失败：{}", io::Error::last_os_error()));
    }
    Ok(elevation.TokenIsElevated != 0)
}

fn normalize_for_cmp(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    trimmed
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn path_is_inside_root(candidate: &Path, root: &Path) -> bool {
    let cand = normalize_for_cmp(candidate);
    let base = normalize_for_cmp(root);
    if cand.is_empty() || base.is_empty() {
        return false;
    }
    cand == base || cand.starts_with(&format!("{base}\\"))
}

fn validate_safe_root(root: &Path) -> Result<PathBuf, String> {
    let raw = root.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw).trim();
    if clean.is_empty() || clean.starts_with(r"\\") {
        return Err("安装目录无效或为网络路径，已拒绝卸载操作。".to_string());
    }
    let path = PathBuf::from(clean);
    if !path.is_absolute() {
        return Err(format!("安装目录必须是绝对路径：{}", path.display()));
    }
    let norm = normalize_for_cmp(&path);
    // 禁止直接指向盘符根目录或常见系统目录。
    if norm.len() <= 3 && norm.ends_with(':') {
        return Err(format!("禁止以磁盘根目录作为卸载目录：{}", path.display()));
    }
    for sys_env in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
    ] {
        if let Ok(val) = std::env::var(sys_env) {
            if !val.trim().is_empty() && norm == normalize_for_cmp(Path::new(&val)) {
                return Err(format!("禁止卸载系统/用户根目录：{}", path.display()));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!("安装目录是重解析点（符号链接/联接），已拒绝操作：{}", path.display()));
        }
    }
    Ok(path)
}

fn find_running_under_root(root: &Path) -> Vec<(u32, String, PathBuf)> {
    let my_pid = unsafe { GetCurrentProcessId() };
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            if entry.th32ProcessID != 0 && entry.th32ProcessID != my_pid {
                let name_len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
                let lower = exe_name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "spidervpn.exe" | "spidervpn-ui.exe" | "sing-box.exe"
                ) {
                    let handle = unsafe {
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID)
                    };
                    if !handle.is_null() {
                        let mut buf = vec![0u16; 4096];
                        let mut len = buf.len() as u32;
                        let ok = unsafe {
                            QueryFullProcessImageNameW(
                                handle,
                                PROCESS_NAME_WIN32,
                                buf.as_mut_ptr(),
                                &mut len,
                            )
                        };
                        unsafe { CloseHandle(handle) };
                        if ok != 0 && len > 0 {
                            let full = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                            if path_is_inside_root(&full, root) {
                                found.push((entry.th32ProcessID, lower, full));
                            }
                        }
                    }
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    found
}

fn stop_running_processes(root: &Path, report: &dyn Fn(&str)) -> Result<(), String> {
    let initial = find_running_under_root(root);
    if initial.is_empty() {
        return Ok(());
    }
    let live_exe = root.join("bin").join("spidervpn.exe");
    if initial.iter().any(|(_, name, _)| name == "spidervpn.exe") && live_exe.is_file() {
        report("正在通知运行中的 Spider VPN 断开连接并还原系统代理…");
        if let Ok(mut child) = Command::new(&live_exe)
            .arg("--disconnect")
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    report("正在关闭残留后台进程…");
    for (pid, _, _) in find_running_under_root(root) {
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !handle.is_null() {
            unsafe {
                TerminateProcess(handle, 1);
                WaitForSingleObject(handle, 3_000);
                CloseHandle(handle);
            }
        }
    }
    thread::sleep(Duration::from_millis(300));
    let left = find_running_under_root(root);
    if !left.is_empty() {
        let names: Vec<String> = left.iter().map(|(_, n, _)| n.clone()).collect();
        return Err(format!(
            "仍有进程在安装目录中运行，请先完全退出后再试：{}",
            names.join(", ")
        ));
    }
    Ok(())
}

fn run_preflight(root: &Path, keep_guard: bool) -> Result<(), String> {
    let exe = root.join("bin").join("spidervpn.exe");
    if !exe.is_file() {
        return Ok(());
    }
    let mut cmd = Command::new(&exe);
    cmd.arg("--uninstall-preflight")
        .arg(root)
        .creation_flags(CREATE_NO_WINDOW);
    if keep_guard {
        cmd.arg("--keep-guard");
    }
    let out = cmd
        .output()
        .map_err(|e| format!("无法执行卸载安全预检（{}）：{e}", exe.display()))?;
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("退出码 {:?}", out.status.code())
        };
        return Err(format!("安全预检未通过，已中止卸载（未删除任何文件）：\n{detail}"));
    }
    Ok(())
}

fn owns_cmd_shortcut(root: &Path, candidate: &Path) -> bool {
    let exe = root.join("bin").join("spidervpn.exe");
    if !exe.is_file() || !candidate.is_file() {
        return false;
    }
    Command::new(exe)
        .arg("--uninstall-owns-shortcut")
        .arg(root)
        .arg(candidate)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

fn lnk_target(path: &Path) -> Option<PathBuf> {
    use windows::core::{GUID, IUnknown, Interface, PCWSTR};
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile, STGM_READ,
    };
    use windows::Win32::UI::Shell::IShellLinkW;

    const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x0002_1401_0000_0000_c000_0000_0000_0046);
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let balance = hr.is_ok();
    if hr.is_err() && hr != RPC_E_CHANGED_MODE {
        return None;
    }
    let res = (|| {
        let link: IShellLinkW =
            unsafe { CoCreateInstance(&CLSID_SHELL_LINK, None::<&IUnknown>, CLSCTX_INPROC_SERVER) }
                .ok()?;
        let persist: IPersistFile = link.cast().ok()?;
        let file = wide_path(path);
        unsafe { persist.Load(PCWSTR(file.as_ptr()), STGM_READ) }.ok()?;
        let mut buffer = vec![0u16; 32 * 1024];
        unsafe { link.GetPath(&mut buffer, null_mut(), 0) }.ok()?;
        let len = buffer.iter().position(|&c| c == 0)?;
        if len == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buffer[..len])))
    })();
    if balance {
        unsafe { CoUninitialize() };
    }
    res
}

fn lnk_points_inside_root(lnk: &Path, root: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(lnk) else {
        return false;
    };
    if !meta.is_file() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return false;
    }
    lnk_target(lnk).is_some_and(|target| path_is_inside_root(&target, root))
}

fn desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["PUBLIC", "USERPROFILE"] {
        if let Ok(base) = std::env::var(var) {
            if !base.trim().is_empty() {
                dirs.push(PathBuf::from(base).join("Desktop"));
            }
        }
    }
    dirs
}

fn start_menu_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["ProgramData", "APPDATA"] {
        if let Ok(base) = std::env::var(var) {
            if !base.trim().is_empty() {
                let programs = PathBuf::from(base)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs");
                dirs.push(programs.join("Spider VPN"));
                dirs.push(programs.join("SpiderVPN"));
            }
        }
    }
    dirs
}

fn remove_owned_shortcuts(root: &Path) {
    for desktop in desktop_dirs() {
        for name in CMD_LAUNCHERS {
            let p = desktop.join(name);
            if owns_cmd_shortcut(root, &p) {
                let _ = fs::remove_file(&p);
            }
        }
        for name in LNK_CANDIDATES {
            let p = desktop.join(name);
            if lnk_points_inside_root(&p, root) {
                let _ = fs::remove_file(&p);
            }
        }
    }
    for menu_dir in start_menu_dirs() {
        for name in LNK_CANDIDATES {
            let p = menu_dir.join(name);
            if lnk_points_inside_root(&p, root) {
                let _ = fs::remove_file(&p);
            }
        }
        for name in CMD_LAUNCHERS {
            let p = menu_dir.join(name);
            if owns_cmd_shortcut(root, &p) {
                let _ = fs::remove_file(&p);
            }
        }
        if menu_dir.is_dir() {
            let _ = fs::remove_dir(&menu_dir);
        }
    }
    for name in CMD_LAUNCHERS {
        let p = root.join(name);
        if owns_cmd_shortcut(root, &p) {
            let _ = fs::remove_file(&p);
        }
    }
    for name in LNK_CANDIDATES {
        let p = root.join(name);
        if lnk_points_inside_root(&p, root) {
            let _ = fs::remove_file(&p);
        }
    }
}

fn remove_autostart_if_owned(root: &Path) {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

    let Ok(hkcu) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_SUBKEY, KEY_READ | KEY_WRITE) else {
        return;
    };
    let Ok(val) = hkcu.get_value::<String, _>(RUN_VALUE_NAME) else {
        return;
    };
    let trimmed = val.trim().trim_start_matches('"');
    let cmd_path = trimmed
        .split('"')
        .next()
        .map(Path::new)
        .unwrap_or_else(|| Path::new(trimmed));
    if path_is_inside_root(cmd_path, root) || val.to_ascii_lowercase().contains(&normalize_for_cmp(root)) {
        let _ = hkcu.delete_value(RUN_VALUE_NAME);
    }
}

fn remove_arp_registration() {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

    for wow in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(uninstall_root) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(ARP_PARENT_SUBKEY, KEY_ALL_ACCESS | wow)
        {
            let _ = uninstall_root.delete_subkey_all(ARP_KEY_NAME);
        }
    }
}

fn execute_uninstall(
    raw_root: &Path,
    remove_data: bool,
    keep_guard: bool,
    quiet: bool,
    report: &dyn Fn(&str),
) -> Result<String, String> {
    let remove_data = if quiet { false } else { remove_data };
    let root = validate_safe_root(raw_root)?;
    if !root.exists() {
        remove_arp_registration();
        return Ok("未发现安装目录，已清理系统卸载登记项。".to_string());
    }

    stop_running_processes(&root, report)?;

    report("正在执行安全预检…");
    run_preflight(&root, keep_guard)?;

    report("正在清理快捷方式与自启动项…");
    remove_owned_shortcuts(&root);
    remove_autostart_if_owned(&root);

    report("正在清理程序文件…");
    let bin = root.join("bin");
    for name in BIN_FILES {
        let target = bin.join(name);
        if target.exists() {
            fs::remove_file(&target)
                .map_err(|e| format!("删除程序文件失败（{}）：{e}", target.display()))?;
        }
    }
    if bin.is_dir() {
        let _ = fs::remove_dir(&bin);
    }

    for name in CMD_LAUNCHERS.iter().chain(EXTRA_ROOT_FILES.iter()) {
        let target = root.join(name);
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
    }

    report("正在注销 Windows 卸载登记项…");
    remove_arp_registration();

    let data_dir = root.join("data");
    let data_removed = if remove_data && data_dir.exists() {
        report("正在删除配置与线路数据…");
        fs::remove_dir_all(&data_dir)
            .map_err(|e| format!("删除数据目录失败（{}）：{e}", data_dir.display()))?;
        true
    } else {
        false
    };

    if fs::remove_dir(&root).is_err() {
        // 根目录内可能还包含正在运行的 Uninstall.exe 或保留的 data/，退后清理。
    }

    Ok(if data_removed {
        format!("Spider VPN 已完全卸载，安装目录与配置数据已全部清理（{}）。", root.display())
    } else {
        format!(
            "Spider VPN 已卸载，已注销 Windows 应用列表项。\n您的配置与线路数据仍保留在：{}",
            data_dir.display()
        )
    })
}

fn spawn_self_delete_if_inside(root: &Path) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if !path_is_inside_root(&exe, root) {
        return;
    }
    let sys32 = std::env::var_os("SystemRoot")
        .map(|s| PathBuf::from(s).join("System32"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"));
    let cmd_exe = sys32.join("cmd.exe");
    let exe_str = exe.to_string_lossy();
    let root_str = root.to_string_lossy();
    let is_safe_arg = |s: &str| {
        !s.chars()
            .any(|c| matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!' | '\r' | '\n'))
    };
    if !is_safe_arg(&exe_str) || !is_safe_arg(&root_str) {
        return;
    }
    let _ = std::env::set_current_dir(&sys32);
    let _ = Command::new(cmd_exe)
        .current_dir(&sys32)
        .creation_flags(CREATE_NO_WINDOW)
        .raw_arg(format!(
            "/c ping -n 2 127.0.0.1 >nul & del /f /q \"{exe_str}\" & rmdir \"{root_str}\" 2>nul"
        ))
        .spawn();
}

struct DlgBuilder {
    words: Vec<u16>,
}

impl DlgBuilder {
    fn new(title: &str, cx: i16, cy: i16, cdit: u16) -> Self {
        let mut b = Self { words: Vec::new() };
        let style = DS_SETFONT | DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
        b.push_u32(style);
        b.push_u32(0); // dwExtendedStyle
        b.push_u16(cdit);
        b.push_u16(0); // x
        b.push_u16(0); // y
        b.push_u16(cx as u16);
        b.push_u16(cy as u16);
        b.push_u16(0); // menu
        b.push_u16(0); // class
        b.push_str(title);
        b.push_u16(9); // font size
        b.push_str("MS Shell Dlg 2");
        b
    }

    fn align_dword(&mut self) {
        if self.words.len() % 2 != 0 {
            self.words.push(0);
        }
    }

    fn push_u16(&mut self, v: u16) {
        self.words.push(v);
    }

    fn push_u32(&mut self, v: u32) {
        self.words.push((v & 0xFFFF) as u16);
        self.words.push(((v >> 16) & 0xFFFF) as u16);
    }

    fn push_str(&mut self, s: &str) {
        self.words.extend(s.encode_utf16());
        self.words.push(0);
    }

    fn add_control(
        &mut self,
        class_atom: u16,
        id: i32,
        style: u32,
        x: i16,
        y: i16,
        cx: i16,
        cy: i16,
        text: &str,
    ) {
        self.align_dword();
        self.push_u32(style);
        self.push_u32(0);
        self.push_u16(x as u16);
        self.push_u16(y as u16);
        self.push_u16(cx as u16);
        self.push_u16(cy as u16);
        self.push_u16(id as u16);
        self.push_u16(0xFFFF);
        self.push_u16(class_atom);
        self.push_str(text);
        self.push_u16(0); // extraCount
    }
}

fn build_dialog_template() -> Vec<u16> {
    const CLASS_BUTTON: u16 = 0x0080;
    const CLASS_EDIT: u16 = 0x0081;
    const CLASS_STATIC: u16 = 0x0082;

    let mut d = DlgBuilder::new("卸载 Spider VPN", 290, 176, 9);
    d.add_control(CLASS_STATIC, ID_ICON, SS_ICON | WS_CHILD | WS_VISIBLE, 12, 12, 24, 24, "");
    d.add_control(
        CLASS_STATIC,
        ID_TITLE,
        SS_LEFT | WS_CHILD | WS_VISIBLE,
        44,
        12,
        234,
        12,
        "卸载 Spider VPN",
    );
    d.add_control(
        CLASS_STATIC,
        ID_DESC,
        SS_LEFT | WS_CHILD | WS_VISIBLE,
        44,
        26,
        234,
        28,
        "将停止相关进程、清理快捷方式、注销系统卸载项，并删除程序文件。",
    );
    d.add_control(
        CLASS_BUTTON,
        ID_REMOVE_DATA,
        BS_AUTOCHECKBOX | WS_TABSTOP | WS_CHILD | WS_VISIBLE,
        12,
        62,
        266,
        14,
        "同时删除配置、线路与私钥数据（默认保留）",
    );
    d.add_control(
        CLASS_STATIC,
        ID_CONFIRM_LABEL,
        SS_LEFT | WS_DISABLED | WS_CHILD | WS_VISIBLE,
        24,
        80,
        254,
        12,
        "请输入 DELETE 以确认永久删除所有数据：",
    );
    d.add_control(
        CLASS_EDIT,
        ID_CONFIRM_EDIT,
        ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP | WS_DISABLED | WS_CHILD | WS_VISIBLE,
        24,
        94,
        160,
        14,
        "",
    );
    d.add_control(
        CLASS_STATIC,
        ID_STATUS,
        SS_LEFT | WS_CHILD | WS_VISIBLE,
        12,
        118,
        266,
        22,
        "准备就绪。点击「卸载」开始清理程序。",
    );
    d.add_control(
        CLASS_BUTTON,
        ID_UNINSTALL_BTN,
        BS_DEFPUSHBUTTON | WS_TABSTOP | WS_CHILD | WS_VISIBLE,
        164,
        150,
        54,
        16,
        "卸载",
    );
    d.add_control(
        CLASS_BUTTON,
        ID_CANCEL_BTN,
        BS_PUSHBUTTON | WS_TABSTOP | WS_CHILD | WS_VISIBLE,
        224,
        150,
        54,
        16,
        "取消",
    );
    d.words
}

unsafe fn set_dlg_text(hwnd: HWND, id: i32, text: &str) {
    let w = wide_z(text);
    unsafe { SetDlgItemTextW(hwnd, id, w.as_ptr()) };
}

unsafe fn get_dlg_text(hwnd: HWND, id: i32) -> String {
    let mut buf = vec![0u16; 256];
    let len = unsafe { GetDlgItemTextW(hwnd, id, buf.as_mut_ptr(), buf.len() as i32) } as usize;
    String::from_utf16_lossy(&buf[..len])
}

unsafe fn toggle_controls(hwnd: HWND, enabled: bool, remove_data: bool) {
    let flag = if enabled { 1 } else { 0 };
    for id in [ID_REMOVE_DATA, ID_UNINSTALL_BTN, ID_CANCEL_BTN] {
        let ctrl = unsafe { GetDlgItem(hwnd, id) };
        unsafe { EnableWindow(ctrl, flag) };
    }
    let confirm_flag = if enabled && remove_data { 1 } else { 0 };
    for id in [ID_CONFIRM_LABEL, ID_CONFIRM_EDIT] {
        let ctrl = unsafe { GetDlgItem(hwnd, id) };
        unsafe { EnableWindow(ctrl, confirm_flag) };
    }
}

unsafe extern "system" fn dlg_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            let root = DIALOG_ROOT
                .get()
                .cloned()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_INSTALL_ROOT));
            let hinst = unsafe { GetWindowLongPtrW(hwnd, GWLP_HINSTANCE) } as *mut core::ffi::c_void;
            if !hinst.is_null() {
                let icon_big = unsafe { LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 32, 32, LR_SHARED) };
                let icon_small = unsafe { LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 16, 16, LR_SHARED | LR_DEFAULTSIZE) };
                if !icon_big.is_null() {
                    unsafe {
                        SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon_big as isize);
                        let icon_ctrl = GetDlgItem(hwnd, ID_ICON);
                        SendMessageW(icon_ctrl, STM_SETICON, icon_big as usize, 0);
                    }
                }
                if !icon_small.is_null() {
                    unsafe { SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icon_small as isize) };
                }
            }
            unsafe {
                set_dlg_text(
                    hwnd,
                    ID_DESC,
                    &format!(
                        "将停止 Spider VPN 相关进程、清理快捷方式与系统卸载项，并从 {} 移除程序文件。",
                        root.display()
                    ),
                );
                set_dlg_text(
                    hwnd,
                    ID_REMOVE_DATA,
                    &format!("同时永久删除数据目录（{}，默认保留）", root.join("data").display()),
                );
                SetFocus(GetDlgItem(hwnd, ID_UNINSTALL_BTN));
            }
            0
        }
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            let code = ((wparam >> 16) & 0xFFFF) as u16;
            if id == ID_REMOVE_DATA && code == BN_CLICKED {
                let checked = unsafe {
                    SendMessageW(GetDlgItem(hwnd, ID_REMOVE_DATA), BM_GETCHECK, 0, 0) as usize
                        == BST_CHECKED
                };
                unsafe {
                    EnableWindow(GetDlgItem(hwnd, ID_CONFIRM_LABEL), if checked { 1 } else { 0 });
                    EnableWindow(GetDlgItem(hwnd, ID_CONFIRM_EDIT), if checked { 1 } else { 0 });
                    if !checked {
                        set_dlg_text(hwnd, ID_CONFIRM_EDIT, "");
                    }
                }
                return 1;
            }
            if id == ID_CANCEL_BTN {
                if !WORKER_ACTIVE.load(Ordering::Acquire) {
                    unsafe { EndDialog(hwnd, 1) };
                }
                return 1;
            }
            if id == ID_UNINSTALL_BTN {
                if WORKER_ACTIVE.load(Ordering::Acquire) {
                    return 1;
                }
                let remove_data = unsafe {
                    SendMessageW(GetDlgItem(hwnd, ID_REMOVE_DATA), BM_GETCHECK, 0, 0) as usize
                        == BST_CHECKED
                };
                let root = DIALOG_ROOT
                    .get()
                    .cloned()
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_INSTALL_ROOT));
                if remove_data {
                    let typed = unsafe { get_dlg_text(hwnd, ID_CONFIRM_EDIT) };
                    if typed.trim() != "DELETE" {
                        show_msg(
                            hwnd,
                            "已勾选同时删除配置与数据目录。\n请在下方的确认框中准确输入 DELETE，或取消勾选以保留您的数据。",
                            "需要确认删除数据",
                            MB_OK | MB_ICONWARNING,
                        );
                        unsafe { SetFocus(GetDlgItem(hwnd, ID_CONFIRM_EDIT)) };
                        return 1;
                    }
                    let answer = show_msg(
                        hwnd,
                        &format!(
                            "确定要永久删除 {} 吗？\n删除后所有线路配置、服务器记录与私钥均无法恢复。",
                            root.join("data").display()
                        ),
                        "确认永久删除数据",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                    );
                    if answer != IDYES {
                        return 1;
                    }
                }

                WORKER_ACTIVE.store(true, Ordering::Release);
                unsafe {
                    toggle_controls(hwnd, false, remove_data);
                    set_dlg_text(hwnd, ID_STATUS, "正在准备卸载 Spider VPN…");
                }
                let keep_guard = DIALOG_KEEP_GUARD.load(Ordering::Acquire);
                let hwnd_raw = hwnd as isize;
                thread::spawn(move || {
                    let hwnd_t = hwnd_raw as HWND;
                    let result = execute_uninstall(&root, remove_data, keep_guard, false, &|step| {
                        let ptr = Box::into_raw(Box::new(step.to_string()));
                        unsafe { PostMessageW(hwnd_t, WM_PROGRESS, 0, ptr as LPARAM) };
                    });
                    match result {
                        Ok(summary) => {
                            let ptr = Box::into_raw(Box::new(summary));
                            unsafe { PostMessageW(hwnd_t, WM_DONE, 1, ptr as LPARAM) };
                        }
                        Err(err) => {
                            let ptr = Box::into_raw(Box::new(err));
                            unsafe { PostMessageW(hwnd_t, WM_DONE, 0, ptr as LPARAM) };
                        }
                    }
                });
                return 1;
            }
            0
        }
        WM_PROGRESS => {
            if lparam != 0 {
                let text = unsafe { Box::from_raw(lparam as *mut String) };
                unsafe { set_dlg_text(hwnd, ID_STATUS, &text) };
            }
            1
        }
        WM_DONE => {
            WORKER_ACTIVE.store(false, Ordering::Release);
            let text = if lparam != 0 {
                unsafe { *Box::from_raw(lparam as *mut String) }
            } else {
                String::new()
            };
            if wparam == 1 {
                unsafe { set_dlg_text(hwnd, ID_STATUS, "卸载完成。") };
                show_msg(hwnd, &text, "Spider VPN 卸载完成", MB_OK | MB_ICONINFORMATION);
                SELF_DELETE_PENDING.store(true, Ordering::Release);
                unsafe { EndDialog(hwnd, 0) };
            } else {
                let remove_data = unsafe {
                    SendMessageW(GetDlgItem(hwnd, ID_REMOVE_DATA), BM_GETCHECK, 0, 0) as usize
                        == BST_CHECKED
                };
                unsafe {
                    toggle_controls(hwnd, true, remove_data);
                    set_dlg_text(hwnd, ID_STATUS, "卸载未能完成，请按提示处理后重试。");
                }
                show_msg(hwnd, &text, "卸载 Spider VPN 失败", MB_OK | MB_ICONERROR);
            }
            1
        }
        WM_CLOSE => {
            if !WORKER_ACTIVE.load(Ordering::Acquire) {
                unsafe { EndDialog(hwnd, 1) };
            }
            1
        }
        _ => 0,
    }
}

fn main() {
    let args = parse_args(std::env::args(), detect_default_root());
    match is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            if !args.quiet {
                show_msg(
                    null_mut(),
                    "请以管理员身份运行 Spider VPN 卸载程序。",
                    "卸载 Spider VPN",
                    MB_OK | MB_ICONWARNING,
                );
            }
            std::process::exit(2);
        }
        Err(err) => {
            if !args.quiet {
                show_msg(null_mut(), &err, "卸载 Spider VPN", MB_OK | MB_ICONERROR);
            }
            std::process::exit(2);
        }
    }

    if args.quiet {
        match execute_uninstall(&args.root, false, args.keep_guard, true, &|_| {}) {
            Ok(_) => {
                spawn_self_delete_if_inside(&args.root);
                std::process::exit(0);
            }
            Err(_) => {
                std::process::exit(1);
            }
        }
    }

    let _ = DIALOG_ROOT.set(args.root.clone());
    DIALOG_KEEP_GUARD.store(args.keep_guard, Ordering::Release);
    let template = build_dialog_template();
    let hinst = unsafe { GetModuleHandleW(null()) };
    let rc = unsafe {
        DialogBoxIndirectParamW(
            hinst,
            template.as_ptr().cast::<DLGTEMPLATE>(),
            null_mut(),
            Some(dlg_proc),
            0,
        )
    };
    if SELF_DELETE_PENDING.load(Ordering::Acquire) && rc == 0 {
        spawn_self_delete_if_inside(&args.root);
    }
    let exit_code = if rc == 0 { 0 } else { 1 };
    std::process::exit(exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_quiet_root_and_keep_guard() {
        let a = parse_args(
            vec![
                "Uninstall.exe".into(),
                "--quiet".into(),
                "--root".into(),
                r"D:\CustomRoot".into(),
                "--keep-guard".into(),
            ],
            PathBuf::from(DEFAULT_INSTALL_ROOT),
        );
        assert_eq!(a.root, PathBuf::from(r"D:\CustomRoot"));
        assert!(a.quiet);
        assert!(a.keep_guard);
    }

    #[test]
    fn root_boundary_check_rejects_sibling_prefix() {
        assert!(path_is_inside_root(
            Path::new(r"C:\SpiderVPN\bin\spidervpn.exe"),
            Path::new(r"C:\SpiderVPN")
        ));
        assert!(!path_is_inside_root(
            Path::new(r"C:\SpiderVPN2\bin\spidervpn.exe"),
            Path::new(r"C:\SpiderVPN")
        ));
    }

    #[test]
    fn validate_safe_root_blocks_drive_root_and_unc() {
        assert!(validate_safe_root(Path::new(r"C:\")).is_err());
        assert!(validate_safe_root(Path::new(r"\\server\share")).is_err());
        assert!(validate_safe_root(Path::new("relative\\dir")).is_err());
        assert!(validate_safe_root(Path::new(r"C:\SpiderVPN")).is_ok());
    }

    #[test]
    fn dialog_template_builds_exact_control_count() {
        let words = build_dialog_template();
        assert!(words.len() > 20);
        // DLGTEMPLATE.cdit is the 5th u16 word (after style:u32 + dwExtendedStyle:u32)
        assert_eq!(words[4], 9);
    }
}
