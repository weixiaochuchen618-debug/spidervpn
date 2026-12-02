#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod spidervpn_ui_ninjatrader;

#[cfg(windows)]
fn parse_forward_args<I>(args: I) -> std::io::Result<Vec<String>>
where
    I: IntoIterator<Item = String>,
{
    let mut replace_pid: Option<String> = None;
    let mut reconnect = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--replace-pid" => {
                if replace_pid.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "重复的 --replace-pid 参数",
                    ));
                }
                let raw = iter.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "缺少 --replace-pid 参数值",
                    )
                })?;
                let pid = raw
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "无效的 --replace-pid 进程 ID",
                        )
                    })?;
                replace_pid = Some(pid.to_string());
            }
            "--elevate-reconnect" => {
                if reconnect {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "重复的 --elevate-reconnect 参数",
                    ));
                }
                reconnect = true;
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("不支持的启动参数：{arg}"),
                ));
            }
        }
    }
    if reconnect && replace_pid.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--elevate-reconnect 需要配合 --replace-pid 使用",
        ));
    }
    let mut out = Vec::new();
    if let Some(pid) = replace_pid {
        out.push("--replace-pid".to_string());
        out.push(pid);
    }
    if reconnect {
        out.push("--elevate-reconnect".to_string());
    }
    Ok(out)
}

#[cfg(windows)]
fn main() {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let result = parse_forward_args(std::env::args().skip(1)).and_then(|forward_args| {
        let launcher = std::env::current_exe()?;
        let directory = launcher.parent().ok_or_else(|| {
            std::io::Error::other("无法确定启动器所在的目录")
        })?;
        let controller = std::process::Command::new(directory.join("spidervpn.exe"))
            .args(&forward_args)
            .current_dir(directory)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        spidervpn_ui_ninjatrader::watch_if_installed(controller, directory);
        Ok::<(), std::io::Error>(())
    });
    if let Err(error) = result {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

        let message: Vec<u16> = format!("无法启动 Spider VPN。请重新运行安装程序。\n{error}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let title: Vec<u16> = "Spider VPN".encode_utf16().chain(Some(0)).collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::parse_forward_args;

    fn parse(items: &[&str]) -> std::io::Result<Vec<String>> {
        parse_forward_args(items.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn forwards_empty_and_valid_elevate_relaunch_args() {
        assert_eq!(parse(&[]).unwrap(), Vec::<String>::new());
        assert_eq!(
            parse(&["--replace-pid", "4321"]).unwrap(),
            vec!["--replace-pid", "4321"]
        );
        assert_eq!(
            parse(&["--replace-pid", "4321", "--elevate-reconnect"]).unwrap(),
            vec!["--replace-pid", "4321", "--elevate-reconnect"]
        );
        assert_eq!(
            parse(&["--elevate-reconnect", "--replace-pid", "4321"]).unwrap(),
            vec!["--replace-pid", "4321", "--elevate-reconnect"]
        );
    }

    #[test]
    fn rejects_invalid_or_unexpected_args() {
        assert!(parse(&["--replace-pid"]).is_err());
        assert!(parse(&["--replace-pid", "0"]).is_err());
        assert!(parse(&["--replace-pid", "abc"]).is_err());
        assert!(parse(&["--elevate-reconnect"]).is_err());
        assert!(parse(&["--connect"]).is_err());
        assert!(parse(&["--replace-pid", "1", "--replace-pid", "2"]).is_err());
    }
}
