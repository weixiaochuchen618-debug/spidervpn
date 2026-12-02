//! Connect NinjaTrader to the installed SpiderVPN proxy while the elevated
//! desktop instance and its verified engine own the current proxy session.

#[path = "../../guard/proxy_identity.rs"]
#[allow(dead_code)]
mod proxy_identity;
mod policy;

use serde_json::Value;
use std::fs;
use std::net::SocketAddr;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::Child;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT},
    System::Threading::{
        OpenProcess, WaitForMultipleObjects, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    },
    UI::Shell::IsUserAnAdmin,
};

const INSTALL_BIN: &str = r"C:\SpiderVPN\bin";
const DATA_DIR: &str = r"C:\SpiderVPN\data";
const TRADING_EXE: &str = r"C:\Program Files\NinjaTrader 8\bin\NinjaTrader.exe";

struct Process(HANDLE);

impl Process {
    fn open(pid: u32) -> Option<Self> {
        let handle = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid)
        };
        (!handle.is_null()).then_some(Self(handle))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Session {
    engine_pid: u32,
    endpoint: SocketAddr,
}

struct Connection {
    _policy: policy::Policy,
    engine: Process,
    session: Session,
}

fn read_json(path: &Path) -> Option<Value> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes)).ok()
}

fn session_for(controller_pid: u32, runtime: &Value, config: &Value) -> Option<Session> {
    if runtime["State"] != "Running"
        || runtime["SupervisorPid"].as_u64() != Some(controller_pid.into())
        || runtime["TradingDirectAccessBlocked"] != true
    {
        return None;
    }
    let engine_pid = u32::try_from(runtime["EnginePid"].as_u64()?).ok()?;
    let inbounds = config["inbounds"].as_array()?;
    if engine_pid == 0 || inbounds.iter().any(|inbound| inbound["type"] == "tun") {
        return None;
    }
    let inbound = inbounds.iter().find(|inbound| {
        inbound["tag"] == "tc-mixed"
            && inbound["type"] == "mixed"
            && inbound["listen"] == "127.0.0.1"
    })?;
    let port = u16::try_from(inbound["listen_port"].as_u64()?).ok()?;
    let has_trade_route = config["route"]["rules"].as_array()?.iter().any(|rule| {
        fn matches(value: &Value, expected: &str) -> bool {
            let is_match = |s: &Value| s.as_str().is_some_and(|s| s.eq_ignore_ascii_case(expected));
            is_match(value) || value.as_array().is_some_and(|values| values.iter().any(is_match))
        }

        rule["outbound"] == "trade-exit"
            && (matches(&rule["process_name"], "NinjaTrader.exe")
                || matches(&rule["process_path"], TRADING_EXE))
    });
    (port != 0 && has_trade_route).then_some(Session {
        engine_pid,
        endpoint: SocketAddr::from(([127, 0, 0, 1], port)),
    })
}

fn active_session(controller_pid: u32) -> Option<Session> {
    let data = Path::new(DATA_DIR);
    let runtime = read_json(&data.join("runtime.json"))?;
    let config = read_json(&data.join("runtime-engine.json"))?;
    session_for(controller_pid, &runtime, &config)
}

fn owns_proxy(session: Session, engine: &Process, path: &Path) -> bool {
    unsafe {
        proxy_identity::verify_proxy_owner_on_handle(
            session.endpoint,
            session.engine_pid,
            path,
            engine.0,
        )
        .is_ok()
    }
}

fn attach(controller: &Child, engine_path: &Path, session: Session) -> Option<Connection> {
    let engine = Process::open(session.engine_pid)?;
    if !owns_proxy(session, &engine, engine_path) {
        return None;
    }
    let policy = policy::open(Path::new(TRADING_EXE), engine_path, session.endpoint.port()).ok()?;
    if !owns_proxy(session, &engine, engine_path)
        || active_session(controller.id()) != Some(session)
        || unsafe { WaitForSingleObject(controller.as_raw_handle(), 0) } != WAIT_TIMEOUT
    {
        return None;
    }
    Some(Connection { _policy: policy, engine, session })
}

pub(super) fn watch_if_installed(controller: Child, directory: &Path) {
    if !directory.to_str().is_some_and(|p| p.eq_ignore_ascii_case(INSTALL_BIN))
        || unsafe { IsUserAnAdmin() } == 0
        || !Path::new(TRADING_EXE).is_file()
    {
        return;
    }

    let controller_handle = controller.as_raw_handle();
    let engine_path = directory.join("sing-box.exe");
    let mut connection: Option<Connection> = None;
    while unsafe { WaitForSingleObject(controller_handle, 0) } == WAIT_TIMEOUT {
        let active = active_session(controller.id());
        if connection.as_ref().is_some_and(|current| {
            active != Some(current.session) || !owns_proxy(current.session, &current.engine, &engine_path)
        }) {
            connection = None;
        }
        if connection.is_none() {
            connection = active.and_then(|session| attach(&controller, &engine_path, session));
        }

        if let Some(current) = &connection {
            let handles = [controller_handle, current.engine.0];
            let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 1000) };
            if result != WAIT_TIMEOUT {
                connection = None;
            }
        } else {
            unsafe { WaitForSingleObject(controller_handle, 1000) };
        }
    }
}
