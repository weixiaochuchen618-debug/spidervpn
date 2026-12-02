//! The installed desktop adds a TUN ingress for protected TCP sockets. The
//! mixed listener and the Windows proxy journal still serve ordinary browsing.

#[path = "../bin/spidervpn_ui_ninjatrader/policy.rs"]
mod policy;

use crate::config::AppConfig;
use crate::engine::EngineConfig;
use crate::engine_config::{MARKET_TUN_TAG, MIXED_TAG, TRADE_EXIT};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::GetBestInterface,
    Storage::FileSystem::FILE_SHARE_READ,
    System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE},
};

const PHYSICAL_TAG: &str = "spidervpn-market-physical";
const ATTACH_LIMIT: Duration = Duration::from_secs(4);
const CHECK_INTERVAL: Duration = Duration::from_millis(250);

enum PolicyScope {
    Market,
    Global { probes: Vec<Ipv4Addr> },
}

pub(crate) struct Prepared {
    alias: String,
    proxy: Option<SocketAddr>,
    engine_path: PathBuf,
    config: File,
    programs: Vec<PathBuf>,
    scope: PolicyScope,
}

fn lock_readable_config(config_path: &Path, expected_text: &str) -> Result<File, String> {
    let mut locked = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(config_path)
        .map_err(|e| format!("无法锁定行情接管配置：{e}"))?;
    let mut readback = String::new();
    locked
        .read_to_string(&mut readback)
        .map_err(|e| e.to_string())?;
    if readback != expected_text && readback.strip_suffix('\n') != Some(expected_text) {
        return Err("行情接管运行配置在启动前已变化".into());
    }
    Ok(locked)
}

fn config_arg_path(engine: &EngineConfig) -> Option<&str> {
    let index = engine.args.iter().position(|arg| arg == "-c").map(|i| i + 1)?;
    engine.args.get(index).map(String::as_str)
}

pub(crate) fn extract_global_tun_details(
    config: &Value,
) -> Option<(String, Vec<Ipv4Addr>, Option<SocketAddr>)> {
    let inbounds = config.get("inbounds")?.as_array()?;
    let tun = inbounds.iter().find(|inbound| {
        inbound.get("type").and_then(Value::as_str) == Some("tun")
            && inbound.get("tag").and_then(Value::as_str) != Some(MARKET_TUN_TAG)
    })?;
    let alias = tun
        .get("interface_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(crate::engine_config::TUN_INTERFACE)
        .to_string();
    let probes = crate::engine_config::tun_probes_from_inbound(tun);
    let proxy = inbounds.iter().find_map(|inbound| {
        let is_mixed = inbound.get("tag").and_then(Value::as_str) == Some(MIXED_TAG)
            && inbound.get("type").and_then(Value::as_str) == Some("mixed")
            && inbound.get("listen").and_then(Value::as_str) == Some("127.0.0.1");
        if !is_mixed {
            return None;
        }
        let port = u16::try_from(inbound.get("listen_port")?.as_u64()?).ok()?;
        (port != 0).then_some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    });
    Some((alias, probes, proxy))
}

/// Prepare dynamic WFP permits bound to the verified Global TUN interface LUID
/// (and optional `tc-mixed` loopback listener) for configured trade programs.
pub(crate) fn prepare_global_tun(
    cfg: &AppConfig,
    engine: &EngineConfig,
) -> Result<Option<Prepared>, String> {
    if !crate::engine::actual_process_elevation()? {
        return Err("交易程序接管需要以管理员身份启动".into());
    }
    let identities = super::trade_identities(cfg);
    if identities.programs.is_empty() {
        return Ok(None);
    }
    let Some(path) = config_arg_path(engine) else {
        return Ok(None);
    };
    let source = std::fs::read_to_string(path).map_err(|e| format!("无法读取全局 TUN 配置：{e}"))?;
    let config: Value = serde_json::from_str(source.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("全局 TUN 配置无效：{e}"))?;
    let Some((alias, probes, proxy)) = extract_global_tun_details(&config) else {
        return Ok(None);
    };
    let engine_path = crate::engine::checked_engine_program(Path::new(&engine.binary))?;
    let locked = lock_readable_config(Path::new(path), &source)?;
    Ok(Some(Prepared {
        alias,
        proxy,
        engine_path,
        config: locked,
        programs: identities.programs.into_iter().map(|p| p.path).collect(),
        scope: PolicyScope::Global { probes },
    }))
}

/// Derive a fresh interface name and hold the exact configuration used to start
/// the verified engine. Temporary WFP permits use the same program paths.
pub(crate) fn prepare(
    cfg: &AppConfig,
    engine: &EngineConfig,
    proxy: SocketAddr,
    runtime_path: &Path,
) -> Result<Option<(EngineConfig, Prepared)>, String> {
    if !crate::engine::actual_process_elevation()? {
        return Err("交易程序接管需要以管理员身份启动".into());
    }
    let identities = super::trade_identities(cfg);
    if identities.programs.is_empty() {
        return Ok(None);
    }
    let Some(index) = engine
        .args
        .iter()
        .position(|arg| arg == "-c")
        .map(|i| i + 1)
    else {
        return Ok(None);
    };
    let Some(path) = engine.args.get(index) else {
        return Ok(None);
    };
    let source = std::fs::read_to_string(path).map_err(|e| format!("无法读取行情接管配置：{e}"))?;
    let mut config: Value = serde_json::from_str(source.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("行情接管配置无效：{e}"))?;
    let alias = format!("SpiderVPN-{}", crate::pairing::random_uuid_v4());
    let patterns = identities.programs.iter().flat_map(|program| {
        let mut paths = vec![crate::engine_config::process_path_pattern(&program.path.to_string_lossy())];
        if let Ok(path) = program.path.canonicalize() {
            let path = path.to_string_lossy();
            paths.push(crate::engine_config::process_path_pattern(
                path.strip_prefix(r"\\?\").unwrap_or(&path),
            ));
        }
        paths
    }).collect::<Vec<_>>();
    if !add_inbound(&mut config, &alias, proxy.port(), &patterns) {
        return Ok(None);
    }
    let engine_path = crate::engine::checked_engine_program(Path::new(&engine.binary))?;
    let config_path = runtime_path.with_file_name("runtime-engine.json");
    let text = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    crate::secretfile::write(&config_path, &text)
        .map_err(|e| format!("无法保存行情接管配置：{e}"))?;
    let locked = lock_readable_config(&config_path, &text)?;
    if super::tun_identity::alias_in_use(&alias)? {
        return Err("本次行情 TUN 接口名称已被占用".into());
    }
    let mut engine = engine.clone();
    engine.args[index] = config_path.to_string_lossy().into_owned();
    Ok(Some((
        engine,
        Prepared {
            alias,
            proxy: Some(proxy),
            engine_path,
            config: locked,
            programs: identities.programs.into_iter().map(|p| p.path).collect(),
            scope: PolicyScope::Market,
        },
    )))
}

fn add_inbound(config: &mut Value, alias: &str, proxy_port: u16, patterns: &[String]) -> bool {
    let Some(inbounds) = config["inbounds"].as_array() else {
        return false;
    };
    if inbounds
        .iter()
        .any(|i| i["type"] == "tun" || i["tag"] == MARKET_TUN_TAG)
        || !inbounds.iter().any(|i| {
            i["tag"] == MIXED_TAG
                && i["type"] == "mixed"
                && i["listen"] == "127.0.0.1"
                && i["listen_port"].as_u64() == Some(proxy_port.into())
        })
    {
        return false;
    }
    let Some(obj) = config.as_object() else {
        return false;
    };
    if !crate::engine_config::has_qualified_trade_exit(obj)
        || ["outbounds", "endpoints"].iter().any(|key| {
            obj.get(*key).and_then(Value::as_array).is_some_and(|entries| {
                entries.iter().any(|entry| entry["tag"] == PHYSICAL_TAG)
            })
        })
    {
        return false;
    }
    let split_end = crate::engine_config::managed_split_end(obj);
    let proxy_inbounds: Vec<String> = inbounds
        .iter()
        .filter_map(|inbound| inbound["tag"].as_str().map(str::to_owned))
        .collect();
    let Some(route) = config["route"].as_object_mut() else {
        return false;
    };
    let Some(rules) = route.get_mut("rules").and_then(Value::as_array_mut) else {
        return false;
    };
    // Keep the unconditional authenticated probe rule (`tc-check -> trade-exit`)
    // at index 0 so runtime self-check & latency probes never get displaced below
    // TUN-specific rules (which only match `spidervpn-market-tun`).
    let tun_insert = usize::from(
        rules
            .first()
            .is_some_and(crate::engine_config::is_unconditional_probe_route),
    );
    let split_end = split_end.min(rules.len()).max(tun_insert);
    // The mixed listener may match legacy names. A TUN socket must match the
    // resolved executable path, even when another file has the same name.
    for rule in &mut rules[tun_insert..split_end] {
        if rule["outbound"] == TRADE_EXIT
            && rule.get("process_name").is_some()
            && rule.get("inbound").is_none()
        {
            rule["inbound"] = json!(proxy_inbounds);
        }
    }
    rules.insert(split_end, json!({"inbound": MARKET_TUN_TAG, "outbound": PHYSICAL_TAG}));
    rules.splice(tun_insert..tun_insert, [
        json!({"inbound": MARKET_TUN_TAG, "network": "tcp", "process_path_regex": patterns, "outbound": TRADE_EXIT}),
        json!({
            "type": "logical", "mode": "and", "action": "reject",
            "rules": [
                {"inbound": MARKET_TUN_TAG, "network": "tcp"},
                {"process_path_regex": ".+", "invert": true}
            ]
        }),
        json!({
            "inbound": MARKET_TUN_TAG, "port": [80, 443], "action": "sniff",
            "sniffer": ["http", "tls", "quic"]
        }),
    ]);
    if route
        .get("default_interface")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        route.insert("auto_detect_interface".into(), json!(true));
    }
    config["outbounds"].as_array_mut().unwrap().push(json!({
        "type": "direct", "tag": PHYSICAL_TAG
    }));
    config["inbounds"].as_array_mut().unwrap().push(json!({
        "type": "tun",
        "tag": MARKET_TUN_TAG,
        "interface_name": alias,
        "address": ["172.29.226.1/30"],
        "route_address": ["0.0.0.0/1", "128.0.0.0/1"],
        "mtu": 1380,
        "auto_route": true,
        "dns_mode": "disabled",
        "stack": "gvisor"
    }));
    true
}

struct Active {
    if_index: u32,
    luid: u64,
    global_tun: bool,
    stop: mpsc::Sender<()>,
    worker: JoinHandle<()>,
}
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

pub(crate) fn interface_index() -> Option<u32> {
    ACTIVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|active| !active.worker.is_finished())
        .map(|active| active.if_index)
}

pub(crate) fn active_tun_guard() -> Option<(u32, u64, bool)> {
    ACTIVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|active| !active.worker.is_finished())
        .map(|active| (active.if_index, active.luid, active.global_tun))
}

pub(crate) fn stop() {
    if let Some(active) = ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = active.stop.send(());
        let _ = active.worker.join();
    }
}

impl Prepared {
    pub(crate) fn activate(self, pid: i64) -> Result<u64, String> {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = active.take() {
            let _ = previous.stop.send(());
            let _ = previous.worker.join();
        }
        let pid = u32::try_from(pid).map_err(|_| "行情引擎 PID 无效")?;
        let global_tun = matches!(self.scope, PolicyScope::Global { .. });
        let (ready, startup) = mpsc::sync_channel(1);
        let (stop, stopping) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("market-tun".into())
            .spawn(move || {
                match self.wait_for_policy(pid) {
                    Ok((engine, tun, _policy)) => {
                        if ready.send(Ok((tun.if_index, tun.luid))).is_ok() {
                            while stopping.recv_timeout(CHECK_INTERVAL)
                                == Err(mpsc::RecvTimeoutError::Timeout)
                                && self
                                    .verify_tun(&engine, pid)
                                    .is_ok_and(|current| current == tun)
                            {
                            }
                        }
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e));
                    }
                }
                drop(self.config);
            })
            .map_err(|e| format!("无法启动行情接管监控：{e}"))?;
        match startup
            .recv()
            .unwrap_or_else(|_| Err("行情接管监控提前退出".into()))
        {
            Ok((if_index, luid)) => {
                *active = Some(Active {
                    if_index,
                    luid,
                    global_tun,
                    stop,
                    worker,
                });
                Ok(luid)
            }
            Err(e) => {
                let _ = worker.join();
                Err(e)
            }
        }
    }

    fn wait_for_policy(
        &self,
        pid: u32,
    ) -> Result<
        (
            OwnedHandle,
            super::tun_identity::TunCandidate,
            policy::Policy,
        ),
        String,
    > {
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return Err(format!(
                "无法读取行情引擎进程：{}",
                std::io::Error::last_os_error()
            ));
        }
        let engine = unsafe { OwnedHandle::from_raw_handle(raw) };
        let deadline = Instant::now() + ATTACH_LIMIT;
        let tun = loop {
            match self.verify_tun(&engine, pid) {
                Ok(tun) => break tun,
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => thread::sleep(CHECK_INTERVAL),
            }
        };
        let policy = policy::open_for_global_tun(
            &self.programs,
            self.proxy.as_ref().map(|p| (self.engine_path.as_path(), p.port())),
            tun.luid,
        )?;
        if self.verify_tun(&engine, pid)? != tun {
            return Err("应用行情规则期间 TUN 接口已变化".into());
        }
        Ok((engine, tun, policy))
    }

    fn verify_tun(
        &self,
        engine: &OwnedHandle,
        pid: u32,
    ) -> Result<super::tun_identity::TunCandidate, String> {
        unsafe {
            super::proxy_identity::verify_live_process_handle(
                engine.as_raw_handle(),
                pid,
                &self.engine_path,
            )?;
            if let Some(proxy) = self.proxy {
                super::proxy_identity::verify_proxy_owner_on_handle(
                    proxy,
                    pid,
                    &self.engine_path,
                    engine.as_raw_handle(),
                )?;
            }
        }
        let tun = super::tun_identity::identify_tun_candidate(&self.alias)?;
        let routed = match &self.scope {
            PolicyScope::Market => {
                let mut index = 0;
                // This is a route-table query, with no network request.
                let probe_address = u32::from_ne_bytes([198, 18, 0, 1]);
                unsafe { GetBestInterface(probe_address, &mut index) == 0 && index == tun.if_index }
            }
            PolicyScope::Global { probes } => probes.iter().any(|ip| {
                let mut index = 0;
                let probe_address = u32::from_ne_bytes(ip.octets());
                unsafe { GetBestInterface(probe_address, &mut index) == 0 && index == tun.if_index }
            }),
        };
        if !routed {
            return Err("行情 TUN 接口尚未接管 IPv4 路由".into());
        }
        Ok(tun)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_inbound_preserves_tc_check_first_rule_invariant() {
        let mut cfg = json!({
            "inbounds": [
                {"type": "mixed", "tag": "tc-mixed", "listen": "127.0.0.1", "listen_port": 17890},
                {
                    "type": "socks", "tag": "tc-check", "listen": "127.0.0.1", "listen_port": 17893,
                    "users": [{"username": "u", "password": "p"}]
                }
            ],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "hk", "server": "198.51.100.1", "server_port": 443},
                {"type": "selector", "tag": "trade-exit", "outbounds": ["hk"], "default": "hk"},
                {"type": "selector", "tag": "daily-exit", "outbounds": ["direct", "hk"], "default": "direct"}
            ],
            "route": {
                "rules": [
                    {"inbound": ["tc-check"], "outbound": "trade-exit"},
                    {"process_name": ["NinjaTrader.exe"], "outbound": "trade-exit"},
                    {"action": "route", "inbound": ["tc-mixed"], "outbound": "daily-exit"}
                ],
                "final": "daily-exit"
            }
        });
        assert!(add_inbound(&mut cfg, "SpiderVPN-test", 17890, &[r"(?i)^c:\\nt\.exe$".into()]));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(crate::engine_config::is_unconditional_probe_route(&rules[0]), "first rule must remain tc-check -> trade-exit: {rules:?}");
        assert_eq!(rules[1]["inbound"], MARKET_TUN_TAG);
        assert_eq!(rules[1]["outbound"], TRADE_EXIT);
        let root = std::env::temp_dir().join(format!("spidervpn-mtun-probe-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("rt.json");
        std::fs::write(&p, cfg.to_string()).unwrap();
        assert_eq!(crate::engine_config::probe_evidence_skip_reason_for_session(&p, 17893, "u", "p"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_global_tun_details_parses_alias_probes_and_mixed_proxy() {
        let cfg = json!({
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "trade-tun",
                    "interface_name": "SpiderVPN",
                    "address": ["172.30.250.1/30"]
                },
                {
                    "type": "mixed",
                    "tag": "tc-mixed",
                    "listen": "127.0.0.1",
                    "listen_port": 17890
                }
            ]
        });
        let (alias, probes, proxy) = extract_global_tun_details(&cfg).expect("global tun parsed");
        assert_eq!(alias, "SpiderVPN");
        assert!(probes.contains(&Ipv4Addr::new(172, 30, 250, 1)));
        assert_eq!(proxy, Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17890)));

        let market_only = json!({
            "inbounds": [
                { "type": "tun", "tag": MARKET_TUN_TAG, "interface_name": "SpiderVPN-1" }
            ]
        });
        assert!(extract_global_tun_details(&market_only).is_none());
    }
}
