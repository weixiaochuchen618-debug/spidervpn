use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{LocalFree, FWP_E_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

const OWN_SUBLAYER: GUID = GUID::from_u128(0x319c55e7_62b6_4a2c_93e9_5ae06112409d);
const IPV4_LOOPBACK: u32 = u32::from_be_bytes([127, 0, 0, 1]);
const TCP: u8 = 6;
const BLOCK_WEIGHT: u64 = 0x1000;
const PERMIT_WEIGHT: u64 = 0x2000;
const SPIDERVPN_SUBLAYER: GUID = GUID::from_u128(0x9c6e4b17_83af_4d52_b0e9_7a1c5d6f2b38);
const TRADECHANNEL_SUBLAYER: GUID = GUID::from_u128(0x5ae19025_7645_4e4f_bb8b_8c8d1a5de30d);

pub struct Policy(HANDLE);
impl Drop for Policy {
    fn drop(&mut self) {
        let rc = unsafe { FwpmEngineClose0(self.0) };
        if rc != 0 {
            eprintln!("WFP session close failed: 0x{rc:08x}");
            // The operating system also removes dynamic objects at process exit.
            std::process::exit(1);
        }
    }
}

struct AppId(*mut FWP_BYTE_BLOB);
impl AppId {
    fn resolve(executable: &Path) -> Result<Self, String> {
        let filename: Vec<_> = executable
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut id = AppId(null_mut());
        check("resolve application identity", unsafe {
            FwpmGetAppIdFromFileName0(filename.as_ptr(), &mut id.0)
        })?;
        if id.0.is_null() {
            return Err("WFP returned an empty application identity".into());
        }
        Ok(id)
    }
    fn condition(&self) -> FWPM_FILTER_CONDITION0 {
        condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_EQUAL,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: self.0 },
        )
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast::<*mut c_void>())
            };
        }
    }
}

struct Administrators {
    descriptor: PSECURITY_DESCRIPTOR,
    bytes: FWP_BYTE_BLOB,
}

impl Administrators {
    fn new() -> Result<Self, String> {
        // WFP evaluates the token against FWP_ACTRL_MATCH_FILTER (0x1).
        let sddl = wide("D:(A;;0x1;;;BA)");
        let mut descriptor = null_mut();
        let mut size = 0;
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                &mut size,
            )
        } == 0
        {
            return Err(format!(
                "Build proxy token condition: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            descriptor,
            bytes: FWP_BYTE_BLOB {
                size,
                data: descriptor.cast(),
            },
        })
    }
    fn condition(&mut self) -> FWPM_FILTER_CONDITION0 {
        condition(
            FWPM_CONDITION_ALE_USER_ID,
            FWP_MATCH_EQUAL,
            FWP_SECURITY_DESCRIPTOR_TYPE,
            FWP_CONDITION_VALUE0_0 {
                sd: &mut self.bytes,
            },
        )
    }
}

impl Drop for Administrators {
    fn drop(&mut self) {
        unsafe { LocalFree(self.descriptor.cast()) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn check(operation: &str, code: u32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("WFP {operation}: 0x{code:08x}"))
    }
}

fn condition(
    field_key: GUID,
    comparison: FWP_MATCH_TYPE,
    kind: FWP_DATA_TYPE,
    data: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field_key,
        matchType: comparison,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: data,
        },
    }
}

fn address(field: GUID, comparison: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
    condition(
        field,
        comparison,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 {
            uint32: IPV4_LOOPBACK,
        },
    )
}

fn port(field: GUID, comparison: FWP_MATCH_TYPE, port: u16) -> FWPM_FILTER_CONDITION0 {
    condition(
        field,
        comparison,
        FWP_UINT16,
        FWP_CONDITION_VALUE0_0 { uint16: port },
    )
}

fn tcp(comparison: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_PROTOCOL,
        comparison,
        FWP_UINT8,
        FWP_CONDITION_VALUE0_0 { uint8: TCP },
    )
}

fn tun_interface(luid: *mut u64) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        FWP_MATCH_EQUAL,
        FWP_UINT64,
        FWP_CONDITION_VALUE0_0 { uint64: luid },
    )
}

impl Policy {
    fn add(
        &self,
        name: &str,
        layer: GUID,
        sublayer: GUID,
        action: FWP_ACTION_TYPE,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let mut title = wide(name);
        let mut weight = if action == FWP_ACTION_PERMIT {
            PERMIT_WEIGHT
        } else {
            BLOCK_WEIGHT
        };
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: title.as_mut_ptr(),
                description: null_mut(),
            },
            layerKey: layer,
            subLayerKey: sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        check(name, unsafe {
            FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut())
        })
    }
}

#[allow(dead_code)]
pub fn open(
    trading_exe: &Path,
    proxy_exe: &Path,
    proxy_port: u16,
) -> Result<Policy, String> {
    if proxy_port == 0 {
        return Err("Missing local proxy port".into());
    }
    open_impl(
        std::iter::once(trading_exe),
        Some((proxy_exe, proxy_port)),
        None,
    )
}

#[allow(dead_code)]
pub fn open_with_tun(
    programs: &[std::path::PathBuf],
    proxy_exe: &Path,
    proxy_port: u16,
    luid: u64,
) -> Result<Policy, String> {
    if luid == 0 {
        return Err("Missing TUN interface LUID".into());
    }
    if proxy_port == 0 {
        return Err("Missing local proxy port".into());
    }
    open_impl(
        programs.iter().map(|p| p.as_path()),
        Some((proxy_exe, proxy_port)),
        Some(luid),
    )
}

#[allow(dead_code)]
pub fn open_for_global_tun(
    programs: &[std::path::PathBuf],
    proxy: Option<(&Path, u16)>,
    luid: u64,
) -> Result<Policy, String> {
    if luid == 0 {
        return Err("Missing TUN interface LUID".into());
    }
    if programs.is_empty() {
        return Err("Missing protected program paths".into());
    }
    let verified_proxy = match proxy {
        Some((exe, port)) if port != 0 => Some((exe, port)),
        Some(_) => return Err("Missing local proxy port".into()),
        None => None,
    };
    open_impl(
        programs.iter().map(|p| p.as_path()),
        verified_proxy,
        Some(luid),
    )
}

fn open_impl<'a>(
    programs: impl IntoIterator<Item = &'a Path>,
    proxy: Option<(&Path, u16)>,
    luid: Option<u64>,
) -> Result<Policy, String> {
    let programs = programs
        .into_iter()
        .map(AppId::resolve)
        .collect::<Result<Vec<_>, _>>()?;
    let engine = proxy
        .map(|(proxy_exe, _)| AppId::resolve(proxy_exe))
        .transpose()?;
    // FwpmFilterAdd0 copies condition values during the call; the box keeps the
    // LUID address stable for every sublayer we install it in.
    let mut tun_luid = luid.map(Box::new);
    let tun_luid_ptr: *mut u64 = match tun_luid.as_deref_mut() {
        Some(value) => value,
        None => null_mut(),
    };
    let mut name = wide("SpiderVPN trading local proxy");
    let session = FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        txnWaitTimeoutInMSec: 1800,
        ..Default::default()
    };
    let mut handle = null_mut();
    check("open session", unsafe {
        FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
    })?;
    let wfp = Policy(handle);
    check("begin transaction", unsafe {
        FwpmTransactionBegin0(wfp.0, 0)
    })?;
    let result = (|| {
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: OWN_SUBLAYER,
            displayData: session.displayData,
            weight: u16::MAX,
            ..Default::default()
        };
        check("add private sublayer", unsafe {
            FwpmSubLayerAdd0(wfp.0, &sublayer, null_mut())
        })?;

        if let (Some(engine_id), Some((_, proxy_port))) = (&engine, proxy) {
            let mut admins = Administrators::new()?;
            let recv = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
            let local = address(FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_MATCH_EQUAL);
            let local_port = port(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, proxy_port);
            wfp.add(
                "SpiderVPN local proxy: deny other listeners",
                recv,
                OWN_SUBLAYER,
                FWP_ACTION_BLOCK,
                &mut [local, local_port, tcp(FWP_MATCH_EQUAL)],
            )?;
            wfp.add(
                "SpiderVPN local proxy: verify listener and token",
                recv,
                OWN_SUBLAYER,
                FWP_ACTION_PERMIT,
                &mut [
                    engine_id.condition(),
                    admins.condition(),
                    local,
                    local_port,
                    tcp(FWP_MATCH_EQUAL),
                ],
            )?;
        }

        let mut legacy = null_mut();
        let result = unsafe {
            FwpmSubLayerGetByKey0(wfp.0, &TRADECHANNEL_SUBLAYER, &mut legacy)
        };
        let legacy_present = match result as i32 {
            0 => {
                unsafe { FwpmFreeMemory0((&mut legacy as *mut *mut FWPM_SUBLAYER0).cast()) };
                true
            }
            FWP_E_SUBLAYER_NOT_FOUND | FWP_E_NOT_FOUND => false,
            _ => return check("read TradeChannel sublayer", result),
        };
        let layers = [
            Some(OWN_SUBLAYER),
            Some(SPIDERVPN_SUBLAYER),
            legacy_present.then_some(TRADECHANNEL_SUBLAYER),
        ];
        let v4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        for trading in &programs {
            wfp.add(
                "SpiderVPN trading: block other IPv4 traffic",
                v4,
                OWN_SUBLAYER,
                FWP_ACTION_BLOCK,
                &mut [trading.condition()],
            )?;
            wfp.add(
                "SpiderVPN trading: retain IPv6 block",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                OWN_SUBLAYER,
                FWP_ACTION_BLOCK,
                &mut [trading.condition()],
            )?;
            for sublayer in layers.into_iter().flatten() {
                if let Some((_, proxy_port)) = proxy {
                    wfp.add(
                        "SpiderVPN trading: allow verified local proxy",
                        v4,
                        sublayer,
                        FWP_ACTION_PERMIT,
                        &mut [
                            trading.condition(),
                            address(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL),
                            port(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, proxy_port),
                            tcp(FWP_MATCH_EQUAL),
                        ],
                    )?;
                }
                if tun_luid.is_some() {
                    wfp.add(
                        "SpiderVPN trading: allow verified TUN",
                        v4,
                        sublayer,
                        FWP_ACTION_PERMIT,
                        &mut [
                            trading.condition(),
                            tcp(FWP_MATCH_EQUAL),
                            tun_interface(tun_luid_ptr),
                        ],
                    )?;
                }
            }
        }

        check("commit transaction", unsafe {
            FwpmTransactionCommit0(wfp.0)
        })
    })();
    if result.is_err() {
        unsafe { FwpmTransactionAbort0(wfp.0) };
    }
    result?;
    Ok(wfp)
}
