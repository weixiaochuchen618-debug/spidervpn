use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use qrcodegen::{QrCode, QrCodeEcc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use super::{Ctx, LineServer};
use crate::{deploy, events, pairhost, pairing, pairstore, ssh};

pub(crate) const DEFAULT_DNS: &str = "1.1.1.1";
pub(crate) const QR_LIFETIME: Duration = Duration::from_secs(120);
const INVITE_LIFETIME: i64 = 600;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const STORE_ERROR: &str = "手机接入记录无法读写，请检查本机数据目录。";
const BINDING_ERROR: &str = "邀请或授权的设备标识与原申请不一致，请刷新设备列表核对。";
const UNKNOWN: &str = "邀请签发结果未知。请等本次邀请有效期结束后再添加手机。";

static STATE_GATE: Mutex<()> = Mutex::new(());
static QR: Mutex<Option<(String, Qr)>> = Mutex::new(None);

#[derive(Default, Deserialize, Serialize)]
pub(super) struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    devices: Vec<Device>,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    name: String,
    dns: Ipv4Addr,
    expires: i64,
    #[serde(flatten)]
    phase: Phase,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum Phase {
    Issuing,
    Invited {
        id: String,
        ticket: String,
    },
    Requested {
        id: String,
        request: Request,
        capsule: String,
    },
}

#[derive(Clone, Deserialize, Serialize)]
struct Request {
    id: String,
    device_id: String,
    public_key: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Device {
    pub name: String,
    pub public_key: String,
    device_id: String,
    address: String,
}

#[derive(Deserialize, Serialize)]
struct Secrets {
    enrollment: Value,
    recipient: String,
    tunnel: String,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.recipient.zeroize();
        self.tunnel.zeroize();
        for field in ["Invite", "PairRequest"] {
            if let Some(Value::String(text)) = self.enrollment.get_mut(field) {
                text.zeroize();
            }
        }
    }
}

pub(crate) struct Qr {
    pub size: i32,
    pub modules: Zeroizing<Vec<u8>>,
    pub deadline: Instant,
}

pub(crate) fn take_qr(id: &str) -> Option<Qr> {
    let mut slot = QR.lock().ok()?;
    if slot
        .as_ref()
        .is_some_and(|(current, qr)| current == id && qr.deadline > Instant::now())
    {
        return slot.take().map(|(_, qr)| qr);
    }
    None
}

fn now() -> i64 {
    crate::model::now_epoch_secs_u64() as i64
}

fn state_path(root: &Path, server_id: &str) -> PathBuf {
    root.join("servers").join(server_id).join("mobile.json")
}

impl State {
    pub(super) fn load(root: &Path, server_id: &str) -> Result<Self, &'static str> {
        Self::read(&state_path(root, server_id))
    }

    fn read(path: &Path) -> Result<Self, &'static str> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|_| STORE_ERROR),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err(STORE_ERROR),
        }
    }

    fn save(&self, path: &Path) -> Result<(), &'static str> {
        let text = serde_json::to_string(self).map_err(|_| STORE_ERROR)?;
        crate::secretfile::write(path, &text).map_err(|_| STORE_ERROR)
    }

    fn discard_expired(&mut self, path: &Path, timestamp: i64) -> Result<(), &'static str> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.expires <= timestamp)
        {
            self.pending = None;
            self.save(path)?;
        }
        Ok(())
    }

    fn clear_pending(&mut self, path: &Path) -> Result<(), &'static str> {
        self.pending = None;
        self.save(path)
    }

    pub(super) fn panel(&self) -> Value {
        let Some(pending) = self
            .pending
            .as_ref()
            .filter(|pending| pending.expires > now())
        else {
            return json!({"state":"ready"});
        };
        let state = match pending.phase {
            Phase::Issuing => "unknown",
            Phase::Invited { .. } | Phase::Requested { .. } => "pending",
        };
        json!({"state":state,"name":pending.name,"expires":pending.expires})
    }

    pub(super) fn device(&self, key: &str) -> Option<&Device> {
        self.devices.iter().find(|device| device.public_key == key)
    }

    pub(super) fn phone_name(&self, key: &str) -> Option<&str> {
        if let Some(device) = self.device(key) {
            return Some(&device.name);
        }
        let pending = self.pending.as_ref()?;
        match &pending.phase {
            Phase::Requested { request, .. } if request.public_key == key => Some(&pending.name),
            _ => None,
        }
    }
}

pub(crate) fn expire(root: &Path) {
    if let Ok(mut slot) = QR.try_lock() {
        if slot
            .as_ref()
            .is_some_and(|(_, qr)| qr.deadline <= Instant::now())
        {
            *slot = None;
        }
    }
    let Ok(_gate) = STATE_GATE.try_lock() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(root.join("servers")) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path().join("mobile.json");
        if let Ok(mut state) = State::read(&path) {
            let _ = state.discard_expired(&path, now());
        }
    }
}

/// Tombstone the local retry before revocation, including a timeout with unknown result.
pub(super) fn stop_retry(root: &Path, server_id: &str, key: &str) -> Result<(), String> {
    let _gate = STATE_GATE.lock().map_err(|_| STORE_ERROR)?;
    let path = state_path(root, server_id);
    let Ok(mut state) = State::read(&path) else {
        return Ok(());
    };
    if matches!(state.pending.as_ref().map(|p| &p.phase),
        Some(Phase::Requested { request, .. }) if request.public_key == key)
    {
        state.clear_pending(&path)?;
    }
    Ok(())
}

pub(super) fn forget_revoked(root: &Path, server_id: &str, key: &str) {
    let Ok(_gate) = STATE_GATE.lock() else { return };
    let path = state_path(root, server_id);
    if let Ok(mut state) = State::read(&path) {
        if state.device(key).is_some() {
            state.devices.retain(|device| device.public_key != key);
            let _ = state.save(&path);
        }
    }
}

struct Server<'a>(&'a LineServer);

impl Server<'_> {
    fn authority(&self, identity: &pairhost::Identity) -> Result<Option<Ipv4Addr>, String> {
        pairhost::check_mobile_authority(
            &self.0.record.target(),
            (&self.0.credential).into(),
            &self.0.record.fingerprint,
            &self.0.spec.interface,
            identity,
        )
        .map_err(|error| error.message)
    }

    fn peers(&self) -> Result<Vec<deploy::PeerInfo>, String> {
        let environment = deploy::inspect(
            &self.0.record.target(),
            &self.0.credential,
            Some(&self.0.record.fingerprint),
            Some(&self.0.spec.interface),
            READ_TIMEOUT,
        )
        .map_err(|_| "无法通过 SSH 核对服务器上的 WireGuard 设备。")?;
        environment
            .tunnel
            .filter(|tunnel| tunnel.up)
            .map(|tunnel| tunnel.devices)
            .ok_or_else(|| "服务器的 WireGuard 接口未运行，请先检查隧道。".to_string())
    }

    fn status(&self, id: &str) -> Result<Value, String> {
        if !pairing::is_uuid_v4_shape(id) {
            return Err(BINDING_ERROR.into());
        }
        let value = pairhost::status_preinstalled(
            &self.0.record.target(),
            &self.0.credential,
            Some(&self.0.record.fingerprint),
            id,
        )
        .map_err(|_| "无法核对这张手机邀请的状态，请稍后重试。")?;
        if field(&value, "inviteId") != id {
            return Err(BINDING_ERROR.into());
        }
        Ok(value)
    }

    fn cancel(&self, id: &str) -> Result<(), String> {
        let value = pairhost::cancel_preinstalled(
            &self.0.record.target(),
            &self.0.credential,
            Some(&self.0.record.fingerprint),
            id,
        )
        .map_err(|_| "服务器未确认作废。请重新核对状态；已授权的手机可在设备列表撤销。")?;
        if field(&value, "inviteId") != id || field(&value, "state") != "Cancelled" {
            return Err("服务器未确认作废这张手机邀请。".into());
        }
        Ok(())
    }

    fn entropy(&self, id: &str) -> String {
        format!(
            "SpiderVPN.Mobile.v1|{}|{}|{id}",
            self.0.record.id, self.0.record.fingerprint
        )
    }

    fn check_dns(&self, resolver: Ipv4Addr, interface_address: Option<Ipv4Addr>) -> Result<(), String> {
        // A tunnel-local resolver must answer on the WireGuard address, even when its loopback listener works.
        let source = interface_address
            .filter(|ip| *ip == resolver)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let command = format!("python3 -I -c '{DNS_PROBE}' {resolver} {source}");
        let result = ssh::exec(
            &self.0.record.target(),
            &self.0.credential,
            Some(&self.0.record.fingerprint),
            &command,
            READ_TIMEOUT,
        );
        if result.is_ok_and(|out| out.code == 0 && !out.truncated && out.stdout.trim() == "DNS_OK")
        {
            Ok(())
        } else {
            Err(format!(
                "VPS 未能通过 {resolver}:53 完成 DNS 查询。请填写这台服务器可访问的 IPv4 解析器。"
            ))
        }
    }
}

const DNS_PROBE: &str = r#"import os, socket, struct, sys
ident = os.urandom(2)
question = b"\x07example\x03com\x00\x00\x01\x00\x01"
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    s.bind((sys.argv[2], 0))
    s.connect((sys.argv[1], 53))
    s.send(ident + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question)
    reply = s.recv(4096)
if len(reply) >= 12 + len(question) and reply[:2] == ident:
    flags, questions, answers = struct.unpack("!3H", reply[2:8])
    if flags & 0xfa0f == 0x8000 and questions == 1 and answers and reply[12:12+len(question)] == question:
        print("DNS_OK")
"#;

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn dns_input(input: &str) -> Result<Ipv4Addr, &'static str> {
    input
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_link_local()
        })
        .ok_or("请填写手机经隧道访问的 IPv4 DNS 服务器地址。")
}

pub(crate) fn mobile_config(
    response: &Value,
    enrollment: &pairstore::Enrollment,
    tunnel: &str,
    dns: Ipv4Addr,
) -> Result<Zeroizing<String>, pairing::PairError> {
    let standard = Zeroizing::new(pairing::tunnel::render(
        response,
        tunnel,
        &enrollment.client_request,
    )?);
    let mut config = Zeroizing::new(String::with_capacity(standard.len() + 45));
    for line in standard.lines() {
        if line.starts_with("MTU =") {
            continue;
        }
        config.push_str(if line == "AllowedIPs = 0.0.0.0/0" {
            "AllowedIPs = 0.0.0.0/0, ::/0"
        } else {
            line
        });
        config.push_str("\r\n");
        if line.starts_with("Address =") {
            use std::fmt::Write;
            let _ = write!(config, "DNS = {dns}\r\nMTU = 1280\r\n");
        }
    }
    Ok(config)
}

impl Request {
    fn from_enrollment(enrollment: &pairstore::Enrollment) -> Self {
        Self {
            id: field(&enrollment.client_request, "RequestId").into(),
            device_id: field(&enrollment.client_request, "DeviceId").into(),
            public_key: field(&enrollment.client_request, "ClientPublicKey").into(),
        }
    }

    fn assigned_peer<'a>(
        &self,
        status: &Value,
        peers: &'a [deploy::PeerInfo],
    ) -> Result<&'a deploy::PeerInfo, &'static str> {
        if field(status, "state") != "Consumed"
            || field(status, "requestId") != self.id
            || field(status, "deviceId") != self.device_id
            || field(status, "clientPublicKey") != self.public_key
        {
            return Err(BINDING_ERROR);
        }
        let address = field(status, "clientAddress");
        peers
            .iter()
            .find(|peer| peer.public_key == self.public_key && peer.address == address)
            .ok_or("邀请已消费，但服务器运行中的 peer 已不存在或地址不符。请刷新设备列表核对。")
    }
}

enum Action {
    Add,
    Resume,
    Cancel,
}

pub(super) fn handle(ctx: &Ctx, raw: &str, action: &str) -> String {
    if !matches!(ctx.source, events::Source::Ui) {
        return json!({"ok":false,"error":"请从桌面应用的「服务器与设备」操作。"}).to_string();
    }
    let request: Value = serde_json::from_str(raw).unwrap_or_default();
    let server_id = field(&request, "ServerId");
    let result = (|| {
        let selected = super::server_by_id(ctx, server_id)?;
        let action = match action {
            "server-mobile-add" => Action::Add,
            "server-mobile-resume" => Action::Resume,
            _ => Action::Cancel,
        };
        if !pairhost::line_hosts(&ctx.root).iter().any(|(id, host)| {
            id == field(&request, "Id") && host.eq_ignore_ascii_case(&selected.record.host)
        }) {
            return Err("线路与服务器记录不匹配。请从对应线路重新打开设备页。".into());
        }
        let _gate = STATE_GATE.lock().map_err(|_| STORE_ERROR)?;
        let path = state_path(&ctx.root, &selected.record.id);
        let mut state = State::read(&path)?;
        state.discard_expired(&path, now())?;
        manage(
            &Server(&selected),
            &ctx.root,
            &path,
            &mut state,
            &request,
            action,
        )
    })();
    let mut result = match result {
        Ok(value) => json!({"ok":true,"serverMobile":value}),
        Err(error) => json!({"ok":false,"error":error,"serverMobile":{"error":error}}),
    };
    if pairing::is_uuid_v4_shape(server_id) {
        result["serverMobile"]["serverId"] = json!(server_id);
        if let Ok(state) = State::load(&ctx.root, server_id) {
            result["serverMobile"]["pending"] = state.panel();
        }
    }
    result.to_string()
}

fn manage(
    server: &Server<'_>,
    root: &Path,
    path: &Path,
    state: &mut State,
    input: &Value,
    action: Action,
) -> Result<Value, String> {
    if matches!(action, Action::Add) && state.pending.is_some() {
        return Err("这台服务器已有一项手机接入待处理。".into());
    }
    if !matches!(action, Action::Add) {
        match state.pending.as_ref().map(|p| &p.phase) {
            None => return Err("没有可继续的手机接入，或邀请已过期。".into()),
            Some(Phase::Issuing) => return Err(UNKNOWN.into()),
            _ => {}
        }
    }
    let identity = pairhost::load_identity(&pairhost::identity_path(root, &server.0.record.id))
        .ok_or("请先在「邀请其他电脑」中开启接收服务，保存这台服务器的配对指纹。")?;
    if identity.endpoint.parse::<std::net::SocketAddrV4>().is_err() {
        return Err("这台服务器的邀请入口需要配置为 IPv4 地址。".into());
    }
    let interface_address = server.authority(&identity)?;
    if matches!(action, Action::Cancel) {
        cancel(server, path, state)?;
        return Ok(json!({"message":"手机邀请已作废。"}));
    }
    if matches!(action, Action::Add) {
        let name = field(input, "Name").trim();
        pairing::validate_device_name(name).map_err(|error| error.message)?;
        let dns = dns_input(field(input, "Dns").trim())?;
        server.check_dns(dns, interface_address)?;
        server.peers()?;
        // A lost SSH reply can mean the authority issued successfully. Reserve the slot
        // until expiry and never guess an invite id from a name.
        state.pending = Some(Pending {
            name: name.into(),
            dns,
            expires: now() + INVITE_LIFETIME + 120,
            phase: Phase::Issuing,
        });
        state.save(path)?;
        let issued = pairhost::create_preinstalled(
            &server.0.record.target(),
            &server.0.credential,
            Some(&server.0.record.fingerprint),
            INVITE_LIFETIME,
            name,
            &identity,
            now(),
        )
        .map_err(|_| UNKNOWN)?;
        let pending = state.pending.as_mut().ok_or(STORE_ERROR)?;
        pending.expires = issued.invite.expires_unix;
        let ticket = pairing::dpapi::protect_with(
            &issued.invite.code,
            server.entropy(&issued.invite.invite_id).as_bytes(),
        );
        pending.phase = Phase::Invited {
            id: issued.invite.invite_id,
            ticket: ticket.as_ref().cloned().unwrap_or_default(),
        };
        state.save(path)?;
        if ticket.is_err() {
            cancel(server, path, state)?;
            return Err("Windows 无法保护手机接入凭据，已作废邀请。".into());
        }
    }
    authorize(server, &identity, path, state)
}

fn cancel(server: &Server<'_>, path: &Path, state: &mut State) -> Result<(), String> {
    let (id, request) = match &state.pending.as_ref().ok_or(STORE_ERROR)?.phase {
        Phase::Issuing => return Err(UNKNOWN.into()),
        Phase::Invited { id, .. } => (id, None),
        Phase::Requested { id, request, .. } => (id, Some(request)),
    };
    match field(&server.status(id)?, "state") {
        "Open" => {
            if let Some(request) = request {
                if server
                    .peers()?
                    .iter()
                    .any(|peer| peer.public_key == request.public_key)
                {
                    return Err(
                        "服务器已出现这台手机的 peer，请先刷新列表，并在设备列表撤销。".into(),
                    );
                }
            }
            server.cancel(id)?;
        }
        "Cancelled" | "Expired" => {}
        "Consumed" => return Err("这张邀请已授权。可继续扫码，或刷新设备列表后撤销该手机。".into()),
        _ => return Err("服务器未给出可作废的邀请状态。".into()),
    }
    state.clear_pending(path)?;
    Ok(())
}

fn authorize(
    server: &Server<'_>,
    identity: &pairhost::Identity,
    path: &Path,
    state: &mut State,
) -> Result<Value, String> {
    let pending = state.pending.as_ref().ok_or(STORE_ERROR)?;
    let (id, raw_code, saved) = match &pending.phase {
        Phase::Issuing => return Err(UNKNOWN.into()),
        Phase::Invited { id, ticket } => (
            id.clone(),
            Zeroizing::new(
                pairing::dpapi::unprotect_with(ticket, server.entropy(id).as_bytes())
                    .map_err(|_| "无法解开原凭据，请作废这张手机邀请。")?,
            ),
            None,
        ),
        Phase::Requested {
            id,
            request,
            capsule,
        } => {
            let clear = Zeroizing::new(
                pairing::dpapi::unprotect_with(capsule, server.entropy(id).as_bytes()).map_err(
                    |_| "无法解开原申请。未使用的邀请可以作废，已授权的手机请从设备列表撤销。",
                )?,
            );
            let saved: Secrets = serde_json::from_str(&clear).map_err(|_| STORE_ERROR)?;
            let code = Zeroizing::new(field(&saved.enrollment, "Invite").to_string());
            (id.clone(), code, Some((request.clone(), saved)))
        }
    };
    let (name, dns) = (pending.name.clone(), pending.dns);
    let status = server.status(&id)?;
    let status_name = field(&status, "state");
    match status_name {
        "Open" => {
            if let Some((request, _)) = &saved {
                if server
                    .peers()?
                    .iter()
                    .any(|peer| peer.public_key == request.public_key)
                {
                    return Err(
                        "邀请仍显示待用，但该手机的 peer 已出现。请刷新设备列表核对，再决定撤销。"
                            .into(),
                    );
                }
            }
        }
        "Consumed" => {
            let (request, _) = saved.as_ref().ok_or(BINDING_ERROR)?;
            request.assigned_peer(&status, &server.peers()?)?;
        }
        "Cancelled" | "Expired" => {
            state.clear_pending(path)?;
            return Err("手机邀请已失效，请重新添加手机。".into());
        }
        _ => return Err("服务器未返回可用的手机邀请状态。".into()),
    }
    let code = pairing::parse_code(&raw_code, false, now()).map_err(|error| error.message)?;
    if code.invite_id != id
        || format!("{}:{}", code.host, code.port) != identity.endpoint
        || code.tls_sha256 != identity.tls_sha256
        || code.management_fingerprint != identity.management_fingerprint
    {
        return Err(BINDING_ERROR.into());
    }
    let (online_status, descriptor) =
        pairing::read_invitation(&raw_code, false, HTTP_TIMEOUT, now()).map_err(|error| {
            format!(
                "无法读取手机邀请。{} 可继续原申请或作废未使用的邀请。",
                error.message
            )
        })?;
    pairing::join::check_status(&online_status).map_err(|error| error.message)?;
    if field(&descriptor.invite, "NodeId") != identity.node_id
        || field(&descriptor.invite, "ServerPublicKey") != identity.server_public_key
    {
        return Err(BINDING_ERROR.into());
    }
    // GET may observe a newer state than SSH status. Verify again on retry before sending a POST.
    if online_status != "InvitationReady" && status_name == "Open" {
        let (request, _) = saved.as_ref().ok_or(BINDING_ERROR)?;
        request.assigned_peer(&server.status(&id)?, &server.peers()?)?;
    }
    let (mut enrollment, recipient, tunnel) = match saved {
        Some((expected, saved)) => {
            let enrollment =
                pairstore::Enrollment::from_json(&saved.enrollment).map_err(|_| STORE_ERROR)?;
            let actual = Request::from_enrollment(&enrollment);
            if actual.id != expected.id
                || actual.device_id != expected.device_id
                || actual.public_key != expected.public_key
                || enrollment.invite_id != id
                || pairing::keys::tunnel_public_from_private_b64(&saved.tunnel)
                    .ok()
                    .as_deref()
                    != Some(&actual.public_key)
            {
                return Err(BINDING_ERROR.into());
            }
            let recipient = pairing::keys::recipient_from_pkcs8_b64(&saved.recipient)
                .map_err(|_| STORE_ERROR)?;
            (enrollment, recipient, Zeroizing::new(saved.tunnel.clone()))
        }
        None => {
            let (enrollment, generated) =
                pairing::join::prepare_application(&raw_code, &code, &descriptor, &name, now())
                    .map_err(|error| error.message)?;
            let saved = Secrets {
                enrollment: enrollment.to_json(),
                recipient: generated.recipient_pkcs8_b64,
                tunnel: generated.tunnel_private_b64,
            };
            let clear = Zeroizing::new(serde_json::to_string(&saved).map_err(|_| STORE_ERROR)?);
            let capsule = pairing::dpapi::protect_with(&clear, server.entropy(&id).as_bytes())
                .map_err(|_| STORE_ERROR)?;
            let pending = state.pending.as_mut().ok_or(STORE_ERROR)?;
            pending.phase = Phase::Requested {
                id: id.clone(),
                request: Request::from_enrollment(&enrollment),
                capsule,
            };
            state.save(path)?;
            (
                enrollment,
                generated.recipient_private,
                Zeroizing::new(saved.tunnel.clone()),
            )
        }
    };
    let result = pairing::join::authorize_application(
        &code,
        &descriptor,
        &enrollment,
        &recipient,
        HTTP_TIMEOUT,
    );
    enrollment.invite_code.zeroize();
    enrollment.pair_request.zeroize();
    let (_, authorization) = result.map_err(|error| {
        format!(
            "手机授权未完成。{} 继续时会先核对邀请和运行中的 peer。",
            error.message
        )
    })?;
    let response = &authorization["ClientResponse"];
    let endpoint = field(response, "PublicEndpoint");
    if field(response, "NodeId") != identity.node_id
        || field(response, "ServerPublicKey") != identity.server_public_key
        || endpoint
            .parse::<std::net::SocketAddrV4>()
            .ok()
            .map(|address| address.ip().to_string())
            .as_deref()
            != Some(code.host.as_str())
    {
        return Err(BINDING_ERROR.into());
    }
    let request = Request::from_enrollment(&enrollment);
    let status = server.status(&id)?;
    let peers = server.peers()?;
    let peer = request.assigned_peer(&status, &peers)?;
    if field(response, "ClientAddress") != peer.address {
        return Err(BINDING_ERROR.into());
    }
    let config =
        mobile_config(response, &enrollment, &tunnel, dns).map_err(|error| error.message)?;
    let matrix =
        QrCode::encode_text(&config, QrCodeEcc::Medium).map_err(|_| "无法生成手机配置二维码。")?;
    let size = matrix.size();
    let mut modules = Zeroizing::new(Vec::with_capacity((size * size) as usize));
    for y in 0..size {
        for x in 0..size {
            modules.push(u8::from(matrix.get_module(x, y)));
        }
    }
    // Commit the public device record and remove the retry envelope in one local replacement.
    state
        .devices
        .retain(|item| item.public_key != request.public_key);
    state.devices.push(Device {
        name: name.clone(),
        public_key: request.public_key,
        device_id: request.device_id,
        address: peer.address.clone(),
    });
    state.clear_pending(path)?;
    let qr_id = pairing::random_uuid_v4();
    *QR.lock()
        .map_err(|_| "二维码窗口不可用。请刷新设备列表后撤销，再重新添加。")? = Some((
        qr_id.clone(),
        Qr {
            modules,
            size,
            deadline: Instant::now() + QR_LIFETIME,
        },
    ));
    Ok(
        json!({"qrId":qr_id,"device":super::device_json(peer, &name, false, true),
        "message":"手机已授权，等待首次 WireGuard 握手。请用手机 WireGuard 扫码。"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            id: "original-request".into(),
            device_id: "phone-two".into(),
            public_key: "phone-two-key".into(),
        }
    }

    fn peer(key: &str, address: &str) -> deploy::PeerInfo {
        deploy::PeerInfo {
            public_key: key.into(),
            address: address.into(),
            handshake: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            endpoint: "(none)".into(),
        }
    }

    #[test]
    fn mobile_retry_requires_the_same_consumed_request_and_its_live_peer() {
        let request = request();
        let status = json!({"state":"Consumed","requestId":request.id,"deviceId":request.device_id,
            "clientPublicKey":request.public_key,"clientAddress":"10.66.0.4/32"});
        let existing = [
            peer("desktop", "10.66.0.2/32"),
            peer("phone-one", "10.66.0.3/32"),
        ];
        assert!(request.assigned_peer(&status, &existing).is_err());
        let peers = [
            existing[0].clone(),
            existing[1].clone(),
            peer(&request.public_key, "10.66.0.4/32"),
        ];
        assert_eq!(request.assigned_peer(&status, &peers).unwrap(), &peers[2]);
        for (field, value) in [
            ("requestId", "other"),
            ("deviceId", "phone-one"),
            ("clientAddress", "10.66.0.3/32"),
        ] {
            let mut other = status.clone();
            other[field] = json!(value);
            assert!(request.assigned_peer(&other, &peers).is_err());
        }
    }

    #[test]
    fn mobile_pending_capsule_expires_and_cannot_resume_after_revocation() {
        let root =
            std::env::temp_dir().join(format!("spidervpn-mobile-{}", pairing::random_uuid_v4()));
        let server_id = pairing::random_uuid_v4();
        let path = state_path(&root, &server_id);
        let request = request();
        let key = request.public_key.clone();
        let payload = r#"{"Invite":"TCI1.test-token","PrivateKey":"only-for-this-test"}"#;
        let capsule = pairing::dpapi::protect_with(payload, b"server-one-and-invite").unwrap();
        assert!(pairing::dpapi::unprotect_with(&capsule, b"server-two-and-invite").is_err());
        let timestamp = now();
        let mut state = State {
            pending: Some(Pending {
                name: "手机".into(),
                dns: DEFAULT_DNS.parse().unwrap(),
                expires: timestamp + 600,
                phase: Phase::Requested {
                    id: pairing::random_uuid_v4(),
                    request,
                    capsule,
                },
            }),
            devices: vec![Device {
                name: "另一台手机".into(),
                public_key: "keep".into(),
                device_id: pairing::random_uuid_v4(),
                address: "10.66.0.3/32".into(),
            }],
        };
        state.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("TCI1.")
                && !text.contains("PrivateKey")
                && !text.contains("only-for-this-test")
        );
        let panel = State::read(&path).unwrap().panel();
        assert_eq!(panel["state"], "pending");
        assert!(!panel.to_string().contains("capsule"));

        stop_retry(&root, &server_id, "different-device").unwrap();
        assert!(State::read(&path).unwrap().pending.is_some());
        stop_retry(&root, &server_id, &key).unwrap();
        let revoked = State::read(&path).unwrap();
        assert!(revoked.pending.is_none() && revoked.device("keep").is_some());

        state.save(&path).unwrap();
        state.discard_expired(&path, timestamp + 600).unwrap();
        let expired = State::read(&path).unwrap();
        assert!(expired.pending.is_none() && expired.device("keep").is_some());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
        std::fs::remove_dir(root.join("servers")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn mobile_commands_on_the_pipe_never_use_ssh_or_return_a_qr() {
        let ctx = Ctx {
            source: events::Source::Pipe,
            ..Ctx::default()
        };
        for action in [
            "server-mobile-add",
            "server-mobile-resume",
            "server-mobile-cancel",
        ] {
            let command = json!({"cmd":action,"ServerId":pairing::random_uuid_v4()}).to_string();
            assert!(super::super::is_long_command(&command));
            let reply: Value =
                serde_json::from_str(&super::super::handle_line_with(&command, &ctx)).unwrap();
            assert_eq!(reply["ok"], false);
            assert!(reply.get("serverMobile").is_none());
        }
    }
}
