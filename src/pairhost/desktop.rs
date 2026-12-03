use std::net::SocketAddrV4;
use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::Value;

use super::{
    explain, identity_of, parse_issued, quote, save_identity, Fault, Identity, Issued, PushOutcome,
};
use crate::{exit, pairing, ssh};

pub(super) const ENTRY: &str = "/usr/local/libexec/spidervpn-desktop-pair";
const MISSING: &str = "SPIDERVPN_DESKTOP_PAIR_NOT_INSTALLED";

fn command(action: &str, args: &[&str]) -> String {
    let path = quote(ENTRY);
    let mut invocation = format!(
        "if [ -e {path} ] || [ -L {path} ]; then exec {path} {}",
        quote(action)
    );
    for arg in args {
        invocation.push(' ');
        invocation.push_str(&quote(arg));
    }
    invocation.push_str(&format!("; fi; printf '%s\\n' '{MISSING}'"));
    invocation
}

fn unavailable() -> Fault {
    Fault::new(
        exit::ENVIRONMENT,
        "服务器的 Rust 配对服务不可用，请检查接收服务。",
    )
}

fn reply(output: ssh::Output) -> Result<Option<Value>, Fault> {
    if output.code != 0 || output.truncated || !output.stderr.trim().is_empty() {
        return Err(unavailable());
    }
    if output.stdout.trim() == MISSING {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(output.stdout.trim()).map_err(|_| unavailable())?;
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(Some(value));
    }
    let fault = match value.get("code").and_then(Value::as_str) {
        Some("InviteInProgress") => Fault {
            code: exit::CONFLICT,
            message: "当前有一张邀请码仍有效，请先完成当前配对，或等邀请码过期后再生成。".into(),
            invite_code: Some("InviteInProgress"),
        },
        Some("InviteNotFound") => Fault {
            code: exit::CONFIG,
            message: "服务器找不到这张邀请码，请重新进入邀请页面。".into(),
            invite_code: Some("InviteNotFound"),
        },
        Some("InviteConsumed") => Fault {
            code: exit::CONFLICT,
            message: "这张邀请码已经用过，无法作废。".into(),
            invite_code: Some("InviteConsumed"),
        },
        _ => unavailable(),
    };
    Err(fault)
}

pub(super) fn call(
    target: &ssh::Target,
    auth: ssh::Auth<'_>,
    expected: Option<&str>,
    action: &str,
    args: &[&str],
) -> Result<Option<Value>, Fault> {
    let output = ssh::exec(
        target,
        auth,
        expected,
        &command(action, args),
        Duration::from_secs(18),
    )
    .map_err(|error| match error {
        ssh::Error::Command(_) => unavailable(),
        _ => explain(error),
    })?;
    reply(output)
}

fn valid_identity(info: &Identity) -> bool {
    let Ok(endpoint) = info.endpoint.parse::<SocketAddrV4>() else {
        return false;
    };
    endpoint.to_string() == info.endpoint
        && !endpoint.ip().is_unspecified()
        && !endpoint.ip().is_loopback()
        && endpoint.port() >= 1024
        && info.tls_sha256.len() == 64
        && info
            .tls_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && info
            .management_fingerprint
            .strip_prefix("SHA256:")
            .and_then(|encoded| STANDARD_NO_PAD.decode(encoded).ok())
            .is_some_and(|digest| digest.len() == 32)
        && pairing::is_uuid_v4_shape(&info.node_id)
        && STANDARD
            .decode(&info.server_public_key)
            .is_ok_and(|key| key.len() == 32)
}

fn remember_identity(path: &Path, identity: &Identity) -> Result<(), Fault> {
    if !valid_identity(identity) {
        return Err(unavailable());
    }
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            save_identity(path, identity).map_err(|message| Fault::new(exit::ENVIRONMENT, message))
        }
        Ok(_) if super::load_identity(path).as_ref() == Some(identity) => Ok(()),
        Ok(_) => Err(Fault::new(
            exit::CONFLICT,
            "服务器的配对身份与本机保存的记录不一致，请先核对服务器身份。",
        )),
        Err(_) => Err(Fault::new(
            exit::ENVIRONMENT,
            "本机无法读取已保存的配对身份。",
        )),
    }
}

pub(crate) fn desktop_identity<'a>(
    target: &ssh::Target,
    auth: impl Into<ssh::Auth<'a>>,
    expected: Option<&str>,
    identity_path: &Path,
) -> Result<Option<Identity>, Fault> {
    let Some(value) = call(target, auth.into(), expected, "desktop-info", &[])? else {
        return Ok(None);
    };
    let identity = identity_of(&value, PushOutcome::UpToDate);
    remember_identity(identity_path, &identity)?;
    Ok(Some(identity))
}

pub(crate) fn create_desktop<'a>(
    target: &ssh::Target,
    auth: impl Into<ssh::Auth<'a>>,
    expected: Option<&str>,
    lifetime: i64,
    name: &str,
    identity: &Identity,
    now_unix: i64,
) -> Result<Issued, Fault> {
    pairing::validate_device_name(name).map_err(|error| Fault::new(exit::CONFIG, error.message))?;
    let response = call(
        target,
        auth.into(),
        expected,
        "desktop-create",
        &[&lifetime.to_string(), name],
    )?
    .ok_or_else(unavailable)?;
    let issued = parse_issued(&response, identity, now_unix)?;
    let signed = pairing::invite::verify(
        &issued.invite_jws,
        &identity.management_fingerprint,
        now_unix,
    )
    .map_err(|_| unavailable())?;
    if format!("{}:{}", issued.invite.host, issued.invite.port) != identity.endpoint
        || signed["PublicEndpoint"].as_str() != Some(identity.endpoint.as_str())
        || signed["InviteId"].as_str() != Some(issued.invite.invite_id.as_str())
        || signed["NodeId"].as_str() != Some(identity.node_id.as_str())
        || signed["ServerPublicKey"].as_str() != Some(identity.server_public_key.as_str())
        || signed["ExpiresAtUtc"].as_str() != Some(issued.expires_at_utc.as_str())
        || time::OffsetDateTime::parse(
            &issued.expires_at_utc,
            &time::format_description::well_known::Rfc3339,
        )
        .map(|expires| expires.unix_timestamp())
        .ok()
            != Some(issued.invite.expires_unix)
    {
        return Err(unavailable());
    }
    Ok(issued)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(code: u32, stdout: &str, stderr: &str) -> ssh::Output {
        ssh::Output {
            code,
            stdout: stdout.into(),
            stderr: stderr.into(),
            truncated: false,
        }
    }

    #[test]
    fn only_the_missing_entry_reply_selects_the_legacy_backend() {
        assert!(reply(output(0, MISSING, "")).unwrap().is_none());
        assert!(reply(output(127, MISSING, "")).is_err());
        assert!(reply(output(0, MISSING, "service failed")).is_err());
        assert!(reply(ssh::Output {
            truncated: true,
            ..output(0, MISSING, "")
        })
        .is_err());
        assert!(reply(output(0, "", "")).is_err());
        let invocation = command("desktop-create", &["600", "Pat's PC"]);
        assert!(invocation.contains(&format!("[ -L {} ]", quote(ENTRY))));
        assert!(invocation.contains("'Pat'\\''s PC'"));
    }

    #[test]
    fn active_invite_returns_a_localized_error_without_the_remote_reply() {
        let error = reply(output(
            0,
            r#"{"ok":false,"code":"InviteInProgress","message":"internal fixture text"}"#,
            "",
        ))
        .expect_err("the current invitation must remain active");
        assert_eq!(error.invite_code, Some("InviteInProgress"));
        assert!(error.message.contains("先完成当前配对"));
        assert!(!error.message.contains("internal fixture text"));
    }

    #[test]
    fn rust_identity_does_not_replace_a_different_pinned_identity() {
        let directory =
            std::env::temp_dir().join(format!("spidervpn-invite-{}", pairing::random_uuid_v4()));
        let path = directory.join("identity.json");
        let mut identity = Identity {
            endpoint: "192.0.2.10:18443".into(),
            tls_sha256: "01".repeat(32),
            management_fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode([2; 32])),
            node_id: "38000000-0000-4000-8000-000000000001".into(),
            server_public_key: STANDARD.encode([3; 32]),
            script: PushOutcome::UpToDate,
        };
        remember_identity(&path, &identity).unwrap();
        remember_identity(&path, &identity).unwrap();
        let pinned = std::fs::read(&path).unwrap();
        identity.tls_sha256 = "09".repeat(32);
        assert_eq!(
            remember_identity(&path, &identity).unwrap_err().code,
            exit::CONFLICT
        );
        assert_eq!(std::fs::read(&path).unwrap(), pinned);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
