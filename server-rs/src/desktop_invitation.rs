//! Local operator actions for the desktop's one-invitation workflow.
use super::{read_local_provisioning, refused};
use crate::authorization_response::stamp;
use crate::fresh_consume_gate::{unique_json, verify_service_metadata, verify_unique_jws};
use crate::fresh_provisioning::{append_invitation, management_identity, now, InvitationEndpoint};
use crate::ledger_disk::LedgerStore;
use crate::tls_identity::{open_service_root, read_service_file};
use crate::wg_conf_audit::read_verified_identity_snapshot;
use crate::{lower_uuid, DesktopSelection, Invitation, InviteState};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::io;
use std::path::Path;
use std::time::Duration;

pub(crate) fn desktop_selection<'a>(
    store: &'a LedgerStore,
    seed_pin: &str,
) -> io::Result<Option<&'a DesktopSelection>> {
    let selection = store
        .view()
        .map_err(|_| refused())?
        .desktop_selection
        .as_ref();
    if selection.is_some_and(|current| current.seed_pin != seed_pin) {
        return Err(refused());
    }
    Ok(selection)
}

pub(crate) fn selected_metadata(root: &Path, selection: &DesktopSelection) -> io::Result<Vec<u8>> {
    let dir = open_service_root(&root.join(format!("invite-{}", selection.metadata_pin)))?;
    let metadata = read_service_file(
        &dir,
        "invite-metadata.json",
        crate::http_one_request::MAX_BODY_BYTES,
    )?;
    let sha256: String = digest(&SHA256, &metadata)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if sha256 != selection.metadata_pin {
        return Err(refused());
    }
    Ok(metadata)
}

fn state(invite: &Invitation, now: i64) -> &'static str {
    match invite.state {
        InviteState::Open if invite.expires_unix <= now => "Expired",
        InviteState::Open | InviteState::Pending(_) => "Open",
        InviteState::Consumed(_) | InviteState::Revoking(_) | InviteState::Revoked(_) => "Consumed",
        InviteState::Cancelled => "Cancelled",
        InviteState::Expired => "Expired",
    }
}

fn error(code: &str) -> Value {
    json!({"ok": false, "code": code})
}

fn busy(invite_id: &str) -> Value {
    json!({"ok": false, "code": "InviteInProgress", "inviteId": invite_id})
}

/// Run a trusted daemon operator request. The caller supplies pinned
/// provisioning from the running service, never from the remote request.
pub fn desktop_command(
    root: &Path,
    interface: &str,
    seed_pin: &str,
    config_pin: &str,
    tls_pin: &str,
    args: &[String],
) -> Value {
    command(root, interface, seed_pin, config_pin, tls_pin, args)
        .unwrap_or_else(|_| error("InviteUnavailable"))
}

fn command(
    root: &Path,
    interface: &str,
    seed_pin: &str,
    config_pin: &str,
    tls_pin: &str,
    args: &[String],
) -> io::Result<Value> {
    let local = read_local_provisioning(root, seed_pin, config_pin, tls_pin)?;
    let mut store =
        LedgerStore::open_existing(root, Duration::from_secs(1)).map_err(|_| refused())?;
    let seed = verify_service_metadata(
        &store,
        &local.metadata,
        seed_pin,
        interface,
        &local.identity.leaf_der_sha256,
        &local.config,
        &local.management,
    )
    .map_err(|_| refused())?;
    let (host, port) = &seed.advertised_endpoint;
    let selection = desktop_selection(&store, seed_pin)?;
    let current_id = selection.map_or(seed.invite_id.as_str(), |current| {
        current.invite_id.as_str()
    });
    let ledger = store.view().map_err(|_| refused())?;
    let current = ledger.invitations.get(current_id).ok_or_else(refused)?;
    let time = now()?;
    let active = (state(current, time) == "Open").then_some(current_id);
    match args.first().map(String::as_str).zip(args.get(1..)) {
        Some(("desktop-info", [])) => {
            let (_, management_fingerprint) = management_identity(&local.management)?;
            Ok(json!({"ok": true, "endpoint": format!("{host}:{port}"),
                "tlsSha256": local.identity.leaf_der_sha256,
                "managementFingerprint": management_fingerprint,
                "nodeId": local.config.binding()["NodeId"], "serverPublicKey": seed.server_public_key,
                "activeInviteId": active}))
        }
        Some(("desktop-create", [lifetime, name])) => {
            if let Some(id) = active {
                return Ok(busy(id));
            }
            let Some(lifetime) = lifetime
                .parse::<i64>()
                .ok()
                .filter(|s| (60..=86_400).contains(s))
            else {
                return Ok(error("InvalidLifetime"));
            };
            read_verified_identity_snapshot(&store, interface, &seed.server_public_key)
                .map_err(|_| refused())?;
            let endpoint = InvitationEndpoint {
                interface,
                host,
                port: *port,
                tls_pin,
            };
            let issued = append_invitation(
                root,
                &mut store,
                &local.config,
                &local.management,
                endpoint,
                lifetime,
                name,
                Some(seed_pin),
            )?;
            Ok(
                json!({"ok": true, "code": issued.code.trim_end(), "invite": issued.signed_invite,
                "expiresAtUtc": issued.expires_at, "deviceName": name}),
            )
        }
        Some(("desktop-status", [id])) if lower_uuid(id) => {
            let Some(invite) = ledger.invitations.get(id) else {
                return Ok(error("InviteNotFound"));
            };
            let metadata = if id == &seed.invite_id {
                Some(local.metadata)
            } else if let Some(current) = selection.filter(|current| current.invite_id == *id) {
                Some(selected_metadata(root, current)?)
            } else {
                None
            };
            let detail = metadata.as_deref().and_then(invite_details);
            let grant = match &invite.state {
                InviteState::Consumed(grant)
                | InviteState::Revoking(grant)
                | InviteState::Revoked(grant) => Some(grant),
                _ => None,
            };
            Ok(
                json!({"ok": true, "inviteId": id, "state": state(invite, time),
                "deviceName": detail.as_ref().and_then(|v| v["DeviceName"].as_str()).unwrap_or_default(),
                "issuedAtUtc": detail.as_ref().and_then(|v| v["IssuedAtUtc"].as_str()).unwrap_or_default(),
                "expiresAtUtc": stamp(invite.expires_unix).map_err(|_| refused())?,
                "requestId": grant.map(|g| &g.claims.request_id), "deviceId": grant.map(|g| &g.claims.device_id),
                "clientPublicKey": grant.map(|g| &g.claims.public_key), "clientAddress": grant.map(|g| g.address)}),
            )
        }
        Some(("desktop-cancel", [id])) if lower_uuid(id) => {
            let Some(invite) = ledger.invitations.get(id) else {
                return Ok(error("InviteNotFound"));
            };
            match invite.state {
                InviteState::Cancelled => {
                    Ok(json!({"ok": true, "inviteId": id, "state": "Cancelled"}))
                }
                InviteState::Pending(_) => Ok(busy(id)),
                InviteState::Consumed(_) | InviteState::Revoking(_) | InviteState::Revoked(_) => {
                    Ok(error("InviteConsumed"))
                }
                InviteState::Expired => Ok(json!({"ok": true, "inviteId": id, "state": "Expired"})),
                InviteState::Open if id == current_id => {
                    store
                        .update(|ledger| ledger.cancel_open(id))
                        .map_err(|_| refused())?;
                    Ok(json!({"ok": true, "inviteId": id, "state": "Cancelled",
                        "cancelledAtUtc": stamp(time).map_err(|_| refused())?}))
                }
                InviteState::Open => Ok(error("InviteNotFound")),
            }
        }
        _ => Ok(error("InvalidRequest")),
    }
}

fn invite_details(metadata: &[u8]) -> Option<Value> {
    let record = unique_json(metadata)?;
    let signer = record.get("ManagementSigningPublicKey")?;
    let descriptor = verify_unique_jws(record["SignedDescriptor"].as_str()?, signer)?;
    verify_unique_jws(descriptor["Invite"].as_str()?, signer)
}
