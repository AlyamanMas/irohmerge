//! Answers requests with a running [`Host`]; used by the daemon's control socket and by
//! the apps that run irohmerge in-process.

use std::time::Duration;

use anyhow::Result;
use irohmerge_app::host::{Host, HostEvent};
use irohmerge_core::ids::parse_device_id;
use tokio::sync::broadcast::error::RecvError;

use crate::{Reply, Request};

fn absolute(p: &std::path::Path) -> Result<()> {
    if !p.is_absolute() {
        anyhow::bail!("{} is not an absolute path", p.display());
    }
    Ok(())
}

pub async fn handle(host: &Host, req: Request) -> Result<Reply> {
    // Requests that don't need a running node.
    match req {
        Request::GetSettings => return Ok(Reply::Settings(Box::new(host.settings()?))),
        Request::ApplySettings { settings } => {
            host.apply_settings(&settings).await?;
            return Ok(Reply::Ok);
        }
        Request::WaitForChange { timeout_ms } => {
            let mut rx = host.subscribe();
            let wait = async {
                loop {
                    match rx.recv().await {
                        // Progress isn't announced; transfers starting and ending are.
                        Ok(HostEvent::Started | HostEvent::Changed { .. } | HostEvent::Transfer(_)) => return true,
                        Err(RecvError::Lagged(_)) => return true,
                        Err(RecvError::Closed) => return false,
                    }
                }
            };
            let changed = tokio::time::timeout(Duration::from_millis(timeout_ms.min(300_000)), wait)
                .await
                .unwrap_or(false);
            return Ok(Reply::Changed { changed });
        }
        _ => {}
    }
    let app = host.app()?;
    let node = &app.node;
    Ok(match req {
        Request::Status => Reply::Status(node.status()?),
        Request::Overview => Reply::Overview(Box::new(app.overview()?)),
        Request::Invite => Reply::Invite(node.invite()),
        Request::CancelInvite => {
            node.cancel_invite();
            Reply::Ok
        }
        Request::Join { code, force } => Reply::Joined { inviter: node.join(&code, force).await? },
        Request::RemoveDevice { id } => {
            node.remove_device(&parse_device_id(&id)?)?;
            Reply::Ok
        }
        Request::SyncNow => {
            node.sync_now();
            Reply::Ok
        }
        Request::VaultInit { passphrase } => {
            node.init_vault(passphrase.0.as_bytes().to_vec().into()).await?;
            Reply::Ok
        }
        Request::Unlock { passphrase, remember } => {
            app.unlock(passphrase.0.as_bytes().to_vec().into(), remember).await?;
            Reply::Ok
        }
        Request::Lock => {
            node.lock();
            Reply::Ok
        }
        Request::Forget => {
            app.forget()?;
            Reply::Ok
        }
        Request::ChangePassphrase { old, new } => {
            node.change_passphrase(old.0.as_bytes().to_vec().into(), new.0.as_bytes().to_vec().into())
                .await?;
            Reply::Ok
        }
        Request::SetKdbxPassword { password } => {
            app.set_kdbx_password(password.0.as_bytes()).await?;
            Reply::Ok
        }
        Request::ListPasswords => Reply::Passwords { items: app.list_passwords()? },
        Request::History { entry, reveal } => Reply::History(app.history(&entry, reveal)?),
        Request::DeleteHistory { entry, ids } => Reply::Deleted { count: app.delete_history(&entry, ids.as_deref())? },
        Request::DavInfo => Reply::Dav(app.dav_info()),
        Request::SendFiles { device, paths, delete_after } => {
            if let Some(p) = paths.iter().find(|p| !p.is_absolute()) {
                anyhow::bail!("{} is not an absolute path", p.display());
            }
            Reply::Queued { count: app.send_files(&device, &paths, delete_after)? }
        }
        Request::Transfers => Reply::Transfers { items: node.transfers() },
        Request::CancelTransfer { id } => {
            node.cancel_transfer(&id)?;
            Reply::Ok
        }
        Request::ClearTransfers => {
            node.clear_transfers();
            Reply::Ok
        }
        Request::Services { device } => Reply::Services { names: app.services(&device).await? },
        Request::Forwards => Reply::Forwards { items: node.forwards() },
        Request::AddForward { device, service, listen } => Reply::Forward(app.add_forward(&device, &service, &listen).await?),
        Request::RemoveForward { id } => {
            node.remove_forward(id).await?;
            Reply::Ok
        }
        Request::Import { path, password, keyfile } => {
            absolute(&path)?;
            let password = password.as_ref().map(|p| p.0.as_str());
            Reply::Imported { summary: app.import_file(&path, password, keyfile).await? }
        }
        Request::Export { kind, path, password, keyfile, overwrite } => {
            absolute(&path)?;
            let password = password.as_ref().map(|p| p.0.as_str());
            Reply::Exported { count: app.export_file(kind, &path, password, keyfile, overwrite).await? }
        }
        Request::GetSettings | Request::ApplySettings { .. } | Request::WaitForChange { .. } => unreachable!("handled above"),
    })
}
