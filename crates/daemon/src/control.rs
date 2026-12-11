//! The control socket: answers requests from the `irohmerge` CLI.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use irohmerge_app::App;
use irohmerge_core::ids::parse_device_id;
use irohmerge_ipc::{Reply, Request};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tracing::{debug, warn};

/// Bind the socket in a directory only the current user can enter.
pub fn bind(socket: &Path) -> Result<UnixListener> {
    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    if socket.exists() {
        // A stale socket from a previous run; refuse if a daemon is still listening.
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            bail!("another irohmerged is already running ({})", socket.display());
        }
        std::fs::remove_file(socket)?;
    }
    let l = UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub async fn serve(app: Arc<App>, listener: UnixListener) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                warn!("control socket: {e}");
                continue;
            }
        };
        let app = app.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(r).read_line(&mut line).await.is_err() {
                return;
            }
            let reply = match serde_json::from_str::<Request>(&line) {
                Ok(req) => {
                    debug!(?req, "control request");
                    handle(&app, req).await.unwrap_or_else(|e| Reply::Error { message: format!("{e:#}") })
                }
                Err(e) => Reply::Error { message: format!("bad request: {e}") },
            };
            let mut out = serde_json::to_string(&reply)
                .unwrap_or_else(|_| "{\"kind\":\"error\",\"message\":\"serialization\"}".into());
            out.push('\n');
            let _ = w.write_all(out.as_bytes()).await;
        });
    }
}

async fn handle(app: &App, req: Request) -> Result<Reply> {
    let node = &app.node;
    Ok(match req {
        Request::Status => Reply::Status(node.status()?),
        Request::Invite => Reply::Invite(node.invite()),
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
    })
}
