//! The control socket: answers requests from the `irohmerge` CLI and the desktop app.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use irohmerge_app::host::Host;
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

pub async fn serve(host: Arc<Host>, listener: UnixListener) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                warn!("control socket: {e}");
                continue;
            }
        };
        let host = host.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(r).read_line(&mut line).await.is_err() {
                return;
            }
            let reply = match serde_json::from_str::<Request>(&line) {
                Ok(req) => {
                    debug!(?req, "control request");
                    irohmerge_ipc::handle(&host, req)
                        .await
                        .unwrap_or_else(|e| Reply::Error { message: format!("{e:#}") })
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
