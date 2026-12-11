//! The control socket: answers requests from the `irohmerge` CLI.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use irohmerge_core::ids::parse_device_id;
use irohmerge_core::model::passwords::{self, Item, ItemKind};
use irohmerge_core::store::Origin;
use irohmerge_core::{DocId, Node};
use irohmerge_ipc::{DavInfo, HistoryEntry, HistoryList, PasswordSummary, Reply, Request};
use irohmerge_kdbx::KdbxBridge;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tracing::{debug, warn};

const ORIGIN: Origin = Origin::Local("cli");

pub struct Control {
    pub node: Arc<Node>,
    pub data_dir: PathBuf,
    pub kdbx: Option<Arc<KdbxBridge>>,
    pub dav: DavInfo,
}

pub fn remembered_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("vault.key")
}

/// Bind the socket in a directory only the current user can enter.
pub fn bind(socket: &Path) -> Result<UnixListener> {
    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    if socket.exists() {
        // A stale socket from a previous run; refuse if a daemon is still listening.
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            bail!("another irohmerged is already running ({})", socket.display());
        }
        std::fs::remove_file(socket)?;
    }
    let l = UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(l)
}

pub async fn serve(control: Arc<Control>, listener: UnixListener) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                warn!("control socket: {e}");
                continue;
            }
        };
        let control = control.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(r).read_line(&mut line).await.is_err() {
                return;
            }
            let reply = match serde_json::from_str::<Request>(&line) {
                Ok(req) => {
                    debug!(?req, "control request");
                    control.handle(req).await.unwrap_or_else(|e| Reply::Error { message: format!("{e:#}") })
                }
                Err(e) => Reply::Error { message: format!("bad request: {e}") },
            };
            let mut out = serde_json::to_string(&reply).unwrap_or_else(|_| "{\"kind\":\"error\",\"message\":\"serialization\"}".into());
            out.push('\n');
            let _ = w.write_all(out.as_bytes()).await;
        });
    }
}

fn title_of(item: &Item) -> String {
    let key = if item.kind == ItemKind::Group { passwords::FIELD_NAME } else { passwords::FIELD_TITLE };
    item.fields.get(key).and_then(|v| v.as_str()).unwrap_or("").to_owned()
}

impl Control {
    async fn handle(&self, req: Request) -> Result<Reply> {
        let node = &self.node;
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
                node.unlock(passphrase.0.as_bytes().to_vec().into()).await?;
                if remember {
                    let key = node.vault().export_key()?;
                    let hex = zeroize::Zeroizing::new(data_encoding::HEXLOWER.encode(key.as_bytes()));
                    irohmerge_core::node::write_private(&remembered_key_path(&self.data_dir), hex.as_bytes())?;
                }
                Reply::Ok
            }
            Request::Lock => {
                node.lock();
                Reply::Ok
            }
            Request::Forget => {
                let p = remembered_key_path(&self.data_dir);
                if p.exists() {
                    std::fs::remove_file(p)?;
                }
                Reply::Ok
            }
            Request::ChangePassphrase { old, new } => {
                node.change_passphrase(old.0.as_bytes().to_vec().into(), new.0.as_bytes().to_vec().into())
                    .await?;
                Reply::Ok
            }
            Request::SetKdbxPassword { password } => {
                node.vault().store_secret(irohmerge_kdbx::PASSWORD_SECRET, password.0.as_bytes())?;
                if let Some(bridge) = self.kdbx.clone() {
                    // Reconcile right away so a wrong password is reported now.
                    tokio::task::spawn_blocking(move || bridge.reconcile()).await??;
                }
                Reply::Ok
            }
            Request::ListPasswords => {
                let pw = node.passwords();
                let mut items = Vec::new();
                let mut groups = std::collections::HashMap::new();
                let mut all = Vec::new();
                for id in pw.list()? {
                    if let Some(item) = pw.read(&id)? {
                        if item.kind == ItemKind::Group {
                            groups.insert(item.id, title_of(&item));
                        }
                        all.push(item);
                    }
                }
                for item in all.into_iter().filter(|i| i.kind == ItemKind::Entry && !i.deleted) {
                    items.push(PasswordSummary {
                        id: item.id.to_hex(),
                        title: title_of(&item),
                        username: item
                            .fields
                            .get(passwords::FIELD_USERNAME)
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        group: item.parent.and_then(|p| groups.get(&p).cloned()).unwrap_or_default(),
                        history: item.history.len(),
                    });
                }
                items.sort_by(|a, b| (a.group.to_lowercase(), a.title.to_lowercase()).cmp(&(b.group.to_lowercase(), b.title.to_lowercase())));
                Reply::Passwords { items }
            }
            Request::History { entry, reveal } => {
                let item = self.resolve(&entry)?;
                let entries = item
                    .history
                    .iter()
                    .rev()
                    .map(|h| HistoryEntry {
                        id: h.id.clone(),
                        time: h.time,
                        changed: h
                            .fields
                            .iter()
                            .filter(|(k, v)| item.fields.get(*k) != Some(v))
                            .map(|(k, _)| k.trim_start_matches("s:").to_owned())
                            .collect(),
                        values: if reveal {
                            h.fields
                                .iter()
                                .filter(|(k, _)| k.starts_with("s:"))
                                .map(|(k, v)| (k[2..].to_owned(), String::from_utf8_lossy(&v.data).into_owned()))
                                .collect()
                        } else {
                            vec![]
                        },
                        unreadable: h.unreadable.clone(),
                    })
                    .collect();
                Reply::History(HistoryList { id: item.id.to_hex(), title: title_of(&item), entries })
            }
            Request::DeleteHistory { entry, ids } => {
                let item = self.resolve(&entry)?;
                let count = node.passwords().delete_history(&item.id, ids.as_deref(), ORIGIN)?;
                Reply::Deleted { count }
            }
            Request::DavInfo => Reply::Dav(DavInfo { ..self.dav_clone() }),
        })
    }

    fn dav_clone(&self) -> DavInfo {
        DavInfo {
            enabled: self.dav.enabled,
            url: self.dav.url.clone(),
            username: self.dav.username.clone(),
            password: self.dav.password.clone(),
        }
    }

    /// Find a password entry by id or by (unique, case-insensitive) title.
    fn resolve(&self, query: &str) -> Result<Item> {
        let pw = self.node.passwords();
        if let Ok(id) = query.parse::<DocId>() {
            if let Some(item) = pw.read(&id)? {
                return Ok(item);
            }
        }
        let q = query.to_lowercase();
        let mut matches = Vec::new();
        for id in pw.list()? {
            if let Some(item) = pw.read(&id)? {
                if item.kind == ItemKind::Entry && !item.deleted && title_of(&item).to_lowercase() == q {
                    matches.push(item);
                }
            }
        }
        match matches.len() {
            0 => bail!("no password entry titled {query:?} (use `irohmerge passwords list` to see ids)"),
            1 => Ok(matches.pop().expect("one match")),
            n => bail!("{n} entries are titled {query:?}; use the id instead"),
        }
    }
}
