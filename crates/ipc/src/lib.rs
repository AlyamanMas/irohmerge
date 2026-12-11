//! Control protocol between `irohmerged` and the `irohmerge` CLI: one JSON request per line
//! over a Unix socket that only the owning user can access, answered by one JSON response.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use irohmerge_core::Collection;
use irohmerge_core::node::{InviteInfo, Status};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

/// Secrets travel as plain strings inside the (private) socket; they are wiped on drop.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub Zeroizing<String>);

impl Secret {
    pub fn new(s: String) -> Self {
        Secret(Zeroizing::new(s))
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Invite,
    Join { code: String, force: bool },
    RemoveDevice { id: String },
    SyncNow,
    VaultInit { passphrase: Secret },
    Unlock { passphrase: Secret, remember: bool },
    Lock,
    Forget,
    ChangePassphrase { old: Secret, new: Secret },
    SetKdbxPassword { password: Secret },
    ListPasswords,
    History { entry: String, reveal: bool },
    DeleteHistory { entry: String, ids: Option<Vec<String>> },
    DavInfo,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PasswordSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub group: String,
    pub history: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    /// Unix time in milliseconds.
    pub time: i64,
    /// Fields that differ from the entry's current values.
    pub changed: Vec<String>,
    /// Field values, only filled when revealing.
    pub values: Vec<(String, String)>,
    pub unreadable: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HistoryList {
    pub id: String,
    pub title: String,
    pub entries: Vec<HistoryEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DavInfo {
    pub enabled: bool,
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reply {
    Ok,
    Status(Status),
    Invite(InviteInfo),
    Joined { inviter: String },
    Passwords { items: Vec<PasswordSummary> },
    History(HistoryList),
    Deleted { count: usize },
    Dav(DavInfo),
    Collections { enabled: Vec<Collection> },
    Error { message: String },
}

/// Default socket location: `$XDG_RUNTIME_DIR/irohmerge/irohmerged.sock`.
pub fn default_socket() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("irohmerge").join("irohmerged.sock")
}

/// Send one request and wait for the reply.
pub async fn call(socket: &Path, req: &Request) -> Result<Reply> {
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .with_context(|| format!("can't connect to the daemon at {} (is irohmerged running?)", socket.display()))?;
    let (r, mut w) = stream.into_split();
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    w.write_all(line.as_bytes()).await?;
    w.shutdown().await?;
    let mut reply = String::new();
    BufReader::new(r).read_line(&mut reply).await?;
    if reply.is_empty() {
        bail!("the daemon closed the connection without replying");
    }
    match serde_json::from_str(&reply)? {
        Reply::Error { message } => bail!(message),
        r => Ok(r),
    }
}
