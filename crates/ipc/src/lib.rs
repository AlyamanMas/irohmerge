//! Control protocol between `irohmerged` and its clients (the `irohmerge` CLI and the
//! desktop app): one JSON request per line over a Unix socket that only the owning user
//! can access, answered by one JSON response.
//!
//! The apps that run irohmerge in-process use the same requests through [`handle`].

mod handle;

use std::path::PathBuf;

use irohmerge_core::Collection;
use irohmerge_core::net::files::TransferInfo;
use irohmerge_core::net::forward::ForwardInfo;
use irohmerge_core::node::{InviteInfo, Status};
pub use irohmerge_app::host::SettingsView;
pub use irohmerge_app::settings::Settings;
pub use irohmerge_app::{DataKind, DavInfo, HistoryEntry, HistoryList, Overview, PasswordSummary};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use handle::handle;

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
    /// Everything the app's overview shows.
    Overview,
    CancelInvite,
    GetSettings,
    ApplySettings { settings: Box<Settings> },
    /// Wait until data changes or a transfer starts/ends, or the timeout passes.
    WaitForChange { timeout_ms: u64 },
    /// Queue files or folders (absolute paths) for a device (name or id).
    SendFiles {
        device: String,
        paths: Vec<PathBuf>,
        #[serde(default)]
        delete_after: bool,
    },
    Transfers,
    CancelTransfer { id: String },
    ClearTransfers,
    /// The services a device exposes for port forwarding.
    Services { device: String },
    Forwards,
    /// Forward a local port (`port` or `host:port`) until the daemon stops.
    AddForward { device: String, service: String, listen: String },
    RemoveForward { id: u64 },
    /// Import a KeePass (.kdbx), vCard (.vcf) or iCalendar (.ics) file (absolute path).
    Import {
        path: PathBuf,
        /// For KeePass files.
        password: Option<Secret>,
        keyfile: Option<PathBuf>,
    },
    /// Export passwords, contacts or calendars to a file (absolute path).
    Export {
        kind: DataKind,
        path: PathBuf,
        /// For KeePass files.
        password: Option<Secret>,
        keyfile: Option<PathBuf>,
        #[serde(default)]
        overwrite: bool,
    },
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
    Overview(Box<Overview>),
    Settings(Box<SettingsView>),
    Changed { changed: bool },
    Queued { count: usize },
    Transfers { items: Vec<TransferInfo> },
    Services { names: Vec<String> },
    Forwards { items: Vec<ForwardInfo> },
    Forward(ForwardInfo),
    Imported { summary: String },
    Exported { count: usize },
    Error { message: String },
}

#[cfg(unix)]
pub use client::call;

/// Default socket location: `$XDG_RUNTIME_DIR/irohmerge/irohmerged.sock`, or a directory of
/// this user's own in the temp dir (never a shared one) without `XDG_RUNTIME_DIR`.
pub fn default_socket() -> PathBuf {
    let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("irohmerge"),
        #[cfg(unix)]
        _ => std::env::temp_dir().join(format!("irohmerge-{}", unsafe { libc::getuid() })),
        #[cfg(not(unix))]
        _ => std::env::temp_dir().join("irohmerge"),
    };
    dir.join("irohmerged.sock")
}

/// Refuse a socket that another user could have put there: the socket and its directory
/// must belong to this user (or root), and the directory must not let others replace it.
/// Passphrases are sent over this socket.
#[cfg(unix)]
pub fn check_socket(socket: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::getuid() };
    let trusted = |uid: u32| uid == me || uid == 0;
    if let Some(dir) = socket.parent().filter(|d| !d.as_os_str().is_empty())
        && let Ok(d) = std::fs::metadata(dir)
    {
        let shared = d.mode() & 0o002 != 0 && d.mode() & 0o1000 == 0;
        if !trusted(d.uid()) || shared {
            anyhow::bail!("{} belongs to another user or anyone can write to it; refusing to use it for the irohmerge socket", dir.display());
        }
    }
    if let Ok(m) = std::fs::symlink_metadata(socket)
        && !trusted(m.uid())
    {
        anyhow::bail!("{} belongs to another user; refusing to use it", socket.display());
    }
    Ok(())
}

#[cfg(unix)]
mod client {
    use std::path::Path;

    use anyhow::{Context, Result, bail};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::{Reply, Request};

/// Send one request and wait for the reply.
pub async fn call(socket: &Path, req: &Request) -> Result<Reply> {
    super::check_socket(socket)?;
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
}

#[cfg(all(test, unix))]
mod socket_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn sockets_in_directories_others_can_write_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s.sock");
        let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o700);
        check_socket(&sock).unwrap();
        mode(0o1777);
        check_socket(&sock).unwrap();
        mode(0o777);
        assert!(check_socket(&sock).is_err());
        mode(0o700);
        // Never the shared temp dir itself.
        assert!(default_socket().parent().unwrap() != std::env::temp_dir().join("irohmerge"));
    }
}
