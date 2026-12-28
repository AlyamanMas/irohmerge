//! Sending files between paired devices.
//!
//! Files to send are queued in an outbox that survives restarts; they are sent when the
//! receiving device is connected. Each file goes over its own encrypted stream (see
//! [`super::channel`]) on a connection with the files ALPN:
//!
//! ```text
//! sender                                  receiver
//!   Offer { id, name, size }       ->
//!                                  <-     Accept { offset } | Reject { reason }
//!   data frames from offset,
//!   then an end frame              ->
//!   Done { hash }                  ->
//!                                  <-     Received | Failed { reason }
//! ```
//!
//! The receiver writes into a hidden partial file next to the destination, so an
//! interrupted transfer resumes where it stopped. The BLAKE3 hash of the whole file is
//! checked before the file is moved into place.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{Notify, broadcast};
use tracing::{debug, info, warn};

use super::channel::{self, Receiver, Sender};
use crate::ids::{DeviceId, format_device_id};
use crate::store::Store;

pub const FILES_ALPN: &[u8] = b"irohmerge/files/1";
const LABEL: &str = "irohmerge v1 files";
const OUTBOX_TABLE: &str = "outbox";
/// Incoming transfers cancelled here: refused when the sender retries.
const REFUSED_TABLE: &str = "files-refused";
const CHUNK: usize = 256 * 1024;
/// Partial files that haven't been resumed for this long are deleted.
const PARTIAL_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// Finished transfers kept in the list.
const KEEP_FINISHED: usize = 100;

// Kinds of data frames.
const FRAME_DATA: u8 = 0;
const FRAME_END: u8 = 1;
const FRAME_CANCEL: u8 = 2;

#[derive(Debug, Serialize, Deserialize)]
enum Msg {
    Offer { id: [u8; 16], name: String, size: u64 },
    Accept { offset: u64 },
    Reject { reason: String },
    Done { hash: [u8; 32] },
    Received,
    Failed { reason: String },
}

/// A file waiting to be sent, persisted in the outbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Outgoing {
    id: [u8; 16],
    peer: [u8; 32],
    path: PathBuf,
    /// Relative name at the receiver ("photo.jpg", or "folder/sub/file.txt").
    name: String,
    size: u64,
    /// Modification time when queued, to notice files changed before they were sent.
    modified: Option<u64>,
    created: u64,
    /// Delete `path` once sent (a temporary copy made by the app).
    delete_after: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferState {
    /// Waiting for the device to be connected (or for a retry).
    Queued,
    Active,
    Done,
    Failed,
    Cancelled,
}

impl TransferState {
    pub fn finished(self) -> bool {
        matches!(self, TransferState::Done | TransferState::Failed | TransferState::Cancelled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferInfo {
    pub id: String,
    /// The other device.
    pub device: String,
    pub direction: Direction,
    pub name: String,
    pub size: u64,
    pub transferred: u64,
    pub state: TransferState,
    /// Why it failed, or why it is waiting.
    pub error: Option<String>,
    /// Where a received file was saved.
    pub path: Option<String>,
    /// Unix ms of the last state change.
    pub updated: u64,
}

struct Entry {
    info: TransferInfo,
    cancel: Arc<AtomicBool>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}

fn parse_id(s: &str) -> Result<[u8; 16]> {
    data_encoding::HEXLOWER_PERMISSIVE
        .decode(s.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| format!("invalid transfer id {s:?}"))
}

/// File transfer state of a node.
pub struct Files {
    store: Arc<Store>,
    /// Where received files go; `None` refuses incoming files.
    dir: RwLock<Option<PathBuf>>,
    entries: Mutex<BTreeMap<[u8; 16], Entry>>,
    /// Peers a sender task is running for.
    sending: Mutex<HashSet<DeviceId>>,
    /// Wakes the send loop (new files, a device connected).
    pub kick: Notify,
    events: broadcast::Sender<TransferInfo>,
}

enum Outcome {
    Sent,
    /// Retry later (connection problems).
    Retry(anyhow::Error),
    /// Give up on this file.
    Failed(String),
    Cancelled,
}

impl Files {
    pub fn new(store: Arc<Store>, dir: Option<PathBuf>) -> Result<Arc<Files>> {
        let files = Arc::new(Files {
            store,
            dir: RwLock::new(None),
            entries: Mutex::new(BTreeMap::new()),
            sending: Mutex::new(HashSet::new()),
            kick: Notify::new(),
            events: broadcast::channel(64).0,
        });
        files.set_dir(dir);
        for item in files.outbox()? {
            files.insert(&item, TransferState::Queued);
        }
        Ok(files)
    }

    /// Change where received files are saved (`None`: refuse files).
    pub fn set_dir(&self, dir: Option<PathBuf>) {
        if let Some(d) = &dir {
            clean_partials(d);
        }
        *self.dir.write().unwrap() = dir;
    }

    pub fn dir(&self) -> Option<PathBuf> {
        self.dir.read().unwrap().clone()
    }

    /// State changes of transfers (not progress).
    pub fn subscribe(&self) -> broadcast::Receiver<TransferInfo> {
        self.events.subscribe()
    }

    /// All current and recent transfers, oldest first.
    pub fn list(&self) -> Vec<TransferInfo> {
        let mut v: Vec<_> = self.entries.lock().unwrap().values().map(|e| e.info.clone()).collect();
        v.sort_by_key(|t| t.updated);
        v
    }

    /// Queue files (or folders, recursively) to send to `peer`. Returns the number of
    /// files queued.
    pub fn enqueue(&self, peer: &DeviceId, paths: &[PathBuf], delete_after: bool) -> Result<usize> {
        let mut found = Vec::new();
        for p in paths {
            let meta = std::fs::metadata(p).with_context(|| format!("can't read {}", p.display()))?;
            let base = p
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("{} has no usable file name", p.display()))?
                .to_owned();
            if meta.is_dir() {
                walk(p, &base, &mut found)?;
            } else {
                found.push((p.clone(), base));
            }
        }
        if found.is_empty() {
            bail!("nothing to send (empty folder?)");
        }
        let n = found.len();
        for (path, name) in found {
            let meta = std::fs::metadata(&path)?;
            let item = Outgoing {
                id: rand::random(),
                peer: *peer.as_bytes(),
                path,
                name,
                size: meta.len(),
                modified: modified_ms(&meta),
                created: now_ms(),
                delete_after,
            };
            self.store.kv_put(OUTBOX_TABLE, &hex(&item.id), &postcard::to_stdvec(&item)?)?;
            self.insert(&item, TransferState::Queued);
        }
        self.kick.notify_one();
        Ok(n)
    }

    /// Cancel a transfer (queued, running, or being received).
    pub fn cancel(&self, id: &str) -> Result<()> {
        let id = self.resolve(id)?;
        let item = self.outbox_item(&id)?;
        if let Some(item) = &item {
            self.store.kv_delete(OUTBOX_TABLE, &hex(&id))?;
            if item.delete_after {
                let _ = std::fs::remove_file(&item.path);
            }
        }
        let dir = self.dir();
        let mut entries = self.entries.lock().unwrap();
        let e = entries.get_mut(&id).context("no such transfer")?;
        e.cancel.store(true, Ordering::SeqCst);
        let incoming = e.info.direction == Direction::Receive
            && !matches!(e.info.state, TransferState::Done | TransferState::Cancelled);
        if incoming {
            // Also when interrupted: the sender retries, and must be refused then.
            self.store.kv_put(REFUSED_TABLE, &hex(&id), &[])?;
            if let Some(dir) = dir {
                let _ = std::fs::remove_file(dir.join(format!(".irohmerge-{}.part", hex(&id))));
            }
        }
        if incoming || (!e.info.state.finished() && (e.info.state == TransferState::Queued || item.is_some())) {
            e.info.state = TransferState::Cancelled;
            e.info.updated = now_ms();
            let _ = self.events.send(e.info.clone());
        }
        Ok(())
    }

    /// A transfer id, or an unambiguous prefix of one.
    fn resolve(&self, id: &str) -> Result<[u8; 16]> {
        if id.len() == 32 {
            return parse_id(id);
        }
        let id = id.to_lowercase();
        let entries = self.entries.lock().unwrap();
        let found: Vec<_> = entries.keys().filter(|k| hex(&k[..]).starts_with(&id)).collect();
        match found.as_slice() {
            [k] if !id.is_empty() => Ok(**k),
            [] => bail!("no transfer {id}"),
            _ => bail!("{id} matches several transfers; give more of the id"),
        }
    }

    /// Remove finished transfers from the list.
    pub fn clear_finished(&self) {
        self.entries.lock().unwrap().retain(|_, e| !e.info.state.finished());
    }

    fn outbox(&self) -> Result<Vec<Outgoing>> {
        let mut items: Vec<Outgoing> = self
            .store
            .kv_scan(OUTBOX_TABLE, "")?
            .into_iter()
            .filter_map(|(_, v)| postcard::from_bytes(&v).ok())
            .collect();
        items.sort_by_key(|i| i.created);
        Ok(items)
    }

    fn outbox_item(&self, id: &[u8; 16]) -> Result<Option<Outgoing>> {
        Ok(self.store.kv_get(OUTBOX_TABLE, &hex(id))?.and_then(|v| postcard::from_bytes(&v).ok()))
    }

    /// Peers that have files waiting.
    pub fn peers_with_outgoing(&self) -> Result<HashSet<DeviceId>> {
        Ok(self
            .outbox()?
            .iter()
            .filter_map(|i| DeviceId::from_bytes(&i.peer).ok())
            .collect())
    }

    fn insert(&self, item: &Outgoing, state: TransferState) {
        let peer = DeviceId::from_bytes(&item.peer).map(|p| format_device_id(&p)).unwrap_or_default();
        let mut entries = self.entries.lock().unwrap();
        entries.insert(
            item.id,
            Entry {
                info: TransferInfo {
                    id: hex(&item.id),
                    device: peer,
                    direction: Direction::Send,
                    name: item.name.clone(),
                    size: item.size,
                    transferred: 0,
                    state,
                    error: None,
                    path: Some(item.path.to_string_lossy().into_owned()),
                    updated: now_ms(),
                },
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
        prune(&mut entries);
    }

    /// Update a transfer; state changes are announced.
    fn update(&self, id: &[u8; 16], f: impl FnOnce(&mut TransferInfo)) {
        let mut entries = self.entries.lock().unwrap();
        if let Some(e) = entries.get_mut(id) {
            let before = (e.info.state, e.info.error.clone());
            f(&mut e.info);
            if before != (e.info.state, e.info.error.clone()) {
                e.info.updated = now_ms();
                let _ = self.events.send(e.info.clone());
            }
        }
    }

    fn cancel_flag(&self, id: &[u8; 16]) -> Arc<AtomicBool> {
        self.entries
            .lock()
            .unwrap()
            .get(id)
            .map(|e| e.cancel.clone())
            .unwrap_or_default()
    }

    fn finish_outgoing(&self, item: &Outgoing) {
        let _ = self.store.kv_delete(OUTBOX_TABLE, &hex(&item.id));
        if item.delete_after {
            let _ = std::fs::remove_file(&item.path);
        }
    }

    /// Reserve sending to `peer`; false if a sender is already running for it. Release
    /// with [`Files::end_sending`].
    pub fn begin_sending(&self, peer: DeviceId) -> bool {
        self.sending.lock().unwrap().insert(peer)
    }

    pub fn end_sending(&self, peer: &DeviceId) {
        self.sending.lock().unwrap().remove(peer);
    }

    /// Send everything queued for `peer` over `conn`, one file after another. Returns when
    /// the outbox for the peer is empty or a file has to be retried later.
    pub async fn send_queued(self: &Arc<Self>, peer: DeviceId, conn: &Connection, secret: &[u8]) {
        loop {
            let next = self.outbox().map(|o| o.into_iter().find(|i| i.peer == *peer.as_bytes()));
            let item = match next {
                Ok(Some(i)) => i,
                Ok(None) => break,
                Err(e) => {
                    warn!("reading the outbox: {e:#}");
                    break;
                }
            };
            if self.cancel_flag(&item.id).load(Ordering::SeqCst) {
                self.finish_outgoing(&item);
                continue;
            }
            self.update(&item.id, |t| {
                t.state = TransferState::Active;
                t.error = None;
            });
            match self.send_one(&item, conn, secret).await {
                Outcome::Sent => {
                    info!(file = %item.name, "file sent");
                    self.finish_outgoing(&item);
                    self.update(&item.id, |t| {
                        t.state = TransferState::Done;
                        t.transferred = t.size;
                    });
                }
                Outcome::Failed(reason) => {
                    warn!(file = %item.name, "sending failed: {reason}");
                    self.finish_outgoing(&item);
                    self.update(&item.id, |t| {
                        t.state = TransferState::Failed;
                        t.error = Some(reason);
                    });
                }
                Outcome::Cancelled => {
                    self.finish_outgoing(&item);
                    self.update(&item.id, |t| t.state = TransferState::Cancelled);
                }
                Outcome::Retry(e) => {
                    debug!(file = %item.name, "sending interrupted: {e:#}");
                    self.update(&item.id, |t| {
                        t.state = TransferState::Queued;
                        t.error = Some(format!("interrupted, will retry: {e:#}"));
                    });
                    break;
                }
            }
        }
    }

    async fn send_one(&self, item: &Outgoing, conn: &Connection, secret: &[u8]) -> Outcome {
        // Problems with the local file are permanent; network problems are retried.
        let mut file = match tokio::fs::File::open(&item.path).await {
            Ok(f) => f,
            Err(e) => return Outcome::Failed(format!("can't open {}: {e}", item.path.display())),
        };
        match file.metadata().await {
            Ok(m) if m.len() == item.size && modified_ms(&m) == item.modified => {}
            Ok(_) => return Outcome::Failed("the file was changed after it was queued; send it again".into()),
            Err(e) => return Outcome::Failed(format!("can't read {}: {e}", item.path.display())),
        }
        let (mut tx, mut rx) = match channel::open_stream(conn, secret, LABEL).await {
            Ok(s) => s,
            Err(e) => return Outcome::Retry(e),
        };
        let cancel = self.cancel_flag(&item.id);
        let r: Result<Outcome> = async {
            tx.send(&Msg::Offer { id: item.id, name: item.name.clone(), size: item.size }).await?;
            let offset = match rx.recv().await?.context("receiver closed the stream")? {
                Msg::Accept { offset } if offset <= item.size => offset,
                Msg::Reject { reason } => return Ok(Outcome::Failed(reason)),
                other => bail!("unexpected {other:?}"),
            };
            // The hash covers the whole file, including a part the receiver already has.
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; CHUNK + 1];
            let mut pos = 0u64;
            while pos < offset {
                let want = ((offset - pos) as usize).min(CHUNK);
                file.read_exact(&mut buf[..want]).await?;
                hasher.update(&buf[..want]);
                pos += want as u64;
            }
            file.seek(std::io::SeekFrom::Start(offset)).await?;
            self.update(&item.id, |t| t.transferred = offset);
            loop {
                if cancel.load(Ordering::SeqCst) {
                    tx.send_raw(&[FRAME_CANCEL]).await?;
                    let _ = tx.finish();
                    return Ok(Outcome::Cancelled);
                }
                buf[0] = FRAME_DATA;
                let n = file.read(&mut buf[1..]).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[1..=n]);
                pos += n as u64;
                if pos > item.size {
                    return Ok(Outcome::Failed("the file grew while it was being sent; send it again".into()));
                }
                if let Err(e) = tx.send_raw(&buf[..=n]).await {
                    // The receiver may have cancelled and said why.
                    if let Ok(Ok(Some(Msg::Failed { reason }))) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                        return Ok(Outcome::Failed(reason));
                    }
                    return Err(e);
                }
                self.update(&item.id, |t| t.transferred = pos);
            }
            if pos != item.size {
                return Ok(Outcome::Failed("the file shrank while it was being sent; send it again".into()));
            }
            tx.send_raw(&[FRAME_END]).await?;
            tx.send(&Msg::Done { hash: *hasher.finalize().as_bytes() }).await?;
            let reply = rx.recv().await?.context("receiver closed the stream")?;
            let _ = tx.finish();
            match reply {
                Msg::Received => Ok(Outcome::Sent),
                // A corrupted partial file is deleted by the receiver; start over.
                Msg::Failed { reason } if reason.contains("checksum") => Ok(Outcome::Retry(anyhow::anyhow!(reason))),
                Msg::Failed { reason } => Ok(Outcome::Failed(reason)),
                other => bail!("unexpected {other:?}"),
            }
        }
        .await;
        r.unwrap_or_else(Outcome::Retry)
    }

    /// Serve incoming file streams on a connection from a group member. `allowed` is
    /// checked for every stream (the device may have been removed meanwhile).
    pub async fn serve(self: Arc<Self>, conn: Connection, secret: Vec<u8>, allowed: impl Fn() -> bool) {
        let peer = conn.remote_id();
        loop {
            match channel::accept_stream(&conn, &secret, LABEL).await {
                Ok(Some(_)) if !allowed() => {
                    conn.close(1u32.into(), b"not a member");
                    return;
                }
                Ok(Some((tx, rx))) => {
                    let files = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = files.receive(peer, tx, rx).await {
                            debug!(peer = %peer.fmt_short(), "receiving a file: {e:#}");
                        }
                    });
                }
                Ok(None) => return,
                Err(e) => {
                    debug!(peer = %peer.fmt_short(), "files connection: {e:#}");
                    return;
                }
            }
        }
    }

    async fn receive(&self, peer: DeviceId, mut tx: Sender, mut rx: Receiver) -> Result<()> {
        let Some(Msg::Offer { id, name, size }) = rx.recv().await? else { bail!("expected an offer") };
        let Some(dir) = self.dir() else {
            tx.send(&Msg::Reject { reason: "the other device doesn't accept files".into() }).await?;
            return Ok(());
        };
        let Some(rel) = safe_relative_path(&name) else {
            tx.send(&Msg::Reject { reason: format!("unusable file name {name:?}") }).await?;
            return Ok(());
        };
        if self.store.kv_get(REFUSED_TABLE, &hex(&id))?.is_some() {
            tx.send(&Msg::Reject { reason: "cancelled on the receiving device".into() }).await?;
            return Ok(());
        }
        let part = dir.join(format!(".irohmerge-{}.part", hex(&id)));
        let mut offset = tokio::fs::metadata(&part).await.map(|m| m.len()).unwrap_or(0);
        if offset > size {
            offset = 0;
        }
        let opened = async {
            tokio::fs::create_dir_all(&dir).await?;
            let mut out = tokio::fs::OpenOptions::new().create(true).write(true).truncate(false).open(&part).await?;
            out.set_len(offset).await?;
            out.seek(std::io::SeekFrom::Start(offset)).await?;
            std::io::Result::Ok(out)
        }
        .await;
        let mut out = match opened {
            Ok(out) => out,
            Err(e) => {
                // E.g. no permission: retrying won't help, so tell the sender.
                warn!("can't save received files in {}: {e}", dir.display());
                tx.send(&Msg::Reject { reason: format!("the other device can't save files in {}: {e}", dir.display()) })
                    .await?;
                return Ok(());
            }
        };

        // Register (or resume) the transfer.
        let cancel = {
            let mut entries = self.entries.lock().unwrap();
            let e = entries.entry(id).or_insert_with(|| Entry {
                info: TransferInfo {
                    id: hex(&id),
                    device: format_device_id(&peer),
                    direction: Direction::Receive,
                    name: name.clone(),
                    size,
                    transferred: offset,
                    state: TransferState::Active,
                    error: None,
                    path: None,
                    updated: now_ms(),
                },
                cancel: Arc::new(AtomicBool::new(false)),
            });
            e.cancel.store(false, Ordering::SeqCst);
            let c = e.cancel.clone();
            prune(&mut entries);
            c
        };
        self.update(&id, |t| {
            t.state = TransferState::Active;
            t.error = None;
            t.transferred = offset;
        });
        tx.send(&Msg::Accept { offset }).await?;

        let mut pos = offset;
        let r: Result<()> = async {
            loop {
                if cancel.load(Ordering::SeqCst) {
                    let _ = tx.send(&Msg::Failed { reason: "cancelled by the receiving device".into() }).await;
                    rx.stop(1);
                    drop(out);
                    let _ = tokio::fs::remove_file(&part).await;
                    self.update(&id, |t| t.state = TransferState::Cancelled);
                    return Ok(());
                }
                let frame = rx.recv_raw().await?.context("sender closed the stream")?;
                match frame.split_first() {
                    Some((&FRAME_DATA, data)) => {
                        pos += data.len() as u64;
                        if pos > size {
                            bail!("received more data than announced");
                        }
                        out.write_all(data).await?;
                        self.update(&id, |t| t.transferred = pos);
                    }
                    Some((&FRAME_END, _)) => break,
                    Some((&FRAME_CANCEL, _)) => {
                        drop(out);
                        let _ = tokio::fs::remove_file(&part).await;
                        self.update(&id, |t| {
                            t.state = TransferState::Cancelled;
                            t.error = Some("cancelled by the sending device".into());
                        });
                        return Ok(());
                    }
                    _ => bail!("invalid data frame"),
                }
            }
            out.flush().await?;
            out.sync_all().await?;
            drop(out);
            let Some(Msg::Done { hash }) = rx.recv().await? else { bail!("expected Done") };
            let p = part.clone();
            let actual = tokio::task::spawn_blocking(move || -> Result<[u8; 32]> {
                let mut h = blake3::Hasher::new();
                h.update_reader(std::fs::File::open(&p)?)?;
                Ok(*h.finalize().as_bytes())
            })
            .await??;
            if pos != size || actual != hash {
                let _ = tokio::fs::remove_file(&part).await;
                tx.send(&Msg::Failed { reason: "checksum mismatch".into() }).await?;
                bail!("checksum mismatch");
            }
            // Choosing a free name and taking it is one step, so two files with the same
            // name arriving at once (e.g. from two devices) can't overwrite each other.
            static SAVING: Mutex<()> = Mutex::new(());
            let (dest, saved) = {
                let _guard = SAVING.lock().unwrap_or_else(|e| e.into_inner());
                let dest = unique_path(&dir.join(&rel));
                let saved = (|| {
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::rename(&part, &dest)
                })();
                (dest, saved)
            };
            if let Err(e) = saved {
                // E.g. a file where a folder of the name should be, or a name Windows
                // reserves. Retrying wouldn't help, so the sender is told to give up.
                let _ = tokio::fs::remove_file(&part).await;
                let reason = format!("the other device can't save {}: {e}", rel.display());
                tx.send(&Msg::Failed { reason: reason.clone() }).await?;
                self.update(&id, |t| {
                    t.state = TransferState::Failed;
                    t.error = Some(reason);
                });
                return Ok(());
            }
            info!(file = %dest.display(), "file received");
            self.update(&id, |t| {
                t.path = Some(dest.to_string_lossy().into_owned());
                t.transferred = size;
                t.state = TransferState::Done;
            });
            tx.send(&Msg::Received).await?;
            let _ = tx.finish();
            Ok(())
        }
        .await;
        if let Err(e) = &r {
            self.update(&id, |t| {
                if !t.state.finished() {
                    t.state = TransferState::Failed;
                    t.error = Some(format!("interrupted ({e:#}); continues when the sender retries"));
                }
            });
        }
        r
    }
}

fn prune(entries: &mut BTreeMap<[u8; 16], Entry>) {
    let finished: Vec<_> = entries.iter().filter(|(_, e)| e.info.state.finished()).map(|(k, e)| (e.info.updated, *k)).collect();
    if finished.len() > KEEP_FINISHED {
        let mut finished = finished;
        finished.sort();
        for (_, k) in &finished[..finished.len() - KEEP_FINISHED] {
            entries.remove(k);
        }
    }
}

fn modified_ms(m: &std::fs::Metadata) -> Option<u64> {
    m.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as u64)
}

/// Collect the files in a folder, with names relative to its parent.
fn walk(dir: &Path, rel: &str, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Some(name) = e.file_name().to_str().map(str::to_owned) else { continue };
        let ty = e.file_type()?;
        if ty.is_dir() {
            walk(&e.path(), &format!("{rel}/{name}"), out)?;
        } else if ty.is_file() || (ty.is_symlink() && std::fs::metadata(e.path()).is_ok_and(|m| m.is_file())) {
            // Symlinked files are sent as files; symlinked folders are skipped (loops).
            out.push((e.path(), format!("{rel}/{name}")));
        }
    }
    Ok(())
}

/// Turn a name sent by a peer into a safe relative path: no absolute paths, no `..`, no
/// characters that are invalid on common file systems.
pub fn safe_relative_path(name: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        let clean: String = part
            .chars()
            .map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') { '_' } else { c })
            .collect();
        let clean = clean.trim().trim_end_matches('.').to_owned();
        if clean.is_empty() || clean == "." || clean == ".." {
            continue;
        }
        // Hidden partial files are ours.
        let clean = if clean.starts_with(".irohmerge-") { format!("_{clean}") } else { clean };
        out.push(clean);
    }
    let valid = out.components().count() > 0 && out.components().all(|c| matches!(c, Component::Normal(_)));
    valid.then_some(out)
}

/// `path`, or `name (1).ext`, `name (2).ext`, ... if it exists.
fn unique_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_owned();
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
    (1..)
        .map(|i| path.with_file_name(format!("{stem} ({i}){ext}")))
        .find(|p| !p.exists())
        .expect("some name is free")
}

/// Delete partial files that were never resumed.
fn clean_partials(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(".irohmerge-") && name.ends_with(".part") {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > PARTIAL_MAX_AGE);
            if old {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sanitised() {
        assert_eq!(safe_relative_path("a.txt"), Some(PathBuf::from("a.txt")));
        assert_eq!(safe_relative_path("dir/sub/a.txt"), Some(PathBuf::from("dir/sub/a.txt")));
        assert_eq!(safe_relative_path("../../etc/passwd"), Some(PathBuf::from("etc/passwd")));
        assert_eq!(safe_relative_path("/abs/x"), Some(PathBuf::from("abs/x")));
        assert_eq!(safe_relative_path("C:\\x\\y"), Some(PathBuf::from("C_/x/y")));
        assert_eq!(safe_relative_path("a\u{0}b?.txt"), Some(PathBuf::from("a_b_.txt")));
        assert_eq!(safe_relative_path(".irohmerge-1.part"), Some(PathBuf::from("_.irohmerge-1.part")));
        assert_eq!(safe_relative_path(".."), None);
        assert_eq!(safe_relative_path(""), None);
        assert_eq!(safe_relative_path("..."), None);
    }

    #[cfg(unix)]
    #[test]
    fn folders_include_symlinked_files_but_not_symlinked_folders() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("album");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(dir.path().join("elsewhere.txt"), "x").unwrap();
        std::fs::write(root.join("a.txt"), "a").unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere.txt"), root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("sub/loop")).unwrap();
        let mut out = Vec::new();
        walk(&root, "album", &mut out).unwrap();
        let names: Vec<_> = out.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(names, ["album/a.txt", "album/link.txt"]);
    }

    #[test]
    fn unique_names() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.txt");
        assert_eq!(unique_path(&p), p);
        std::fs::write(&p, "").unwrap();
        assert_eq!(unique_path(&p), dir.path().join("a (1).txt"));
        std::fs::write(dir.path().join("a (1).txt"), "").unwrap();
        assert_eq!(unique_path(&p), dir.path().join("a (2).txt"));
    }
}
