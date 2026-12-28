//! The sync protocol between two paired devices.
//!
//! After the encrypted channel is set up, both sides exchange a `Hello` with the collections
//! they carry. Only collections both carry are synced. For each, both send a manifest of
//! `(document id, digest of heads)`. Every document whose digest differs (or that only one
//! side has) is reconciled with Automerge's sync protocol. Afterwards the session stays open
//! and pushes local changes as they happen.
//!
//! Password documents additionally exchange their keystores (see [`crate::vault`]). This
//! only happens while the vault is unlocked on both sides; a locked device simply doesn't
//! advertise the passwords collection.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use anyhow::{Result, bail};
use automerge::sync::{Message as AmMessage, State as AmState, SyncDoc};
use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, trace, warn};

use super::channel::{self, Receiver, Sender};
use crate::ids::{Collection, DeviceId, DocId};
use crate::model::group;
use crate::model::passwords::{self, Passwords};
use crate::store::{DocEvent, Origin, Store};
use crate::vault::WireKey;

pub const SYNC_ALPN: &[u8] = b"irohmerge/sync/1";
const LABEL: &str = "irohmerge v1 sync";

#[derive(Debug, Serialize, Deserialize)]
enum Msg {
    Hello { name: String, collections: Vec<Collection> },
    Collections(Vec<Collection>),
    Manifest { collection: Collection, docs: Vec<(DocId, [u8; 32])> },
    Sync { collection: Collection, doc: DocId, data: Vec<u8> },
    KeysDigests(Vec<(DocId, [u8; 32])>),
    Keys { doc: DocId, keys: Vec<WireKey> },
}

/// What a session needs from the node.
#[derive(Clone)]
pub struct SyncContext {
    pub store: Arc<Store>,
    pub passwords: Arc<Passwords>,
    pub device_name: String,
    /// Collections this device currently carries and can serve (passwords only while
    /// unlocked). `Group` is implied.
    pub collections: watch::Receiver<BTreeSet<Collection>>,
    pub group_secret: crate::crypto::SecretKey32,
    /// Bumped when this device joins another group; `generation` is its value when the
    /// session started. A session of a group the device has left must not change anything
    /// any more (it would bring back the old group's members, or its data).
    pub group_generation: Arc<AtomicU64>,
    pub generation: u64,
}

impl SyncContext {
    fn check_group(&self) -> Result<()> {
        if self.group_generation.load(Ordering::SeqCst) != self.generation {
            bail!("this device joined another group");
        }
        Ok(())
    }
}

/// Information about a running session, published for status displays.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub name: String,
    pub collections: BTreeSet<Collection>,
    /// Documents that are being reconciled (we know the peer's version differs).
    pub pending_docs: usize,
    /// Shared collections whose manifest the peer hasn't sent yet.
    pub awaiting_manifests: usize,
    /// When the last document change was exchanged in this session.
    pub last_change: Option<SystemTime>,
}

impl PeerInfo {
    /// Both devices have the same version of every shared document.
    pub fn in_sync(&self) -> bool {
        self.pending_docs == 0 && self.awaiting_manifests == 0
    }
}

struct Session {
    ctx: SyncContext,
    peer: DeviceId,
    out: mpsc::UnboundedSender<Msg>,
    theirs: BTreeSet<Collection>,
    active: BTreeSet<Collection>,
    states: HashMap<(Collection, DocId), AmState>,
    /// Documents being reconciled, see [`PeerInfo::pending_docs`].
    pending: HashSet<(Collection, DocId)>,
    awaiting: BTreeSet<Collection>,
    info: watch::Sender<Option<PeerInfo>>,
}

/// Run a sync session over an established connection until it ends.
pub async fn run(ctx: SyncContext, conn: Connection, dialer: bool, info: watch::Sender<Option<PeerInfo>>) -> Result<()> {
    let peer = conn.remote_id();
    let keys = channel::derive_session_keys(&conn, ctx.group_secret.as_bytes(), LABEL, dialer)?;
    let (send, recv) = if dialer {
        conn.open_bi().await?
    } else {
        conn.accept_bi().await?
    };
    let (sender, receiver) = channel::secure(send, recv, &keys);

    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let (in_tx, mut in_rx) = mpsc::channel(64);
    // Reading and writing run in their own tasks: a QUIC stream read must never be
    // cancelled half-way, and if both sides only wrote while their peer did the same, flow
    // control would deadlock them.
    let writer = tokio::spawn(write_loop(sender, out_rx));
    let reader = tokio::spawn(read_loop(receiver, in_tx));

    let mut collections = ctx.collections.clone();
    let mut events = ctx.store.subscribe();
    let mut s = Session {
        peer,
        out: out_tx,
        theirs: BTreeSet::new(),
        active: BTreeSet::new(),
        states: HashMap::new(),
        pending: HashSet::new(),
        awaiting: BTreeSet::new(),
        info,
        ctx,
    };
    s.send(Msg::Hello {
        name: s.ctx.device_name.clone(),
        collections: s.ours().into_iter().collect(),
    });

    // The first message must be the peer's Hello.
    match in_rx.recv().await {
        Some(Msg::Hello { name, collections }) => {
            debug!(peer = %peer.fmt_short(), %name, ?collections, "sync session started");
            s.theirs = collections.into_iter().collect();
            s.info.send_replace(Some(PeerInfo {
                name,
                collections: s.theirs.clone(),
                pending_docs: 0,
                awaiting_manifests: 0,
                last_change: None,
            }));
            s.recompute_active()?;
            s.publish(false);
        }
        Some(other) => bail!("expected Hello, got {other:?}"),
        None => bail!("peer closed the session before saying hello"),
    }

    let result: Result<()> = async {
        loop {
            tokio::select! {
                msg = in_rx.recv() => match msg {
                    Some(m) => {
                        let changed = matches!(m, Msg::Sync { .. });
                        s.handle(m)?;
                        s.publish(changed);
                    }
                    None => break,
                },
                ev = events.recv() => match ev {
                    Ok(ev) => {
                        s.on_event(ev)?;
                        s.publish(false);
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        // We missed events: resend all manifests to catch up.
                        warn!("sync session lagged by {n} events, resending manifests");
                        for c in s.active.clone() {
                            s.send_manifest(c)?;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                changed = collections.changed() => {
                    if changed.is_err() { break; }
                    s.send(Msg::Collections(s.ours().into_iter().collect()));
                    s.recompute_active()?;
                    s.publish(false);
                }
                _ = conn.closed() => break,
            }
        }
        Ok(())
    }
    .await;

    drop(s);
    reader.abort();
    let _ = writer.await;
    result
}

async fn write_loop(mut sender: Sender, mut rx: mpsc::UnboundedReceiver<Msg>) -> Result<()> {
    while let Some(m) = rx.recv().await {
        sender.send(&m).await?;
    }
    sender.finish()
}

async fn read_loop(mut receiver: Receiver, tx: mpsc::Sender<Msg>) -> Result<()> {
    while let Some(m) = receiver.recv::<Msg>().await? {
        if tx.send(m).await.is_err() {
            break;
        }
    }
    Ok(())
}

impl Session {
    fn send(&self, m: Msg) {
        trace!(peer = %self.peer.fmt_short(), "-> {}", msg_name(&m));
        let _ = self.out.send(m);
    }

    fn ours(&self) -> BTreeSet<Collection> {
        let mut c = self.ctx.collections.borrow().clone();
        c.insert(Collection::Group);
        c
    }

    /// Publish the session's progress. `changed`: a document change was just exchanged.
    fn publish(&self, changed: bool) {
        let (pending, awaiting) = (self.pending.len(), self.awaiting.len());
        self.info.send_if_modified(|info| {
            let Some(info) = info else { return false };
            let before = (info.pending_docs, info.awaiting_manifests);
            info.pending_docs = pending;
            info.awaiting_manifests = awaiting;
            if changed {
                info.last_change = Some(SystemTime::now());
            }
            changed || before != (pending, awaiting)
        });
    }

    fn passwords_ready(&self) -> bool {
        self.active.contains(&Collection::Passwords) && self.ctx.passwords.vault().is_unlocked()
    }

    fn recompute_active(&mut self) -> Result<()> {
        let mut theirs = self.theirs.clone();
        theirs.insert(Collection::Group);
        let new: BTreeSet<_> = self.ours().intersection(&theirs).copied().collect();
        let added: Vec<_> = new.difference(&self.active).copied().collect();
        for removed in self.active.difference(&new) {
            self.states.retain(|(c, _), _| c != removed);
            self.pending.retain(|(c, _)| c != removed);
            self.awaiting.remove(removed);
        }
        self.active = new;
        for c in added {
            self.awaiting.insert(c);
            self.send_manifest(c)?;
        }
        Ok(())
    }

    fn send_manifest(&mut self, c: Collection) -> Result<()> {
        let mut docs = Vec::new();
        for id in self.ctx.store.list(c)? {
            match self.ctx.store.heads_digest(c, &id) {
                Ok(d) => docs.push((id, d)),
                // One unreadable document mustn't stop the others from syncing.
                Err(e) => warn!(doc = %id, "leaving a document out of sync: {e:#}"),
            }
        }
        if c == Collection::Passwords && self.passwords_ready() {
            let vault = self.ctx.passwords.vault();
            let digests = docs
                .iter()
                .map(|(id, _)| Ok((*id, vault.keys_digest(id)?)))
                .collect::<Result<Vec<_>>>()?;
            self.send(Msg::KeysDigests(digests));
        }
        self.send(Msg::Manifest { collection: c, docs });
        Ok(())
    }

    fn handle(&mut self, m: Msg) -> Result<()> {
        self.ctx.check_group()?;
        trace!(peer = %self.peer.fmt_short(), "<- {}", msg_name(&m));
        match m {
            Msg::Hello { .. } => bail!("unexpected second Hello"),
            Msg::Collections(c) => {
                self.theirs = c.into_iter().collect();
                // Bind first: the borrow guard must be released before send_replace takes
                // the write lock, or the session deadlocks.
                let current = self.info.borrow().clone();
                if let Some(info) = current {
                    self.info.send_replace(Some(PeerInfo { collections: self.theirs.clone(), ..info }));
                }
                self.recompute_active()?;
            }
            Msg::Manifest { collection, docs } => {
                if !self.active.contains(&collection) {
                    return Ok(());
                }
                self.awaiting.remove(&collection);
                let theirs: HashMap<DocId, [u8; 32]> = docs.into_iter().collect();
                let ours: HashSet<DocId> = self.ctx.store.list(collection)?.into_iter().collect();
                for (id, digest) in &theirs {
                    // (A document that can't be read here differs, and push_doc skips it.)
                    let differs = !ours.contains(id) || self.ctx.store.heads_digest(collection, id).ok() != Some(*digest);
                    if differs {
                        self.push_doc(collection, *id)?;
                    }
                }
                for id in ours.iter().filter(|id| !theirs.contains_key(id)) {
                    self.push_doc(collection, *id)?;
                }
            }
            Msg::Sync { collection, doc, data } => {
                if !self.active.contains(&collection) {
                    return Ok(());
                }
                if collection == Collection::Passwords && !self.passwords_ready() {
                    return Ok(());
                }
                let msg = match AmMessage::decode(&data) {
                    Ok(m) => m,
                    Err(e) => {
                        warn!(%doc, "invalid sync message: {e}");
                        return Ok(());
                    }
                };
                let state = self.states.entry((collection, doc)).or_default();
                let result = self.ctx.store.update(collection, &doc, Origin::Remote(self.peer), |d| {
                    d.sync().receive_sync_message(state, msg)?;
                    let reply = d.sync().generate_sync_message(state);
                    let in_sync = state.their_heads.as_ref().is_some_and(|h| {
                        let (mut theirs, mut ours) = (h.clone(), d.get_heads());
                        theirs.sort();
                        ours.sort();
                        theirs == ours
                    });
                    Ok((reply, in_sync))
                });
                let (reply, in_sync) = match result {
                    Ok(r) => r,
                    Err(e) => {
                        // E.g. a damaged document here, or a full disk: skip this document
                        // (it is tried again on the next connection), sync the others.
                        warn!(%doc, "syncing a document failed: {e:#}");
                        self.states.remove(&(collection, doc));
                        self.pending.remove(&(collection, doc));
                        return Ok(());
                    }
                };
                if in_sync {
                    self.pending.remove(&(collection, doc));
                } else {
                    self.pending.insert((collection, doc));
                }
                if let Some(r) = reply {
                    self.send(Msg::Sync { collection, doc, data: r.encode() });
                }
                if collection == Collection::Group && !group::is_active_member(&self.ctx.store, &self.peer)? {
                    bail!("peer is no longer a member of the group");
                }
            }
            Msg::KeysDigests(digests) => {
                if !self.passwords_ready() {
                    return Ok(());
                }
                let vault = self.ctx.passwords.vault().clone();
                let theirs: HashMap<_, _> = digests.into_iter().collect();
                for id in self.ctx.store.list(Collection::Passwords)? {
                    if theirs.get(&id) != Some(&vault.keys_digest(&id)?) {
                        self.send_keys(&id)?;
                    }
                }
            }
            Msg::Keys { doc, keys } => {
                if !self.passwords_ready() {
                    return Ok(());
                }
                let vault = self.ctx.passwords.vault().clone();
                let referenced = self
                    .ctx
                    .store
                    .read(Collection::Passwords, &doc, |d| passwords::referenced_keys(d))?
                    .transpose()?
                    .unwrap_or_default();
                vault.merge_keys(&doc, &keys, &referenced)?;
                // If they lack anything we have, send our state back. After merging, ours is
                // a superset of theirs, so this terminates.
                let theirs: HashSet<_> = keys.iter().map(|k| (k.id, k.key.is_some())).collect();
                let ours: HashSet<_> = vault.export_keys(&doc)?.iter().map(|k| (k.id, k.key.is_some())).collect();
                if ours != theirs {
                    self.send_keys(&doc)?;
                }
            }
        }
        Ok(())
    }

    fn send_keys(&self, doc: &DocId) -> Result<()> {
        let keys = self.ctx.passwords.vault().export_keys(doc)?;
        self.send(Msg::Keys { doc: *doc, keys });
        Ok(())
    }

    /// Start or continue syncing one document with the peer.
    fn push_doc(&mut self, collection: Collection, doc: DocId) -> Result<()> {
        if collection == Collection::Passwords {
            if !self.passwords_ready() {
                return Ok(());
            }
            // Send keys first, so values are readable as soon as the document arrives.
            self.send_keys(&doc)?;
        }
        let state = self.states.entry((collection, doc)).or_default();
        let ours = match self.ctx.store.read(collection, &doc, |d| d.sync().generate_sync_message(state)) {
            Ok(m) => m,
            Err(e) => {
                warn!(%doc, "leaving a document out of sync: {e:#}");
                return Ok(());
            }
        };
        let msg = ours
            .flatten()
            // A document we don't have: an empty one asks the peer for everything.
            .or_else(|| automerge::AutoCommit::new().sync().generate_sync_message(state));
        if let Some(m) = msg {
            self.pending.insert((collection, doc));
            self.send(Msg::Sync { collection, doc, data: m.encode() });
        }
        Ok(())
    }

    fn on_event(&mut self, ev: DocEvent) -> Result<()> {
        self.ctx.check_group()?;
        if !self.active.contains(&ev.collection) {
            return Ok(());
        }
        // Changes this peer sent us are acknowledged on the receive path.
        if ev.origin == Origin::Remote(self.peer) {
            return Ok(());
        }
        if ev.collection == Collection::Group && !group::is_active_member(&self.ctx.store, &self.peer)? {
            bail!("peer was removed from the group");
        }
        self.push_doc(ev.collection, ev.doc)
    }
}

fn msg_name(m: &Msg) -> String {
    match m {
        Msg::Hello { .. } => "Hello".into(),
        Msg::Collections(_) => "Collections".into(),
        Msg::Manifest { collection, docs } => format!("Manifest({collection}, {} docs)", docs.len()),
        Msg::Sync { collection, doc, data } => format!("Sync({collection}/{doc}, {} bytes)", data.len()),
        Msg::KeysDigests(d) => format!("KeysDigests({})", d.len()),
        Msg::Keys { doc, keys } => format!("Keys({doc}, {})", keys.len()),
    }
}
