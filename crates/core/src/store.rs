//! Persistent storage of CRDT documents and small key/value state.
//!
//! Documents are Automerge documents, one per item, saved in a redb database and cached in
//! memory. Every change to a document is broadcast as a [`DocEvent`] so the sync engine and
//! the adapters can react to it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use automerge::{ActorId, AutoCommit, ChangeHash};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use tokio::sync::broadcast;

use crate::ids::{Collection, DeviceId, DocId};

const DOCS: TableDefinition<&str, &[u8]> = TableDefinition::new("docs");
/// Generic key/value tables, namespaced by table name.
const KV: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("kv");

/// Where a document change came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A change made on this device (by an adapter, the CLI or the UI). The string names
    /// the component, so a component can ignore its own changes.
    Local(&'static str),
    /// A change received from a peer.
    Remote(DeviceId),
}

#[derive(Debug, Clone)]
pub struct DocEvent {
    pub collection: Collection,
    pub doc: DocId,
    pub origin: Origin,
}

type CacheKey = (Collection, DocId);

/// A key/value write, to be committed together with a document change (see
/// [`Store::update_with_kv`]). `None` deletes the key.
#[derive(Debug, Clone)]
pub struct KvWrite {
    pub table: &'static str,
    pub key: String,
    pub value: Option<Vec<u8>>,
}

pub struct Store {
    db: redb::Database,
    cache: Mutex<HashMap<CacheKey, AutoCommit>>,
    actor: ActorId,
    events: broadcast::Sender<DocEvent>,
}

fn doc_key(c: Collection, id: &DocId) -> String {
    format!("{}/{}", c.as_str(), id.to_hex())
}

impl Store {
    /// Open (or create) the store at `path`. `actor` must be unique to this device; it is
    /// used as the Automerge actor id for all local changes.
    ///
    /// A store that is still open in this process (e.g. while a node restarts and some
    /// tasks of the old one haven't finished yet) is shared rather than opened twice,
    /// which the database's file lock wouldn't allow.
    pub fn open(path: &Path, actor: ActorId) -> Result<Arc<Self>> {
        static OPEN: Mutex<Vec<(std::path::PathBuf, std::sync::Weak<Store>)>> = Mutex::new(Vec::new());
        let key = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
        let mut open = OPEN.lock().unwrap();
        open.retain(|(_, w)| w.strong_count() > 0);
        if let Some(existing) = open.iter().find(|(p, _)| *p == key).and_then(|(_, w)| w.upgrade()) {
            anyhow::ensure!(existing.actor == actor, "{} is already open for another device", path.display());
            return Ok(existing);
        }
        let store = Self::open_new(path, actor)?;
        open.push((key, Arc::downgrade(&store)));
        Ok(store)
    }

    fn open_new(path: &Path, actor: ActorId) -> Result<Arc<Self>> {
        let db = redb::Database::create(path)
            .with_context(|| format!("opening database {}", path.display()))?;
        let tx = db.begin_write()?;
        tx.open_table(DOCS)?;
        tx.open_table(KV)?;
        tx.commit()?;
        let (events, _) = broadcast::channel(4096);
        Ok(Arc::new(Store {
            db,
            cache: Mutex::new(HashMap::new()),
            actor,
            events,
        }))
    }

    /// The Automerge actor id for a device.
    pub fn actor_for(device: &DeviceId) -> ActorId {
        ActorId::from(&device.as_bytes()[..16])
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DocEvent> {
        self.events.subscribe()
    }

    /// List all documents of a collection.
    pub fn list(&self, c: Collection) -> Result<Vec<DocId>> {
        let prefix = format!("{}/", c.as_str());
        let tx = self.db.begin_read()?;
        let table = tx.open_table(DOCS)?;
        let mut out = Vec::new();
        for item in table.range(prefix.as_str()..)? {
            let (k, _) = item?;
            let k = k.value();
            let Some(hex) = k.strip_prefix(&prefix) else { break };
            out.push(hex.parse()?);
        }
        Ok(out)
    }

    pub fn exists(&self, c: Collection, id: &DocId) -> Result<bool> {
        if self.cache.lock().unwrap().contains_key(&(c, *id)) {
            return Ok(true);
        }
        let tx = self.db.begin_read()?;
        let table = tx.open_table(DOCS)?;
        Ok(table.get(doc_key(c, id).as_str())?.is_some())
    }

    fn load_into_cache<'a>(
        &self,
        cache: &'a mut HashMap<CacheKey, AutoCommit>,
        c: Collection,
        id: &DocId,
        create: bool,
    ) -> Result<Option<&'a mut AutoCommit>> {
        let key = (c, *id);
        if let std::collections::hash_map::Entry::Vacant(e) = cache.entry(key) {
            let tx = self.db.begin_read()?;
            let table = tx.open_table(DOCS)?;
            let doc = match table.get(doc_key(c, id).as_str())? {
                Some(bytes) => AutoCommit::load(bytes.value())
                    .with_context(|| format!("loading document {c}/{id}"))?
                    .with_actor(self.actor.clone()),
                None if create => AutoCommit::new().with_actor(self.actor.clone()),
                None => return Ok(None),
            };
            e.insert(doc);
        }
        Ok(cache.get_mut(&key))
    }

    /// Save the document (if given) and the key/value writes in one transaction.
    fn persist(&self, doc: Option<(Collection, &DocId, &mut AutoCommit)>, kv: &[KvWrite]) -> Result<()> {
        let tx = self.db.begin_write()?;
        if let Some((c, id, doc)) = doc {
            let bytes = doc.save();
            let mut table = tx.open_table(DOCS)?;
            table.insert(doc_key(c, id).as_str(), bytes.as_slice())?;
        }
        {
            let mut t = tx.open_table(KV)?;
            for w in kv {
                match &w.value {
                    Some(v) => t.insert((w.table, w.key.as_str()), v.as_slice())?,
                    None => t.remove((w.table, w.key.as_str()))?,
                };
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Read a document without modifying it. Returns `None` if it doesn't exist.
    pub fn read<R>(&self, c: Collection, id: &DocId, f: impl FnOnce(&mut AutoCommit) -> R) -> Result<Option<R>> {
        let mut cache = self.cache.lock().unwrap();
        Ok(self.load_into_cache(&mut cache, c, id, false)?.map(f))
    }

    /// Modify a document, creating it (empty) if it doesn't exist. If the document's heads
    /// changed, it is persisted and a [`DocEvent`] is broadcast.
    pub fn update<R>(
        &self,
        c: Collection,
        id: &DocId,
        origin: Origin,
        f: impl FnOnce(&mut AutoCommit) -> Result<R>,
    ) -> Result<R> {
        self.update_with_kv(c, id, origin, |d| Ok((f(d)?, vec![])))
    }

    /// Like [`update`](Self::update), and also apply key/value writes in the same
    /// transaction: after a crash, either both the change and the writes are on disk or
    /// neither. E.g. an adapter's record of what it imported, which must never disagree
    /// with the document (the import would be applied a second time).
    pub fn update_with_kv<R>(
        &self,
        c: Collection,
        id: &DocId,
        origin: Origin,
        f: impl FnOnce(&mut AutoCommit) -> Result<(R, Vec<KvWrite>)>,
    ) -> Result<R> {
        let changed;
        let r;
        {
            let mut cache = self.cache.lock().unwrap();
            let doc = self
                .load_into_cache(&mut cache, c, id, true)?
                .expect("create=true always yields a document");
            let before = doc.get_heads();
            let result = f(doc);
            // Commit whatever the closure did, even on error, so the cache never holds a
            // pending transaction; but only persist on success.
            doc.commit();
            changed = doc.get_heads() != before;
            let kv = match result {
                Ok((value, kv)) => {
                    r = value;
                    kv
                }
                Err(e) => {
                    // Drop the cached copy so it gets reloaded from disk, discarding the
                    // partial change.
                    cache.remove(&(c, *id));
                    return Err(e);
                }
            };
            if changed || !kv.is_empty() {
                let doc = changed.then_some((c, id, &mut *doc));
                if let Err(e) = self.persist(doc, &kv) {
                    // Same for a change that couldn't be saved: memory must match the disk.
                    cache.remove(&(c, *id));
                    return Err(e);
                }
            }
        }
        if changed {
            // No receivers is fine.
            let _ = self.events.send(DocEvent {
                collection: c,
                doc: *id,
                origin,
            });
        }
        Ok(r)
    }

    /// Ensure a document exists, creating it from a deterministic "skeleton" if needed.
    ///
    /// The skeleton change is made with an actor id and timestamp derived only from the
    /// document id, so every device that creates the same document independently produces a
    /// byte-identical first change. Automerge then treats them as the same change, so the
    /// objects created by `init` (maps, text, ...) are shared instead of conflicting.
    pub fn ensure(
        &self,
        c: Collection,
        id: &DocId,
        origin: Origin,
        init: impl FnOnce(&mut AutoCommit) -> Result<()>,
    ) -> Result<()> {
        if self.read(c, id, |d| !d.get_heads().is_empty())?.unwrap_or(false) {
            return Ok(());
        }
        let skeleton = skeleton(c, id, init)?;
        self.update(c, id, origin, |doc| {
            let mut sk = AutoCommit::load(&skeleton)?;
            doc.merge(&mut sk)?;
            Ok(())
        })
    }

    pub fn heads(&self, c: Collection, id: &DocId) -> Result<Vec<ChangeHash>> {
        Ok(self.read(c, id, |d| d.get_heads())?.unwrap_or_default())
    }

    /// A digest of a document's heads, used to cheaply compare documents between peers.
    pub fn heads_digest(&self, c: Collection, id: &DocId) -> Result<[u8; 32]> {
        Ok(digest_heads(&self.heads(c, id)?))
    }

    /// Delete a document from local storage entirely. Only used for data a device no longer
    /// carries (e.g. a collection it opted out of); peers keep their copies.
    pub fn purge_local(&self, c: Collection, id: &DocId) -> Result<()> {
        self.cache.lock().unwrap().remove(&(c, *id));
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(DOCS)?;
            table.remove(doc_key(c, id).as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- key/value state ----

    pub fn kv_get(&self, table: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(KV)?;
        Ok(t.get((table, key))?.map(|v| v.value().to_vec()))
    }

    pub fn kv_put(&self, table: &str, key: &str, value: &[u8]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(KV)?;
            t.insert((table, key), value)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn kv_delete(&self, table: &str, key: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(KV)?;
            t.remove((table, key))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply several key/value writes in one transaction.
    pub fn kv_write(&self, writes: &[KvWrite]) -> Result<()> {
        self.persist(None, writes)
    }

    /// All entries of a key/value table whose key starts with `prefix`.
    pub fn kv_scan(&self, table: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(KV)?;
        let mut out = Vec::new();
        for item in t.range((table, prefix)..)? {
            let (k, v) = item?;
            let (tbl, key) = k.value();
            if tbl != table || !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_owned(), v.value().to_vec()));
        }
        Ok(out)
    }
}

/// Build the deterministic skeleton of a document. See [`Store::ensure`].
pub fn skeleton(c: Collection, id: &DocId, init: impl FnOnce(&mut AutoCommit) -> Result<()>) -> Result<Vec<u8>> {
    let mut actor = [0u8; 16];
    let mut h = blake3::Hasher::new_derive_key("irohmerge v1 skeleton actor");
    h.update(c.as_str().as_bytes());
    h.update(&id.0);
    actor.copy_from_slice(&h.finalize().as_bytes()[..16]);
    let mut doc = AutoCommit::new().with_actor(ActorId::from(&actor[..]));
    init(&mut doc)?;
    doc.commit_with(automerge::transaction::CommitOptions::default().with_time(0));
    Ok(doc.save())
}

pub fn digest_heads(heads: &[ChangeHash]) -> [u8; 32] {
    let mut sorted: Vec<_> = heads.to_vec();
    sorted.sort();
    let mut h = blake3::Hasher::new();
    for head in &sorted {
        h.update(&head.0);
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use automerge::{ROOT, ReadDoc, transaction::Transactable};

    fn store(dir: &tempfile::TempDir, name: &str, actor: u8) -> Arc<Store> {
        Store::open(&dir.path().join(name), ActorId::from(&[actor; 16][..])).unwrap()
    }

    #[test]
    fn update_persists_and_emits() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(&dir, "a.redb", 1);
        let mut rx = s.subscribe();
        let id = DocId::random();
        s.update(Collection::Notes, &id, Origin::Local("test"), |d| {
            d.put(ROOT, "x", 1)?;
            Ok(())
        })
        .unwrap();
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.doc, id);
        assert_eq!(s.list(Collection::Notes).unwrap(), vec![id]);
        assert!(s.list(Collection::Contacts).unwrap().is_empty());
        drop(s);
        let s = store(&dir, "a.redb", 1);
        let v = s
            .read(Collection::Notes, &id, |d| d.get(ROOT, "x").unwrap().unwrap().0.as_i64())
            .unwrap();
        assert_eq!(v, Some(Some(1)));
    }

    #[test]
    fn opening_an_open_store_shares_it() {
        let dir = tempfile::tempdir().unwrap();
        let a = store(&dir, "a.redb", 1);
        let b = store(&dir, "a.redb", 1);
        assert!(Arc::ptr_eq(&a, &b));
        assert!(Store::open(&dir.path().join("a.redb"), ActorId::from(&[2u8; 16][..])).is_err());
        drop((a, b));
        // Closed for real once nothing holds it.
        let c = store(&dir, "a.redb", 1);
        assert_eq!(Arc::strong_count(&c), 1);
    }

    #[test]
    fn unchanged_update_emits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(&dir, "a.redb", 1);
        let id = DocId::random();
        s.update(Collection::Notes, &id, Origin::Local("t"), |d| Ok(d.put(ROOT, "x", 1)?)).unwrap();
        let mut rx = s.subscribe();
        s.update(Collection::Notes, &id, Origin::Local("t"), |_| Ok(())).unwrap();
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn skeletons_from_two_devices_share_objects() {
        let dir = tempfile::tempdir().unwrap();
        let a = store(&dir, "a.redb", 1);
        let b = store(&dir, "b.redb", 2);
        let id = DocId::random();
        let init = |d: &mut AutoCommit| {
            d.put_object(ROOT, "text", automerge::ObjType::Text)?;
            Ok(())
        };
        a.ensure(Collection::Notes, &id, Origin::Local("t"), init).unwrap();
        b.ensure(Collection::Notes, &id, Origin::Local("t"), init).unwrap();
        // Each device types into its own copy.
        for (s, txt) in [(&a, "hello "), (&b, "world")] {
            s.update(Collection::Notes, &id, Origin::Local("t"), |d| {
                let (_, text) = d.get(ROOT, "text")?.unwrap();
                d.splice_text(&text, 0, 0, txt)?;
                Ok(())
            })
            .unwrap();
        }
        let mut doc_b = b.read(Collection::Notes, &id, |d| d.fork()).unwrap().unwrap();
        a.update(Collection::Notes, &id, Origin::Local("t"), |d| {
            d.merge(&mut doc_b)?;
            Ok(())
        })
        .unwrap();
        let merged = a
            .read(Collection::Notes, &id, |d| {
                let all = d.get_all(ROOT, "text").unwrap();
                assert_eq!(all.len(), 1, "text object must not conflict");
                d.text(&all[0].1).unwrap()
            })
            .unwrap()
            .unwrap();
        assert!(merged.contains("hello") && merged.contains("world"), "{merged}");
    }

    #[test]
    fn kv_scan_respects_prefix_and_table() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(&dir, "a.redb", 1);
        s.kv_put("t", "a/1", b"1").unwrap();
        s.kv_put("t", "a/2", b"2").unwrap();
        s.kv_put("t", "b/1", b"3").unwrap();
        s.kv_put("u", "a/3", b"4").unwrap();
        let r = s.kv_scan("t", "a/").unwrap();
        assert_eq!(r.len(), 2);
        s.kv_delete("t", "a/1").unwrap();
        assert_eq!(s.kv_scan("t", "a/").unwrap().len(), 1);
        assert_eq!(s.kv_get("u", "a/3").unwrap().as_deref(), Some(&b"4"[..]));
    }
}
