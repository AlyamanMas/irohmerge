//! Password items (KeePass-style entries and groups).
//!
//! Document layout (Automerge root map):
//!
//! ```text
//! kind:     "entry" | "group"
//! parent:   hex DocId of the parent group ("" for the root group)
//! deleted:  bool, permanent deletion marker
//! meta:     { created, modified, expires (ms, 0 = never), icon }
//! fields:   { <name>: EncValue }            current values, see below
//! history:  { <id>: { time, fields: { <name>: EncValue } } }
//! ```
//!
//! An `EncValue` is a map `{ k: key id, c: ciphertext, t: write time }`. Every write creates a
//! new value key in the [`Vault`] keystore. Field names starting with `s:` are strings,
//! `a:` attachments, and `_tags` holds the tags.
//!
//! Concurrent writes to the same field are resolved last-writer-wins by Automerge, but the
//! losing values aren't discarded: [`Passwords::preserve_conflicts`] copies them into a
//! history entry so a concurrently changed password is never silently lost.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use automerge::{AutoCommit, ObjId, ObjType, ROOT, ReadDoc, ScalarValue, Value, transaction::Transactable};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto;
use crate::ids::{Collection, DocId};
use crate::store::{Origin, Store};
use crate::vault::{KeyId, Vault, VaultError};

const C: Collection = Collection::Passwords;

pub const FIELD_TITLE: &str = "s:Title";
pub const FIELD_USERNAME: &str = "s:UserName";
pub const FIELD_PASSWORD: &str = "s:Password";
pub const FIELD_URL: &str = "s:URL";
pub const FIELD_NOTES: &str = "s:Notes";
pub const FIELD_TAGS: &str = "_tags";
/// Group name (groups store their name and notes as fields too).
pub const FIELD_NAME: &str = "s:Name";

/// The root group, shared by all devices regardless of the root group's id in their kdbx.
pub fn root_group() -> DocId {
    DocId::derive("passwords", b"root group")
}

/// The recycle bin group, shared the same way.
pub fn recycle_bin() -> DocId {
    DocId::derive("passwords", b"recycle bin")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemKind {
    Entry,
    Group,
}

impl ItemKind {
    fn as_str(self) -> &'static str {
        match self {
            ItemKind::Entry => "entry",
            ItemKind::Group => "group",
        }
    }
}

/// A decrypted field value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PlainValue {
    /// Whether KeePass should treat the value as protected (hidden in the UI).
    pub protected: bool,
    pub data: Vec<u8>,
}

impl PlainValue {
    pub fn text(s: &str, protected: bool) -> Self {
        PlainValue { protected, data: s.as_bytes().to_vec() }
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.data).ok()
    }
}

impl std::fmt::Debug for PlainValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.protected {
            write!(f, "PlainValue(<protected>)")
        } else {
            write!(f, "PlainValue({:?})", String::from_utf8_lossy(&self.data))
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Times {
    pub created: i64,
    pub modified: i64,
    /// 0 = never expires.
    pub expires: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryItem {
    pub id: String,
    pub time: i64,
    pub fields: BTreeMap<String, PlainValue>,
    /// Fields whose key has been shredded (or not received yet).
    pub unreadable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: DocId,
    pub kind: ItemKind,
    pub parent: Option<DocId>,
    pub deleted: bool,
    pub times: Times,
    pub icon: Option<i64>,
    pub fields: BTreeMap<String, PlainValue>,
    pub unreadable: Vec<String>,
    /// Sorted oldest first.
    pub history: Vec<HistoryItem>,
}

pub struct Passwords {
    store: Arc<Store>,
    vault: Arc<Vault>,
}

fn aad(doc: &DocId, field: &str) -> Vec<u8> {
    let mut v = b"irohmerge v1 field ".to_vec();
    v.extend_from_slice(&doc.0);
    v.extend_from_slice(field.as_bytes());
    v
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn get_map(doc: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<ObjId>> {
    Ok(match doc.get(obj, key)? {
        Some((Value::Object(ObjType::Map), id)) => Some(id),
        _ => None,
    })
}

fn get_scalar(doc: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<ScalarValue>> {
    Ok(match doc.get(obj, key)? {
        Some((Value::Scalar(s), _)) => Some(s.into_owned()),
        _ => None,
    })
}

fn get_i64(doc: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<i64>> {
    Ok(get_scalar(doc, obj, key)?.and_then(|s| match s {
        ScalarValue::Int(i) => Some(i),
        ScalarValue::Uint(u) => Some(u as i64),
        ScalarValue::Timestamp(t) => Some(t),
        _ => None,
    }))
}

fn get_bytes(doc: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(get_scalar(doc, obj, key)?.and_then(|s| match s {
        ScalarValue::Bytes(b) => Some(b),
        _ => None,
    }))
}

fn get_str(doc: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<String>> {
    Ok(get_scalar(doc, obj, key)?.and_then(|s| match s {
        ScalarValue::Str(s) => Some(s.to_string()),
        _ => None,
    }))
}

/// An encrypted value as stored in the document.
#[derive(Clone, PartialEq, Eq)]
struct EncValue {
    key: KeyId,
    ciphertext: Vec<u8>,
    time: i64,
}

fn read_enc(doc: &AutoCommit, obj: &ObjId) -> Result<Option<EncValue>> {
    let (Some(k), Some(c)) = (get_bytes(doc, obj, "k")?, get_bytes(doc, obj, "c")?) else {
        return Ok(None);
    };
    Ok(Some(EncValue {
        key: k.try_into().map_err(|_| anyhow!("bad key id"))?,
        ciphertext: c,
        time: get_i64(doc, obj, "t")?.unwrap_or(0),
    }))
}

fn write_enc(doc: &mut AutoCommit, parent: &ObjId, name: &str, v: &EncValue) -> Result<()> {
    let obj = doc.put_object(parent, name, ObjType::Map)?;
    doc.put(&obj, "k", ScalarValue::Bytes(v.key.to_vec()))?;
    doc.put(&obj, "c", ScalarValue::Bytes(v.ciphertext.clone()))?;
    doc.put(&obj, "t", v.time)?;
    Ok(())
}

/// All values of a field, including concurrent (conflicting) ones. The first is the winner.
fn read_field_all(doc: &AutoCommit, fields: &ObjId, name: &str) -> Result<Vec<EncValue>> {
    let mut out = Vec::new();
    // get_all returns conflicting values with the winner last.
    for (v, id) in doc.get_all(fields, name)?.into_iter().rev() {
        if let Value::Object(ObjType::Map) = v
            && let Some(e) = read_enc(doc, &id)? {
                out.push(e);
            }
    }
    Ok(out)
}

/// Every value key referenced anywhere in the document (current values, conflicts and
/// history). Keys outside this set may be erased.
pub fn referenced_keys(doc: &AutoCommit) -> Result<HashSet<KeyId>> {
    let mut out = HashSet::new();
    if let Some(fields) = get_map(doc, &ROOT, "fields")? {
        for name in doc.keys(&fields).collect::<Vec<_>>() {
            for v in read_field_all(doc, &fields, &name)? {
                out.insert(v.key);
            }
        }
    }
    if let Some(history) = get_map(doc, &ROOT, "history")? {
        for hid in doc.keys(&history).collect::<Vec<_>>() {
            for (v, h) in doc.get_all(&history, &hid)? {
                if !matches!(v, Value::Object(ObjType::Map)) {
                    continue;
                }
                if let Some(hf) = get_map(doc, &h, "fields")? {
                    for name in doc.keys(&hf).collect::<Vec<_>>() {
                        for v in read_field_all(doc, &hf, &name)? {
                            out.insert(v.key);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn init_skeleton(kind: ItemKind) -> impl FnOnce(&mut AutoCommit) -> Result<()> {
    move |d| {
        d.put(ROOT, "kind", kind.as_str())?;
        d.put_object(ROOT, "fields", ObjType::Map)?;
        d.put_object(ROOT, "history", ObjType::Map)?;
        d.put_object(ROOT, "meta", ObjType::Map)?;
        Ok(())
    }
}

/// A change to an item's metadata. `None` leaves a value untouched.
#[derive(Debug, Default, Clone)]
pub struct MetaUpdate {
    pub parent: Option<Option<DocId>>,
    pub times: Option<Times>,
    pub icon: Option<Option<i64>>,
}

impl Passwords {
    pub fn new(store: Arc<Store>, vault: Arc<Vault>) -> Self {
        Passwords { store, vault }
    }

    pub fn vault(&self) -> &Arc<Vault> {
        &self.vault
    }

    pub fn list(&self) -> Result<Vec<DocId>> {
        self.store.list(C)
    }

    fn ensure_unlocked(&self) -> Result<()> {
        if !self.vault.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Ok(())
    }

    /// Create an item if it doesn't exist yet.
    pub fn ensure(&self, id: &DocId, kind: ItemKind, origin: Origin) -> Result<()> {
        self.store.ensure(C, id, origin, init_skeleton(kind))
    }

    fn encrypt(&self, doc: &DocId, field: &str, value: &PlainValue, time: i64) -> Result<EncValue> {
        let (key_id, key) = self.vault.new_key(doc)?;
        let plain = postcard::to_stdvec(value)?;
        let ciphertext = crypto::seal(&key, &aad(doc, field), &plain);
        let mut plain = plain;
        plain.zeroize();
        Ok(EncValue { key: key_id, ciphertext, time })
    }

    fn decrypt(&self, doc: &DocId, field: &str, v: &EncValue) -> Result<Option<PlainValue>> {
        let Some(key) = self.vault.get_key(doc, &v.key)? else {
            return Ok(None);
        };
        let plain = crypto::open(&key, &aad(doc, field), &v.ciphertext)
            .with_context(|| format!("decrypting field {field} of {doc}"))?;
        Ok(Some(postcard::from_bytes(&plain)?))
    }

    /// Like `decrypt`, but a value that can't be decrypted counts as unreadable, so one
    /// damaged value doesn't hide the item (or every item, when listing).
    fn decrypt_or_unreadable(&self, doc: &DocId, field: &str, v: &EncValue) -> Result<Option<PlainValue>> {
        match self.decrypt(doc, field, v) {
            Ok(p) => Ok(p),
            Err(e) if e.downcast_ref::<VaultError>().is_some() => Err(e),
            Err(e) => {
                tracing::warn!("{e:#}");
                Ok(None)
            }
        }
    }

    /// Read and decrypt an item.
    pub fn read(&self, id: &DocId) -> Result<Option<Item>> {
        self.ensure_unlocked()?;
        let Some(raw) = self.store.read(C, id, |d| read_raw(d))? else {
            return Ok(None);
        };
        let raw = raw?;
        let mut fields = BTreeMap::new();
        let mut unreadable = Vec::new();
        for (name, v) in &raw.fields {
            match self.decrypt_or_unreadable(id, name, v)? {
                Some(p) => {
                    fields.insert(name.clone(), p);
                }
                None => unreadable.push(name.clone()),
            }
        }
        let mut history = Vec::new();
        for (hid, time, hfields) in &raw.history {
            let mut h = HistoryItem {
                id: hid.clone(),
                time: *time,
                fields: BTreeMap::new(),
                unreadable: Vec::new(),
            };
            for (name, v) in hfields {
                match self.decrypt_or_unreadable(id, name, v)? {
                    Some(p) => {
                        h.fields.insert(name.clone(), p);
                    }
                    None => h.unreadable.push(name.clone()),
                }
            }
            history.push(h);
        }
        history.sort_by(|a, b| (a.time, &a.id).cmp(&(b.time, &b.id)));
        Ok(Some(Item {
            id: *id,
            kind: raw.kind,
            parent: raw.parent,
            deleted: raw.deleted,
            times: raw.times,
            icon: raw.icon,
            fields,
            unreadable,
            history,
        }))
    }

    /// Set (`Some`) or remove (`None`) fields. Keys of overwritten values are shredded unless a
    /// history entry still references them.
    pub fn set_fields(&self, id: &DocId, changes: &BTreeMap<String, Option<PlainValue>>, origin: Origin) -> Result<()> {
        self.ensure_unlocked()?;
        // Values that lost a concurrent write must be in the history before they are
        // overwritten, or they'd be shredded below.
        if self.has_conflicts(id)? {
            self.preserve_conflicts(id, origin)?;
        }
        let now = now_ms();
        let mut encrypted = BTreeMap::new();
        for (name, v) in changes {
            if let Some(v) = v {
                encrypted.insert(name.clone(), Some(self.encrypt(id, name, v, now)?));
            } else {
                encrypted.insert(name.clone(), None);
            }
        }
        let mut superseded = Vec::new();
        let referenced = self.store.update(C, id, origin, |d| {
            let fields = get_map(d, &ROOT, "fields")?.context("not a password item")?;
            for (name, v) in &encrypted {
                superseded.extend(read_field_all(d, &fields, name)?.into_iter().map(|e| e.key));
                match v {
                    Some(v) => write_enc(d, &fields, name, v)?,
                    None => {
                        if d.get(&fields, name.as_str())?.is_some() {
                            d.delete(&fields, name.as_str())?;
                        }
                    }
                }
            }
            if let Some(meta) = get_map(d, &ROOT, "meta")? {
                d.put(&meta, "modified", now)?;
            }
            referenced_keys(d)
        })?;
        // Keys still used elsewhere (e.g. by a preserved conflict) stay live.
        superseded.retain(|k| !referenced.contains(k));
        self.vault.shred(id, &superseded, &referenced)
    }

    pub fn set_meta(&self, id: &DocId, update: &MetaUpdate, origin: Origin) -> Result<()> {
        self.store.update(C, id, origin, |d| {
            let meta = get_map(d, &ROOT, "meta")?.context("not a password item")?;
            if let Some(parent) = &update.parent {
                let p = parent.map(|p| p.to_hex()).unwrap_or_default();
                if get_str(d, &ROOT, "parent")?.as_deref() != Some(p.as_str()) {
                    d.put(ROOT, "parent", p)?;
                }
            }
            if let Some(t) = &update.times {
                for (k, v) in [("created", t.created), ("modified", t.modified), ("expires", t.expires)] {
                    if get_i64(d, &meta, k)? != Some(v) {
                        d.put(&meta, k, v)?;
                    }
                }
            }
            if let Some(icon) = &update.icon {
                let current = get_i64(d, &meta, "icon")?;
                if current != *icon {
                    match icon {
                        Some(i) => d.put(&meta, "icon", *i)?,
                        None => d.delete(&meta, "icon")?,
                    }
                }
            }
            Ok(())
        })
    }

    /// Add a history entry with the given (plaintext) field values. Adding an id that
    /// already exists is a no-op, so importing the same history twice is harmless.
    pub fn add_history(&self, id: &DocId, hist_id: &str, time: i64, fields: &BTreeMap<String, PlainValue>, origin: Origin) -> Result<()> {
        self.ensure_unlocked()?;
        if self
            .store
            .read(C, id, |d| -> Result<bool> {
                let h = get_map(d, &ROOT, "history")?.context("not a password item")?;
                Ok(d.get(&h, hist_id)?.is_some())
            })?
            .transpose()?
            .unwrap_or(false)
        {
            return Ok(());
        }
        let mut enc = BTreeMap::new();
        for (name, v) in fields {
            enc.insert(name.clone(), self.encrypt(id, name, v, time)?);
        }
        self.store.update(C, id, origin, |d| {
            let history = get_map(d, &ROOT, "history")?.context("not a password item")?;
            let h = d.put_object(&history, hist_id, ObjType::Map)?;
            d.put(&h, "time", time)?;
            let hf = d.put_object(&h, "fields", ObjType::Map)?;
            for (name, v) in &enc {
                write_enc(d, &hf, name, v)?;
            }
            Ok(())
        })
    }

    /// Delete history entries (all of them if `hist_ids` is `None`) and shred their values.
    /// Returns the number of entries deleted.
    pub fn delete_history(&self, id: &DocId, hist_ids: Option<&[String]>, origin: Origin) -> Result<usize> {
        self.ensure_unlocked()?;
        let mut keys = Vec::new();
        let mut count = 0;
        let referenced = self.store.update(C, id, origin, |d| {
            let history = get_map(d, &ROOT, "history")?.context("not a password item")?;
            let targets: Vec<String> = match hist_ids {
                Some(ids) => ids.to_vec(),
                None => d.keys(&history).collect(),
            };
            for hid in targets {
                let entries = d.get_all(&history, hid.as_str())?;
                if entries.is_empty() {
                    continue;
                }
                for (v, h) in entries {
                    if !matches!(v, Value::Object(ObjType::Map)) {
                        continue;
                    }
                    if let Some(hf) = get_map(d, &h, "fields")? {
                        for name in d.keys(&hf).collect::<Vec<_>>() {
                            keys.extend(read_field_all(d, &hf, &name)?.into_iter().map(|e| e.key));
                        }
                    }
                }
                d.delete(&history, hid.as_str())?;
                count += 1;
            }
            referenced_keys(d)
        })?;
        keys.retain(|k| !referenced.contains(k));
        self.vault.shred(id, &keys, &referenced)?;
        Ok(count)
    }

    /// Copy values that lost a concurrent write into a history entry, so they stay
    /// recoverable. The history id is derived from the losing value's key, so two devices
    /// doing this for the same conflict produce the same entry.
    pub fn preserve_conflicts(&self, id: &DocId, origin: Origin) -> Result<usize> {
        let mut n = 0;
        self.store.update(C, id, origin, |d| {
            let Some(fields) = get_map(d, &ROOT, "fields")? else { return Ok(()) };
            let history = get_map(d, &ROOT, "history")?.context("not a password item")?;
            for name in d.keys(&fields).collect::<Vec<_>>() {
                let all = read_field_all(d, &fields, &name)?;
                for loser in all.iter().skip(1) {
                    let hid = format!("conflict-{}", data_encoding::HEXLOWER.encode(&loser.key[..8]));
                    if d.get(&history, hid.as_str())?.is_some() {
                        continue;
                    }
                    let h = d.put_object(&history, hid.as_str(), ObjType::Map)?;
                    d.put(&h, "time", loser.time)?;
                    let hf = d.put_object(&h, "fields", ObjType::Map)?;
                    write_enc(d, &hf, &name, loser)?;
                    n += 1;
                }
            }
            Ok(())
        })?;
        Ok(n)
    }

    /// Permanently delete an item: mark it deleted, drop its values and history and shred
    /// all its keys.
    pub fn delete_permanently(&self, id: &DocId, origin: Origin) -> Result<()> {
        self.ensure_unlocked()?;
        self.store.update(C, id, origin, |d| {
            d.put(ROOT, "deleted", true)?;
            for key in ["fields", "history"] {
                if let Some(m) = get_map(d, &ROOT, key)? {
                    for k in d.keys(&m).collect::<Vec<_>>() {
                        d.delete(&m, k.as_str())?;
                    }
                }
            }
            Ok(())
        })?;
        self.vault.shred_all(id)
    }

    /// An item deleted for good on one device while it was edited on another comes out of
    /// the merge deleted, but with the edit's values (the deletion only removed what it
    /// knew). Bring it back, into the recycle bin, so the edit isn't lost: a new password
    /// set at the same time as the old entry was thrown away is the one that matters.
    /// Returns whether it did.
    pub fn revive_if_edited(&self, id: &DocId, origin: Origin) -> Result<bool> {
        if !self.vault.is_unlocked() {
            // Done for all items once unlocked.
            return Ok(false);
        }
        let Some(item) = self.read(id)? else { return Ok(false) };
        if !item.deleted || (item.fields.is_empty() && item.unreadable.is_empty() && item.history.is_empty()) {
            return Ok(false);
        }
        self.store.update(C, id, origin, |d| {
            d.put(ROOT, "deleted", false)?;
            Ok(())
        })?;
        if *id != recycle_bin() && *id != root_group() {
            self.set_meta(id, &MetaUpdate { parent: Some(Some(recycle_bin())), ..Default::default() }, origin)?;
        }
        Ok(true)
    }

    /// Re-run key garbage collection after a document changed (e.g. through sync).
    pub fn collect_garbage(&self, id: &DocId) -> Result<()> {
        let referenced = self
            .store
            .read(C, id, |d| referenced_keys(d))?
            .transpose()?
            .unwrap_or_default();
        self.vault.collect_garbage(id, &referenced)
    }

    /// Whether an item has concurrent values for any field.
    pub fn has_conflicts(&self, id: &DocId) -> Result<bool> {
        Ok(self
            .store
            .read(C, id, |d| -> Result<bool> {
                let Some(fields) = get_map(d, &ROOT, "fields")? else { return Ok(false) };
                for name in d.keys(&fields).collect::<Vec<_>>() {
                    if d.get_all(&fields, name.as_str())?.len() > 1 {
                        return Ok(true);
                    }
                }
                Ok(false)
            })?
            .transpose()?
            .unwrap_or(false))
    }
}

struct RawItem {
    kind: ItemKind,
    parent: Option<DocId>,
    deleted: bool,
    times: Times,
    icon: Option<i64>,
    fields: Vec<(String, EncValue)>,
    history: Vec<RawHistory>,
}

/// A history entry as stored: id, time and encrypted fields.
type RawHistory = (String, i64, Vec<(String, EncValue)>);

fn read_raw(d: &AutoCommit) -> Result<RawItem> {
    let kind = match get_str(d, &ROOT, "kind")?.as_deref() {
        Some("group") => ItemKind::Group,
        _ => ItemKind::Entry,
    };
    let parent = match get_str(d, &ROOT, "parent")? {
        Some(s) if !s.is_empty() => Some(s.parse()?),
        _ => None,
    };
    let deleted = matches!(get_scalar(d, &ROOT, "deleted")?, Some(ScalarValue::Boolean(true)));
    let mut times = Times::default();
    let mut icon = None;
    if let Some(meta) = get_map(d, &ROOT, "meta")? {
        times.created = get_i64(d, &meta, "created")?.unwrap_or(0);
        times.modified = get_i64(d, &meta, "modified")?.unwrap_or(0);
        times.expires = get_i64(d, &meta, "expires")?.unwrap_or(0);
        icon = get_i64(d, &meta, "icon")?;
    }
    let mut fields = Vec::new();
    if let Some(f) = get_map(d, &ROOT, "fields")? {
        for name in d.keys(&f).collect::<Vec<_>>() {
            if let Some(v) = read_field_all(d, &f, &name)?.into_iter().next() {
                fields.push((name, v));
            }
        }
    }
    let mut history = Vec::new();
    if let Some(h) = get_map(d, &ROOT, "history")? {
        for hid in d.keys(&h).collect::<Vec<_>>() {
            let Some(entry) = get_map(d, &h, &hid)? else { continue };
            let time = get_i64(d, &entry, "time")?.unwrap_or(0);
            let mut hf_out = Vec::new();
            if let Some(hf) = get_map(d, &entry, "fields")? {
                for name in d.keys(&hf).collect::<Vec<_>>() {
                    if let Some(v) = read_field_all(d, &hf, &name)?.into_iter().next() {
                        hf_out.push((name, v));
                    }
                }
            }
            history.push((hid, time, hf_out));
        }
    }
    Ok(RawItem { kind, parent, deleted, times, icon, fields, history })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_vault;
    use automerge::ActorId;

    struct Dev {
        store: Arc<Store>,
        pw: Passwords,
    }

    fn dev(dir: &tempfile::TempDir, n: &str) -> Dev {
        let store = Store::open(&dir.path().join(n), ActorId::random()).unwrap();
        let vault = Arc::new(test_vault(store.clone()));
        Dev { pw: Passwords::new(store.clone(), vault), store }
    }

    /// Full bidirectional sync of one item between two devices (docs and keystores).
    fn sync(a: &Dev, b: &Dev, id: &DocId) {
        let mut da = a.store.read(C, id, |d| d.fork()).unwrap();
        let mut db = b.store.read(C, id, |d| d.fork()).unwrap();
        if let Some(db) = db.as_mut() {
            a.store.update(C, id, Origin::Local("t"), |d| Ok(d.merge(db)?)).unwrap();
        }
        if let Some(da) = da.as_mut() {
            b.store.update(C, id, Origin::Local("t"), |d| Ok(d.merge(da)?)).unwrap();
        }
        for (x, y) in [(a, b), (b, a)] {
            let refs = y.store.read(C, id, |d| referenced_keys(d)).unwrap().unwrap().unwrap();
            y.pw.vault.merge_keys(id, &x.pw.vault.export_keys(id).unwrap(), &refs).unwrap();
        }
    }

    fn set(d: &Dev, id: &DocId, name: &str, v: &str) {
        d.pw.set_fields(id, &[(name.to_owned(), Some(PlainValue::text(v, false)))].into(), Origin::Local("t"))
            .unwrap();
    }

    #[test]
    fn roundtrip_and_concurrent_edits_of_different_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dev(&dir, "a"), dev(&dir, "b"));
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_TITLE, "Bank");
        sync(&a, &b, &id);
        set(&a, &id, FIELD_USERNAME, "alice");
        set(&b, &id, FIELD_PASSWORD, "hunter2");
        sync(&a, &b, &id);
        for d in [&a, &b] {
            let item = d.pw.read(&id).unwrap().unwrap();
            assert_eq!(item.fields[FIELD_TITLE].as_str(), Some("Bank"));
            assert_eq!(item.fields[FIELD_USERNAME].as_str(), Some("alice"));
            assert_eq!(item.fields[FIELD_PASSWORD].as_str(), Some("hunter2"));
            assert!(item.unreadable.is_empty());
        }
    }

    #[test]
    fn conflicting_password_change_is_preserved_in_history() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dev(&dir, "a"), dev(&dir, "b"));
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_PASSWORD, "old");
        sync(&a, &b, &id);
        set(&a, &id, FIELD_PASSWORD, "from-a");
        set(&b, &id, FIELD_PASSWORD, "from-b");
        sync(&a, &b, &id);
        assert!(a.pw.has_conflicts(&id).unwrap());
        // Both devices preserve the conflict independently; they must agree afterwards.
        assert_eq!(a.pw.preserve_conflicts(&id, Origin::Local("t")).unwrap(), 1);
        assert_eq!(b.pw.preserve_conflicts(&id, Origin::Local("t")).unwrap(), 1);
        sync(&a, &b, &id);
        let ia = a.pw.read(&id).unwrap().unwrap();
        let ib = b.pw.read(&id).unwrap().unwrap();
        assert_eq!(ia.fields[FIELD_PASSWORD], ib.fields[FIELD_PASSWORD]);
        assert_eq!(ia.history.len(), 1);
        assert_eq!(ia.history, ib.history);
        let mut seen: Vec<_> = [
            ia.fields[FIELD_PASSWORD].as_str().unwrap().to_owned(),
            ia.history[0].fields[FIELD_PASSWORD].as_str().unwrap().to_owned(),
        ]
        .into();
        seen.sort();
        assert_eq!(seen, ["from-a", "from-b"]);
        // The old value "old" was overwritten on both sides and is unreadable everywhere.
    }

    #[test]
    fn a_value_that_cant_be_decrypted_is_unreadable_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dev(&dir, "a"), dev(&dir, "b"));
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_TITLE, "Bank");
        set(&a, &id, FIELD_PASSWORD, "secret");
        // B gets the document, and a wrong key for the password.
        let mut doc = a.store.read(C, &id, |d| d.fork()).unwrap().unwrap();
        b.store.update(C, &id, Origin::Local("t"), |d| Ok(d.merge(&mut doc)?)).unwrap();
        let keys = a.pw.vault.export_keys(&id).unwrap();
        let wrong: Vec<_> = keys.iter().map(|k| crate::vault::WireKey { id: k.id, key: Some([9; 32]) }).collect();
        b.pw.vault.merge_keys(&id, &wrong, &HashSet::new()).unwrap();
        let item = b.pw.read(&id).unwrap().unwrap();
        assert!(item.unreadable.contains(&FIELD_PASSWORD.to_owned()), "{:?}", item.unreadable);
    }

    #[test]
    fn preserved_conflicts_survive_later_edits() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, c) = (dev(&dir, "a"), dev(&dir, "b"), dev(&dir, "c"));
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_PASSWORD, "old");
        sync(&a, &b, &id);
        set(&a, &id, FIELD_PASSWORD, "from-a");
        set(&b, &id, FIELD_PASSWORD, "from-b");
        sync(&a, &b, &id);
        // No maintenance ran (e.g. its events were missed): editing again still keeps the
        // losing value, readable by a device that joins later.
        set(&a, &id, FIELD_PASSWORD, "newest");
        sync(&a, &b, &id);
        sync(&a, &c, &id);
        for d in [&a, &b, &c] {
            let item = d.pw.read(&id).unwrap().unwrap();
            assert_eq!(item.fields[FIELD_PASSWORD].as_str(), Some("newest"));
            let old: Vec<_> = item
                .history
                .iter()
                .filter_map(|h| h.fields.get(FIELD_PASSWORD).and_then(|v| v.as_str()).map(str::to_owned))
                .collect();
            // The value that lost the conflict (the winner was simply edited).
            assert!(old == ["from-a"] || old == ["from-b"], "{old:?}");
            assert!(item.history.iter().all(|h| !h.unreadable.contains(&FIELD_PASSWORD.to_owned())));
        }
    }

    #[test]
    fn deleting_history_shreds_on_all_devices_and_keeps_current_values() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dev(&dir, "a"), dev(&dir, "b"));
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_PASSWORD, "current");
        let old: BTreeMap<_, _> = [(FIELD_PASSWORD.to_owned(), PlainValue::text("leaked", true))].into();
        a.pw.add_history(&id, "h1", 1, &old, Origin::Local("t")).unwrap();
        a.pw.add_history(&id, "h2", 2, &old, Origin::Local("t")).unwrap();
        sync(&a, &b, &id);
        assert_eq!(b.pw.read(&id).unwrap().unwrap().history.len(), 2);

        // b edits concurrently while a deletes one history entry.
        set(&b, &id, FIELD_USERNAME, "bob");
        assert_eq!(a.pw.delete_history(&id, Some(&["h1".into()]), Origin::Local("t")).unwrap(), 1);
        sync(&a, &b, &id);

        for d in [&a, &b] {
            let item = d.pw.read(&id).unwrap().unwrap();
            assert_eq!(item.fields[FIELD_PASSWORD].as_str(), Some("current"));
            assert_eq!(item.fields[FIELD_USERNAME].as_str(), Some("bob"));
            assert_eq!(item.history.len(), 1);
            assert_eq!(item.history[0].id, "h2");
            assert!(item.history[0].unreadable.is_empty());
        }

        // The ciphertext of h1 is still in the Automerge history, but its key is gone on
        // both devices.
        for d in [&a, &b] {
            let live = d.pw.vault.export_keys(&id).unwrap().iter().filter(|k| k.key.is_some()).count();
            // current password + username + h2 password
            assert_eq!(live, 3);
        }

        // Deleting all history.
        assert_eq!(b.pw.delete_history(&id, None, Origin::Local("t")).unwrap(), 1);
        sync(&a, &b, &id);
        assert!(a.pw.read(&id).unwrap().unwrap().history.is_empty());
    }

    #[test]
    fn permanent_delete_shreds_everything() {
        let dir = tempfile::tempdir().unwrap();
        let a = dev(&dir, "a");
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_PASSWORD, "x");
        a.pw.delete_permanently(&id, Origin::Local("t")).unwrap();
        let item = a.pw.read(&id).unwrap().unwrap();
        assert!(item.deleted && item.fields.is_empty());
        assert!(a.pw.vault.export_keys(&id).unwrap().iter().all(|k| k.key.is_none()));
    }

    #[test]
    fn an_edit_made_while_deleted_elsewhere_is_revived() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dev(&dir, "a"), dev(&dir, "b"));
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &id, FIELD_PASSWORD, "old");
        sync(&a, &b, &id);
        // Thrown away for good on a, changed on b at the same time.
        a.pw.delete_permanently(&id, Origin::Local("t")).unwrap();
        set(&b, &id, FIELD_PASSWORD, "new");
        sync(&a, &b, &id);
        for d in [&a, &b] {
            assert!(d.pw.read(&id).unwrap().unwrap().deleted);
            assert!(d.pw.revive_if_edited(&id, Origin::Local("t")).unwrap());
            let item = d.pw.read(&id).unwrap().unwrap();
            assert!(!item.deleted);
            assert_eq!(item.parent, Some(recycle_bin()));
            assert_eq!(item.fields[FIELD_PASSWORD].as_str(), Some("new"));
        }
        // An item simply deleted stays deleted.
        let other = DocId::random();
        a.pw.ensure(&other, ItemKind::Entry, Origin::Local("t")).unwrap();
        set(&a, &other, FIELD_PASSWORD, "x");
        a.pw.delete_permanently(&other, Origin::Local("t")).unwrap();
        assert!(!a.pw.revive_if_edited(&other, Origin::Local("t")).unwrap());
    }

    #[test]
    fn locked_vault_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let a = dev(&dir, "a");
        let id = DocId::random();
        a.pw.ensure(&id, ItemKind::Entry, Origin::Local("t")).unwrap();
        a.pw.vault.lock();
        assert!(a.pw.read(&id).is_err());
    }
}
