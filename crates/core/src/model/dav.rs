//! Calendars (iCalendar objects) and address books (vCards).
//!
//! Each calendar object / contact is one document, keyed by `(book, UID)` so that two
//! devices importing the same event independently end up with one document:
//!
//! ```text
//! book:    book id
//! uid:     UID of the object
//! href:    resource name used by CalDAV/CardDAV clients, e.g. "abc.ics"
//! deleted: bool
//! root:    component (see below)
//! ```
//!
//! A component is `{ name, props: { NAME: lines }, subs: { key: component } }`, where `lines`
//! holds every raw content line with that property name (so `ATTENDEE`s or `EMAIL`s travel
//! together). Each property name is a separate last-writer-wins register, so concurrent
//! edits of different properties merge. Sub-components are keyed by name plus
//! `RECURRENCE-ID`/`TZID` (or position), so overridden occurrences of a recurring event
//! merge independently.
//!
//! The books themselves live in one index document per collection.

mod io;
pub use io::ImportReport;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use automerge::{AutoCommit, ChangeHash, ObjId, ObjType, ROOT, ReadDoc, ScalarValue, Value, transaction::Transactable};
use serde::{Deserialize, Serialize};

use crate::ical::{self, Component};
use crate::ids::{Collection, DocId};
use crate::store::{Origin, Store};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DavKind {
    Calendars,
    Contacts,
}

impl DavKind {
    pub fn collection(self) -> Collection {
        match self {
            DavKind::Calendars => Collection::Calendars,
            DavKind::Contacts => Collection::Contacts,
        }
    }

    fn ns(self) -> &'static str {
        match self {
            DavKind::Calendars => "calendar",
            DavKind::Contacts => "addressbook",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            DavKind::Calendars => "ics",
            DavKind::Contacts => "vcf",
        }
    }

    fn root_component(self) -> &'static str {
        match self {
            DavKind::Calendars => "VCALENDAR",
            DavKind::Contacts => "VCARD",
        }
    }
}

pub const DEFAULT_BOOK: &str = "default";
/// Versions of items that clients keeping their own copies last received.
const BASES: &str = "dav-bases";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    pub id: String,
    pub name: String,
    pub color: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemMeta {
    pub id: DocId,
    pub book: String,
    pub href: String,
    pub uid: String,
    pub etag: String,
}

#[derive(Debug, thiserror::Error)]
pub enum DavError {
    #[error("not found")]
    NotFound,
    #[error("precondition failed (the item changed)")]
    PreconditionFailed,
    #[error("invalid data: {0}")]
    Invalid(String),
    #[error("an item with this UID already exists at {0}")]
    UidConflict(String),
}

fn index_doc(kind: DavKind) -> DocId {
    DocId::derive(kind.ns(), b"index")
}

fn item_doc(kind: DavKind, book: &str, uid: &str) -> DocId {
    let mut name = book.as_bytes().to_vec();
    name.push(0);
    name.extend_from_slice(uid.as_bytes());
    DocId::derive(kind.ns(), &name)
}

/// Book ids and hrefs come from clients and peers and end up in URLs and file names; keep
/// them to a safe alphabet.
pub fn validate_name(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 255 || s.starts_with('.') {
        bail!(DavError::Invalid(format!("invalid name {s:?}")));
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+' | '=')) {
        bail!(DavError::Invalid(format!("invalid name {s:?}")));
    }
    Ok(())
}

fn get_map(d: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<ObjId>> {
    Ok(match d.get(obj, key)? {
        Some((Value::Object(ObjType::Map), id)) => Some(id),
        _ => None,
    })
}

fn get_str(d: &AutoCommit, obj: &ObjId, key: &str) -> Result<Option<String>> {
    Ok(match d.get(obj, key)? {
        Some((Value::Scalar(s), _)) => s.as_str().map(str::to_owned),
        _ => None,
    })
}

fn is_true(d: &AutoCommit, obj: &ObjId, key: &str) -> Result<bool> {
    Ok(matches!(d.get(obj, key)?, Some((Value::Scalar(s), _)) if *s == ScalarValue::Boolean(true)))
}

fn put_str_if_changed(d: &mut AutoCommit, obj: &ObjId, key: &str, v: &str) -> Result<()> {
    if get_str(d, obj, key)?.as_deref() != Some(v) {
        d.put(obj, key, v)?;
    }
    Ok(())
}

/// Stable keys for sub-components.
fn sub_keys(subs: &[Component]) -> Vec<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    subs.iter()
        .map(|s| {
            let id = s
                .prop("RECURRENCE-ID")
                .or_else(|| s.prop("TZID"))
                .map(|v| v.trim().to_owned());
            match id {
                Some(id) => format!("{}:{id}", s.name),
                None => {
                    let n = counts.entry(&s.name).or_default();
                    *n += 1;
                    format!("{}#{}", s.name, *n - 1)
                }
            }
        })
        .collect()
}

/// Write `comp` into the map `obj`, changing only what differs.
fn write_component(d: &mut AutoCommit, obj: &ObjId, comp: &Component) -> Result<()> {
    put_str_if_changed(d, obj, "name", &comp.name)?;
    let props = match get_map(d, obj, "props")? {
        Some(p) => p,
        None => d.put_object(obj, "props", ObjType::Map)?,
    };
    let mut grouped: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut order: Vec<&str> = Vec::new();
    for (name, line) in &comp.props {
        if !grouped.contains_key(name.as_str()) {
            order.push(name);
        }
        grouped.entry(name).or_default().push(line);
    }
    for (name, lines) in &grouped {
        put_str_if_changed(d, &props, name, &lines.join("\r\n"))?;
    }
    for existing in d.keys(&props).collect::<Vec<_>>() {
        if !grouped.contains_key(existing.as_str()) {
            d.delete(&props, existing.as_str())?;
        }
    }
    put_str_if_changed(d, obj, "order", &order.join(","))?;

    let subs = match get_map(d, obj, "subs")? {
        Some(s) => s,
        None => d.put_object(obj, "subs", ObjType::Map)?,
    };
    let keys = sub_keys(&comp.subs);
    for (key, sub) in keys.iter().zip(&comp.subs) {
        let child = match get_map(d, &subs, key)? {
            Some(c) => c,
            None => d.put_object(&subs, key.as_str(), ObjType::Map)?,
        };
        write_component(d, &child, sub)?;
    }
    for existing in d.keys(&subs).collect::<Vec<_>>() {
        if !keys.contains(&existing) {
            d.delete(&subs, existing.as_str())?;
        }
    }
    Ok(())
}

fn read_component(d: &AutoCommit, obj: &ObjId) -> Result<Component> {
    let name = get_str(d, obj, "name")?.unwrap_or_default();
    let mut props = Vec::new();
    if let Some(p) = get_map(d, obj, "props")? {
        let mut names: Vec<String> = d.keys(&p).collect();
        // Keep the original order where known (vCard needs VERSION first); new properties
        // from concurrent edits go last.
        let order = get_str(d, obj, "order")?.unwrap_or_default();
        let pos: HashMap<&str, usize> = order.split(',').enumerate().map(|(i, n)| (n, i)).collect();
        names.sort_by_key(|n| (if n == "VERSION" { 0 } else { 1 }, pos.get(n.as_str()).copied().unwrap_or(usize::MAX)));
        for n in names {
            if let Some(lines) = get_str(d, &p, &n)? {
                for line in lines.split("\r\n") {
                    props.push((n.clone(), line.to_owned()));
                }
            }
        }
    }
    let mut subs = Vec::new();
    if let Some(s) = get_map(d, obj, "subs")? {
        let mut keys: Vec<String> = d.keys(&s).collect();
        // Timezones first, then the rest in key order (master event before overrides,
        // since "VEVENT#0" sorts before "VEVENT:...").
        keys.sort_by_key(|k| (!k.starts_with("VTIMEZONE"), k.clone()));
        for k in keys {
            if let Some(child) = get_map(d, &s, &k)? {
                subs.push(read_component(d, &child)?);
            }
        }
    }
    Ok(Component { name, props, subs })
}

pub fn etag_of(data: &str) -> String {
    let h = blake3::hash(data.as_bytes());
    data_encoding::HEXLOWER.encode(&h.as_bytes()[..16])
}

pub struct Dav {
    store: Arc<Store>,
}

struct RawItem {
    book: String,
    href: String,
    uid: String,
    deleted: bool,
}

/// Whether an item is deleted. An item stays live while its "alive" set holds a mark: every
/// write replaces the marks it sees with a new one, a deletion removes the marks it sees.
/// So an edit made while the item is deleted on another device wins (the deletion didn't
/// see its mark) instead of being hidden for good. Items not written since keep the flag.
fn item_deleted(d: &AutoCommit) -> Result<bool> {
    match get_map(d, &ROOT, "alive")? {
        Some(m) => Ok(d.keys(&m).next().is_none()),
        None => is_true(d, &ROOT, "deleted"),
    }
}

fn mark_alive(d: &mut AutoCommit) -> Result<()> {
    let m = match get_map(d, &ROOT, "alive")? {
        Some(m) => m,
        None => d.put_object(ROOT, "alive", ObjType::Map)?,
    };
    for k in d.keys(&m).collect::<Vec<_>>() {
        d.delete(&m, k.as_str())?;
    }
    d.put(&m, data_encoding::HEXLOWER.encode(&crate::ids::random_bytes()[..8]).as_str(), true)?;
    if is_true(d, &ROOT, "deleted")? {
        // (For devices that only know the flag.)
        d.put(ROOT, "deleted", false)?;
    }
    Ok(())
}

fn mark_deleted(d: &mut AutoCommit) -> Result<()> {
    if let Some(m) = get_map(d, &ROOT, "alive")? {
        for k in d.keys(&m).collect::<Vec<_>>() {
            d.delete(&m, k.as_str())?;
        }
    }
    d.put(ROOT, "deleted", true)?;
    Ok(())
}

fn read_raw(d: &AutoCommit) -> Result<RawItem> {
    Ok(RawItem {
        book: get_str(d, &ROOT, "book")?.unwrap_or_default(),
        href: get_str(d, &ROOT, "href")?.unwrap_or_default(),
        uid: get_str(d, &ROOT, "uid")?.unwrap_or_default(),
        deleted: item_deleted(d)?,
    })
}

impl Dav {
    pub fn new(store: Arc<Store>) -> Self {
        Dav { store }
    }

    fn ensure_index(&self, kind: DavKind, origin: Origin) -> Result<()> {
        let id = index_doc(kind);
        self.store.ensure(kind.collection(), &id, origin, |d| {
            d.put_object(ROOT, "books", ObjType::Map)?;
            Ok(())
        })
    }

    /// All books. Until the index exists (nothing was changed here, and nothing synced
    /// yet), there is just the default book. It isn't written then: a device that joins a
    /// group would otherwise create its own copy, which could replace the group's
    /// (renamed, recoloured or deleted) default book when they merge.
    pub fn books(&self, kind: DavKind) -> Result<Vec<Book>> {
        let c = kind.collection();
        let id = index_doc(kind);
        if !self.store.exists(c, &id)? {
            return Ok(vec![Book { id: DEFAULT_BOOK.into(), name: Self::default_name(kind).into(), color: None, description: None }]);
        }
        Ok(self
            .store
            .read(c, &id, |d| -> Result<Vec<Book>> {
                let mut out = Vec::new();
                let Some(books) = get_map(d, &ROOT, "books")? else { return Ok(out) };
                for key in d.keys(&books).collect::<Vec<_>>() {
                    let Some(b) = get_map(d, &books, &key)? else { continue };
                    if is_true(d, &b, "deleted")? || validate_name(&key).is_err() {
                        continue;
                    }
                    out.push(Book {
                        name: get_str(d, &b, "name")?.unwrap_or_else(|| key.clone()),
                        color: get_str(d, &b, "color")?,
                        description: get_str(d, &b, "description")?,
                        id: key,
                    });
                }
                Ok(out)
            })?
            .transpose()?
            .unwrap_or_default())
    }

    fn default_name(kind: DavKind) -> &'static str {
        match kind {
            DavKind::Calendars => "Calendar",
            DavKind::Contacts => "Contacts",
        }
    }

    pub fn book(&self, kind: DavKind, id: &str) -> Result<Option<Book>> {
        Ok(self.books(kind)?.into_iter().find(|b| b.id == id))
    }

    pub fn create_book(&self, kind: DavKind, id: &str, name: &str, color: Option<&str>, origin: Origin) -> Result<()> {
        validate_name(id)?;
        self.ensure_index(kind, origin)?;
        self.store.update(kind.collection(), &index_doc(kind), origin, |d| {
            let books = get_map(d, &ROOT, "books")?.context("missing books")?;
            let b = match get_map(d, &books, id)? {
                Some(b) => b,
                None => d.put_object(&books, id, ObjType::Map)?,
            };
            put_str_if_changed(d, &b, "name", name)?;
            if let Some(c) = color {
                put_str_if_changed(d, &b, "color", c)?;
            }
            if is_true(d, &b, "deleted")? {
                d.put(&b, "deleted", false)?;
            }
            Ok(())
        })
    }

    /// Write the default book into the index if it's only implied so far (see `books`).
    fn materialize_default(&self, kind: DavKind, id: &str, origin: Origin) -> Result<()> {
        if id == DEFAULT_BOOK && !self.store.exists(kind.collection(), &index_doc(kind))? {
            self.create_book(kind, DEFAULT_BOOK, Self::default_name(kind), None, origin)?;
        }
        Ok(())
    }

    pub fn update_book(&self, kind: DavKind, id: &str, name: Option<&str>, color: Option<&str>, description: Option<&str>, origin: Origin) -> Result<()> {
        self.materialize_default(kind, id, origin)?;
        self.store.update(kind.collection(), &index_doc(kind), origin, |d| {
            let books = get_map(d, &ROOT, "books")?.context("missing books")?;
            let b = get_map(d, &books, id)?.ok_or(DavError::NotFound)?;
            if let Some(n) = name {
                put_str_if_changed(d, &b, "name", n)?;
            }
            if let Some(c) = color {
                put_str_if_changed(d, &b, "color", c)?;
            }
            if let Some(x) = description {
                put_str_if_changed(d, &b, "description", x)?;
            }
            Ok(())
        })
    }

    /// Delete a book and all its items.
    pub fn delete_book(&self, kind: DavKind, id: &str, origin: Origin) -> Result<()> {
        self.materialize_default(kind, id, origin)?;
        for item in self.items(kind, id)? {
            self.delete_item(kind, id, &item.href, None, origin)?;
        }
        self.store.update(kind.collection(), &index_doc(kind), origin, |d| {
            let books = get_map(d, &ROOT, "books")?.context("missing books")?;
            let b = get_map(d, &books, id)?.ok_or(DavError::NotFound)?;
            d.put(&b, "deleted", true)?;
            Ok(())
        })
    }

    /// How many item documents there are (including deleted ones), without reading them.
    pub fn item_count(&self, kind: DavKind) -> Result<usize> {
        Ok(self.item_docs(kind)?.len())
    }

    fn item_docs(&self, kind: DavKind) -> Result<Vec<DocId>> {
        let index = index_doc(kind);
        Ok(self.store.list(kind.collection())?.into_iter().filter(|id| *id != index).collect())
    }

    /// Items of a book (not deleted).
    pub fn items(&self, kind: DavKind, book: &str) -> Result<Vec<ItemMeta>> {
        let mut out = Vec::new();
        for id in self.item_docs(kind)? {
            if let Some(item) = self.item_meta(kind, &id)?
                && item.book == book {
                    out.push(item);
                }
        }
        out.sort_by(|a, b| a.href.cmp(&b.href));
        Ok(out)
    }

    fn item_meta(&self, kind: DavKind, id: &DocId) -> Result<Option<ItemMeta>> {
        let r = self
            .store
            .read(kind.collection(), id, |d| -> Result<Option<ItemMeta>> {
                let raw = read_raw(d)?;
                if raw.deleted || raw.href.is_empty() {
                    return Ok(None);
                }
                let Some(root) = get_map(d, &ROOT, "root")? else { return Ok(None) };
                let data = read_component(d, &root)?.serialize();
                Ok(Some(ItemMeta { id: *id, book: raw.book, href: raw.href, uid: raw.uid, etag: etag_of(&data) }))
            })?
            .transpose()?
            .flatten();
        Ok(r)
    }

    pub fn find(&self, kind: DavKind, book: &str, href: &str) -> Result<Option<ItemMeta>> {
        Ok(self.items(kind, book)?.into_iter().find(|i| i.href == href))
    }

    /// The serialized item and its ETag.
    pub fn get(&self, kind: DavKind, book: &str, href: &str) -> Result<Option<(String, String)>> {
        let Some(meta) = self.find(kind, book, href)? else { return Ok(None) };
        self.get_by_id(kind, &meta.id)
    }

    pub fn get_by_id(&self, kind: DavKind, id: &DocId) -> Result<Option<(String, String)>> {
        Ok(self
            .store
            .read(kind.collection(), id, |d| -> Result<Option<(String, String)>> {
                if item_deleted(d)? {
                    return Ok(None);
                }
                let Some(root) = get_map(d, &ROOT, "root")? else { return Ok(None) };
                let data = read_component(d, &root)?.serialize();
                let etag = etag_of(&data);
                Ok(Some((data, etag)))
            })?
            .transpose()?
            .flatten())
    }

    /// Create or replace an item. `if_match` is an ETag the current version must have;
    /// `if_none_match` requires that the item doesn't exist yet. Returns the new ETag.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        kind: DavKind,
        book: &str,
        href: &str,
        data: &str,
        if_match: Option<&str>,
        if_none_match: bool,
        origin: Origin,
    ) -> Result<String> {
        self.put_inner(kind, book, href, data, if_match, if_none_match, None, origin)
    }

    #[allow(clippy::too_many_arguments)]
    fn put_inner(
        &self,
        kind: DavKind,
        book: &str,
        href: &str,
        data: &str,
        if_match: Option<&str>,
        if_none_match: bool,
        base: Option<&[ChangeHash]>,
        origin: Origin,
    ) -> Result<String> {
        validate_name(href)?;
        if self.book(kind, book)?.is_none() {
            bail!(DavError::NotFound);
        }
        let comp = ical::parse(data).map_err(|e| DavError::Invalid(e.to_string()))?;
        if comp.name != kind.root_component() {
            bail!(DavError::Invalid(format!("expected {}, got {}", kind.root_component(), comp.name)));
        }
        let existing = self.find(kind, book, href)?;
        match (&existing, if_match, if_none_match) {
            (Some(_), _, true) => bail!(DavError::PreconditionFailed),
            (None, Some(_), _) => bail!(DavError::PreconditionFailed),
            (Some(e), Some(m), _) if e.etag != m.trim_matches('"') => bail!(DavError::PreconditionFailed),
            _ => {}
        }
        // vCard 3 allows contacts without UID; fall back to the resource name.
        let uid = comp.uid().unwrap_or_else(|| href.to_owned());
        let id = item_doc(kind, book, &uid);
        // Every check comes before any change, so a refused PUT changes nothing.
        if let Some(other) = self.item_meta(kind, &id)?
            && other.href != href && existing.as_ref().is_none_or(|e| e.id != id) {
                bail!(DavError::UidConflict(other.href));
            }
        if let Some(e) = &existing
            && e.id != id {
                // The client changed the UID of an existing resource: treat as replace.
                self.delete_item(kind, book, href, None, origin)?;
            }
        self.store.ensure(kind.collection(), &id, origin, |d| {
            d.put(ROOT, "book", book)?;
            d.put(ROOT, "uid", uid.as_str())?;
            d.put_object(ROOT, "root", ObjType::Map)?;
            Ok(())
        })?;
        self.store.update(kind.collection(), &id, origin, |d| {
            put_str_if_changed(d, &ROOT, "href", href)?;
            mark_alive(d)?;
            match base.filter(|b| !b.is_empty()).map(|b| d.fork_at(b)) {
                // Apply the new version relative to the one the client started from, so
                // properties changed elsewhere in the meantime aren't reverted.
                Some(Ok(fork)) => {
                    let mut fork = fork.with_actor(automerge::ActorId::random());
                    let root = get_map(&fork, &ROOT, "root")?.context("missing root")?;
                    write_component(&mut fork, &root, &comp)?;
                    fork.commit();
                    d.merge(&mut fork)?;
                    Ok(())
                }
                _ => {
                    let root = get_map(d, &ROOT, "root")?.context("missing root")?;
                    write_component(d, &root, &comp)
                }
            }
        })?;
        Ok(self.get_by_id(kind, &id)?.map(|(_, e)| e).unwrap_or_default())
    }

    /// Like [`Dav::get`], for a client that keeps its own copy (like the Android contacts
    /// provider): remembers which version `consumer` received, so a later
    /// [`Dav::put_tracked`] can merge the client's changes instead of overwriting.
    pub fn get_tracked(&self, consumer: &str, kind: DavKind, book: &str, href: &str) -> Result<Option<(String, String)>> {
        let Some(meta) = self.find(kind, book, href)? else { return Ok(None) };
        let r = self
            .store
            .read(kind.collection(), &meta.id, |d| -> Result<Option<(String, String, Vec<ChangeHash>)>> {
                let heads = d.get_heads();
                let Some(root) = get_map(d, &ROOT, "root")? else { return Ok(None) };
                let data = read_component(d, &root)?.serialize();
                let etag = etag_of(&data);
                Ok(Some((data, etag, heads)))
            })?
            .transpose()?
            .flatten();
        let Some((data, etag, heads)) = r else { return Ok(None) };
        let record = (etag.clone(), heads.iter().map(|h| h.0).collect::<Vec<[u8; 32]>>());
        self.store.kv_put(BASES, &format!("{consumer}/{}", meta.id.to_hex()), &postcard::to_stdvec(&record)?)?;
        Ok(Some((data, etag)))
    }

    /// Store a client's version of an item that it based on version `base_etag` (as
    /// returned by [`Dav::get_tracked`]). Without a known base this is a plain put.
    #[allow(clippy::too_many_arguments)]
    pub fn put_tracked(
        &self,
        consumer: &str,
        kind: DavKind,
        book: &str,
        href: &str,
        data: &str,
        base_etag: Option<&str>,
        origin: Origin,
    ) -> Result<String> {
        let base = match (base_etag, self.find(kind, book, href)?) {
            (Some(etag), Some(meta)) => self
                .store
                .kv_get(BASES, &format!("{consumer}/{}", meta.id.to_hex()))?
                .and_then(|b| postcard::from_bytes::<(String, Vec<[u8; 32]>)>(&b).ok())
                .filter(|(e, _)| e == etag)
                .map(|(_, heads)| heads.into_iter().map(ChangeHash).collect::<Vec<_>>()),
            _ => None,
        };
        self.put_inner(kind, book, href, data, None, false, base.as_deref(), origin)
    }

    pub fn delete_item(&self, kind: DavKind, book: &str, href: &str, if_match: Option<&str>, origin: Origin) -> Result<()> {
        let item = self.find(kind, book, href)?.ok_or(DavError::NotFound)?;
        if let Some(m) = if_match
            && item.etag != m.trim_matches('"') {
                bail!(DavError::PreconditionFailed);
            }
        self.store.update(kind.collection(), &item.id, origin, |d| mark_deleted(d))
    }

    /// A tag that changes whenever anything in the book changes (CalDAV `getctag`, also
    /// used as the sync token).
    pub fn ctag(&self, kind: DavKind, book: &str) -> Result<String> {
        let mut h = blake3::Hasher::new();
        if let Some(b) = self.book(kind, book)? {
            h.update(format!("{b:?}").as_bytes());
        }
        for i in self.items(kind, book)? {
            h.update(i.href.as_bytes());
            h.update(i.etag.as_bytes());
        }
        Ok(data_encoding::HEXLOWER.encode(&h.finalize().as_bytes()[..16]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use automerge::ActorId;

    const EV: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20261211T100000Z\r\nSUMMARY:Meeting\r\nLOCATION:Room 1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    fn setup(dir: &tempfile::TempDir, n: &str) -> (Arc<Store>, Dav) {
        let s = Store::open(&dir.path().join(n), ActorId::random()).unwrap();
        (s.clone(), Dav::new(s))
    }

    fn merge(from: &Store, to: &Store, c: Collection) {
        for id in from.list(c).unwrap() {
            let mut d = from.read(c, &id, |d| d.fork()).unwrap().unwrap();
            to.update(c, &id, Origin::Local("t"), |x| Ok(x.merge(&mut d)?)).unwrap();
        }
    }

    #[test]
    fn a_refused_uid_change_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (_, dav) = setup(&dir, "a");
        let k = DavKind::Calendars;
        let o = Origin::Local("t");
        dav.put(k, DEFAULT_BOOK, "a.ics", EV, None, false, o).unwrap();
        dav.put(k, DEFAULT_BOOK, "b.ics", &EV.replace("UID:e1", "UID:e2"), None, false, o).unwrap();
        // a.ics with b.ics's UID: refused, and a.ics is still there.
        assert!(dav.put(k, DEFAULT_BOOK, "a.ics", &EV.replace("UID:e1", "UID:e2"), None, false, o).is_err());
        assert!(dav.get(k, DEFAULT_BOOK, "a.ics").unwrap().is_some());
        assert!(dav.get(k, DEFAULT_BOOK, "b.ics").unwrap().is_some());
    }

    #[test]
    fn a_new_device_keeps_the_groups_default_book() {
        let dir = tempfile::tempdir().unwrap();
        let (sa, a) = setup(&dir, "a");
        let (sb, b) = setup(&dir, "b");
        let k = DavKind::Calendars;
        let o = Origin::Local("t");
        a.update_book(k, DEFAULT_BOOK, Some("Family"), Some("#ff0000"), None, o).unwrap();
        // B uses its calendars before the first sync, and writes an event.
        assert_eq!(b.books(k).unwrap()[0].name, "Calendar");
        b.put(k, DEFAULT_BOOK, "e1.ics", EV, None, false, o).unwrap();
        merge(&sa, &sb, k.collection());
        merge(&sb, &sa, k.collection());
        for d in [&a, &b] {
            let books = d.books(k).unwrap();
            assert_eq!(books.len(), 1);
            assert_eq!((books[0].name.as_str(), books[0].color.as_deref()), ("Family", Some("#ff0000")));
            assert_eq!(d.items(k, DEFAULT_BOOK).unwrap().len(), 1);
        }
        // A deleted default book stays deleted too.
        a.delete_book(k, DEFAULT_BOOK, o).unwrap();
        let (sc, c) = setup(&dir, "c");
        c.books(k).unwrap();
        merge(&sa, &sc, k.collection());
        assert!(c.books(k).unwrap().is_empty());
    }

    #[test]
    fn crud_and_preconditions() {
        let dir = tempfile::tempdir().unwrap();
        let (_, dav) = setup(&dir, "a");
        let k = DavKind::Calendars;
        assert_eq!(dav.books(k).unwrap()[0].id, DEFAULT_BOOK);
        let etag = dav.put(k, DEFAULT_BOOK, "e1.ics", EV, None, true, Origin::Local("t")).unwrap();
        let (data, etag2) = dav.get(k, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        assert_eq!(etag, etag2);
        assert_eq!(ical::parse(&data).unwrap(), ical::parse(EV).unwrap());
        assert!(dav.put(k, DEFAULT_BOOK, "e1.ics", EV, None, true, Origin::Local("t")).is_err());
        assert!(dav.put(k, DEFAULT_BOOK, "e1.ics", EV, Some("wrong"), false, Origin::Local("t")).is_err());
        let ctag = dav.ctag(k, DEFAULT_BOOK).unwrap();
        dav.put(k, DEFAULT_BOOK, "e1.ics", &EV.replace("Meeting", "Lunch"), Some(&etag), false, Origin::Local("t"))
            .unwrap();
        assert_ne!(dav.ctag(k, DEFAULT_BOOK).unwrap(), ctag);
        // Same UID under another name in the same book is a conflict.
        assert!(dav.put(k, DEFAULT_BOOK, "other.ics", EV, None, false, Origin::Local("t")).is_err());
        dav.delete_item(k, DEFAULT_BOOK, "e1.ics", None, Origin::Local("t")).unwrap();
        assert!(dav.get(k, DEFAULT_BOOK, "e1.ics").unwrap().is_none());
        // Re-creating after delete works.
        dav.put(k, DEFAULT_BOOK, "e1.ics", EV, None, true, Origin::Local("t")).unwrap();
        assert!(dav.put(k, DEFAULT_BOOK, "../x.ics", EV, None, false, Origin::Local("t")).is_err());
        assert!(dav.put(k, DEFAULT_BOOK, "x.ics", "BEGIN:VCARD\r\nEND:VCARD\r\n", None, false, Origin::Local("t")).is_err());
    }

    #[test]
    fn an_edit_made_while_deleted_elsewhere_wins() {
        let dir = tempfile::tempdir().unwrap();
        let (sa, a) = setup(&dir, "a");
        let (sb, b) = setup(&dir, "b");
        let k = DavKind::Contacts;
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Ann\r\nTEL:1\r\nEND:VCARD\r\n";
        a.put(k, DEFAULT_BOOK, "c1.vcf", card, None, false, Origin::Local("t")).unwrap();
        merge(&sa, &sb, k.collection());
        // Deleted on a, given a new number on b, before they meet.
        a.delete_item(k, DEFAULT_BOOK, "c1.vcf", None, Origin::Local("t")).unwrap();
        b.put(k, DEFAULT_BOOK, "c1.vcf", &card.replace("TEL:1", "TEL:2"), None, false, Origin::Local("t")).unwrap();
        merge(&sa, &sb, k.collection());
        merge(&sb, &sa, k.collection());
        for d in [&a, &b] {
            let (data, _) = d.get(k, DEFAULT_BOOK, "c1.vcf").unwrap().expect("the edit is kept");
            assert!(data.contains("TEL:2"), "{data}");
        }
        // A deletion that saw the edit deletes.
        b.delete_item(k, DEFAULT_BOOK, "c1.vcf", None, Origin::Local("t")).unwrap();
        merge(&sb, &sa, k.collection());
        assert!(a.get(k, DEFAULT_BOOK, "c1.vcf").unwrap().is_none());
    }

    #[test]
    fn concurrent_edits_of_different_properties_merge() {
        let dir = tempfile::tempdir().unwrap();
        let (sa, a) = setup(&dir, "a");
        let (sb, b) = setup(&dir, "b");
        let k = DavKind::Calendars;
        // Both devices create the default calendar and import the same event independently.
        a.put(k, DEFAULT_BOOK, "e1.ics", EV, None, false, Origin::Local("t")).unwrap();
        b.put(k, DEFAULT_BOOK, "e1.ics", EV, None, false, Origin::Local("t")).unwrap();
        merge(&sa, &sb, k.collection());
        merge(&sb, &sa, k.collection());
        assert_eq!(a.items(k, DEFAULT_BOOK).unwrap().len(), 1);
        assert_eq!(a.books(k).unwrap().len(), 1);

        a.put(k, DEFAULT_BOOK, "e1.ics", &EV.replace("Meeting", "Planning"), None, false, Origin::Local("t")).unwrap();
        b.put(k, DEFAULT_BOOK, "e1.ics", &EV.replace("Room 1", "Room 2"), None, false, Origin::Local("t")).unwrap();
        merge(&sa, &sb, k.collection());
        merge(&sb, &sa, k.collection());
        let (da, _) = a.get(k, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        let (db, _) = b.get(k, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        assert_eq!(da, db);
        assert!(da.contains("SUMMARY:Planning") && da.contains("LOCATION:Room 2"), "{da}");
    }

    #[test]
    fn tracked_put_merges_with_changes_made_since_the_client_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let (_, dav) = setup(&dir, "a");
        let k = DavKind::Calendars;
        dav.put(k, DEFAULT_BOOK, "e1.ics", EV, None, false, Origin::Local("t")).unwrap();
        // The phone downloads the event...
        let (on_phone, etag) = dav.get_tracked("phone", k, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        // ... another device moves it to another room ...
        dav.put(k, DEFAULT_BOOK, "e1.ics", &EV.replace("Room 1", "Room 2"), None, false, Origin::Local("t")).unwrap();
        // ... while the phone renames it, uploading its whole (stale) copy.
        dav.put_tracked("phone", k, DEFAULT_BOOK, "e1.ics", &on_phone.replace("Meeting", "Planning"), Some(&etag), Origin::Local("t"))
            .unwrap();
        let (data, _) = dav.get(k, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        assert!(data.contains("SUMMARY:Planning") && data.contains("LOCATION:Room 2"), "{data}");

        // With an unknown base it's a plain replace.
        dav.put_tracked("phone", k, DEFAULT_BOOK, "e1.ics", EV, Some("unknown"), Origin::Local("t")).unwrap();
        let (data, _) = dav.get(k, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        assert!(data.contains("SUMMARY:Meeting") && data.contains("LOCATION:Room 1"), "{data}");
    }

    #[test]
    fn vcard_version_stays_first_and_multi_props_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let (_, dav) = setup(&dir, "a");
        let k = DavKind::Contacts;
        let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c1\r\nFN:Jane Doe\r\nEMAIL;TYPE=work:a@x.org\r\nEMAIL;TYPE=home:b@x.org\r\nEND:VCARD\r\n";
        dav.put(k, DEFAULT_BOOK, "c1.vcf", card, None, false, Origin::Local("t")).unwrap();
        let (data, _) = dav.get(k, DEFAULT_BOOK, "c1.vcf").unwrap().unwrap();
        assert!(data.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"), "{data}");
        assert_eq!(ical::parse(&data).unwrap(), ical::parse(card).unwrap());
    }

    #[test]
    fn recurring_event_overrides_merge_independently() {
        let dir = tempfile::tempdir().unwrap();
        let (_, dav) = setup(&dir, "a");
        let k = DavKind::Calendars;
        let ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:r\r\nRRULE:FREQ=DAILY\r\nSUMMARY:Standup\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:r\r\nRECURRENCE-ID:20261212T090000Z\r\nSUMMARY:Standup (moved)\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        dav.put(k, DEFAULT_BOOK, "r.ics", ev, None, false, Origin::Local("t")).unwrap();
        let (data, _) = dav.get(k, DEFAULT_BOOK, "r.ics").unwrap().unwrap();
        assert_eq!(ical::parse(&data).unwrap(), ical::parse(ev).unwrap());
    }
}
