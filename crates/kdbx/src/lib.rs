//! Bridges irohmerge passwords to a KeePass (`.kdbx`) file, so KeePassXC, KeePassDX & co.
//! can be used to view and edit them.
//!
//! Like the notes folder, this is a three-way reconciliation between the file, the CRDT and
//! a per-item *shadow* of the state last synced with the file. Shadows only hold keyed MACs
//! of field values, never plaintext.
//!
//! - **Import.** Changes in the file (compared to the shadow) become CRDT edits: changed
//!   fields, moves, new history entries, deleted history entries (the KeePassXC history tab
//!   lets you delete them; we then shred them everywhere), and permanently deleted items.
//! - **Export.** The CRDT state is written into the file with minimal edits, preserving
//!   everything the CRDT doesn't model (database settings, custom icons, ...). The file is
//!   only rewritten if something actually changed, and the previous version is kept as a
//!   `.irohmerge.bak` backup.
//!
//! Entry UUIDs are the document ids, so all devices bridging copies of the same database
//! (e.g. one previously synced with Syncthing) agree on items. The root group and recycle
//! bin, whose UUIDs differ between files, map to fixed documents.
//!
//! Limitation: attachments are synced for the current version of an entry, not inside
//! history entries.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDateTime};
use irohmerge_core::crypto::{self, SecretKey32};
use irohmerge_core::model::passwords::{
    self, FIELD_NAME, FIELD_TAGS, Item, ItemKind, MetaUpdate, Passwords, PlainValue, Times,
};
use irohmerge_core::store::{KvWrite, Origin, Store};
use irohmerge_core::{Collection, DocId};
use keepass::config::KdfConfig;
use keepass::db::{Entry, EntryId, GroupId, History, Icon, Value};
use keepass::{Database, DatabaseKey};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const ORIGIN: Origin = Origin::Local("kdbx");
/// Name of the vault secret holding the kdbx master password.
pub const PASSWORD_SECRET: &str = "kdbx-password";
const SHADOW: &str = "kdbx-shadow";
/// Which database the shadows belong to: the UUID of its root group. Also the hash of the
/// file's latest version ("last").
const FILE: &str = "kdbx-file";
/// The shadows a round is about to give items, recorded before writing the file: if the
/// process stops before they are saved, the next round can tell our own write from an edit
/// (and doesn't apply what we wrote as if it were new, undoing changes made since).
const PENDING: &str = "kdbx-pending";
/// Deletions recorded in the file that were already handled ("uuid:time").
const TOMBSTONES: &str = "kdbx-tombstones";
/// Hashes of file versions seen (read or written), to recognize an older copy put back.
const SEEN: &str = "kdbx-seen";
const SEEN_KEEP: u64 = 500;
const FIELD_NOTES_GROUP: &str = "s:Notes";

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Shadow {
    group: bool,
    parent: Option<DocId>,
    fields: BTreeMap<String, [u8; 32]>,
    times: (i64, i64, i64),
    icon: Option<i64>,
    /// History entry id in the file -> id in the CRDT.
    history: BTreeMap<String, String>,
}

/// On-disk form of a shadow, tagged so the format can evolve.
#[derive(Serialize, Deserialize)]
enum Stored {
    V1(Shadow),
}

/// An item as found in the file, in CRDT terms.
#[derive(Debug, Clone)]
struct Snap {
    id: DocId,
    kind: ItemKind,
    parent: Option<DocId>,
    fields: BTreeMap<String, PlainValue>,
    times: Times,
    icon: Option<i64>,
    history: Vec<HistSnap>,
}

#[derive(Debug, Clone)]
struct HistSnap {
    file_id: String,
    time: i64,
    fields: BTreeMap<String, PlainValue>,
}

thread_local! {
    static FAULT_IN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// For tests: make the `n`-th step from now of a round on this thread fail, as if the
/// process died there. 0 turns it off.
#[doc(hidden)]
pub fn inject_fault_after(n: u64) {
    FAULT_IN.with(|c| c.set(n));
}

fn fault() -> Result<()> {
    FAULT_IN.with(|c| match c.get() {
        0 => Ok(()),
        1 => {
            c.set(0);
            bail!("injected crash")
        }
        n => {
            c.set(n - 1);
            Ok(())
        }
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub imported_items: usize,
    /// Items removed from the file's recycle bin: deleted for good.
    pub deleted_items: usize,
    /// Items that disappeared from the file elsewhere: moved to the recycle bin.
    pub recycled_items: usize,
    pub file_written: bool,
}

pub struct KdbxBridge {
    /// Checked before every round; see `with_precheck`.
    precheck: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    pw: Arc<Passwords>,
    store: Arc<Store>,
    path: PathBuf,
    keyfile: Option<PathBuf>,
    /// The file's master password, for one-off imports and exports (the bridged file's
    /// password is kept in the vault).
    password: Option<Zeroizing<String>>,
}

/// What a one-off import did, counting entries (groups are imported too).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Entries that weren't in the vault.
    pub added: usize,
    /// Entries already in the vault (same UUID) that got missing fields or history.
    pub merged: usize,
    pub unchanged: usize,
    /// Entries deleted in the vault, which the import doesn't bring back.
    pub skipped_deleted: usize,
}

/// Import another KeePass database into the vault, without bridging it. Entries keep their
/// UUIDs, so importing the same (or a synced copy of the) database again doesn't duplicate
/// anything: for entries already in the vault, its values win and only missing fields and
/// history entries are added. Requires the vault to be unlocked.
pub fn import_file(
    pw: Arc<Passwords>,
    store: Arc<Store>,
    path: &Path,
    password: &str,
    keyfile: Option<PathBuf>,
) -> Result<ImportReport> {
    if !pw.vault().is_unlocked() {
        bail!("the password vault is locked");
    }
    let b = KdbxBridge { pw, store, path: path.to_owned(), keyfile, password: Some(Zeroizing::new(password.to_owned())), precheck: None };
    let (db, _) = b.open()?.with_context(|| format!("{} doesn't exist", path.display()))?;
    let key = b.mac_key()?;
    let mut report = ImportReport::default();
    for snap in snapshot(&db) {
        let current = b.pw.read(&snap.id)?;
        if snap.kind == ItemKind::Group {
            if current.as_ref().is_none_or(|c| !c.deleted) {
                b.import_item(&key, &snap, None)?;
            }
            continue;
        }
        match &current {
            Some(c) if c.deleted => report.skipped_deleted += 1,
            Some(_) => {
                if b.import_item(&key, &snap, None)? {
                    report.merged += 1;
                } else {
                    report.unchanged += 1;
                }
            }
            None => {
                b.import_item(&key, &snap, None)?;
                report.added += 1;
            }
        }
    }
    info!(?report, file = %path.display(), "imported kdbx file");
    Ok(report)
}

/// Write all passwords (with history) to a new KeePass database protected by `password`
/// (and/or a key file). Returns the number of entries. Requires the vault to be unlocked.
pub fn export_file(
    pw: Arc<Passwords>,
    store: Arc<Store>,
    path: &Path,
    password: &str,
    keyfile: Option<PathBuf>,
) -> Result<usize> {
    if !pw.vault().is_unlocked() {
        bail!("the password vault is locked");
    }
    if password.is_empty() && keyfile.is_none() {
        bail!("set a password (or a key file) for the exported file");
    }
    let b = KdbxBridge { pw, store, path: path.to_owned(), keyfile, password: Some(Zeroizing::new(password.to_owned())), precheck: None };
    let mut db = KdbxBridge::new_database();
    b.export(&mut db, &mut HashMap::new())?;
    b.save(&db, None)?;
    let n = snapshot(&db).iter().filter(|s| s.kind == ItemKind::Entry).count();
    info!(entries = n, file = %path.display(), "exported passwords");
    Ok(n)
}

// ---- conversions ----

fn to_ms(t: Option<NaiveDateTime>) -> i64 {
    // KDBX stores whole seconds; truncate so round trips are stable.
    t.map(|t| t.and_utc().timestamp() * 1000).unwrap_or(0)
}

fn from_ms(ms: i64) -> NaiveDateTime {
    DateTime::from_timestamp(ms.div_euclid(1000), 0)
        .unwrap_or_default()
        .naive_utc()
}

fn secs(ms: i64) -> i64 {
    ms.div_euclid(1000) * 1000
}

fn uuid_of(doc: &DocId) -> Uuid {
    Uuid::from_bytes(doc.0)
}

fn history_file_id(entry: &Uuid, time_ms: i64) -> String {
    let mut h = blake3::Hasher::new_derive_key("irohmerge v1 kdbx history id");
    h.update(entry.as_bytes());
    h.update(&time_ms.to_le_bytes());
    data_encoding::HEXLOWER.encode(&h.finalize().as_bytes()[..12])
}

fn icon_id(icon: Option<&Icon>) -> Option<i64> {
    match icon {
        Some(Icon::BuiltIn(i)) => Some(*i as i64),
        _ => None,
    }
}

fn entry_fields(db: &Database, entry: &Entry, include_attachments: bool) -> BTreeMap<String, PlainValue> {
    let mut out = BTreeMap::new();
    for (k, v) in &entry.fields {
        out.insert(format!("s:{k}"), PlainValue { protected: v.is_protected(), data: v.get().as_bytes().to_vec() });
    }
    if !entry.tags.is_empty() {
        out.insert(FIELD_TAGS.to_owned(), PlainValue::text(&entry.tags.join(";"), false));
    }
    if include_attachments
        && let Some(e) = db.entry(entry.id()) {
            for (name, att) in e.attachments_named() {
                out.insert(
                    format!("a:{name}"),
                    PlainValue { protected: att.data.is_protected(), data: att.data.get().clone() },
                );
            }
        }
    out
}

/// Maps between file UUIDs and document ids for the two special groups.
struct Ids {
    root: Uuid,
    recycle: Option<Uuid>,
}

impl Ids {
    fn of(db: &Database) -> Ids {
        Ids { root: db.root().id().uuid(), recycle: db.meta.recyclebin_uuid }
    }

    fn doc(&self, u: Uuid) -> DocId {
        if u == self.root {
            passwords::root_group()
        } else if Some(u) == self.recycle {
            passwords::recycle_bin()
        } else {
            DocId(*u.as_bytes())
        }
    }

    fn uuid(&self, d: &DocId) -> Uuid {
        if *d == passwords::root_group() {
            self.root
        } else if *d == passwords::recycle_bin() {
            self.recycle.unwrap_or_else(|| uuid_of(d))
        } else {
            uuid_of(d)
        }
    }
}

fn snapshot(db: &Database) -> Vec<Snap> {
    let ids = Ids::of(db);
    let mut out = Vec::new();
    for g in db.iter_all_groups() {
        let mut fields = BTreeMap::new();
        fields.insert(FIELD_NAME.to_owned(), PlainValue::text(&g.name, false));
        if let Some(n) = g.notes.as_deref().filter(|n| !n.is_empty()) {
            fields.insert(FIELD_NOTES_GROUP.to_owned(), PlainValue::text(n, false));
        }
        if !g.tags.is_empty() {
            fields.insert(FIELD_TAGS.to_owned(), PlainValue::text(&g.tags.join(";"), false));
        }
        out.push(Snap {
            id: ids.doc(g.id().uuid()),
            kind: ItemKind::Group,
            parent: g.parent().map(|p| ids.doc(p.id().uuid())),
            fields,
            times: Times {
                created: to_ms(g.times.creation),
                modified: to_ms(g.times.last_modification),
                expires: if g.times.expires == Some(true) { to_ms(Some(g.times.expiry)) } else { 0 },
            },
            icon: icon_id(g.icon()),
            history: vec![],
        });
    }
    for e in db.iter_all_entries() {
        let uuid = e.id().uuid();
        let history = e
            .history
            .as_ref()
            .map(|h| {
                h.get_entries()
                    .iter()
                    .map(|he| {
                        let time = to_ms(he.times.last_modification);
                        HistSnap { file_id: history_file_id(&uuid, time), time, fields: entry_fields(db, he, false) }
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(Snap {
            id: ids.doc(uuid),
            kind: ItemKind::Entry,
            parent: Some(ids.doc(e.parent().id().uuid())),
            fields: entry_fields(db, &e, true),
            times: Times {
                created: to_ms(e.times.creation),
                modified: to_ms(e.times.last_modification),
                expires: if e.times.expires == Some(true) { to_ms(Some(e.times.expiry)) } else { 0 },
            },
            icon: icon_id(e.icon()),
            history,
        });
    }
    out
}

impl KdbxBridge {
    pub fn new(pw: Arc<Passwords>, store: Arc<Store>, path: impl Into<PathBuf>, keyfile: Option<PathBuf>) -> Self {
        KdbxBridge { pw, store, path: path.into(), keyfile, password: None, precheck: None }
    }

    /// Only sync while `check` passes (e.g. while the app may see the file at all).
    pub fn with_precheck(mut self, check: Arc<dyn Fn() -> Result<()> + Send + Sync>) -> Self {
        self.precheck = Some(check);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn key(&self) -> Result<DatabaseKey> {
        let password = match &self.password {
            Some(p) => p.clone(),
            None => {
                let password = self
                    .pw
                    .vault()
                    .load_secret(PASSWORD_SECRET)?
                    .context("no kdbx password set (run `irohmerge passwords kdbx-password`)")?;
                Zeroizing::new(String::from_utf8(password.to_vec()).context("kdbx password is not UTF-8")?)
            }
        };
        let mut key = DatabaseKey::new();
        if !password.is_empty() {
            key = key.with_password(&password);
        }
        if let Some(kf) = &self.keyfile {
            let mut f = std::fs::File::open(kf).with_context(|| format!("opening key file {}", kf.display()))?;
            key = key.with_keyfile(&mut f)?;
        }
        Ok(key)
    }

    fn mac_key(&self) -> Result<SecretKey32> {
        self.pw.vault().mac_key("kdbx")
    }

    fn mac(key: &SecretKey32, v: &PlainValue) -> [u8; 32] {
        let mut data = Zeroizing::new(vec![v.protected as u8]);
        data.extend_from_slice(&v.data);
        crypto::mac(key, &data)
    }

    fn shadow_of(key: &SecretKey32, s: &Snap, history_map: &BTreeMap<String, String>) -> Shadow {
        Shadow {
            group: s.kind == ItemKind::Group,
            parent: s.parent,
            fields: s.fields.iter().map(|(k, v)| (k.clone(), Self::mac(key, v))).collect(),
            times: (s.times.created, s.times.modified, s.times.expires),
            icon: s.icon,
            history: s
                .history
                .iter()
                .map(|h| (h.file_id.clone(), history_map.get(&h.file_id).cloned().unwrap_or_else(|| h.file_id.clone())))
                .collect(),
        }
    }

    fn shadows(&self) -> Result<HashMap<DocId, Shadow>> {
        let mut out = HashMap::new();
        for (k, v) in self.store.kv_scan(SHADOW, "")? {
            let Stored::V1(s) = postcard::from_bytes(&v).context("unreadable kdbx shadow")?;
            out.insert(k.parse()?, s);
        }
        Ok(out)
    }

    /// The database, and a hash of the file's bytes.
    fn open(&self) -> Result<Option<(Database, [u8; 32])>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("opening {}", self.path.display())),
        };
        let db = Database::open(&mut bytes.as_slice(), self.key()?)
            .with_context(|| format!("opening {} (wrong password or key file?)", self.path.display()))?;
        Ok(Some((db, *blake3::hash(&bytes).as_bytes())))
    }

    /// Whether the file is a version seen before, but not the latest: an older copy put back
    /// (from a backup, a sync tool's old version, ...). Saving encrypts with fresh random
    /// values, so two saves never give the same bytes.
    fn is_older_copy(&self, hash: &[u8; 32]) -> Result<bool> {
        let last = self.store.kv_get(FILE, "last")?;
        Ok(last.as_deref() != Some(hash.as_slice()) && self.store.kv_get(SEEN, &data_encoding::HEXLOWER.encode(hash))?.is_some())
    }

    /// Remember a version of the file as seen, and as the latest.
    fn seen(&self, hash: &[u8; 32]) -> Result<()> {
        let n = self
            .store
            .kv_get(FILE, "seen-count")?
            .and_then(|b| Some(u64::from_be_bytes(b.try_into().ok()?)))
            .unwrap_or(0)
            + 1;
        self.store.kv_put(SEEN, &data_encoding::HEXLOWER.encode(hash), &n.to_be_bytes())?;
        self.store.kv_put(FILE, "seen-count", &n.to_be_bytes())?;
        self.store.kv_put(FILE, "last", hash)?;
        if n % 100 == 0 {
            for (k, v) in self.store.kv_scan(SEEN, "")? {
                if v.try_into().map(u64::from_be_bytes).is_ok_and(|m| m + SEEN_KEEP < n) {
                    self.store.kv_delete(SEEN, &k)?;
                }
            }
        }
        Ok(())
    }

    fn new_database() -> Database {
        let mut db = Database::new();
        // The library default (Argon2d, 1 GiB, 50 iterations) is far too slow for phones.
        // Use Argon2id with KeePassXC-like cost instead.
        if let KdfConfig::Argon2 { version, .. } = db.config.kdf_config.clone() {
            db.config.kdf_config = KdfConfig::Argon2id { iterations: 10, memory: 64 * 1024 * 1024, parallelism: 2, version };
        }
        db.root_mut().name = "Passwords".into();
        db
    }

    /// Write the database. With `expected`, only if the file is still as it was when it was
    /// read (see [`file_stamp`]); otherwise someone saved it meanwhile, and writing would
    /// lose their change.
    /// Returns a hash of the bytes written.
    fn save(&self, db: &Database, expected: Option<Option<FileStamp>>) -> Result<[u8; 32]> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        // A symlinked database (e.g. into a synced folder) is written where it really is, so
        // the link stays.
        let path = std::fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
        // KeePassXC writes KDBX 4.0, but the library can only write the current minor
        // version (4.1, readable by KeePassXC 2.7+ and KeePassDX). Upgrade a copy so the
        // in-memory change detection isn't affected.
        let mut db = db.clone();
        db.upgrade().map_err(|e| {
            anyhow::anyhow!("{e}; open and save the file once with KeePassXC as KDBX 4 to convert it")
        })?;
        let mut buf = Vec::new();
        db.save(&mut buf, self.key()?).context("encrypting kdbx")?;
        // Keep the file's permissions (a new database is only readable by its owner).
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600)
        };
        if path.exists() {
            let mut bak = path.clone().into_os_string();
            bak.push(".irohmerge.bak");
            std::fs::copy(&path, &bak)?;
        }
        let file_name = path.file_name().context("kdbx path has no file name")?.to_string_lossy();
        let tmp = path.with_file_name(format!(".{file_name}.irohmerge-tmp"));
        {
            use std::io::Write;
            let _ = std::fs::remove_file(&tmp);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
            let mut f = opts.open(&tmp)?;
            #[cfg(unix)]
            f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
            f.write_all(&buf)?;
            f.sync_all()?;
        }
        if let Some(expected) = expected
            && file_stamp(&path) != expected
        {
            let _ = std::fs::remove_file(&tmp);
            bail!("{} was changed while syncing; trying again", path.display());
        }
        std::fs::rename(&tmp, &path)?;
        Ok(*blake3::hash(&buf).as_bytes())
    }

    /// Run one reconciliation round. Requires the vault to be unlocked.
    pub fn reconcile(&self) -> Result<Report> {
        // One round at a time in the process (see the notes bridge for why).
        static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(check) = &self.precheck {
            check()?;
        }
        if !self.pw.vault().is_unlocked() {
            bail!("the password vault is locked");
        }
        let mut report = Report::default();
        let key = self.mac_key()?;
        let mut shadows = self.shadows()?;

        // ---- import ----
        // Taken before reading, so any later change is noticed before writing.
        let stamp = file_stamp(&self.path);
        let existing = self.open()?;
        let older_copy = match &existing {
            Some((_, hash)) => self.is_older_copy(hash)?,
            None => false,
        };
        if older_copy {
            // Nothing in it is news: what it lacks (entries, history, ...) was added since,
            // and what it has is outdated. Write the current state over it.
            info!(path = %self.path.display(), "an older copy of the kdbx file was put back; updating it");
        }
        if let Some((db, hash)) = existing.as_ref().filter(|_| !older_copy) {
            let root = db.root().id().uuid();
            if self.store.kv_get(FILE, "root")?.as_deref() != Some(root.as_bytes().as_slice()) && !shadows.is_empty() {
                // Another database than the one last synced: nothing missing from it was
                // deleted. Items are matched by UUID instead (see import_item).
                info!(path = %self.path.display(), "kdbx file is a different database; merging it");
                for id in shadows.keys() {
                    self.store.kv_delete(SHADOW, &id.to_hex())?;
                }
                shadows.clear();
            }
            let snaps = snapshot(db);
            // Items whose file content is what an interrupted round meant to write: that
            // write happened, so it's what the file last had from us.
            for (k, v) in self.store.kv_scan(PENDING, "")? {
                let Stored::V1(p) = postcard::from_bytes(&v).context("unreadable kdbx shadow")?;
                let id: DocId = k.parse()?;
                if let Some(snap) = snaps.iter().find(|s| s.id == id)
                    && Self::shadow_of(&key, snap, &p.history) == p
                {
                    shadows.insert(id, p);
                }
            }
            let in_file: BTreeSet<DocId> = snaps.iter().map(|s| s.id).collect();
            for snap in &snaps {
                fault()?;
                if self.import_item(&key, snap, shadows.get(&snap.id))? {
                    report.imported_items += 1;
                }
            }
            // Deletions the file records (see apply_removals), each acted on once: an older
            // copy of the file can bring back one that was already handled (and declined).
            let mut deleted: BTreeSet<DocId> = BTreeSet::new();
            let mut handled: Vec<KvWrite> = Vec::new();
            for (uuid, time) in &db.deleted_objects {
                let k = format!("{}:{}", data_encoding::HEXLOWER.encode(uuid.as_bytes()), to_ms(*time));
                if self.store.kv_get(TOMBSTONES, &k)?.is_none() {
                    deleted.insert(DocId(*uuid.as_bytes()));
                    handled.push(KvWrite { table: TOMBSTONES, key: k, value: Some(vec![]) });
                }
            }
            fault()?;
            self.apply_removals(&key, &shadows, &in_file, &deleted, &mut report)?;
            self.store.kv_write(&handled)?;
            shadows.retain(|id, _| in_file.contains(id));
            self.seen(hash)?;
        }

        // ---- export ----
        let mut db = existing.map(|(db, _)| db).unwrap_or_else(Self::new_database);
        let before = db.clone();
        let mut history_map: HashMap<DocId, BTreeMap<String, String>> = HashMap::new();
        self.export(&mut db, &mut history_map)?;
        // ---- shadows reflect the file as written ----
        let snaps = snapshot(&db);
        let live: BTreeSet<DocId> = snaps.iter().map(|s| s.id).collect();
        let mut new_shadows = Vec::new();
        for snap in &snaps {
            let empty = BTreeMap::new();
            let s = Self::shadow_of(&key, snap, history_map.get(&snap.id).unwrap_or(&empty));
            if shadows.get(&snap.id) != Some(&s) {
                new_shadows.push((snap.id.to_hex(), postcard::to_stdvec(&Stored::V1(s))?));
            }
        }
        let mut writes: Vec<KvWrite> = new_shadows
            .iter()
            .map(|(k, v)| KvWrite { table: SHADOW, key: k.clone(), value: Some(v.clone()) })
            .collect();
        for id in shadows.keys().filter(|id| !live.contains(id)) {
            writes.push(KvWrite { table: SHADOW, key: id.to_hex(), value: None });
        }
        writes.push(KvWrite { table: FILE, key: "root".into(), value: Some(db.root().id().uuid().as_bytes().to_vec()) });
        for (k, _) in self.store.kv_scan(PENDING, "")? {
            writes.push(KvWrite { table: PENDING, key: k, value: None });
        }
        if db != before || !self.path.exists() {
            fault()?;
            let pending: Vec<KvWrite> =
                new_shadows.iter().map(|(k, v)| KvWrite { table: PENDING, key: k.clone(), value: Some(v.clone()) }).collect();
            self.store.kv_write(&pending)?;
            writes.extend(pending.into_iter().map(|w| KvWrite { value: None, ..w }));
            fault()?;
            let hash = self.save(&db, Some(stamp))?;
            fault()?;
            self.store.kv_write(&writes)?;
            self.seen(&hash)?;
            report.file_written = true;
        } else {
            self.store.kv_write(&writes)?;
        }
        if report != Report::default() {
            info!(?report, "kdbx file reconciled");
        }
        Ok(report)
    }

    /// Items that were in the file and aren't any more. As in KeePass, only what is removed
    /// from the recycle bin is deleted for good (its keys shredded on every device). Anything
    /// else goes to the recycle bin, so a file that lost entries some other way (an older
    /// backup put back, another app rewriting it) can't destroy them.
    ///
    /// Something missing from the file's recycle bin only counts as removed from it when the
    /// file records the deletion (KeePass lists permanently deleted items in the file, see
    /// `deleted`). An older copy of the file simply doesn't have items added since, some of
    /// which may be in the recycle bin by now; they stay there.
    ///
    /// Nor is an item that changed since the file last had it (e.g. a new password set on
    /// another device): what was thrown away is an older version than the current one.
    fn apply_removals(
        &self,
        key: &SecretKey32,
        shadows: &HashMap<DocId, Shadow>,
        in_file: &BTreeSet<DocId>,
        deleted: &BTreeSet<DocId>,
        report: &mut Report,
    ) -> Result<()> {
        let gone: BTreeSet<DocId> = shadows.keys().filter(|id| !in_file.contains(id)).copied().collect();
        let bin = passwords::recycle_bin();
        // Whether an item was in the recycle bin (or is it), as the file last had it.
        let in_bin = |id: &DocId| {
            let mut cur = Some(*id);
            for _ in 0..64 {
                match cur {
                    Some(c) if c == bin => return true,
                    Some(c) => cur = shadows.get(&c).and_then(|s| s.parent),
                    None => return false,
                }
            }
            false
        };
        for id in &gone {
            let current = self.pw.read(id)?.filter(|i| !i.deleted);
            let live = current.is_some();
            let changed_since = current.is_some_and(|i| {
                let now: BTreeMap<String, [u8; 32]> = i.fields.iter().map(|(k, v)| (k.clone(), Self::mac(key, v))).collect();
                // (Including history the file never had, e.g. a value that lost a
                // concurrent edit.)
                let seen: BTreeSet<&String> = shadows[id].history.values().collect();
                now != shadows[id].fields || i.history.iter().any(|h| !seen.contains(&h.id))
            });
            if in_bin(id) && !deleted.contains(id) {
                debug!(%id, "item missing from the kdbx recycle bin without being deleted there; keeping it");
            } else if in_bin(id) && changed_since {
                debug!(%id, "item removed from the kdbx recycle bin, but it changed since; keeping it there");
            } else if in_bin(id) {
                debug!(%id, "item removed from the kdbx recycle bin");
                self.pw.delete_permanently(id, ORIGIN)?;
                report.deleted_items += 1;
            } else if live && !shadows[id].parent.is_some_and(|p| gone.contains(&p)) {
                // (Items whose group went too move along with it.)
                debug!(%id, "item removed from the kdbx file; moving it to the recycle bin");
                self.ensure_recycle_bin()?;
                self.pw.set_meta(id, &MetaUpdate { parent: Some(Some(bin)), ..Default::default() }, ORIGIN)?;
                report.recycled_items += 1;
            }
            self.store.kv_delete(SHADOW, &id.to_hex())?;
        }
        Ok(())
    }

    fn ensure_recycle_bin(&self) -> Result<()> {
        let bin = passwords::recycle_bin();
        if self.pw.read(&bin)?.is_some_and(|b| !b.deleted) {
            return Ok(());
        }
        self.pw.ensure(&bin, ItemKind::Group, ORIGIN)?;
        self.store.update(Collection::Passwords, &bin, ORIGIN, |d| {
            use automerge::transaction::Transactable;
            if matches!(automerge::ReadDoc::get(d, automerge::ROOT, "deleted")?, Some((automerge::Value::Scalar(s), _)) if s.as_bool() == Some(true)) {
                d.put(automerge::ROOT, "deleted", false)?;
            }
            Ok(())
        })?;
        let name = BTreeMap::from([(FIELD_NAME.to_owned(), Some(PlainValue::text("Recycle Bin", false)))]);
        self.pw.set_fields(&bin, &name, ORIGIN)
    }

    /// Apply one item from the file to the CRDT. Returns whether anything changed.
    fn import_item(&self, key: &SecretKey32, snap: &Snap, shadow: Option<&Shadow>) -> Result<bool> {
        let current = self.pw.read(&snap.id)?;
        let mut changed = false;
        match (shadow, current.as_ref().filter(|c| !c.deleted)) {
            (None, None) => {
                // New in the file.
                self.pw.ensure(&snap.id, snap.kind, ORIGIN)?;
                let fields = snap.fields.iter().map(|(k, v)| (k.clone(), Some(v.clone()))).collect();
                self.pw.set_fields(&snap.id, &fields, ORIGIN)?;
                self.pw.set_meta(
                    &snap.id,
                    &MetaUpdate { parent: Some(snap.parent), times: Some(snap.times.clone()), icon: Some(snap.icon) },
                    ORIGIN,
                )?;
                self.import_history(snap, None)?;
                changed = true;
            }
            (None, Some(cur)) => {
                // Known to the CRDT but never synced with this file (e.g. the same database
                // bridged on another device, or this device's earlier rounds were cut short).
                // The CRDT is authoritative, but the file's version mustn't be lost: if its
                // values differ, it's kept in the history.
                let differs = snap.fields.iter().any(|(k, v)| cur.fields.get(k).is_some_and(|c| c != v));
                let known = cur.history.iter().any(|h| h.fields == snap.fields);
                if differs && !known {
                    debug!(id = %snap.id, "keeping the file's version in the history");
                    let hid = format!("kept-{}", &DocId::random().to_hex()[..16]);
                    self.pw.add_history(&snap.id, &hid, snap.times.modified, &snap.fields, ORIGIN)?;
                    changed = true;
                }
                let missing: BTreeMap<_, _> = snap
                    .fields
                    .iter()
                    .filter(|(k, _)| !cur.fields.contains_key(*k) && !cur.unreadable.contains(*k))
                    .map(|(k, v)| (k.clone(), Some(v.clone())))
                    .collect();
                if !missing.is_empty() {
                    self.pw.set_fields(&snap.id, &missing, ORIGIN)?;
                    changed = true;
                }
                changed |= self.import_history(snap, None)?;
            }
            (Some(sh), _) => {
                let mut updates: BTreeMap<String, Option<PlainValue>> = BTreeMap::new();
                for (k, v) in &snap.fields {
                    if sh.fields.get(k) != Some(&Self::mac(key, v)) {
                        updates.insert(k.clone(), Some(v.clone()));
                    }
                }
                for k in sh.fields.keys() {
                    if !snap.fields.contains_key(k) {
                        updates.insert(k.clone(), None);
                    }
                }
                if current.as_ref().is_none_or(|c| c.deleted) {
                    // Deleted elsewhere but still in the file: the export removes it, unless
                    // it was edited here, in which case it is brought back.
                    if updates.is_empty() {
                        return Ok(false);
                    }
                    self.pw.ensure(&snap.id, snap.kind, ORIGIN)?;
                    updates = snap.fields.iter().map(|(k, v)| (k.clone(), Some(v.clone()))).collect();
                    self.store.update(Collection::Passwords, &snap.id, ORIGIN, |d| {
                        use automerge::transaction::Transactable;
                        d.put(automerge::ROOT, "deleted", false)?;
                        Ok(())
                    })?;
                }
                if !updates.is_empty()
                    && let Some(cur) = current.as_ref().filter(|c| !c.deleted)
                {
                    // The version being replaced must stay recoverable, or its values would be
                    // shredded. KeePassXC keeps the previous version in the entry's history
                    // when you edit it; if the file doesn't have it there, keep it ourselves.
                    // That covers an older copy of the file put back, values changed on another
                    // device meanwhile (edited on both sides), and apps that keep no history,
                    // without relying on timestamps (clocks of devices differ).
                    let in_file_history = updates.keys().all(|k| match cur.fields.get(k) {
                        Some(v) => snap.history.iter().any(|h| h.fields.get(k) == Some(v)),
                        None => true,
                    });
                    let older = snap.times.modified < sh.times.1;
                    if older || !in_file_history {
                        debug!(id = %snap.id, older, in_file_history, "keeping the replaced version in the history");
                        let hid = format!("kept-{}", &DocId::random().to_hex()[..16]);
                        let time = if cur.times.modified > 0 { cur.times.modified } else { snap.times.modified };
                        self.pw.add_history(&snap.id, &hid, time, &cur.fields, ORIGIN)?;
                    }
                }
                if !updates.is_empty() {
                    debug!(id = %snap.id, fields = updates.len(), "local kdbx edit");
                    self.pw.set_fields(&snap.id, &updates, ORIGIN)?;
                    changed = true;
                }
                let mut meta = MetaUpdate::default();
                if sh.parent != snap.parent {
                    meta.parent = Some(snap.parent);
                }
                if sh.times != (snap.times.created, snap.times.modified, snap.times.expires) {
                    let mut times = snap.times.clone();
                    // An older version put back doesn't make the entry older: what it replaced
                    // is in the history now, and a still older copy must be recognized as older
                    // than that (or the history it lacks would count as deleted).
                    if let Some(cur) = current.as_ref().filter(|_| snap.times.modified < sh.times.1) {
                        times.modified = times.modified.max(cur.times.modified).max(sh.times.1);
                    }
                    meta.times = Some(times);
                }
                if sh.icon != snap.icon {
                    meta.icon = Some(snap.icon);
                }
                if meta.parent.is_some() || meta.times.is_some() || meta.icon.is_some() {
                    self.pw.set_meta(&snap.id, &meta, ORIGIN)?;
                    changed = true;
                }
                changed |= self.import_history(snap, Some(sh))?;
                let file_ids: BTreeSet<&String> = snap.history.iter().map(|h| &h.file_id).collect();
                // A history entry missing from the file was deleted there (KeePassXC's
                // history tab), unless the file is an older copy, which lacks what was added
                // since (also history merged from other devices, which doesn't change the
                // entry's time). KeePassXC marks the entry modified when history is deleted, so
                // only when the entry is newer than what was synced. Entries we added to keep
                // values safe (replaced versions, concurrent edits) are never deleted that
                // way; that takes the app.
                // As clocks of devices differ, also: the entry must still be (or have, in its
                // history, as KeePassXC keeps it when you also edit) the version synced.
                let synced_values_kept = sh.fields.iter().all(|(k, m)| snap.fields.get(k).map(|v| Self::mac(key, v)) == Some(*m))
                    || snap.history.iter().any(|h| {
                        sh.fields.iter().all(|(k, m)| h.fields.get(k).map(|v| Self::mac(key, v)) == Some(*m))
                    });
                let as_synced = snap.times.modified > sh.times.1 && synced_values_kept;
                let removed: Vec<String> = sh
                    .history
                    .iter()
                    .filter(|(fid, cid)| {
                        as_synced && !file_ids.contains(fid) && !cid.starts_with("kept-") && !cid.starts_with("conflict-")
                    })
                    .map(|(_, cid)| cid.clone())
                    .collect();
                if !removed.is_empty() {
                    debug!(id = %snap.id, n = removed.len(), "history deleted in kdbx file");
                    self.pw.delete_history(&snap.id, Some(&removed), ORIGIN)?;
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    /// Add the file's history entries that the item doesn't have. They're compared by value:
    /// an entry's id comes from its time, which has whole seconds, so two versions saved
    /// within the same second share one (and one of them would be dropped). One synced
    /// before (in `shadow`) whose item entry is gone was deleted elsewhere; the export
    /// removes it from the file.
    fn import_history(&self, snap: &Snap, shadow: Option<&Shadow>) -> Result<bool> {
        let have = self.pw.read(&snap.id)?.map(|i| i.history).unwrap_or_default();
        let mut ids: BTreeSet<String> = have.iter().map(|h| h.id.clone()).collect();
        let mut changed = false;
        for h in &snap.history {
            if have.iter().any(|x| x.fields == h.fields) {
                continue;
            }
            if let Some(cid) = shadow.and_then(|s| s.history.get(&h.file_id))
                && !ids.contains(cid)
            {
                continue;
            }
            let id = if ids.contains(&h.file_id) {
                format!("{}-{}", h.file_id, &DocId::random().to_hex()[..8])
            } else {
                h.file_id.clone()
            };
            self.pw.add_history(&snap.id, &id, h.time, &h.fields, ORIGIN)?;
            ids.insert(id);
            changed = true;
        }
        Ok(changed)
    }

    fn export(&self, db: &mut Database, history_map: &mut HashMap<DocId, BTreeMap<String, String>>) -> Result<()> {
        let mut items: Vec<Item> = Vec::new();
        for id in self.pw.list()? {
            if let Some(item) = self.pw.read(&id)? {
                items.push(item);
            }
        }
        let live: HashMap<DocId, &Item> = items.iter().filter(|i| !i.deleted).map(|i| (i.id, i)).collect();

        // The recycle bin needs a UUID in this file.
        if live.contains_key(&passwords::recycle_bin()) && db.meta.recyclebin_uuid.is_none() {
            db.meta.recyclebin_uuid = Some(uuid_of(&passwords::recycle_bin()));
            db.meta.recyclebin_enabled = Some(true);
        }
        let ids = Ids::of(db);
        let root = db.root().id();

        // Groups, parents first. Groups whose parent is missing go under the root.
        let mut pending: Vec<&Item> = live
            .values()
            .filter(|i| i.kind == ItemKind::Group && i.id != passwords::root_group())
            .copied()
            .collect();
        pending.sort_by_key(|i| i.id);
        let mut placed: BTreeSet<DocId> = BTreeSet::from([passwords::root_group()]);
        while !pending.is_empty() {
            let before = pending.len();
            let mut rest = Vec::new();
            for g in pending {
                let parent = g.parent.unwrap_or(passwords::root_group());
                let parent_ready = placed.contains(&parent) || !live.contains_key(&parent);
                if !parent_ready {
                    rest.push(g);
                    continue;
                }
                let parent_id = if placed.contains(&parent) { GroupId::from_uuid(ids.uuid(&parent)) } else { root };
                self.export_group(db, &ids, g, parent_id)?;
                placed.insert(g.id);
            }
            if rest.len() == before {
                // A cycle (concurrent moves): break it by putting the rest under the root.
                for g in &rest {
                    self.export_group(db, &ids, g, root)?;
                    placed.insert(g.id);
                }
                break;
            }
            pending = rest;
        }
        if let Some(r) = live.get(&passwords::root_group()) {
            let name = r.fields.get(FIELD_NAME).and_then(|v| v.as_str()).unwrap_or("Passwords").to_owned();
            if db.root().name != name {
                db.root_mut().name = name;
            }
        }

        // Entries.
        let mut entries: Vec<&Item> = live.values().filter(|i| i.kind == ItemKind::Entry).copied().collect();
        entries.sort_by_key(|i| i.id);
        for e in entries {
            let parent = e.parent.filter(|p| placed.contains(p)).unwrap_or(passwords::root_group());
            let parent_id = GroupId::from_uuid(ids.uuid(&parent));
            let map = self.export_entry(db, e, parent_id)?;
            history_map.insert(e.id, map);
        }

        // An item that's back (deleted in the file, but kept or restored) isn't deleted.
        let back: Vec<Uuid> = db.deleted_objects.keys().filter(|u| live.contains_key(&DocId(*u.as_bytes()))).copied().collect();
        for u in back {
            db.deleted_objects.remove(&u);
        }

        // Remove what the CRDT doesn't have (any more).
        let entry_ids: Vec<EntryId> = db.iter_all_entries().map(|e| e.id()).collect();
        for id in entry_ids {
            if !live.contains_key(&ids.doc(id.uuid()))
                && let Some(e) = db.entry_mut(id) {
                    e.remove();
                }
        }
        let group_ids: Vec<GroupId> = db.iter_all_groups().map(|g| g.id()).collect();
        for id in group_ids {
            if id != root && !live.contains_key(&ids.doc(id.uuid())) && db.group(id).is_some()
                && let Some(g) = db.group_mut(id) {
                    g.remove();
                }
        }
        Ok(())
    }

    fn export_group(&self, db: &mut Database, ids: &Ids, item: &Item, parent: GroupId) -> Result<()> {
        let gid = GroupId::from_uuid(ids.uuid(&item.id));
        if db.group(gid).is_none() {
            let mut p = db.group_mut(parent).context("parent group missing")?;
            p.add_group_with_id(gid).map_err(|_| anyhow::anyhow!("duplicate group id"))?;
        } else if db.group(gid).and_then(|g| g.parent().map(|p| p.id())) != Some(parent) && gid != parent {
            let mut g = db.group_mut(gid).context("group vanished")?;
            if let Err(e) = g.move_to(parent) {
                warn!(group = %item.id, "can't move group: {e:?}");
            }
        }
        let mut g = db.group_mut(gid).context("group vanished")?;
        let name = item.fields.get(FIELD_NAME).and_then(|v| v.as_str()).unwrap_or("").to_owned();
        if g.name != name {
            g.name = name;
        }
        let notes = item.fields.get(FIELD_NOTES_GROUP).and_then(|v| v.as_str()).map(str::to_owned);
        if g.notes.as_deref().filter(|n| !n.is_empty()) != notes.as_deref() {
            g.notes = notes;
        }
        let tags = tags_of(item);
        if g.tags != tags {
            g.tags = tags;
        }
        apply_times(&mut g.times, &item.times);
        if icon_id(g.icon()) != item.icon {
            match item.icon {
                Some(i) => g.set_icon_builtin(i as usize),
                None if matches!(g.icon(), Some(Icon::BuiltIn(_))) => g.set_icon_none(),
                None => {}
            }
        }
        Ok(())
    }

    /// Returns the history id mapping (file id -> CRDT id) for the entry.
    fn export_entry(&self, db: &mut Database, item: &Item, parent: GroupId) -> Result<BTreeMap<String, String>> {
        let uuid = uuid_of(&item.id);
        let eid = EntryId::from_uuid(uuid);
        if db.entry(eid).is_none() {
            let mut p = db.group_mut(parent).context("parent group missing")?;
            p.add_entry_with_id(eid).map_err(|_| anyhow::anyhow!("duplicate entry id"))?;
        } else if db.entry(eid).map(|e| e.parent().id()) != Some(parent) {
            let mut e = db.entry_mut(eid).context("entry vanished")?;
            e.move_to(parent).map_err(|e| anyhow::anyhow!("moving entry: {e:?}"))?;
        }

        // String fields.
        let wanted: BTreeMap<String, Value<String>> = item
            .fields
            .iter()
            .filter_map(|(k, v)| {
                let name = k.strip_prefix("s:")?;
                let s = String::from_utf8_lossy(&v.data).into_owned();
                Some((name.to_owned(), if v.protected { Value::protected(s) } else { Value::unprotected(s) }))
            })
            .collect();
        {
            let mut e = db.entry_mut(eid).context("entry vanished")?;
            let current: BTreeMap<String, Value<String>> = e.fields.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            if current != wanted {
                e.fields = wanted.into_iter().collect();
            }
            let tags = tags_of(item);
            if e.tags != tags {
                e.tags = tags;
            }
            apply_times(&mut e.times, &item.times);
            if icon_id(e.icon()) != item.icon {
                match item.icon {
                    Some(i) => e.set_icon_builtin(i as usize),
                    None if matches!(e.icon(), Some(Icon::BuiltIn(_))) => e.set_icon_none(),
                    None => {}
                }
            }
        }

        // Attachments.
        let wanted_att: BTreeMap<&str, &PlainValue> =
            item.fields.iter().filter_map(|(k, v)| Some((k.strip_prefix("a:")?, v))).collect();
        let current_att: BTreeMap<String, (bool, Vec<u8>)> = db
            .entry(eid)
            .map(|e| {
                e.attachments_named()
                    .map(|(n, a)| (n.to_owned(), (a.data.is_protected(), a.data.get().clone())))
                    .collect()
            })
            .unwrap_or_default();
        {
            let mut e = db.entry_mut(eid).context("entry vanished")?;
            for (name, cur) in &current_att {
                let keep = wanted_att.get(name.as_str()).is_some_and(|w| w.protected == cur.0 && w.data == cur.1);
                if !keep {
                    e.remove_attachment_by_name(name);
                }
            }
            for (name, w) in &wanted_att {
                let same = current_att.get(*name).is_some_and(|c| c.0 == w.protected && c.1 == w.data);
                if !same {
                    let data = if w.protected { Value::protected(w.data.clone()) } else { Value::unprotected(w.data.clone()) };
                    e.add_attachment(*name, data);
                }
            }
        }

        // History: rebuilt only when the set of entries differs, so unchanged items don't
        // cause rewrites.
        let mut map = BTreeMap::new();
        let mut wanted_hist: Vec<(String, Entry)> = Vec::new();
        let base = db.entry(eid).map(|e| (*e).clone()).context("entry vanished")?;
        // KeePass times have whole seconds, and a history entry's id in the file comes from
        // its time: versions from the same second are spread over the following seconds, so
        // each has its own id (the history is sorted, so this is the same every time).
        let mut used: BTreeSet<i64> = BTreeSet::new();
        for h in &item.history {
            let mut time = secs(h.time);
            while !used.insert(time) {
                time += 1000;
            }
            let mut he = base.clone();
            he.history = None;
            // Entries imported from KeePass carry all fields; preserved conflicts only carry
            // the field that lost, applied on top of the current entry.
            if !h.id.starts_with("conflict-") {
                he.fields.clear();
                he.tags.clear();
            }
            for (k, v) in &h.fields {
                let s = String::from_utf8_lossy(&v.data).into_owned();
                if let Some(name) = k.strip_prefix("s:") {
                    he.fields.insert(name.to_owned(), if v.protected { Value::protected(s) } else { Value::unprotected(s) });
                } else if k == FIELD_TAGS {
                    he.tags = s.split(';').filter(|t| !t.is_empty()).map(str::to_owned).collect();
                }
            }
            he.times.last_modification = Some(from_ms(time));
            let fid = history_file_id(&uuid, time);
            map.insert(fid.clone(), h.id.clone());
            wanted_hist.push((fid, he));
        }
        // As lists: two entries can share an id (same time).
        let mut current_ids: Vec<String> = base
            .history
            .as_ref()
            .map(|h| h.get_entries().iter().map(|x| history_file_id(&uuid, to_ms(x.times.last_modification))).collect())
            .unwrap_or_default();
        let mut wanted_ids: Vec<String> = wanted_hist.iter().map(|(f, _)| f.clone()).collect();
        current_ids.sort();
        wanted_ids.sort();
        if current_ids != wanted_ids {
            let mut history = History::default();
            // add_entry prepends, so add oldest first to end up newest first.
            for (_, he) in wanted_hist {
                history.add_entry(he);
            }
            db.entry_mut(eid).context("entry vanished")?.history = Some(history);
        }
        Ok(map)
    }

    /// Reconcile on file changes, on remote password changes, on unlock and periodically.
    pub async fn run(self: Arc<Self>, mut unlocked: tokio::sync::watch::Receiver<bool>) -> Result<()> {
        let (tx, mut rx) = mpsc::unbounded_channel::<()>();
        let watch_tx = tx.clone();
        // A symlinked file is saved (by KeePassXC too) where the link points: watch both.
        let real = std::fs::canonicalize(&self.path).ok().filter(|r| *r != self.path);
        let names: Vec<_> = [Some(&self.path), real.as_ref()].into_iter().flatten().filter_map(|p| p.file_name().map(|f| f.to_owned())).collect();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res
                && ev.paths.iter().any(|p| p.file_name().is_some_and(|f| names.iter().any(|n| n == f))) {
                    let _ = watch_tx.send(());
                }
        })?;
        let dir = self.path.parent().unwrap_or(Path::new(".")).to_owned();
        std::fs::create_dir_all(&dir)?;
        notify::Watcher::watch(&mut watcher, &dir, notify::RecursiveMode::NonRecursive)?;
        if let Some(real_dir) = real.as_ref().and_then(|r| r.parent()).filter(|d| *d != dir) {
            notify::Watcher::watch(&mut watcher, real_dir, notify::RecursiveMode::NonRecursive)?;
        }
        let mut events = self.store.subscribe();
        let _ = tx.send(());
        loop {
            tokio::select! {
                Some(()) = rx.recv() => {}
                ev = events.recv() => match ev {
                    Ok(ev) if ev.collection == Collection::Passwords && ev.origin != ORIGIN => {}
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return Ok(()),
                },
                r = unlocked.changed() => { if r.is_err() { return Ok(()); } }
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
            if !*unlocked.borrow() {
                continue;
            }
            // Let writers (KeePassXC saving, a burst of sync changes) settle.
            tokio::time::sleep(Duration::from_millis(500)).await;
            while rx.try_recv().is_ok() {}
            let this = self.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || this.reconcile()).await? {
                warn!("reconciling kdbx file: {e:#}");
            }
        }
    }
}

/// Size and modification time of a file (following links), `None` if it doesn't exist.
type FileStamp = (u64, Option<std::time::SystemTime>);

fn file_stamp(path: &Path) -> Option<FileStamp> {
    std::fs::metadata(path).ok().map(|m| (m.len(), m.modified().ok()))
}

fn tags_of(item: &Item) -> Vec<String> {
    item.fields
        .get(FIELD_TAGS)
        .and_then(|v| v.as_str())
        .map(|s| s.split(';').filter(|t| !t.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn apply_times(t: &mut keepass::db::Times, want: &Times) {
    if want.created != 0 && to_ms(t.creation) != secs(want.created) {
        t.creation = Some(from_ms(want.created));
    }
    if want.modified != 0 && to_ms(t.last_modification) != secs(want.modified) {
        t.last_modification = Some(from_ms(want.modified));
    }
    let expires = want.expires != 0;
    if t.expires.unwrap_or(false) != expires {
        t.expires = Some(expires);
    }
    if expires && to_ms(Some(t.expiry)) != secs(want.expires) {
        t.expiry = from_ms(want.expires);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_databases_written_by_keepassxc_as_kdbx_4_0() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db"), automerge::ActorId::random()).unwrap();
        let vault = Arc::new(irohmerge_core::vault::Vault::new(store.clone()));
        vault.init(b"v").unwrap();
        vault.store_secret(PASSWORD_SECRET, b"k").unwrap();
        let pw = Arc::new(Passwords::new(store.clone(), vault));
        let bridge = KdbxBridge::new(pw, store, dir.path().join("x.kdbx"), None);
        let mut db = Database::new();
        if let KdfConfig::Argon2 { version, .. } = db.config.kdf_config.clone() {
            db.config.kdf_config = KdfConfig::Argon2id { iterations: 1, memory: 1 << 20, parallelism: 1, version };
        }
        db.config.version = keepass::config::DatabaseVersion::KDB4(0);
        bridge.save(&db, None).unwrap();
        let (reopened, _) = bridge.open().unwrap().unwrap();
        assert!(matches!(reopened.config.version, keepass::config::DatabaseVersion::KDB4(1)));

        // Saved by someone else after it was read: not overwritten.
        let path = dir.path().join("x.kdbx");
        let stamp = file_stamp(&path);
        std::fs::write(&path, b"saved by KeePassXC meanwhile").unwrap();
        assert!(bridge.save(&db, Some(stamp)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"saved by KeePassXC meanwhile");
        // Created meanwhile, when it didn't exist when read.
        let new = KdbxBridge::new(bridge.pw.clone(), bridge.store.clone(), dir.path().join("y.kdbx"), None);
        let stamp = file_stamp(&new.path);
        std::fs::write(&new.path, b"x").unwrap();
        assert!(new.save(&db, Some(stamp)).is_err());
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert!(!left.iter().any(|n| n.to_string_lossy().ends_with("irohmerge-tmp")), "{left:?}");
    }
}
