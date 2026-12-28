//! Bridges irohmerge notes to a folder of Markdown files, so any editor (Obsidian, a text
//! editor, ...) can be used.
//!
//! Reconciliation is a three-way comparison between the folder, the CRDT and a *shadow*:
//! the path and content hash of each note as last written to or read from the folder.
//!
//! 1. **Import.** Files whose hash differs from their shadow were edited locally, so the
//!    new content goes into the CRDT as a diff. Unknown files are new notes, unless a note
//!    with identical content just disappeared from another path, which is a rename. Notes
//!    whose file disappeared were deleted locally.
//! 2. **Export.** Every note in the CRDT is written to its path if the file differs.
//!    Remote renames move the file. Remote deletions remove the file, but only if it wasn't
//!    edited locally in the meantime.
//!
//! Before overwriting a file, its content is checked again, so an edit made while
//! reconciling is picked up next round instead of being clobbered.
//!
//! Shadows belong to one folder, identified by a random id in a hidden marker file. When
//! the marker is missing or different (another folder was chosen, or the folder is an
//! unmounted mount point), the shadows are dropped and files are matched to notes by path
//! instead, so nothing is mistaken for a deletion. Files or folders that can't be read are
//! never treated as deleted either.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use automerge::ChangeHash;
use irohmerge_core::model::notes::{Note, Notes, validate_path};
use irohmerge_core::store::{KvWrite, Origin, Store};
use irohmerge_core::{Collection, DocId};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

pub const ORIGIN: Origin = Origin::Local("notes-folder");
const SHADOW: &str = "notes-shadow";
const TMP_SUFFIX: &str = ".irohmerge-tmp";
/// Marker file holding the folder's id, and the kv table remembering the id we synced with.
const MARKER: &str = ".irohmerge-notes";
const FOLDER: &str = "notes-folder";
/// Modification time (ms) of each note's file as last synced, to notice older copies.
const MTIME: &str = "notes-mtime";
/// Where files of notes deleted on other devices go, instead of being deleted.
const TRASH: &str = ".irohmerge-trash";
const TRASH_DAYS: u64 = 30;
/// The shadow a note will have once a file write or move under way is done. Recorded
/// before touching the file: if the process stops in between, the next round sees from the
/// file whether the write happened, instead of taking our own write for a user's edit (and
/// applying its changes a second time).
const PENDING: &str = "notes-pending";
/// Recent versions of each note's file (see `edit_base`), most recent last, and whether we
/// wrote them (with changes from elsewhere) or they were saved here.
const WRITTEN: &str = "notes-written";
const WRITTEN_KEEP: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Shadow {
    path: String,
    hash: [u8; 32],
    /// The note version the file content corresponds to. Local edits are applied relative
    /// to it, so they merge with changes that arrived since.
    heads: Vec<[u8; 32]>,
}

/// On-disk form of a shadow, tagged so the format can evolve.
#[derive(Serialize, Deserialize)]
enum Stored {
    V2(Shadow),
}

/// Shadows written before versioning (no base version recorded).
#[derive(Deserialize)]
struct ShadowV1 {
    path: String,
    hash: [u8; 32],
}

fn decode_shadow(bytes: &[u8]) -> Result<Shadow> {
    if let Ok(Stored::V2(s)) = postcard::from_bytes::<Stored>(bytes) {
        return Ok(s);
    }
    let old: ShadowV1 = postcard::from_bytes(bytes).context("unreadable notes shadow")?;
    Ok(Shadow { path: old.path, hash: old.hash, heads: vec![] })
}

fn heads_of(h: &[ChangeHash]) -> Vec<[u8; 32]> {
    h.iter().map(|c| c.0).collect()
}

fn change_hashes(h: &[[u8; 32]]) -> Vec<ChangeHash> {
    h.iter().map(|b| ChangeHash(*b)).collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub imported: usize,
    pub created: usize,
    pub renamed_locally: usize,
    pub deleted_locally: usize,
    pub written: usize,
    pub moved: usize,
    pub removed: usize,
}

/// The Markdown files in the folder, and the paths (files or folders) that couldn't be read.
#[derive(Debug, Default)]
struct Scan {
    files: BTreeMap<String, String>,
    unreadable: Vec<String>,
}

impl Scan {
    /// Whether `rel` might exist but couldn't be read (so its absence means nothing).
    fn unreadable(&self, rel: &str) -> bool {
        self.unreadable.iter().any(|u| rel == u || rel.strip_prefix(u.as_str()).is_some_and(|r| r.starts_with('/')))
    }
}

/// A check run before every round; an error skips the round (see `with_precheck`).
pub type Precheck = Arc<dyn Fn() -> Result<()> + Send + Sync>;

pub struct NotesFolder {
    notes: Notes,
    store: Arc<Store>,
    root: PathBuf,
    precheck: Option<Precheck>,
    /// How long a file must be left alone before it's read (see `with_settle`).
    settle: Duration,
    /// A round skipped files that were being written: another one should follow soon.
    busy: std::sync::atomic::AtomicBool,
}

/// Whether a (valid) note path can be a file on this system. Windows reserves some
/// names (in any folder, with any extension) and drops trailing dots and spaces.
fn portable(rel: &str) -> bool {
    portable_on(cfg!(windows), rel)
}

fn portable_on(windows: bool, rel: &str) -> bool {
    if !windows {
        return true;
    }
    rel.split('/').all(|part| {
        let stem = part.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit());
        !reserved && !part.ends_with(['.', ' '])
    })
}

thread_local! {
    static FAULT_IN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// For tests: make the `n`-th step from now (a file or database write) of a round on this
/// thread fail, as if the process died there. 0 turns it off.
#[doc(hidden)]
pub fn inject_fault_after(n: u64) {
    FAULT_IN.with(|c| c.set(n));
}

fn fault() -> Result<()> {
    FAULT_IN.with(|c| match c.get() {
        0 => Ok(()),
        1 => {
            c.set(0);
            anyhow::bail!("injected crash")
        }
        n => {
            c.set(n - 1);
            Ok(())
        }
    })
}

/// The file each live note is written to. Notes sharing a path (created independently on
/// two devices) are told apart: the one with the smallest id keeps the path, the others get
/// a "(conflict ...)" name. No two notes ever get the same file. Notes whose path is unsafe
/// or can't be a file on this system get none.
fn file_paths(notes: &[Note]) -> HashMap<DocId, String> {
    let mut sorted: Vec<&Note> = notes.iter().filter(|n| !n.deleted).collect();
    sorted.sort_by_key(|n| n.id);
    let mut out = HashMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut losers = Vec::new();
    for n in sorted {
        if validate_path(&n.path).is_err() {
            warn!(doc = %n.id, path = ?n.path, "ignoring note with an unsafe path");
        } else if !portable(&n.path) {
            // E.g. "aux.md" from another system: Windows would write it to a device.
            warn!(doc = %n.id, path = ?n.path, "can't keep this note as a file on this system");
        } else if taken.insert(n.path.clone()) {
            out.insert(n.id, n.path.clone());
        } else {
            losers.push(n);
        }
    }
    // After every note's own path is reserved, so a conflict name never takes the path of
    // a note that comes later (e.g. a conflict file that became a note of its own).
    for n in losers {
        let stem = n.path.trim_end_matches(".md");
        let short = &n.id.to_hex()[..8];
        let path = (1..)
            .map(|i| if i == 1 { format!("{stem} (conflict {short}).md") } else { format!("{stem} (conflict {short} {i}).md") })
            .find(|p| !taken.contains(p))
            .expect("a free name");
        if validate_path(&path).is_ok() && portable(&path) {
            taken.insert(path.clone());
            out.insert(n.id, path);
        }
    }
    out
}

/// How often each line occurs in a text.
fn line_counts(s: &str) -> HashMap<&str, i64> {
    let mut m = HashMap::new();
    for l in s.lines() {
        *m.entry(l).or_insert(0) += 1;
    }
    m
}

/// Whether `file` contains the change from `before` to `after` (by lines): all lines it
/// added, or if it added none, none of the lines it removed.
fn shows_change(before: &str, after: &str, file: &str) -> bool {
    fn counts(s: &str) -> HashMap<&str, i64> {
        let mut m = HashMap::new();
        for l in s.lines() {
            *m.entry(l).or_insert(0) += 1;
        }
        m
    }
    let (b, a, f) = (counts(before), counts(after), counts(file));
    let added: Vec<(&str, i64)> =
        a.iter().filter_map(|(l, n)| (n > b.get(l).unwrap_or(&0)).then(|| (*l, n - b.get(l).unwrap_or(&0)))).collect();
    if !added.is_empty() {
        return added.iter().all(|(l, n)| f.get(l).unwrap_or(&0) >= n);
    }
    let removed: Vec<&str> = b.iter().filter(|(l, n)| *n > a.get(*l).unwrap_or(&0)).map(|(l, _)| *l).collect();
    !removed.is_empty() && removed.iter().all(|l| f.get(l).unwrap_or(&0) < b.get(l).unwrap_or(&0))
}

fn hash(s: &str) -> [u8; 32] {
    *blake3::hash(s.as_bytes()).as_bytes()
}

impl NotesFolder {
    pub fn new(store: Arc<Store>, root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root).with_context(|| format!("creating notes folder {}", root.display()))?;
        let folder = NotesFolder {
            notes: Notes::new(store.clone()),
            store,
            root,
            precheck: None,
            settle: Duration::from_millis(1500),
            busy: std::sync::atomic::AtomicBool::new(false),
        };
        folder.empty_old_trash();
        Ok(folder)
    }

    /// Only read files left alone for `settle` (default 1.5 s). An editor that writes a file
    /// in place (truncate, then write) can be caught halfway: taking that for the new
    /// content would sync a cut-off note, and lose what other devices changed in the part
    /// missing. A file changed more recently is left for a later round, like one that can't
    /// be read.
    pub fn with_settle(mut self, settle: Duration) -> Self {
        self.settle = settle;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Only sync while `check` passes, e.g. while the app may see every file in the folder
    /// (on Android, files of other apps are hidden without "All files access", and would
    /// look deleted).
    pub fn with_precheck(mut self, check: Precheck) -> Self {
        self.precheck = Some(check);
        self
    }

    fn shadows(&self) -> Result<HashMap<DocId, Shadow>> {
        let mut out = HashMap::new();
        for (k, v) in self.store.kv_scan(SHADOW, "")? {
            out.insert(k.parse()?, decode_shadow(&v)?);
        }
        Ok(out)
    }

    fn set_shadow(&self, id: &DocId, s: Option<&Shadow>) -> Result<()> {
        fault()?;
        self.store.kv_write(&self.shadow_writes(id, s)?)
    }

    /// The writes recording `s` as the shadow of note `id` (with the file's current mtime).
    fn shadow_writes(&self, id: &DocId, s: Option<&Shadow>) -> Result<Vec<KvWrite>> {
        let key = id.to_hex();
        Ok(match s {
            Some(s) => vec![
                KvWrite { table: SHADOW, key: key.clone(), value: Some(postcard::to_stdvec(&Stored::V2(s.clone()))?) },
                KvWrite { table: MTIME, key: key.clone(), value: self.file_mtime(&s.path).map(|t| t.to_be_bytes().to_vec()) },
            ],
            None => vec![
                KvWrite { table: MTIME, key: key.clone(), value: None },
                KvWrite { table: SHADOW, key: key.clone(), value: None },
                KvWrite { table: WRITTEN, key: key.clone(), value: None },
            ],
        }
        .into_iter()
        .chain([KvWrite { table: PENDING, key, value: None }])
        .collect())
    }

    fn versions(&self, id: &DocId) -> Result<Vec<(Vec<[u8; 32]>, bool)>> {
        Ok(self.store.kv_get(WRITTEN, &id.to_hex())?.and_then(|b| postcard::from_bytes(&b).ok()).unwrap_or_default())
    }

    /// `list` with a version added (written by us, or saved here).
    fn add_version(mut list: Vec<(Vec<[u8; 32]>, bool)>, heads: Vec<[u8; 32]>, ours: bool) -> Vec<(Vec<[u8; 32]>, bool)> {
        list.retain(|(h, _)| *h != heads);
        list.push((heads, ours));
        if list.len() > WRITTEN_KEEP {
            list.remove(0);
        }
        list
    }

    fn remember_written(&self, id: &DocId, heads: Vec<[u8; 32]>) -> Result<()> {
        let list = Self::add_version(self.versions(id)?, heads, true);
        self.store.kv_put(WRITTEN, &id.to_hex(), &postcard::to_stdvec(&list)?)
    }

    /// The version a local edit is based on. Normally the one the file last had. But an
    /// editor that doesn't reload files saves its (stale) copy over a newer version we wrote
    /// meanwhile; taken as based on the newer one, that save would delete everything added
    /// since. So if the new content looks like an edit of an earlier version the file had
    /// (the last one saved here, or one we wrote), it's taken as based on that one: it has
    /// none of the lines added since, all of the lines removed since, and still lines of
    /// that version (it isn't a rewrite). Only versions followed by one we wrote count:
    /// going back to a version saved here otherwise is an undo, not a stale save. (If unsure,
    /// this keeps text: deleting exactly what arrived meanwhile takes a second try.)
    fn edit_base(&self, id: &DocId, shadow: &Shadow, content: &str) -> Result<Vec<ChangeHash>> {
        let latest = change_hashes(&shadow.heads);
        let versions = self.versions(id)?;
        let Some(last_ours) = versions.iter().rposition(|(_, ours)| *ours) else { return Ok(latest) };
        let Some(now) = self.notes.content_at(id, &latest)? else { return Ok(latest) };
        let new = line_counts(content);
        let current = line_counts(&now);
        for (heads, _) in versions[..last_ours].iter().rev().filter(|(h, _)| *h != shadow.heads) {
            let heads = change_hashes(heads);
            let Some(old) = self.notes.content_at(id, &heads)? else { continue };
            let old = line_counts(&old);
            let count = |m: &HashMap<&str, i64>, l: &str| m.get(l).copied().unwrap_or(0);
            let added: Vec<&str> = current.keys().filter(|l| count(&current, l) > count(&old, l)).copied().collect();
            let removed: Vec<&str> = old.keys().filter(|l| count(&old, l) > count(&current, l)).copied().collect();
            let stale = !added.is_empty()
                && added.iter().all(|l| count(&new, l) <= count(&old, l))
                && removed.iter().all(|l| count(&new, l) >= count(&old, l))
                && old.keys().any(|l| count(&current, l) > 0 && count(&new, l) > 0);
            if stale {
                debug!(doc = %id, "the edit is based on an earlier version of the file");
                return Ok(heads);
            }
        }
        Ok(latest)
    }

    /// Record that the file of note `id` is about to become `s` (see [`PENDING`]).
    fn begin(&self, id: &DocId, s: &Shadow) -> Result<()> {
        fault()?;
        self.store.kv_put(PENDING, &id.to_hex(), &postcard::to_stdvec(&Stored::V2(s.clone()))?)
    }

    /// Finish what a previous round started: a pending write or move whose file is there is
    /// adopted as the shadow; one that didn't happen is forgotten.
    ///
    /// If the file was edited since, it depends on whether our write happened first: the
    /// edit then has to be applied relative to what we wrote, otherwise relative to what
    /// was there before. Guessing "before" wrongly applies our own change a second time;
    /// guessing "after" wrongly would undo changes from other devices. So "after" only
    /// when the file shows our change: every line it added is there (or, if it only
    /// removed lines, none of those is).
    fn resolve_pending(&self) -> Result<()> {
        let shadows = self.shadows()?;
        for (k, v) in self.store.kv_scan(PENDING, "")? {
            let id: DocId = k.parse()?;
            let pending = decode_shadow(&v)?;
            let on_disk = std::fs::read_to_string(self.abs(&pending.path)).ok();
            let done = match &on_disk {
                Some(c) if hash(c) == pending.hash => true,
                Some(c) => {
                    let before = match shadows.get(&id) {
                        Some(s) if hash(c) == s.hash => None, // the write didn't happen
                        Some(s) if !s.heads.is_empty() => self.notes.content_at(&id, &change_hashes(&s.heads))?,
                        Some(_) => None,
                        None => Some(String::new()),
                    };
                    let written = self.notes.content_at(&id, &change_hashes(&pending.heads))?;
                    match (before, written) {
                        (Some(before), Some(written)) => shows_change(&before, &written, c),
                        _ => false,
                    }
                }
                None => false,
            };
            if done {
                debug!(path = %pending.path, "finishing an interrupted write");
                self.set_shadow(&id, Some(&pending))?;
            } else {
                self.store.kv_delete(PENDING, &k)?;
            }
        }
        Ok(())
    }

    fn file_mtime(&self, rel: &str) -> Option<u64> {
        let t = std::fs::metadata(self.abs(rel)).ok()?.modified().ok()?;
        Some(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as u64)
    }

    /// Whether the file is older than the one last synced: an older copy put back (from a
    /// backup, say), not an edit.
    fn is_older_copy(&self, id: &DocId, rel: &str) -> Result<bool> {
        let seen = self.store.kv_get(MTIME, &id.to_hex())?.and_then(|b| Some(u64::from_be_bytes(b.try_into().ok()?)));
        Ok(matches!((seen, self.file_mtime(rel)), (Some(seen), Some(now)) if now < seen))
    }

    /// A free path for a copy of `rel`, e.g. `x (older copy).md`.
    fn copy_path(&self, rel: &str, what: &str) -> String {
        let stem = rel.strip_suffix(".md").unwrap_or(rel);
        (1..)
            .map(|i| if i == 1 { format!("{stem} ({what}).md") } else { format!("{stem} ({what} {i}).md") })
            .find(|p| !self.abs(p).exists() && validate_path(p).is_ok())
            .expect("a free name")
    }

    fn abs(&self, rel: &str) -> PathBuf {
        let mut p = self.root.clone();
        for part in rel.split('/') {
            p.push(part);
        }
        p
    }

    /// Make sure the shadows belong to this folder; drop them if not. See the module docs.
    fn check_folder(&self) -> Result<()> {
        let marker = self.root.join(MARKER);
        let on_disk = match std::fs::read_to_string(&marker) {
            Ok(s) => Some(s.trim().to_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("reading {}", marker.display())),
        };
        let known = self.store.kv_get(FOLDER, "id")?.map(|v| String::from_utf8_lossy(&v).into_owned());
        if on_disk.is_some() && on_disk == known {
            return Ok(());
        }
        let shadows = self.store.kv_scan(SHADOW, "")?;
        if !shadows.is_empty() {
            info!(folder = %self.root.display(), "notes folder is new or was replaced; matching files to notes by path");
            for (k, _) in shadows {
                self.store.kv_delete(SHADOW, &k)?;
                self.store.kv_delete(MTIME, &k)?;
                self.store.kv_delete(PENDING, &k)?;
            }
        }
        let id = match on_disk {
            Some(id) if !id.is_empty() => id,
            _ => {
                let id = DocId::random().to_hex();
                std::fs::write(&marker, &id).with_context(|| format!("writing {}", marker.display()))?;
                id
            }
        };
        self.store.kv_put(FOLDER, "id", id.as_bytes())
    }

    /// All Markdown files in the folder, by relative path. The folder itself must be
    /// readable; anything below it that isn't is reported as unreadable.
    fn scan(&self) -> Result<Scan> {
        let mut out = Scan::default();
        let mut stack = vec![(self.root.clone(), String::new())];
        while let Some((dir, prefix)) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if prefix.is_empty() => {
                    return Err(e).with_context(|| format!("reading notes folder {}", dir.display()));
                }
                Err(e) => {
                    warn!("reading {}: {e}", dir.display());
                    out.unreadable.push(prefix);
                    continue;
                }
            };
            for entry in entries {
                let entry = entry?;
                let Ok(name) = entry.file_name().into_string() else { continue };
                if name.starts_with('.') {
                    continue;
                }
                let ft = entry.file_type()?;
                let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                if ft.is_dir() {
                    stack.push((entry.path(), rel));
                } else if ft.is_file() && validate_path(&rel).is_ok() {
                    let changed_ago = entry.metadata().and_then(|m| m.modified()).ok().map(|t| match t.elapsed() {
                        Ok(ago) => ago,
                        Err(e) => e.duration(), // (in the future: a clock difference)
                    });
                    if changed_ago.is_some_and(|ago| ago < self.settle) {
                        debug!(%rel, "being written; reading it later");
                        out.unreadable.push(rel);
                        self.busy.store(true, std::sync::atomic::Ordering::Relaxed);
                        continue;
                    }
                    match std::fs::read(entry.path()) {
                        Ok(bytes) => match String::from_utf8(bytes) {
                            Ok(s) => {
                                out.files.insert(rel, s);
                            }
                            Err(_) => {
                                warn!("skipping {rel}: not valid UTF-8");
                                out.unreadable.push(rel);
                            }
                        },
                        Err(e) => {
                            warn!("reading {rel}: {e}");
                            out.unreadable.push(rel);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn write_file(&self, rel: &str, content: &str) -> Result<()> {
        fault()?;
        let path = self.abs(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file_name = path.file_name().context("no file name")?.to_string_lossy().into_owned();
        let tmp = path.with_file_name(format!(".{file_name}{TMP_SUFFIX}"));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(content.as_bytes())?;
            // On disk before it replaces the file: after a power cut, an empty file would
            // look like the user emptied the note, and spread to every device.
            f.sync_all()?;
        }
        fault()?;
        std::fs::rename(&tmp, &path)?;
        fault()
    }

    /// Move a file to the trash folder (hidden, so it isn't synced), where it stays for
    /// [`TRASH_DAYS`]: a deletion made by mistake elsewhere doesn't destroy the file here.
    fn trash(&self, rel: &str) -> Result<()> {
        let from = self.abs(rel);
        if !from.exists() {
            return Ok(());
        }
        let mut to = self.root.join(TRASH);
        for part in rel.split('/') {
            to.push(part);
        }
        if to.exists() {
            let stem = to.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
            to.set_file_name(format!("{stem} ({stamp}).md"));
        }
        std::fs::create_dir_all(to.parent().context("no parent")?)?;
        fault()?;
        std::fs::rename(&from, &to)?;
        // The age in the trash counts from now.
        let _ = std::fs::File::options().write(true).open(&to).and_then(|f| f.set_modified(std::time::SystemTime::now()));
        Ok(())
    }

    /// Delete files that have been in the trash for longer than [`TRASH_DAYS`].
    fn empty_old_trash(&self) {
        fn walk(dir: &Path) {
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p);
                    let _ = std::fs::remove_dir(&p); // only if empty
                } else if e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(TRASH_DAYS * 24 * 3600))
                {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        walk(&self.root.join(TRASH));
    }

    /// Whether the file on disk still has the content we last saw (or doesn't exist).
    fn unchanged_on_disk(&self, rel: &str, expected: Option<&[u8; 32]>) -> bool {
        match std::fs::read_to_string(self.abs(rel)) {
            Ok(s) => expected == Some(&hash(&s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }

    pub fn reconcile(&self) -> Result<Report> {
        // One round at a time in the process: after a restart, a round of the old instance
        // (which can't be aborted mid-way) may still be running on the same state.
        static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(check) = &self.precheck {
            check()?;
        }
        let mut report = Report::default();
        self.check_folder()?;
        let scan = self.scan()?;
        let files = &scan.files;
        self.resolve_pending()?;
        let mut shadows = self.shadows()?;
        let by_path: HashMap<String, DocId> = shadows.iter().map(|(id, s)| (s.path.clone(), *id)).collect();
        // Notes without a file yet (new from elsewhere, or after the folder changed), by path:
        // a file with the same path and content is that note, not a new one.
        // Matched by the path the note is written to, which for a note sharing its path
        // with another is a "(conflict ...)" name.
        let all = self.notes.all()?;
        let placed = file_paths(&all);
        let mut unshadowed: HashMap<String, Note> = HashMap::new();
        for n in all {
            if let Some(p) = placed.get(&n.id).filter(|_| !shadows.contains_key(&n.id)) {
                unshadowed.insert(p.clone(), n);
            }
        }

        // ---- import ----
        let vanished: Vec<DocId> = shadows
            .iter()
            .filter(|(_, s)| !files.contains_key(&s.path) && !scan.unreadable(&s.path))
            .map(|(id, _)| *id)
            .collect();
        let mut renamed: HashSet<DocId> = HashSet::new();
        for (path, content) in files {
            let h = hash(content);
            if let Some(id) = by_path.get(path) {
                let shadow = &shadows[id];
                if shadow.hash != h
                    && let Some(n) = self.notes.read(id)?.filter(|n| !n.deleted && n.content == *content)
                {
                    // The file already has the note's current content (e.g. we wrote it and
                    // stopped before recording that): not an edit. Applying it as one would
                    // insert the same text a second time.
                    let s = Shadow { path: path.clone(), hash: h, heads: heads_of(&n.heads) };
                    self.set_shadow(id, Some(&s))?;
                    shadows.insert(*id, s);
                    continue;
                }
                if shadow.hash != h
                    && self.is_older_copy(id, path)?
                    && let Some(n) = self.notes.read(id)?.filter(|n| !n.deleted)
                {
                    // An older copy of the file was put back. Applying it would remove what
                    // was written since, on every device. Keep both: the older text as a new
                    // note next to it, and the note as it is.
                    let copy = self.copy_path(path, "older copy");
                    info!(%path, %copy, "an older copy of a note was put back; keeping both");
                    fault()?;
                    self.notes.create(&copy, content, ORIGIN)?;
                    report.created += 1;
                    let s = Shadow { path: path.clone(), hash: hash(&n.content), heads: heads_of(&n.heads) };
                    self.begin(id, &s)?;
                    self.write_file(path, &n.content)?;
                    report.written += 1;
                    self.remember_written(id, heads_of(&n.heads))?;
                    self.set_shadow(id, Some(&s))?;
                    shadows.insert(*id, s);
                    continue;
                }
                if shadow.hash != h {
                    debug!(%path, "local edit");
                    fault()?;
                    // Recorded together with the edit: if the shadow stayed behind (after a
                    // crash), the next round would apply the same edit again, duplicating
                    // its text. The shadow's version is the one the file now matches;
                    // the export below brings the file up to date with the rest.
                    // Edited here after being deleted elsewhere: keep it.
                    let mut s = None;
                    let base = self.edit_base(id, shadow, content)?;
                    let stale = base != change_hashes(&shadow.heads);
                    self.notes.edit_from_with_kv(id, &base, content, true, ORIGIN, |version| {
                        let new = Shadow { path: path.clone(), hash: h, heads: heads_of(version) };
                        let mut writes = self.shadow_writes(id, Some(&new)).unwrap_or_default();
                        // The versions the file had from now on: this one (an editor may save
                        // over later ones with it). After a stale save, none: the next save is
                        // then taken as it is, so deleting what arrived meanwhile works too.
                        let list = if stale {
                            vec![]
                        } else {
                            Self::add_version(self.versions(id).unwrap_or_default(), heads_of(version), false)
                        };
                        writes.push(KvWrite { table: WRITTEN, key: id.to_hex(), value: postcard::to_stdvec(&list).ok() });
                        s = Some(new);
                        writes
                    })?;
                    shadows.insert(*id, s.expect("set by the update"));
                    report.imported += 1;
                }
                continue;
            }
            if let Some(n) = unshadowed.remove(path).filter(|n| n.content == *content) {
                debug!(%path, "file matches a note");
                let s = Shadow { path: path.clone(), hash: h, heads: heads_of(&n.heads) };
                self.set_shadow(&n.id, Some(&s))?;
                let list = Self::add_version(vec![], heads_of(&n.heads), false);
                self.store.kv_put(WRITTEN, &n.id.to_hex(), &postcard::to_stdvec(&list)?)?;
                shadows.insert(n.id, s);
                continue;
            }
            let rename_of = vanished
                .iter()
                .find(|id| !renamed.contains(*id) && shadows[*id].hash == h)
                .copied();
            let (id, heads) = match rename_of {
                Some(id) => {
                    debug!(%path, "local rename");
                    fault()?;
                    self.notes.set_path(&id, path, ORIGIN)?;
                    renamed.insert(id);
                    report.renamed_locally += 1;
                    (id, shadows[&id].heads.clone())
                }
                None => {
                    debug!(%path, "new local note");
                    report.created += 1;
                    fault()?;
                    // The shadow is recorded with the note, so a crash can't leave a note
                    // without one (the file would be imported again as a second note).
                    let mut s = None;
                    let id = self.notes.create_with_kv(path, content, ORIGIN, |id, heads| {
                        let new = Shadow { path: path.clone(), hash: h, heads: heads_of(heads) };
                        let mut writes = self.shadow_writes(id, Some(&new)).unwrap_or_default();
                        let list = Self::add_version(vec![], heads_of(heads), false);
                        writes.push(KvWrite { table: WRITTEN, key: id.to_hex(), value: postcard::to_stdvec(&list).ok() });
                        s = Some(new);
                        writes
                    })?;
                    shadows.insert(id, s.expect("set by the update"));
                    continue;
                }
            };
            let s = Shadow { path: path.clone(), hash: h, heads };
            self.set_shadow(&id, Some(&s))?;
            shadows.insert(id, s);
        }
        for id in vanished.iter().filter(|id| !renamed.contains(*id)) {
            debug!(path = %shadows[id].path, "local deletion");
            fault()?;
            self.notes.set_deleted(id, true, ORIGIN)?;
            self.set_shadow(id, None)?;
            shadows.remove(id);
            report.deleted_locally += 1;
        }

        // ---- export ----
        let mut notes = self.notes.all()?;
        notes.sort_by_key(|n| n.id);
        let mut placed = file_paths(&notes);
        let mut live: Vec<(Note, String)> = Vec::new();
        for note in notes {
            if note.deleted {
                if let Some(s) = shadows.remove(&note.id) {
                    if self.unchanged_on_disk(&s.path, Some(&s.hash)) {
                        debug!(path = %s.path, "moving note deleted elsewhere to the trash");
                        if let Err(e) = self.trash(&s.path) {
                            warn!("moving {} to the trash: {e}", s.path);
                        }
                        report.removed += 1;
                    }
                    self.set_shadow(&note.id, None)?;
                }
                continue;
            }
            match placed.remove(&note.id) {
                Some(path) => live.push((note, path)),
                None => warn!(doc = %note.id, path = ?note.path, "can't keep this note as a file here"),
            }
        }
        let placed_of: HashMap<DocId, String> = live.iter().map(|(n, p)| (n.id, p.clone())).collect();
        for (note, path) in live {
            let h = hash(&note.content);
            let saved = shadows.get(&note.id).cloned();
            // Whether a write or move was started, which the shadow must then record.
            let mut began = false;
            let mut shadow = saved.clone();
            if let Some(s) = shadow.clone().filter(|s| s.path != path) {
                // Renamed elsewhere (or a path conflict): move our file.
                if !self.unchanged_on_disk(&s.path, Some(&s.hash)) {
                    // Edited locally since the scan: pick it up next round.
                    continue;
                }
                let (from, to) = (self.abs(&s.path), self.abs(&path));
                if to.exists() {
                    // Taken by the file of a note that moves away too (two notes swapped
                    // names, say): each waiting for the other would never end. That file is
                    // as synced, its text is in its note: let it go, and its note is written
                    // anew where it belongs. Forgotten before removed: should we stop in
                    // between, the worst is the file being taken for a new note (a copy),
                    // never its note being deleted.
                    let occupant = shadows
                        .iter()
                        .find(|(id, o)| **id != note.id && o.path == path && placed_of.get(*id).is_some_and(|p| *p != path))
                        .map(|(id, o)| (*id, o.hash));
                    match occupant {
                        Some((oid, ohash)) if self.unchanged_on_disk(&path, Some(&ohash)) => {
                            debug!(%path, "making way for a note moving here");
                            self.set_shadow(&oid, None)?;
                            shadows.remove(&oid);
                            fault()?;
                            std::fs::remove_file(&to)?;
                        }
                        // Taken otherwise (e.g. by a file not synced yet): keep ours where it
                        // is and try again next round.
                        _ => continue,
                    }
                }
                if from.exists() {
                    if let Some(parent) = to.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let moved = Shadow { path: path.clone(), hash: s.hash, heads: s.heads.clone() };
                    self.begin(&note.id, &moved)?;
                    began = true;
                    fault()?;
                    std::fs::rename(&from, &to)?;
                    report.moved += 1;
                    shadow = Some(moved);
                } else {
                    shadow = None;
                }
            }
            let on_disk = match std::fs::read_to_string(self.abs(&path)) {
                Ok(s) => Some(s),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    // Unreadable or not UTF-8: never overwrite what we can't see.
                    warn!("not writing {path}: {e}");
                    continue;
                }
            };
            if on_disk.as_deref() != Some(note.content.as_str()) {
                // Only overwrite a file that is missing or still has the content we last
                // synced. Anything else is a local edit (or an unrelated new file) that the
                // next import round handles first.
                let known = shadow.as_ref().filter(|s| s.path == path).map(|s| s.hash);
                if on_disk.as_deref().is_some_and(|c| Some(hash(c)) != known) {
                    continue;
                }
                self.begin(&note.id, &Shadow { path: path.clone(), hash: h, heads: heads_of(&note.heads) })?;
                began = true;
                self.write_file(&path, &note.content)?;
                report.written += 1;
                self.remember_written(&note.id, heads_of(&note.heads))?;
            }
            let s = Shadow { path, hash: h, heads: heads_of(&note.heads) };
            // Compared with the saved shadow, not `shadow`: after moving the file, only the
            // saved one still has the old path. Not saving the move would make it look like
            // a rename by the user next round.
            if saved.as_ref() != Some(&s) || began {
                self.set_shadow(&note.id, Some(&s))?;
            }
        }
        if report != Report::default() {
            info!(?report, "notes folder reconciled");
        }
        Ok(report)
    }

    /// Reconcile on folder changes (debounced), on remote note changes and periodically.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let (tx, mut rx) = mpsc::unbounded_channel::<()>();
        let watcher_tx = tx.clone();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                // Ignore our own temporary files.
                if ev.paths.iter().all(|p| p.to_string_lossy().ends_with(TMP_SUFFIX)) {
                    return;
                }
                let _ = watcher_tx.send(());
            }
        })?;
        notify::Watcher::watch(&mut watcher, &self.root, notify::RecursiveMode::Recursive)?;
        let mut events = self.store.subscribe();
        let _ = tx.send(());
        loop {
            tokio::select! {
                Some(()) = rx.recv() => {}
                ev = events.recv() => match ev {
                    Ok(ev) if ev.collection == Collection::Notes && ev.origin != ORIGIN => {}
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return Ok(()),
                },
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
            // Debounce bursts of events (editors often write several times).
            tokio::time::sleep(Duration::from_millis(300)).await;
            while rx.try_recv().is_ok() {}
            let this = self.clone();
            match tokio::task::spawn_blocking(move || this.reconcile()).await? {
                Ok(_) => {}
                Err(e) => warn!("reconciling notes folder: {e:#}"),
            }
            if self.busy.swap(false, std::sync::atomic::Ordering::Relaxed) {
                // Files were being written: look again once they're settled.
                let tx = tx.clone();
                let wait = self.settle + Duration::from_millis(200);
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    let _ = tx.send(());
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use automerge::ActorId;

    struct Env {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        folder: NotesFolder,
        notes: Notes,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db"), ActorId::random()).unwrap();
        // (Files are read right away; see `files_being_written_are_read_later`.)
        let folder = NotesFolder::new(store.clone(), dir.path().join("notes")).unwrap().with_settle(Duration::ZERO);
        Env { notes: Notes::new(store.clone()), store, folder, _dir: dir }
    }

    const REMOTE: Origin = Origin::Local("remote-sim");

    fn file(e: &Env, rel: &str) -> Option<String> {
        std::fs::read_to_string(e.folder.abs(rel)).ok()
    }

    #[test]
    fn reads_unversioned_shadows() {
        #[derive(Serialize)]
        struct Old {
            path: String,
            hash: [u8; 32],
        }
        let bytes = postcard::to_stdvec(&Old { path: "a.md".into(), hash: [7; 32] }).unwrap();
        let s = decode_shadow(&bytes).unwrap();
        assert_eq!((s.path.as_str(), s.hash, s.heads.len()), ("a.md", [7; 32], 0));
        let s2 = Shadow { path: "b.md".into(), hash: [1; 32], heads: vec![[2; 32]] };
        assert_eq!(decode_shadow(&postcard::to_stdvec(&Stored::V2(s2.clone())).unwrap()).unwrap(), s2);
    }

    #[test]
    fn local_changes_flow_into_the_crdt() {
        let e = env();
        e.folder.write_file("a.md", "hello").unwrap();
        e.folder.write_file("dir/b.md", "world").unwrap();
        std::fs::write(e.folder.abs("ignored.txt"), "x").unwrap();
        let r = e.folder.reconcile().unwrap();
        assert_eq!(r.created, 2);
        let all = e.notes.all().unwrap();
        assert_eq!(all.len(), 2);
        let a = all.iter().find(|n| n.path == "a.md").unwrap().id;

        e.folder.write_file("a.md", "hello again").unwrap();
        assert_eq!(e.folder.reconcile().unwrap().imported, 1);
        assert_eq!(e.notes.read(&a).unwrap().unwrap().content, "hello again");

        std::fs::rename(e.folder.abs("a.md"), e.folder.abs("renamed.md")).unwrap();
        assert_eq!(e.folder.reconcile().unwrap().renamed_locally, 1);
        let n = e.notes.read(&a).unwrap().unwrap();
        assert_eq!((n.path.as_str(), n.deleted), ("renamed.md", false));

        std::fs::remove_file(e.folder.abs("renamed.md")).unwrap();
        assert_eq!(e.folder.reconcile().unwrap().deleted_locally, 1);
        assert!(e.notes.read(&a).unwrap().unwrap().deleted);
        // Stable afterwards.
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn remote_changes_flow_into_the_folder() {
        let e = env();
        let id = e.notes.create("x.md", "remote note", REMOTE).unwrap();
        assert_eq!(e.folder.reconcile().unwrap().written, 1);
        assert_eq!(file(&e, "x.md").as_deref(), Some("remote note"));

        e.notes.set_content(&id, "edited remotely", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(file(&e, "x.md").as_deref(), Some("edited remotely"));

        e.notes.set_path(&id, "sub/y.md", REMOTE).unwrap();
        assert_eq!(e.folder.reconcile().unwrap().moved, 1);
        assert_eq!(file(&e, "x.md"), None);
        assert_eq!(file(&e, "sub/y.md").as_deref(), Some("edited remotely"));

        e.notes.set_deleted(&id, true, REMOTE).unwrap();
        assert_eq!(e.folder.reconcile().unwrap().removed, 1);
        assert_eq!(file(&e, "sub/y.md"), None);
        // Kept in the (hidden, unsynced) trash folder.
        assert_eq!(file(&e, ".irohmerge-trash/sub/y.md").as_deref(), Some("edited remotely"));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn local_edit_merges_with_remote_edit_that_arrived_first() {
        let e = env();
        let id = e.notes.create("list.md", "# Shopping\n- milk\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        // A remote edit arrives, and before it is written out, the file is edited locally.
        e.notes.set_content(&id, "# Shopping list\n- milk\n", REMOTE).unwrap();
        e.folder.write_file("list.md", "# Shopping\n- milk\n- eggs\n").unwrap();
        e.folder.reconcile().unwrap();
        let merged = "# Shopping list\n- milk\n- eggs\n";
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, merged);
        assert_eq!(file(&e, "list.md").as_deref(), Some(merged));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn local_edit_survives_remote_delete() {
        let e = env();
        let id = e.notes.create("x.md", "v1", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        e.notes.set_deleted(&id, true, REMOTE).unwrap();
        e.folder.write_file("x.md", "v2 local").unwrap();
        e.folder.reconcile().unwrap();
        let n = e.notes.read(&id).unwrap().unwrap();
        assert!(!n.deleted);
        assert_eq!(n.content, "v2 local");
        assert_eq!(file(&e, "x.md").as_deref(), Some("v2 local"));
    }

    #[test]
    fn same_path_from_two_devices_gets_two_files() {
        let e = env();
        e.notes.create("dup.md", "one", REMOTE).unwrap();
        e.notes.create("dup.md", "two", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        let files = e.folder.scan().unwrap().files;
        assert_eq!(files.len(), 2);
        assert!(files.contains_key("dup.md"));
        let mut contents: Vec<_> = files.values().cloned().collect();
        contents.sort();
        assert_eq!(contents, ["one", "two"]);
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn a_crash_after_writing_then_more_changes_dont_duplicate_text() {
        let e = env();
        let id = e.notes.create("x.md", "a\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        e.notes.set_content(&id, "a\nb\n", REMOTE).unwrap();
        // Stop right after the file is written, before that is recorded: steps are the
        // record of the write about to happen, then three in writing the file.
        inject_fault_after(4);
        assert!(e.folder.reconcile().is_err());
        inject_fault_after(0);
        assert_eq!(file(&e, "x.md").as_deref(), Some("a\nb\n"));
        // The note changes again before the next round.
        e.notes.set_content(&id, "a\nb\nc\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "a\nb\nc\n");
        assert_eq!(file(&e, "x.md").as_deref(), Some("a\nb\nc\n"));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn a_conflict_name_never_takes_another_notes_file() {
        let e = env();
        let a = e.notes.create("d.md", "one", REMOTE).unwrap();
        let b = e.notes.create("d.md", "two", REMOTE).unwrap();
        // A note whose own path is the name the loser of "d.md" would get (e.g. a conflict
        // file that became a note of its own on another device).
        let loser = a.max(b);
        e.notes.create(&format!("d (conflict {}).md", &loser.to_hex()[..8]), "three", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        let mut contents: Vec<_> = e.folder.scan().unwrap().files.into_values().collect();
        contents.sort();
        assert_eq!(contents, ["one", "three", "two"]);
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn a_crash_after_writing_then_a_local_edit_doesnt_duplicate_text() {
        let e = env();
        let id = e.notes.create("x.md", "a\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        e.notes.set_content(&id, "a\nb\n", REMOTE).unwrap();
        inject_fault_after(4);
        assert!(e.folder.reconcile().is_err());
        inject_fault_after(0);
        // Before the next round, the user edits the file we wrote.
        std::fs::write(e.folder.abs("x.md"), "a\nb\nmine\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "a\nb\nmine\n");
        // And if the write hadn't happened, other devices' changes aren't undone.
        e.notes.set_content(&id, "a\nb\nmine\nc\n", REMOTE).unwrap();
        inject_fault_after(2); // before the file is written
        assert!(e.folder.reconcile().is_err());
        inject_fault_after(0);
        std::fs::write(e.folder.abs("x.md"), "a\nb\nmine\nmore\n").unwrap();
        e.folder.reconcile().unwrap();
        // ("more" and "c" were added at the same place; their order depends on the devices.)
        let mut lines: Vec<String> = e.notes.read(&id).unwrap().unwrap().content.lines().map(str::to_owned).collect();
        lines.sort();
        assert_eq!(lines, ["a", "b", "c", "mine", "more"]);
    }

    #[test]
    fn files_being_written_are_read_later() {
        let e = env();
        let folder = NotesFolder::new(e.store.clone(), e.folder.root()).unwrap().with_settle(Duration::from_millis(400));
        let id = e.notes.create("x.md", "one\ntwo\nthree\n", REMOTE).unwrap();
        folder.reconcile().unwrap();
        std::thread::sleep(Duration::from_millis(500));
        // Caught halfway through an in-place save: not taken for the new content...
        std::fs::write(folder.abs("x.md"), "one\n").unwrap();
        assert_eq!(folder.reconcile().unwrap(), Report::default());
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "one\ntwo\nthree\n");
        // ...nor overwritten by a change from elsewhere meanwhile.
        e.notes.set_content(&id, "one\ntwo\nthree\nfour\n", REMOTE).unwrap();
        folder.reconcile().unwrap();
        // Once finished and left alone, it's read.
        std::fs::write(folder.abs("x.md"), "one\ntwo, edited\nthree\n").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "one\ntwo, edited\nthree\nfour\n");
        assert_eq!(file(&e, "x.md").as_deref(), Some("one\ntwo, edited\nthree\nfour\n"));
    }

    #[test]
    fn an_editor_saving_a_stale_copy_doesnt_delete_what_arrived_meanwhile() {
        let e = env();
        let id = e.notes.create("x.md", "a\nb\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        // An editor has the file open ("a", "b"). A line arrives from another device and is
        // written to the file; the editor doesn't reload, and saves its copy with an edit.
        e.notes.set_content(&id, "a\nb\nc\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        std::fs::write(e.folder.abs("x.md"), "a\nB\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "a\nB\nc\n");
        assert_eq!(file(&e, "x.md").as_deref(), Some("a\nB\nc\n"));
        // Deleting the line on purpose works (once the file has it).
        std::fs::write(e.folder.abs("x.md"), "a\nB\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "a\nB\n");
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());

        // The editor's copy can also be the user's own last save.
        std::fs::write(e.folder.abs("x.md"), "a\nB\nd\n").unwrap();
        e.folder.reconcile().unwrap();
        e.notes.set_content(&id, "a\nB\nd\ne\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        std::fs::write(e.folder.abs("x.md"), "A\nB\nd\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "A\nB\nd\ne\n");
        // Deleting exactly what arrived: kept the first time (it can't be told from a stale
        // save), deleted the second.
        e.notes.set_content(&id, "A\nB\nd\ne\nf\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        std::fs::write(e.folder.abs("x.md"), "A\nB\nd\ne\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(file(&e, "x.md").as_deref(), Some("A\nB\nd\ne\nf\n"));
        std::fs::write(e.folder.abs("x.md"), "A\nB\nd\ne\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "A\nB\nd\ne\n");
    }

    #[test]
    fn notes_that_swapped_names_swap_files() {
        let e = env();
        let a = e.notes.create("a.md", "text of a", REMOTE).unwrap();
        let b = e.notes.create("b.md", "text of b", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        e.notes.set_path(&a, "b.md", REMOTE).unwrap();
        e.notes.set_path(&b, "a.md", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(file(&e, "a.md").as_deref(), Some("text of b"));
        assert_eq!(file(&e, "b.md").as_deref(), Some("text of a"));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
        // And edits still reach the right note.
        std::fs::write(e.folder.abs("a.md"), "text of b, edited").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&b).unwrap().unwrap().content, "text of b, edited");
    }

    #[test]
    fn a_file_moved_to_a_conflict_name_is_not_a_rename() {
        let e = env();
        let mine = e.notes.create("dup.md", "mine", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        // A note with the same path arrives that sorts first: it takes "dup.md", and our
        // file moves to a conflict name.
        let seed = (0..).find(|s| {
            irohmerge_core::ids::seed_random_ids(Some(*s));
            DocId::random() < mine
        });
        irohmerge_core::ids::seed_random_ids(seed);
        let theirs = e.notes.create("dup.md", "theirs", REMOTE).unwrap();
        irohmerge_core::ids::seed_random_ids(None);
        assert!(theirs < mine);
        let r = e.folder.reconcile().unwrap();
        assert_eq!(r.moved, 1);
        let conflict = format!("dup (conflict {}).md", &mine.to_hex()[..8]);
        assert_eq!(file(&e, &conflict).as_deref(), Some("mine"));
        // The other note's file is written once ours moved away; the move isn't taken for
        // a local rename.
        assert_eq!(e.folder.reconcile().unwrap(), Report { written: 1, ..Report::default() });
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
        assert_eq!(e.notes.read(&mine).unwrap().unwrap().path, "dup.md");
        assert_eq!(file(&e, "dup.md").as_deref(), Some("theirs"));
    }

    #[test]
    fn unsafe_remote_paths_are_never_written() {
        let e = env();
        let id = e.notes.create("ok.md", "x", REMOTE).unwrap();
        // Bypass validation the way a malicious peer would: write the path directly.
        e.store
            .update(Collection::Notes, &id, REMOTE, |d| {
                use automerge::transaction::Transactable;
                d.put(automerge::ROOT, "path", "../escape.md")?;
                Ok(())
            })
            .unwrap();
        e.folder.reconcile().unwrap();
        assert!(!e.folder.root().parent().unwrap().join("escape.md").exists());
    }

    #[test]
    fn another_folder_is_not_a_mass_deletion() {
        let e = env();
        e.folder.write_file("a.md", "one").unwrap();
        e.folder.write_file("b.md", "two").unwrap();
        e.folder.reconcile().unwrap();
        // The user picks another folder, which already has a copy of one note.
        let other = e._dir.path().join("elsewhere");
        let moved = NotesFolder::new(e.store.clone(), &other).unwrap().with_settle(Duration::ZERO);
        std::fs::write(other.join("a.md"), "one").unwrap();
        let r = moved.reconcile().unwrap();
        assert_eq!((r.deleted_locally, r.created, r.written), (0, 0, 1));
        assert!(e.notes.all().unwrap().iter().all(|n| !n.deleted));
        assert_eq!(std::fs::read_to_string(other.join("b.md")).unwrap(), "two");
        assert_eq!(moved.reconcile().unwrap(), Report::default());
        // Going back works the same way.
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn an_empty_mount_point_is_not_a_mass_deletion() {
        let e = env();
        e.folder.write_file("a.md", "one").unwrap();
        e.folder.reconcile().unwrap();
        // The folder is replaced by an empty directory (e.g. a drive that isn't mounted).
        std::fs::remove_dir_all(e.folder.root()).unwrap();
        std::fs::create_dir(e.folder.root()).unwrap();
        let r = e.folder.reconcile().unwrap();
        assert_eq!(r.deleted_locally, 0);
        assert_eq!(file(&e, "a.md").as_deref(), Some("one"));
        // A missing folder is an error, not an empty one.
        std::fs::remove_dir_all(e.folder.root()).unwrap();
        assert!(e.folder.reconcile().is_err());
        assert!(e.notes.all().unwrap().iter().all(|n| !n.deleted));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_files_are_not_deletions_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let e = env();
        e.folder.write_file("sub/a.md", "one").unwrap();
        e.folder.write_file("b.md", "two").unwrap();
        e.folder.reconcile().unwrap();
        let sub = e.folder.abs("sub");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root can read anything; the check only means something for normal users.
        let blocked = std::fs::read_dir(&sub).is_err();
        std::fs::write(e.folder.abs("b.md"), b"caf\xe9").unwrap();
        let r = e.folder.reconcile();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(r.unwrap().deleted_locally, 0);
        assert!(e.notes.all().unwrap().iter().all(|n| !n.deleted));
        assert_eq!(std::fs::read(e.folder.abs("b.md")).unwrap(), b"caf\xe9");
        if blocked {
            assert_eq!(file(&e, "sub/a.md").as_deref(), Some("one"));
        }

        // A file we can't read at a note's path is left alone too.
        let id = e.notes.create("latin1.md", "synced", REMOTE).unwrap();
        std::fs::write(e.folder.abs("latin1.md"), b"\xff local").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(std::fs::read(e.folder.abs("latin1.md")).unwrap(), b"\xff local");
        assert!(!e.notes.read(&id).unwrap().unwrap().deleted);
    }

    #[test]
    fn windows_reserved_names_are_not_portable() {
        for bad in ["aux.md", "dir/CON.md", "nul/x.md", "com1.md", "Lpt9.tar.md", "dir./x.md", "a /x.md"] {
            assert!(!portable_on(true, bad), "{bad}");
        }
        for ok in ["auxiliary.md", "notes/con-call.md", "com10.md", "a.b.md"] {
            assert!(portable_on(true, ok), "{ok}");
        }
        assert!(portable_on(false, "aux.md"));
    }

    #[test]
    fn a_crash_after_writing_a_file_doesnt_duplicate_text() {
        let e = env();
        let id = e.notes.create("x.md", "first line\n", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        e.notes.set_content(&id, "first line\nsecond line\n", REMOTE).unwrap();
        // The export wrote the file, then the app stopped before recording it.
        e.folder.write_file("x.md", "first line\nsecond line\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "first line\nsecond line\n");
        assert_eq!(file(&e, "x.md").as_deref(), Some("first line\nsecond line\n"));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }

    #[test]
    fn an_older_copy_put_back_loses_nothing() {
        let e = env();
        e.folder.write_file("x.md", "draft\n").unwrap();
        e.folder.reconcile().unwrap();
        let id = e.notes.all().unwrap()[0].id;
        // A backup, with its modification time, as backup tools keep it.
        let p = e.folder.abs("x.md");
        let old_time = std::fs::metadata(&p).unwrap().modified().unwrap();
        // Edited later.
        std::thread::sleep(Duration::from_millis(20));
        e.folder.write_file("x.md", "draft\nfinished text\n").unwrap();
        e.folder.reconcile().unwrap();
        // The backup is put back.
        std::fs::write(&p, "draft\n").unwrap();
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(old_time).unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "draft\nfinished text\n");
        assert_eq!(file(&e, "x.md").as_deref(), Some("draft\nfinished text\n"));
        assert_eq!(file(&e, "x (older copy).md").as_deref(), Some("draft\n"));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
        // Ordinary edits still apply.
        std::thread::sleep(Duration::from_millis(20));
        e.folder.write_file("x.md", "rewritten\n").unwrap();
        e.folder.reconcile().unwrap();
        assert_eq!(e.notes.read(&id).unwrap().unwrap().content, "rewritten\n");
    }

    #[test]
    fn a_failing_precheck_touches_nothing() {
        let e = env();
        e.folder.write_file("a.md", "one").unwrap();
        e.folder.reconcile().unwrap();
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let b = blocked.clone();
        let folder = NotesFolder::new(e.store.clone(), e.folder.root())
            .unwrap()
            .with_settle(Duration::ZERO)
            .with_precheck(Arc::new(move || {
                if b.load(std::sync::atomic::Ordering::SeqCst) { anyhow::bail!("no access") } else { Ok(()) }
            }));
        // The file seems gone (as with files hidden by Android), but nothing happens.
        std::fs::remove_file(e.folder.abs("a.md")).unwrap();
        assert!(folder.reconcile().is_err());
        assert!(e.notes.all().unwrap().iter().all(|n| !n.deleted));
        blocked.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(folder.reconcile().unwrap().deleted_locally, 1);
    }

    #[test]
    fn chained_remote_renames_lose_nothing() {
        let e = env();
        let a = e.notes.create("a.md", "A", REMOTE).unwrap();
        let b = e.notes.create("b.md", "B", REMOTE).unwrap();
        e.folder.reconcile().unwrap();
        // Elsewhere: b.md -> c.md, then a.md -> b.md.
        e.notes.set_path(&b, "c.md", REMOTE).unwrap();
        e.notes.set_path(&a, "b.md", REMOTE).unwrap();
        for _ in 0..3 {
            e.folder.reconcile().unwrap();
        }
        assert_eq!(file(&e, "b.md").as_deref(), Some("A"));
        assert_eq!(file(&e, "c.md").as_deref(), Some("B"));
        assert_eq!(file(&e, "a.md"), None);
        assert!(e.notes.all().unwrap().iter().all(|n| !n.deleted));
        assert_eq!(e.folder.reconcile().unwrap(), Report::default());
    }
}
