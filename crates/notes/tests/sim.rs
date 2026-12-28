//! Randomized simulation of several devices syncing a notes folder each.
//!
//! Every run applies a random sequence of user actions (create, edit, rename, delete,
//! putting an older copy back, replacing the folder), sync rounds (complete or interrupted)
//! and reconcile rounds that may "crash" at any step. Then everything is synced until
//! quiet, and checked:
//!
//! - every device ends up with the same files, matching the notes;
//! - no line of text is lost unless a user removed it on purpose (it may end up in a
//!   trash folder or an "older copy" note, but it must be somewhere);
//! - no line appears twice in a file.
//!
//! Each line written is a unique token, so it can be tracked. `SIM_SEEDS=n` runs more
//! seeds, `SIM_SEED=s` runs a single one (to debug a failure).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use automerge::AutoCommit;
use irohmerge_core::Collection;
use irohmerge_core::model::notes::Notes;
use irohmerge_core::store::{Origin, Store};
use irohmerge_notes::{NotesFolder, inject_fault_after};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> Option<&'a T> {
        if v.is_empty() { None } else { Some(&v[self.below(v.len())]) }
    }
}

const PATHS: &[&str] = &["a.md", "b.md", "c.md", "dir/d.md", "dir/e.md", "other/f.md"];

struct Device {
    name: String,
    store: Arc<Store>,
    folder: NotesFolder,
    dir: PathBuf,
}

impl Device {
    fn new(base: &Path, i: usize) -> Device {
        let actor = automerge::ActorId::from(irohmerge_core::ids::random_bytes());
        let store = Store::open(&base.join(format!("db{i}")), actor).unwrap();
        let dir = base.join(format!("notes{i}"));
        let folder = NotesFolder::new(store.clone(), &dir).unwrap().with_settle(std::time::Duration::ZERO);
        Device { name: format!("dev{i}"), store, folder, dir }
    }

    /// Visible Markdown files, by relative path.
    fn files(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        walk(&self.dir, "", &mut out, false);
        out
    }

    fn trash(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        walk(&self.dir.join(".irohmerge-trash"), "", &mut out, true);
        out
    }

    fn reconcile(&self, fault_at: Option<u64>) -> Result<irohmerge_notes::Report, String> {
        inject_fault_after(fault_at.unwrap_or(0));
        let span = tracing::info_span!("reconcile", dev = %self.name);
        let r = span.in_scope(|| self.folder.reconcile());
        inject_fault_after(0);
        r.map_err(|e| format!("{e:#}"))
    }
}

fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>, hidden: bool) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !hidden && name.starts_with('.') {
            continue;
        }
        let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let p = e.path();
        if p.is_dir() {
            walk(&p, &rel, out, hidden);
        } else if name.ends_with(".md") {
            out.insert(rel, std::fs::read_to_string(&p).unwrap());
        }
    }
}

/// Bring `to` up to date with `from`'s notes (all of them, or only some: an interrupted sync).
fn sync(from: &Device, to: &Device, rng: Option<&mut Rng>) {
    let mut ids = from.store.list(Collection::Notes).unwrap();
    if let Some(rng) = rng {
        ids.retain(|_| rng.chance(50));
    }
    for id in ids {
        let bytes = from.store.read(Collection::Notes, &id, |d| d.save()).unwrap().unwrap();
        to.store
            .update(Collection::Notes, &id, Origin::Local("sim-sync"), |d| {
                let mut other = AutoCommit::load(&bytes)?;
                d.merge(&mut other)?;
                Ok(())
            })
            .unwrap();
    }
}

fn lines(s: &str) -> Vec<String> {
    s.lines().filter(|l| !l.is_empty()).map(str::to_owned).collect()
}

/// Whether `l` holds a piece of token `t`'s random tail: concurrent edits can cut
/// characters off a line, when the new line reused characters of the old one that another
/// device deleted ("t24x" rewritten from "t16x" keeps the old "t"; deleting the old line
/// elsewhere leaves "24x").
fn has_piece(t: &str, l: &str) -> bool {
    // Most of the tail still in order in the line.
    let tail: Vec<char> = t[t.len() - 6..].chars().collect();
    let line: Vec<char> = l.chars().collect();
    let mut best = vec![0usize; line.len() + 1];
    for &c in &tail {
        let mut prev = 0;
        for j in 1..=line.len() {
            let cur = best[j];
            best[j] = if line[j - 1] == c { prev + 1 } else { best[j].max(best[j - 1]) };
            prev = cur;
        }
    }
    best[line.len()] >= 4
}

fn join(lines: &[String]) -> String {
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct World {
    rng: Rng,
    devices: Vec<Device>,
    next_token: u64,
    /// Every line ever written.
    written: BTreeSet<String>,
    /// Lines a user removed on purpose (edited away or deleted with their file).
    removed: BTreeSet<String>,
    /// Files open in an editor that doesn't reload them: (device, path) -> content loaded.
    buffers: BTreeMap<(usize, String), String>,
    log: Vec<String>,
}

impl World {
    fn note(&mut self, s: String) {
        tracing::debug!("{s}");
        self.log.push(s);
    }

    fn token(&mut self) -> String {
        self.next_token += 1;
        // A random tail, so a token can be told apart even when merged with another edit.
        let tail: String = (0..6).map(|_| (b'a' + self.rng.below(26) as u8) as char).collect();
        let t = format!("t{}{tail}", self.next_token);
        self.written.insert(t.clone());
        t
    }

    /// The user removed line `l`. After merges a line can hold pieces of several tokens
    /// (or a token can be split over lines), so every token with a piece in it counts as
    /// removed on purpose.
    fn remove(&mut self, l: &str) {
        let hit: Vec<String> = self
            .written
            .iter()
            .filter(|t| has_piece(t, l))
            .cloned()
            .collect();
        self.removed.extend(hit);
    }

    fn step(&mut self) {
        let d = self.rng.below(self.devices.len());
        let files = self.devices[d].files();
        let paths: Vec<String> = files.keys().cloned().collect();
        let dir = self.devices[d].dir.clone();
        match self.rng.below(100) {
            // Create a note.
            0..=9 => {
                let p = *self.rng.pick(PATHS).unwrap();
                if !files.contains_key(p) {
                    let n = 1 + self.rng.below(3);
                    let content: Vec<String> = (0..n).map(|_| self.token()).collect();
                    write(&dir.join(p), &join(&content));
                    self.note(format!("dev{d}: create {p} {content:?}"));
                    self.buffers.remove(&(d, p.to_owned()));
                }
            }
            // Edit a note: add, remove or replace a line.
            10..=34 => {
                let Some(p) = self.rng.pick(&paths).cloned() else { return };
                let mut ls = lines(&files[&p]);
                let what = self.rng.below(3);
                if what != 0 && !ls.is_empty() {
                    let i = self.rng.below(ls.len());
                    let old = ls.remove(i);
                    self.remove(&old);
                    if what == 2 {
                        let t = self.token();
                        ls.insert(i, t);
                    }
                } else {
                    let i = self.rng.below(ls.len() + 1);
                    let t = self.token();
                    ls.insert(i, t);
                }
                write(&dir.join(&p), &join(&ls));
                self.note(format!("dev{d}: edit {p} -> {ls:?}"));
                // (Another editor would notice, or the user would.)
                self.buffers.remove(&(d, p.clone()));
            }
            // Rename.
            35..=41 => {
                let Some(p) = self.rng.pick(&paths).cloned() else { return };
                let to = *self.rng.pick(PATHS).unwrap();
                if !files.contains_key(to) {
                    std::fs::create_dir_all(dir.join(to).parent().unwrap()).unwrap();
                    std::fs::rename(dir.join(&p), dir.join(to)).unwrap();
                    self.buffers.remove(&(d, p.clone()));
                    self.note(format!("dev{d}: rename {p} -> {to}"));
                }
            }
            // Delete.
            42..=46 => {
                let Some(p) = self.rng.pick(&paths).cloned() else { return };
                for l in lines(&files[&p]) {
                    self.remove(&l);
                }
                std::fs::remove_file(dir.join(&p)).unwrap();
                self.buffers.remove(&(d, p.clone()));
                self.note(format!("dev{d}: delete {p}"));
            }
            // Put an older copy back (from a backup): an earlier content with an old mtime.
            // Only after the device synced its current content, so nothing it holds is new.
            47..=50 => {
                let Some(p) = self.rng.pick(&paths).cloned() else { return };
                if self.devices[d].reconcile(None).is_err() {
                    return;
                }
                let Some(cur) = self.devices[d].files().get(&p).cloned() else { return };
                let mut ls = lines(&cur);
                if ls.is_empty() {
                    return;
                }
                ls.truncate(self.rng.below(ls.len()));
                let path = dir.join(&p);
                write(&path, &join(&ls));
                let old = SystemTime::now() - Duration::from_secs(3600 * (1 + self.rng.below(48) as u64));
                std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
                self.note(format!("dev{d}: restore older {p} -> {ls:?}"));
                // The watcher notices it before the user edits the file again (otherwise
                // the older copy plus an edit is just an edit that removes lines).
                let r = self.devices[d].reconcile(None);
                self.note(format!("dev{d}: reconcile -> {r:?}"));
                r.unwrap();
            }
            // The folder is replaced by a copy (its marker and shadows no longer match).
            51..=52 => {
                let _ = std::fs::remove_file(dir.join(".irohmerge-notes"));
                self.note(format!("dev{d}: folder marker lost"));
            }
            // An editor that doesn't reload opens a file, or saves its (maybe stale) copy.
            53..=56 => {
                let Some(p) = self.rng.pick(&paths).cloned() else { return };
                match self.buffers.remove(&(d, p.clone())) {
                    None => {
                        self.note(format!("dev{d}: editor opens {p}"));
                        let content = files[&p].clone();
                        self.buffers.insert((d, p), content);
                    }
                    Some(buf) => {
                        // The bridge has seen what's in the file by now (otherwise the save
                        // just overwrites an edit nobody could have synced).
                        if self.devices[d].reconcile(None).is_err() {
                            return;
                        }
                        let mut ls = lines(&buf);
                        if !ls.is_empty() && self.rng.chance(50) {
                            let i = self.rng.below(ls.len());
                            let old = ls.remove(i);
                            self.remove(&old);
                        }
                        let i = self.rng.below(ls.len() + 1);
                        let t = self.token();
                        ls.insert(i, t);
                        write(&dir.join(&p), &join(&ls));
                        self.note(format!("dev{d}: editor saves {p} -> {ls:?}"));
                    }
                }
            }
            // Reconcile, possibly crashing midway.
            57..=79 => {
                let fault = self.rng.chance(30).then(|| 1 + self.rng.below(6) as u64);
                let r = self.devices[d].reconcile(fault);
                self.note(format!("dev{d}: reconcile (fault {fault:?}) -> {r:?}"));
                if fault.is_none() {
                    r.unwrap();
                }
            }
            // Sync two devices, maybe interrupted.
            _ => {
                let a = self.rng.below(self.devices.len());
                let b = self.rng.below(self.devices.len());
                if a != b {
                    let partial = self.rng.chance(30);
                    if partial {
                        let mut rng = Rng(self.rng.next());
                        sync(&self.devices[a], &self.devices[b], Some(&mut rng));
                    } else {
                        sync(&self.devices[a], &self.devices[b], None);
                        sync(&self.devices[b], &self.devices[a], None);
                    }
                    self.note(format!("sync {a} <-> {b} (partial {partial})"));
                }
            }
        }
    }

    /// Sync and reconcile everything until nothing changes.
    fn settle(&mut self) -> Result<(), String> {
        for round in 0..20 {
            if round > 0 {
                tracing::debug!("---- settle round {round}");
            }
            for a in 0..self.devices.len() {
                for b in 0..self.devices.len() {
                    if a != b {
                        sync(&self.devices[a], &self.devices[b], None);
                    }
                }
            }
            let mut quiet = true;
            for i in 0..self.devices.len() {
                let r = self.devices[i].reconcile(None).map_err(|e| format!("dev{i} reconcile: {e}"))?;
                if r != irohmerge_notes::Report::default() {
                    self.note(format!("settle dev{i}: {r:?}"));
                    quiet = false;
                }
            }
            if quiet {
                return Ok(());
            }
        }
        Err("never settled".into())
    }

    fn check(&self) -> Result<(), String> {
        let first = self.devices[0].files();
        for (i, d) in self.devices.iter().enumerate().skip(1) {
            let f = d.files();
            if f != first {
                return Err(format!("dev{i} differs from dev0:\n{f:#?}\nvs\n{first:#?}"));
            }
        }
        // Same notes as files (paths may differ: two notes with one path get distinct names).
        let mut notes: Vec<String> = Notes::new(self.devices[0].store.clone())
            .all()
            .unwrap()
            .into_iter()
            .filter(|n| !n.deleted)
            .map(|n| n.content)
            .collect();
        let mut contents: Vec<String> = first.values().cloned().collect();
        notes.sort();
        contents.sort();
        if notes != contents {
            return Err(format!("notes and files differ:\n{notes:#?}\nvs files\n{first:#?}"));
        }
        for (p, c) in &first {
            let ls = lines(c);
            let unique: BTreeSet<_> = ls.iter().collect();
            if unique.len() != ls.len() {
                return Err(format!("duplicated lines in {p}: {ls:?}"));
            }
        }
        // Text merges character by character: a line edited here while changed elsewhere can
        // come out with characters of both ("t18" + "t3" -> "t183"). So a token survives if
        // its characters are still in order in one line.
        let mut everywhere: Vec<String> = Vec::new();
        for d in &self.devices {
            for c in d.files().values().chain(d.trash().values()) {
                everywhere.extend(lines(c));
            }
        }
        let lost: Vec<_> = self
            .written
            .iter()
            .filter(|t| !self.removed.contains(*t) && !everywhere.iter().any(|l| l.contains(t.as_str())))
            .collect();
        if !lost.is_empty() {
            return Err(format!("lost lines: {lost:?}"));
        }
        Ok(())
    }
}

fn run(seed: u64, devices: usize, steps: usize) -> Result<(), String> {
    irohmerge_core::ids::seed_random_ids(Some(seed));
    let dir = tempfile::tempdir().unwrap();
    let mut w = World {
        rng: Rng(seed),
        devices: (0..devices).map(|i| Device::new(dir.path(), i)).collect(),
        next_token: 0,
        written: BTreeSet::new(),
        removed: BTreeSet::new(),
        buffers: BTreeMap::new(),
        log: vec![],
    };
    for _ in 0..steps {
        w.step();
    }
    let result = w.settle().and_then(|_| w.check());
    result.map_err(|e| {
        let mut state = String::new();
        for (i, d) in w.devices.iter().enumerate() {
            let notes: Vec<_> = Notes::new(d.store.clone())
                .all()
                .unwrap()
                .into_iter()
                .map(|n| format!("{} {} deleted={} {:?}", &n.id.to_hex()[..6], n.path, n.deleted, n.content))
                .collect();
            state += &format!("dev{i} files {:?}\n  trash {:?}\n  notes {notes:#?}\n", d.files(), d.trash());
        }
        format!("seed {seed}: {e}\n--- log ---\n{}\n--- state ---\n{state}", w.log.join("\n"))
    })
}

#[test]
fn random_histories_lose_nothing() {
    let seeds: Vec<u64> = match std::env::var("SIM_SEED") {
        Ok(s) => vec![s.parse().unwrap()],
        Err(_) => {
            let n: u64 = std::env::var("SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
            let start: u64 = std::env::var("SIM_START").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            (start..start + n).collect()
        }
    };
    if std::env::var("SIM_LOG").is_ok() {
        let _ = tracing_subscriber::fmt().with_env_filter("irohmerge_notes=debug,sim=debug").with_ansi(false).without_time().with_test_writer().try_init();
    }
    for seed in seeds {
        if let Err(e) = run(seed, 3, 80) {
            panic!("{e}");
        }
    }
}
