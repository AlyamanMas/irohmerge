//! Randomized simulation of several devices, each bridging its own KeePass file.
//!
//! A random history is played: edits in "KeePassXC" (entries added, edited with the old
//! value kept in the entry's history, moved to the recycle bin, removed from it), older
//! copies of the file put back, edits in the app, complete or partial syncs between devices
//! and reconcile rounds. Then everything is synced until quiet and checked:
//!
//! - all devices agree on every item, and every file matches its device;
//! - no password is lost: each one ever set is still the current value or in the history
//!   of its entry somewhere, unless a user replaced it in the app (which keeps no history)
//!   or removed its entry from the recycle bin.
//!
//! `SIM_SEED=n` replays one run, `SIM_SEEDS`/`SIM_START` run more, `SIM_LOG=1` prints what
//! the bridge does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use automerge::AutoCommit;
use irohmerge_core::model::passwords::{self, ItemKind, Passwords, PlainValue};
use irohmerge_core::store::{Origin, Store};
use irohmerge_core::vault::Vault;
use irohmerge_core::{Collection, DocId};
use irohmerge_kdbx::{KdbxBridge, PASSWORD_SECRET, inject_fault_after};
use keepass::config::KdfConfig;
use keepass::db::{EntryId, GroupId, Value};
use keepass::{Database, DatabaseKey};

const C: Collection = Collection::Passwords;
const APP: Origin = Origin::Local("app");

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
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
}

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password("kdbx pass")
}

fn open(path: &Path) -> Database {
    Database::open(&mut std::fs::File::open(path).unwrap(), key()).unwrap()
}

fn save(db: &Database, path: &Path) {
    let mut buf = Vec::new();
    db.save(&mut buf, key()).unwrap();
    std::fs::write(path, buf).unwrap();
}

fn t_now() -> chrono::NaiveDateTime {
    chrono::Utc::now().naive_utc()
}

fn cheap_db() -> Database {
    let mut db = Database::new();
    if let KdfConfig::Argon2 { version, .. } = db.config.kdf_config.clone() {
        db.config.kdf_config = KdfConfig::Argon2id { iterations: 1, memory: 1024 * 1024, parallelism: 1, version };
    }
    db
}

struct Dev {
    name: String,
    store: Arc<Store>,
    pw: Arc<Passwords>,
    bridge: KdbxBridge,
    path: PathBuf,
    /// Earlier versions of the file, to put back.
    backups: Vec<Vec<u8>>,
}

impl Dev {
    fn new(base: &Path, i: usize) -> Dev {
        let actor = automerge::ActorId::from(irohmerge_core::ids::random_bytes());
        let store = Store::open(&base.join(format!("db{i}")), actor).unwrap();
        let vault = Arc::new(Vault::new(store.clone()));
        vault.init(b"vault pass").unwrap();
        vault.store_secret(PASSWORD_SECRET, b"kdbx pass").unwrap();
        let pw = Arc::new(Passwords::new(store.clone(), vault));
        let path = base.join(format!("Passwords{i}.kdbx"));
        save(&cheap_db(), &path);
        let bridge = KdbxBridge::new(pw.clone(), store.clone(), &path, None);
        Dev { name: format!("dev{i}"), store, pw, bridge, path, backups: vec![] }
    }

    fn reconcile(&mut self) -> Result<irohmerge_kdbx::Report, String> {
        self.reconcile_crashing(None)
    }

    /// A round that stops at step `fault_at` (as if the process died there).
    fn reconcile_crashing(&mut self, fault_at: Option<u64>) -> Result<irohmerge_kdbx::Report, String> {
        let span = tracing::info_span!("reconcile", dev = %self.name);
        inject_fault_after(fault_at.unwrap_or(0));
        let r = span.in_scope(|| self.bridge.reconcile()).map_err(|e| format!("{e:#}"));
        inject_fault_after(0);
        self.backup();
        r
    }

    fn backup(&mut self) {
        if let Ok(b) = std::fs::read(&self.path)
            && self.backups.last() != Some(&b)
        {
            self.backups.push(b);
        }
    }
}

/// Bring `to` up to date with `from` (documents and their keys), for all items or some.
fn sync(from: &Dev, to: &Dev, rng: Option<&mut Rng>) {
    let mut ids = from.store.list(C).unwrap();
    if let Some(rng) = rng {
        ids.retain(|_| rng.chance(50));
    }
    for id in ids {
        let bytes = from.store.read(C, &id, |d| d.save()).unwrap().unwrap();
        to.store
            .update(C, &id, Origin::Local("sim-sync"), |d| {
                let mut other = AutoCommit::load(&bytes)?;
                d.merge(&mut other)?;
                Ok(())
            })
            .unwrap();
        let refs = to.store.read(C, &id, |d| passwords::referenced_keys(d)).unwrap().unwrap().unwrap();
        to.pw.vault().merge_keys(&id, &from.pw.vault().export_keys(&id).unwrap(), &refs).unwrap();
        // What the node's maintenance does after a change arrives.
        if to.pw.has_conflicts(&id).unwrap() {
            to.pw.preserve_conflicts(&id, Origin::Local("maintenance")).unwrap();
        }
        to.pw.revive_if_edited(&id, Origin::Local("maintenance")).unwrap();
        to.pw.collect_garbage(&id).unwrap();
    }
}

/// What a device holds for one item, to compare devices.
#[derive(Debug, PartialEq)]
struct View {
    deleted: bool,
    parent: Option<DocId>,
    fields: BTreeMap<String, String>,
    history: BTreeSet<String>,
}

fn view(d: &Dev) -> BTreeMap<DocId, View> {
    let mut out = BTreeMap::new();
    for id in d.pw.list().unwrap() {
        let Some(i) = d.pw.read(&id).unwrap() else { continue };
        out.insert(
            id,
            View {
                deleted: i.deleted,
                parent: i.parent,
                fields: i.fields.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("?").to_owned())).collect(),
                history: i
                    .history
                    .iter()
                    .filter_map(|h| h.fields.get(passwords::FIELD_PASSWORD).and_then(|v| v.as_str()).map(str::to_owned))
                    .collect(),
            },
        );
    }
    out
}

struct World {
    rng: Rng,
    devs: Vec<Dev>,
    clock: i64,
    next_token: u64,
    written: BTreeSet<String>,
    removed: BTreeSet<String>,
    /// Every password set for each entry.
    of_entry: BTreeMap<DocId, BTreeSet<String>>,
    log: Vec<String>,
}

impl World {
    fn note(&mut self, s: String) {
        tracing::debug!("{s}");
        self.log.push(s);
    }

    fn token(&mut self) -> String {
        self.next_token += 1;
        let t = format!("pw{}", self.next_token);
        self.written.insert(t.clone());
        t
    }

    /// Modification times of edits in "KeePassXC": later and later, a few seconds apart.
    fn tick(&mut self) -> chrono::NaiveDateTime {
        self.clock += 2 + self.rng.below(5) as i64;
        chrono::DateTime::from_timestamp(self.clock, 0).unwrap().naive_utc()
    }

    fn step(&mut self) {
        let d = self.rng.below(self.devs.len());
        match self.rng.below(100) {
            0..=44 => self.keepassxc(d),
            45..=49 => {
                // An older copy of the file is put back. After the bridge has seen the
                // current one (otherwise the user just overwrote their own last edit), and
                // seen right away by the watcher.
                let r = self.devs[d].reconcile();
                r.unwrap();
                let n = self.devs[d].backups.len();
                if n >= 2 {
                    let i = self.rng.below(n - 1);
                    std::fs::write(&self.devs[d].path, &self.devs[d].backups[i]).unwrap();
                    self.note(format!("dev{d}: put back backup {i} of {n}"));
                    let r = self.devs[d].reconcile();
                    self.note(format!("dev{d}: reconcile -> {r:?}"));
                    r.unwrap();
                }
            }
            50..=57 => self.app_edit(d),
            58..=79 => {
                let fault = self.rng.chance(25).then(|| 1 + self.rng.below(12) as u64);
                let r = self.devs[d].reconcile_crashing(fault);
                self.note(format!("dev{d}: reconcile (fault {fault:?}) -> {r:?}"));
                if fault.is_none() {
                    r.unwrap();
                }
            }
            _ => {
                let a = self.rng.below(self.devs.len());
                let b = self.rng.below(self.devs.len());
                if a != b {
                    let partial = self.rng.chance(30);
                    if partial {
                        let mut rng = Rng(self.rng.next());
                        sync(&self.devs[a], &self.devs[b], Some(&mut rng));
                    } else {
                        sync(&self.devs[a], &self.devs[b], None);
                        sync(&self.devs[b], &self.devs[a], None);
                    }
                    self.note(format!("sync {a} <-> {b} (partial {partial})"));
                }
            }
        }
    }

    /// An edit of the file, the way KeePassXC makes it.
    fn keepassxc(&mut self, d: usize) {
        let path = self.devs[d].path.clone();
        let mut db = open(&path);
        let bin = db.meta.recyclebin_uuid.map(GroupId::from_uuid);
        let in_bin = |db: &Database, id: EntryId| bin.is_some_and(|b| db.entry(id).is_some_and(|e| e.parent().id() == b));
        let all: Vec<EntryId> = db.iter_all_entries().map(|e| e.id()).collect();
        let live: Vec<EntryId> = all.iter().copied().filter(|id| !in_bin(&db, *id)).collect();
        let binned: Vec<EntryId> = all.iter().copied().filter(|id| in_bin(&db, *id)).collect();
        let what = self.rng.below(10);
        let msg = if what < 3 || live.is_empty() {
            // Add an entry.
            let id = EntryId::from_uuid(uuid::Uuid::from_bytes(irohmerge_core::ids::random_bytes()));
            let pw = self.token();
            let t = self.tick();
            let mut root = db.root_mut();
            let mut e = root.add_entry_with_id(id).unwrap();
            e.set_unprotected("Title", format!("entry {pw}"));
            e.set_protected("Password", pw.clone());
            e.times.creation = Some(t);
            e.times.last_modification = Some(t);
            self.of_entry.entry(DocId(*id.uuid().as_bytes())).or_default().insert(pw.clone());
            format!("dev{d}: kp add {} {pw}", &id.uuid().to_string()[..8])
        } else if what < 8 {
            // Edit an entry: the old version goes to its history.
            let id = live[self.rng.below(live.len())];
            let pw = self.token();
            let t = self.tick();
            let mut e = db.entry_mut(id).unwrap();
            let mut snapshot = (*e).clone();
            snapshot.history = None;
            e.history.get_or_insert_with(Default::default).add_entry(snapshot);
            e.fields.insert("Password".into(), Value::protected(pw.clone()));
            e.times.last_modification = Some(t);
            self.of_entry.entry(DocId(*id.uuid().as_bytes())).or_default().insert(pw.clone());
            format!("dev{d}: kp edit {} -> {pw}", &id.uuid().to_string()[..8])
        } else if what == 8 && self.rng.chance(50) {
            // Delete an entry from an entry's history (KeePassXC's history tab).
            let with_history: Vec<EntryId> = live
                .iter()
                .copied()
                .filter(|id| db.entry(*id).is_some_and(|e| e.history.as_ref().is_some_and(|h| !h.get_entries().is_empty())))
                .collect();
            let Some(&id) = with_history.get(self.rng.below(with_history.len().max(1))) else { return };
            let t = self.tick();
            let mut e = db.entry_mut(id).unwrap();
            // KeePassXC marks the entry modified.
            e.times.last_modification = Some(t);
            let h = e.history.take().unwrap();
            let entries = h.get_entries().to_vec();
            let drop = self.rng.below(entries.len());
            let mut kept = keepass::db::History::default();
            for (i, x) in entries.iter().enumerate().rev() {
                if i != drop {
                    kept.add_entry(x.clone());
                }
            }
            e.history = Some(kept);
            let gone = entries[drop].get_password().unwrap_or("").to_owned();
            self.removed.insert(gone.clone());
            format!("dev{d}: kp delete history {} {gone}", &id.uuid().to_string()[..8])
        } else if what < 9 {
            // Delete: to the recycle bin.
            let id = live[self.rng.below(live.len())];
            let bin = match bin {
                Some(b) if db.group(b).is_some() => b,
                _ => {
                    let gid = GroupId::from_uuid(uuid::Uuid::from_bytes(irohmerge_core::ids::random_bytes()));
                    db.root_mut().add_group_with_id(gid).unwrap().name = "Recycle Bin".into();
                    db.meta.recyclebin_uuid = Some(gid.uuid());
                    db.meta.recyclebin_enabled = Some(true);
                    gid
                }
            };
            db.entry_mut(id).unwrap().move_to(bin).unwrap();
            format!("dev{d}: kp recycle {}", &id.uuid().to_string()[..8])
        } else if let Some(&id) = binned.get(self.rng.below(binned.len().max(1))) {
            // Remove from the recycle bin: gone for good, with every version of it (also
            // ones set elsewhere that this file hasn't seen yet).
            self.removed.extend(self.of_entry.get(&DocId(*id.uuid().as_bytes())).cloned().unwrap_or_default());
            db.entry_mut(id).unwrap().remove();
            // KeePassXC records what it deletes for good.
            db.deleted_objects.insert(id.uuid(), Some(t_now()));
            format!("dev{d}: kp empty {}", &id.uuid().to_string()[..8])
        } else {
            return;
        };
        save(&db, &path);
        self.devs[d].backup();
        self.note(msg);
    }

    /// An edit in the app: replaces the password without keeping the old one.
    fn app_edit(&mut self, d: usize) {
        let dev = &self.devs[d];
        let entries: Vec<DocId> = dev
            .pw
            .list()
            .unwrap()
            .into_iter()
            .filter(|id| dev.pw.read(id).unwrap().is_some_and(|i| !i.deleted && i.kind == ItemKind::Entry))
            .collect();
        if entries.is_empty() {
            return;
        }
        let id = entries[self.rng.below(entries.len())];
        let old = dev.pw.read(&id).unwrap().unwrap().fields.get(passwords::FIELD_PASSWORD).and_then(|v| v.as_str().map(str::to_owned));
        let pw = self.token();
        let changes = BTreeMap::from([(passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text(&pw, true)))]);
        self.devs[d].pw.set_fields(&id, &changes, APP).unwrap();
        self.of_entry.entry(id).or_default().insert(pw.clone());
        if let Some(old) = old {
            self.removed.insert(old);
        }
        self.note(format!("dev{d}: app edit {} -> {pw}", &id.to_hex()[..8]));
    }

    fn settle(&mut self) -> Result<(), String> {
        for round in 0..20 {
            tracing::debug!("---- settle round {round}");
            for a in 0..self.devs.len() {
                for b in 0..self.devs.len() {
                    if a != b {
                        sync(&self.devs[a], &self.devs[b], None);
                    }
                }
            }
            let mut quiet = true;
            for i in 0..self.devs.len() {
                let r = self.devs[i].reconcile().map_err(|e| format!("dev{i} reconcile: {e}"))?;
                if r != irohmerge_kdbx::Report::default() {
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
        let first = view(&self.devs[0]);
        for (i, d) in self.devs.iter().enumerate().skip(1) {
            let v = view(d);
            if v != first {
                let diff: Vec<_> = first
                    .keys()
                    .chain(v.keys())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .filter(|id| first.get(id) != v.get(id))
                    .map(|id| format!("{}: {:?} vs {:?}", &id.to_hex()[..8], first.get(id), v.get(id)))
                    .collect();
                return Err(format!("dev{i} differs from dev0:\n{}", diff.join("\n")));
            }
        }
        // Every file has exactly the live entries, with their passwords.
        for (i, d) in self.devs.iter().enumerate() {
            let db = open(&d.path);
            let in_file: BTreeMap<DocId, Option<String>> = db
                .iter_all_entries()
                .map(|e| (DocId(*e.id().uuid().as_bytes()), e.get_password().map(str::to_owned)))
                .collect();
            let live: BTreeMap<DocId, Option<String>> = first
                .iter()
                .filter(|(id, v)| !v.deleted && **id != passwords::recycle_bin())
                .filter(|(id, _)| d.pw.read(id).unwrap().is_some_and(|i| i.kind == ItemKind::Entry))
                .map(|(id, v)| (*id, v.fields.get(passwords::FIELD_PASSWORD).cloned()))
                .collect();
            if in_file != live {
                return Err(format!("dev{i}'s file doesn't match:\nfile {in_file:?}\nitems {live:?}"));
            }
        }
        let mut everywhere: BTreeSet<String> = BTreeSet::new();
        for d in &self.devs {
            for v in view(d).into_values() {
                everywhere.extend(v.fields.get(passwords::FIELD_PASSWORD).cloned());
                everywhere.extend(v.history);
            }
        }
        let lost: Vec<_> = self.written.iter().filter(|t| !self.removed.contains(*t) && !everywhere.contains(*t)).collect();
        if !lost.is_empty() {
            return Err(format!("lost passwords: {lost:?}"));
        }
        Ok(())
    }
}

fn run(seed: u64, devices: usize, steps: usize) -> Result<(), String> {
    irohmerge_core::ids::seed_random_ids(Some(seed));
    let dir = tempfile::tempdir().unwrap();
    let mut w = World {
        rng: Rng(seed),
        devs: (0..devices).map(|i| Dev::new(dir.path(), i)).collect(),
        clock: chrono::Utc::now().timestamp(),
        next_token: 0,
        written: BTreeSet::new(),
        removed: BTreeSet::new(),
        of_entry: BTreeMap::new(),
        log: vec![],
    };
    for _ in 0..steps {
        w.step();
    }
    let result = w.settle().and_then(|_| w.check());
    result.map_err(|e| {
        let mut state = String::new();
        for (i, d) in w.devs.iter().enumerate() {
            state += &format!("dev{i}:\n");
            for (id, v) in view(d) {
                state += &format!("  {} {v:?}\n", &id.to_hex()[..8]);
            }
        }
        format!("seed {seed}: {e}\n--- log ---\n{}\n--- state ---\n{state}", w.log.join("\n"))
    })
}

#[test]
fn random_histories_lose_no_password() {
    if std::env::var("SIM_LOG").is_ok() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("irohmerge_kdbx=debug,sim=debug")
            .with_ansi(false)
            .without_time()
            .with_test_writer()
            .try_init();
    }
    let seeds: Vec<u64> = match std::env::var("SIM_SEED") {
        Ok(s) => vec![s.parse().unwrap()],
        Err(_) => {
            let n: u64 = std::env::var("SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
            let start: u64 = std::env::var("SIM_START").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            (start..start + n).collect()
        }
    };
    for seed in seeds {
        if let Err(e) = run(seed, 3, 60) {
            panic!("{e}");
        }
    }
}
