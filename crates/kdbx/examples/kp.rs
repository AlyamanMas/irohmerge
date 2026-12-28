//! Edit a KeePass file the way KeePassXC does, for end-to-end tests of the bridge.
//!
//! ```text
//! kp FILE PASSWORD create                # a new, empty database (quick to open)
//! kp FILE PASSWORD list                  # uuid, password, history passwords (tab-separated)
//! kp FILE PASSWORD add TITLE PASSWORD
//! kp FILE PASSWORD edit UUID PASSWORD    # the old version goes to the entry's history
//! kp FILE PASSWORD recycle UUID          # into the recycle bin
//! kp FILE PASSWORD empty UUID            # out of the recycle bin, for good (recorded)
//! ```

use std::path::Path;

use keepass::db::{EntryId, GroupId, Value};
use keepass::{Database, DatabaseKey};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (path, password, op) = (Path::new(&args[1]), &args[2], args[3].as_str());
    let key = || DatabaseKey::new().with_password(password);
    if op == "create" {
        let mut db = Database::new();
        if let keepass::config::KdfConfig::Argon2 { version, .. } = db.config.kdf_config.clone() {
            db.config.kdf_config =
                keepass::config::KdfConfig::Argon2id { iterations: 1, memory: 1024 * 1024, parallelism: 1, version };
        }
        let mut buf = Vec::new();
        db.save(&mut buf, key()).expect("encrypt");
        std::fs::write(path, buf).expect("write");
        return;
    }
    let mut db = Database::open(&mut std::fs::File::open(path).expect("open"), key()).expect("decrypt");
    let now = chrono::Utc::now().naive_utc();
    let id = |s: &str| EntryId::from_uuid(s.parse().expect("uuid"));
    match op {
        "list" => {
            for e in db.iter_all_entries() {
                let history: Vec<String> = e
                    .history
                    .as_ref()
                    .map(|h| h.get_entries().iter().filter_map(|x| x.get_password().map(str::to_owned)).collect())
                    .unwrap_or_default();
                println!("{}\t{}\t{}", e.id().uuid(), e.get_password().unwrap_or(""), history.join(","));
            }
            return;
        }
        "add" => {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected("Title", args[4].clone());
            e.set_protected("Password", args[5].clone());
            e.times.creation = Some(now);
            e.times.last_modification = Some(now);
            println!("{}", e.id().uuid());
        }
        "edit" => {
            let mut e = db.entry_mut(id(&args[4])).expect("entry");
            let mut snapshot = (*e).clone();
            snapshot.history = None;
            e.history.get_or_insert_with(Default::default).add_entry(snapshot);
            e.fields.insert("Password".into(), Value::protected(args[5].clone()));
            e.times.last_modification = Some(now);
        }
        "recycle" => {
            let bin = match db.meta.recyclebin_uuid.map(GroupId::from_uuid).filter(|b| db.group(*b).is_some()) {
                Some(b) => b,
                None => {
                    let mut root = db.root_mut();
                    let mut g = root.add_group();
                    g.name = "Recycle Bin".into();
                    let gid = g.id();
                    db.meta.recyclebin_uuid = Some(gid.uuid());
                    db.meta.recyclebin_enabled = Some(true);
                    gid
                }
            };
            db.entry_mut(id(&args[4])).expect("entry").move_to(bin).expect("move");
        }
        "empty" => {
            let e = id(&args[4]);
            db.entry_mut(e).expect("entry").remove();
            db.deleted_objects.insert(e.uuid(), Some(now));
        }
        _ => panic!("unknown operation {op}"),
    }
    // Saved like KeePassXC: to a temporary file, then renamed over the database.
    let mut buf = Vec::new();
    db.save(&mut buf, key()).expect("encrypt");
    let tmp = path.with_extension("kdbx.tmp");
    std::fs::write(&tmp, buf).expect("write");
    std::fs::rename(&tmp, path).expect("rename");
}
