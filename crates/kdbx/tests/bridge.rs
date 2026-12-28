use std::collections::BTreeMap;
use std::sync::Arc;

use irohmerge_core::model::passwords::{self, ItemKind, Passwords, PlainValue};
use irohmerge_core::store::{Origin, Store};
use irohmerge_core::vault::Vault;
use irohmerge_core::{Collection, DocId};
use irohmerge_kdbx::{KdbxBridge, PASSWORD_SECRET, inject_fault_after};
use keepass::config::KdfConfig;
use keepass::db::{EntryId, GroupId, Value};
use keepass::{Database, DatabaseKey};

const REMOTE: Origin = Origin::Local("remote-sim");

struct Dev {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    pw: Arc<Passwords>,
    bridge: KdbxBridge,
    path: std::path::PathBuf,
}

fn dev() -> Dev {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db"), automerge::ActorId::random()).unwrap();
    let vault = Arc::new(Vault::new(store.clone()));
    vault.init(b"vault pass").unwrap();
    vault.store_secret(PASSWORD_SECRET, b"kdbx pass").unwrap();
    let pw = Arc::new(Passwords::new(store.clone(), vault));
    let path = dir.path().join("Passwords.kdbx");
    let bridge = KdbxBridge::new(pw.clone(), store.clone(), &path, None);
    Dev { _dir: dir, store, pw, bridge, path }
}

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password("kdbx pass")
}

fn open(path: &std::path::Path) -> Database {
    Database::open(&mut std::fs::File::open(path).unwrap(), key()).unwrap()
}

fn save(db: &Database, path: &std::path::Path) {
    let mut buf = Vec::new();
    db.save(&mut buf, key()).unwrap();
    std::fs::write(path, buf).unwrap();
}

fn cheap_db() -> Database {
    let mut db = Database::new();
    if let KdfConfig::Argon2 { version, .. } = db.config.kdf_config.clone() {
        db.config.kdf_config = KdfConfig::Argon2id { iterations: 1, memory: 1024 * 1024, parallelism: 1, version };
    }
    db
}

/// What KeePassXC does when you edit an entry: snapshot it into history, then change it.
fn keepassxc_edit(db: &mut Database, id: EntryId, field: &str, value: &str, secs_later: i64) {
    let mut e = db.entry_mut(id).unwrap();
    let mut snapshot = (*e).clone();
    snapshot.history = None;
    e.history.get_or_insert_with(Default::default).add_entry(snapshot);
    e.fields.insert(field.into(), Value::protected(value.to_owned()));
    let t = e.times.last_modification.unwrap() + chrono::Duration::seconds(secs_later);
    e.times.last_modification = Some(t);
}

fn field(d: &Dev, id: &DocId, name: &str) -> Option<String> {
    d.pw.read(id).unwrap().and_then(|i| i.fields.get(name).and_then(|v| v.as_str().map(str::to_owned)))
}

#[test]
fn import_edit_export_roundtrip() {
    let d = dev();
    // An existing database with a group, an entry and some history.
    let mut db = cheap_db();
    let gid = GroupId::new();
    let eid = EntryId::new();
    {
        let mut root = db.root_mut();
        let mut g = root.add_group_with_id(gid).unwrap();
        g.name = "Banking".into();
        let mut e = g.add_entry_with_id(eid).unwrap();
        e.set_unprotected("Title", "Bank");
        e.set_unprotected("UserName", "alice");
        e.set_protected("Password", "v1");
        e.tags = vec!["money".into()];
        e.times.last_modification = Some(chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc());
        e.add_attachment("key.txt", Value::protected(b"attached secret".to_vec()));
    }
    keepassxc_edit(&mut db, eid, "Password", "v2", 10);
    save(&db, &d.path);

    let r = d.bridge.reconcile().unwrap();
    assert!(r.imported_items >= 3, "{r:?}");
    let doc = DocId(*eid.uuid().as_bytes());
    assert_eq!(field(&d, &doc, passwords::FIELD_PASSWORD).as_deref(), Some("v2"));
    assert_eq!(field(&d, &doc, "_tags").as_deref(), Some("money"));
    let item = d.pw.read(&doc).unwrap().unwrap();
    assert_eq!(item.fields["a:key.txt"].data, b"attached secret");
    assert_eq!(item.parent, Some(DocId(*gid.uuid().as_bytes())));
    assert_eq!(item.history.len(), 1);
    assert_eq!(item.history[0].fields[passwords::FIELD_PASSWORD].as_str(), Some("v1"));

    // Nothing changes on a second round: no rewrite loops.
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // Edit in "KeePassXC".
    let mut db = open(&d.path);
    keepassxc_edit(&mut db, eid, "Password", "v3", 20);
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    assert_eq!(field(&d, &doc, passwords::FIELD_PASSWORD).as_deref(), Some("v3"));
    assert_eq!(d.pw.read(&doc).unwrap().unwrap().history.len(), 2);
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // A change arriving from another device lands in the file.
    let changes = BTreeMap::from([(passwords::FIELD_URL.to_owned(), Some(PlainValue::text("https://bank.example", false)))]);
    d.pw.set_fields(&doc, &changes, REMOTE).unwrap();
    assert!(d.bridge.reconcile().unwrap().file_written);
    let db = open(&d.path);
    let e = db.entry(eid).unwrap();
    assert_eq!(e.get_url(), Some("https://bank.example"));
    assert_eq!(e.get_password(), Some("v3"));
    assert_eq!(e.history.as_ref().unwrap().get_entries().len(), 2);
    assert_eq!(e.attachments_named().count(), 1);
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // Deleting a history entry in "KeePassXC" (which marks the entry modified) shreds it
    // in the CRDT.
    let mut db = open(&d.path);
    {
        let mut e = db.entry_mut(eid).unwrap();
        let t = e.times.last_modification.unwrap() + chrono::Duration::seconds(5);
        e.times.last_modification = Some(t);
        let mut h = e.history.take().unwrap();
        let kept: Vec<_> = h.get_entries().iter().filter(|x| x.get_password() != Some("v1")).cloned().collect();
        h = Default::default();
        for x in kept.into_iter().rev() {
            h.add_entry(x);
        }
        e.history = Some(h);
    }
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let item = d.pw.read(&doc).unwrap().unwrap();
    assert_eq!(item.history.len(), 1);
    assert_eq!(item.history[0].fields[passwords::FIELD_PASSWORD].as_str(), Some("v2"));
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // An entry that disappears from the file (deleted for good in KeePass, or an older
    // backup put back) goes to the recycle bin, and is in the file's recycle bin after.
    let mut db = open(&d.path);
    db.entry_mut(eid).unwrap().remove();
    save(&db, &d.path);
    let r = d.bridge.reconcile().unwrap();
    assert_eq!((r.recycled_items, r.deleted_items), (1, 0), "{r:?}");
    let item = d.pw.read(&doc).unwrap().unwrap();
    assert!(!item.deleted);
    assert_eq!(item.parent, Some(passwords::recycle_bin()));
    let db = open(&d.path);
    let bin = db.meta.recyclebin_uuid.expect("a recycle bin");
    assert_eq!(db.entry(eid).unwrap().parent().id().uuid(), bin);
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // Missing from the recycle bin without the file recording a deletion (an older copy
    // of the file, say): kept, and back in the bin.
    let mut db = open(&d.path);
    db.entry_mut(eid).unwrap().remove();
    save(&db, &d.path);
    let r = d.bridge.reconcile().unwrap();
    assert_eq!((r.deleted_items, r.file_written), (0, true), "{r:?}");
    assert_eq!(open(&d.path).entry(eid).unwrap().parent().id().uuid(), bin);

    // Removing it from the recycle bin (KeePass records the deletion in the file) deletes
    // it for good.
    let mut db = open(&d.path);
    db.entry_mut(eid).unwrap().remove();
    db.deleted_objects.insert(eid.uuid(), Some(chrono::Utc::now().naive_utc()));
    save(&db, &d.path);
    assert_eq!(d.bridge.reconcile().unwrap().deleted_items, 1);
    assert!(d.pw.read(&doc).unwrap().unwrap().deleted);
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());
}

/// Putting back an older copy of the database destroys nothing added since.
#[test]
fn an_older_backup_put_back_destroys_nothing() {
    let d = dev();
    let mut db = cheap_db();
    let (gid, old, new) = (GroupId::new(), EntryId::new(), EntryId::new());
    {
        let mut root = db.root_mut();
        let mut g = root.add_group_with_id(gid).unwrap();
        g.name = "Work".into();
        g.add_entry_with_id(old).unwrap().set_unprotected("Title", "Old");
    }
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let backup = std::fs::read(&d.path).unwrap();
    // Added later (in KeePassXC here; it could be on another device).
    let mut db = open(&d.path);
    {
        let mut g = db.group_mut(gid).unwrap();
        let mut e = g.add_entry_with_id(new).unwrap();
        e.set_unprotected("Title", "New");
        e.set_protected("Password", "keep me");
    }
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();

    std::fs::write(&d.path, backup).unwrap();
    let r = d.bridge.reconcile().unwrap();
    assert_eq!(r.deleted_items, 0, "{r:?}");
    let id = DocId(*new.uuid().as_bytes());
    assert_eq!(field(&d, &id, passwords::FIELD_PASSWORD).as_deref(), Some("keep me"));
    assert!(open(&d.path).entry(new).is_some());
}

#[test]
fn creates_file_and_carries_remote_items() {
    let d = dev();
    let id = DocId::random();
    let g = DocId::random();
    d.pw.ensure(&g, ItemKind::Group, REMOTE).unwrap();
    d.pw.set_fields(&g, &BTreeMap::from([(passwords::FIELD_NAME.to_owned(), Some(PlainValue::text("Work", false)))]), REMOTE)
        .unwrap();
    d.pw.ensure(&id, ItemKind::Entry, REMOTE).unwrap();
    d.pw.set_fields(
        &id,
        &BTreeMap::from([
            (passwords::FIELD_TITLE.to_owned(), Some(PlainValue::text("Mail", false))),
            (passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text("pw", true))),
        ]),
        REMOTE,
    )
    .unwrap();
    d.pw.set_meta(&id, &passwords::MetaUpdate { parent: Some(Some(g)), ..Default::default() }, REMOTE).unwrap();
    assert!(!d.path.exists());
    assert!(d.bridge.reconcile().unwrap().file_written);
    let db = open(&d.path);
    let e = db.entry(EntryId::from_uuid(uuid::Uuid::from_bytes(id.0))).unwrap();
    assert_eq!(e.get_title(), Some("Mail"));
    assert_eq!(e.parent().name, "Work");
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // A remote conflict shows up as a history entry in the file.
    d.pw.set_fields(&id, &BTreeMap::from([(passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text("new", true)))]), REMOTE)
        .unwrap();
    d.pw.preserve_conflicts(&id, REMOTE).unwrap();
    d.bridge.reconcile().unwrap();
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());

    // Wrong kdbx password: reconcile fails loudly and changes nothing.
    d.pw.vault().store_secret(PASSWORD_SECRET, b"wrong").unwrap();
    assert!(d.bridge.reconcile().is_err());
    assert!(d.store.exists(Collection::Passwords, &id).unwrap());
    assert!(!d.pw.read(&id).unwrap().unwrap().deleted);
}

/// One-off import of another database and export to a new one, without bridging either.
#[test]
fn import_and_export_files() {
    let d = dev();
    let other = d._dir.path().join("Old.kdbx");
    let mut db = cheap_db();
    let eid = EntryId::new();
    {
        let mut root = db.root_mut();
        let mut g = root.add_group();
        g.name = "Mail".into();
        let mut e = g.add_entry_with_id(eid).unwrap();
        e.set_unprotected("Title", "Mailbox");
        e.set_protected("Password", "old");
        e.times.last_modification = Some(chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc());
    }
    keepassxc_edit(&mut db, eid, "Password", "new", 10);
    let other_key = DatabaseKey::new().with_password("other pass");
    let mut buf = Vec::new();
    db.save(&mut buf, other_key).unwrap();
    std::fs::write(&other, buf).unwrap();

    assert!(irohmerge_kdbx::import_file(d.pw.clone(), d.store.clone(), &other, "wrong", None).is_err());
    let r = irohmerge_kdbx::import_file(d.pw.clone(), d.store.clone(), &other, "other pass", None).unwrap();
    assert_eq!(r.added, 1, "{r:?}");
    let doc = DocId(*eid.uuid().as_bytes());
    assert_eq!(field(&d, &doc, passwords::FIELD_PASSWORD).as_deref(), Some("new"));
    assert_eq!(d.pw.read(&doc).unwrap().unwrap().history.len(), 1);
    // Again: nothing new. The imported file isn't touched.
    let before = std::fs::read(&other).unwrap();
    let r = irohmerge_kdbx::import_file(d.pw.clone(), d.store.clone(), &other, "other pass", None).unwrap();
    assert_eq!((r.added, r.merged), (0, 0), "{r:?}");
    assert_eq!(std::fs::read(&other).unwrap(), before);

    // Export with a new password; KeePass opens it with entry and history.
    let out = d._dir.path().join("Export.kdbx");
    assert!(irohmerge_kdbx::export_file(d.pw.clone(), d.store.clone(), &out, "", None).is_err());
    assert_eq!(irohmerge_kdbx::export_file(d.pw.clone(), d.store.clone(), &out, "export pass", None).unwrap(), 1);
    let exported = Database::open(&mut std::fs::File::open(&out).unwrap(), DatabaseKey::new().with_password("export pass")).unwrap();
    let e = exported.entry(eid).unwrap();
    assert_eq!(e.get("Password"), Some("new"));
    assert_eq!(e.history.as_ref().map(|h| h.get_entries().len()), Some(1));
    assert!(exported.iter_all_groups().any(|g| g.name == "Mail"));

    // And imports into another vault.
    let d2 = dev();
    let r = irohmerge_kdbx::import_file(d2.pw.clone(), d2.store.clone(), &out, "export pass", None).unwrap();
    assert_eq!(r.added, 1, "{r:?}");
    assert_eq!(field(&d2, &doc, passwords::FIELD_PASSWORD).as_deref(), Some("new"));
    // The vault's bridged file was never involved.
    assert!(!d.path.exists());
}

/// Pointing the bridge at a different database merges it; nothing missing from it is
/// deleted. Saving keeps the file's permissions.
#[test]
fn switching_databases_deletes_nothing() {
    let d = dev();
    let id = DocId::random();
    d.pw.ensure(&id, ItemKind::Entry, REMOTE).unwrap();
    d.pw.set_fields(&id, &BTreeMap::from([(passwords::FIELD_TITLE.to_owned(), Some(PlainValue::text("Mail", false)))]), REMOTE)
        .unwrap();
    d.bridge.reconcile().unwrap();

    let other = d._dir.path().join("Other.kdbx");
    let mut db = cheap_db();
    let eid = EntryId::new();
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry_with_id(eid).unwrap();
        e.set_unprotected("Title", "Bank");
    }
    let bank = DocId(*eid.uuid().as_bytes());
    save(&db, &other);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bridge = KdbxBridge::new(d.pw.clone(), d.store.clone(), &other, None);
    let r = bridge.reconcile().unwrap();
    assert_eq!(r.deleted_items, 0);
    assert!(r.file_written);
    assert_eq!(field(&d, &id, passwords::FIELD_TITLE).as_deref(), Some("Mail"));
    assert_eq!(field(&d, &bank, passwords::FIELD_TITLE).as_deref(), Some("Bank"));
    assert!(open(&other).entry(EntryId::from_uuid(uuid::Uuid::from_bytes(id.0))).is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&other).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(bridge.reconcile().unwrap(), Default::default());

    // A symlinked database stays a symlink when written.
    #[cfg(unix)]
    {
        let link = d._dir.path().join("Linked.kdbx");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let bridge = KdbxBridge::new(d.pw.clone(), d.store.clone(), &link, None);
        d.pw.set_fields(&id, &BTreeMap::from([(passwords::FIELD_TITLE.to_owned(), Some(PlainValue::text("Mail 2", false)))]), REMOTE)
            .unwrap();
        assert!(bridge.reconcile().unwrap().file_written);
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert!(open(&other).entry(EntryId::from_uuid(uuid::Uuid::from_bytes(id.0))).unwrap().get_title() == Some("Mail 2"));
    }
}

fn history_passwords(d: &Dev, id: &DocId) -> Vec<String> {
    d.pw.read(id)
        .unwrap()
        .unwrap()
        .history
        .iter()
        .filter_map(|h| h.fields.get(passwords::FIELD_PASSWORD).and_then(|v| v.as_str()).map(str::to_owned))
        .collect()
}

/// Neither an older copy of the file nor an edit made at the same time as one elsewhere
/// destroys the newer value: it is kept in the history.
#[test]
fn replaced_values_stay_in_the_history() {
    let d = dev();
    let mut db = cheap_db();
    let eid = EntryId::new();
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry_with_id(eid).unwrap();
        e.set_unprotected("Title", "Bank");
        e.set_protected("Password", "v1");
        e.times.last_modification = Some(chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc());
    }
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let id = DocId(*eid.uuid().as_bytes());
    let backup = std::fs::read(&d.path).unwrap();

    // Changed later, then the older copy is put back. A copy the bridge has seen before is
    // recognized: nothing in it is taken, and the file is brought up to date.
    let mut db = open(&d.path);
    keepassxc_edit(&mut db, eid, "Password", "v2", 60);
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    std::fs::write(&d.path, &backup).unwrap();
    assert!(d.bridge.reconcile().unwrap().file_written);
    assert_eq!(field(&d, &id, passwords::FIELD_PASSWORD).as_deref(), Some("v2"));
    assert_eq!(open(&d.path).entry(eid).unwrap().get_password(), Some("v2"));
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());
    // One it never saw (the same content saved again elsewhere, say) is taken as an edit
    // made a while ago: v2 stays in the history.
    let mut unseen = Vec::new();
    Database::open(&mut backup.as_slice(), key()).unwrap().save(&mut unseen, key()).unwrap();
    std::fs::write(&d.path, &unseen).unwrap();
    d.bridge.reconcile().unwrap();
    assert_eq!(field(&d, &id, passwords::FIELD_PASSWORD).as_deref(), Some("v1"));
    assert!(history_passwords(&d, &id).contains(&"v2".to_owned()), "{:?}", history_passwords(&d, &id));

    // Changed on another device (v3) and in KeePassXC (v4) before the two met: v4 wins,
    // v3 stays in the history.
    d.pw.set_fields(&id, &BTreeMap::from([(passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text("v3", true)))]), REMOTE)
        .unwrap();
    let mut db = open(&d.path);
    keepassxc_edit(&mut db, eid, "Password", "v4", 3600);
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    assert_eq!(field(&d, &id, passwords::FIELD_PASSWORD).as_deref(), Some("v4"));
    assert!(history_passwords(&d, &id).contains(&"v3".to_owned()), "{:?}", history_passwords(&d, &id));
    assert_eq!(d.bridge.reconcile().unwrap(), Default::default());
}

/// Versions saved within the same second (KeePass times have whole seconds) all make it into
/// the history.
#[test]
fn history_entries_from_the_same_second_are_all_kept() {
    let d = dev();
    let mut db = cheap_db();
    let eid = EntryId::new();
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry_with_id(eid).unwrap();
        e.set_unprotected("Title", "Bank");
        e.set_protected("Password", "v1");
        e.times.last_modification = Some(chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc());
    }
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let mut db = open(&d.path);
    keepassxc_edit(&mut db, eid, "Password", "v2", 0);
    keepassxc_edit(&mut db, eid, "Password", "v3", 0);
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let id = DocId(*eid.uuid().as_bytes());
    let mut h = history_passwords(&d, &id);
    h.sort();
    assert_eq!(h, ["v1", "v2"]);
    assert_eq!(field(&d, &id, passwords::FIELD_PASSWORD).as_deref(), Some("v3"));
}

/// A value set in the app survives an older copy of the file put back, also when the
/// copy's times are later (another device's clock was ahead): it's kept in the history.
#[test]
fn an_older_copy_with_a_clock_ahead_destroys_nothing() {
    let d = dev();
    let mut db = cheap_db();
    let eid = EntryId::new();
    let ahead = chrono::Utc::now().naive_utc() + chrono::Duration::hours(1);
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry_with_id(eid).unwrap();
        e.set_unprotected("Title", "Bank");
        e.set_protected("Password", "v1");
        e.times.last_modification = Some(ahead);
    }
    let mut copy = Vec::new();
    db.save(&mut copy, key()).unwrap();
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let id = DocId(*eid.uuid().as_bytes());
    d.pw.set_fields(&id, &BTreeMap::from([(passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text("from the app", true)))]), REMOTE)
        .unwrap();
    d.bridge.reconcile().unwrap();
    // The copy was never seen by the bridge (saved elsewhere), so it can't be recognized.
    std::fs::write(&d.path, &copy).unwrap();
    d.bridge.reconcile().unwrap();
    assert!(history_passwords(&d, &id).contains(&"from the app".to_owned()), "{:?}", history_passwords(&d, &id));
}

/// Stopping right after the file is written (before that's recorded) doesn't make the next
/// round take our own write for an edit, which would undo a change made since.
#[test]
fn a_crash_after_writing_undoes_nothing() {
    let d = dev();
    let mut db = cheap_db();
    let eid = EntryId::new();
    db.root_mut().add_entry_with_id(eid).unwrap().set_protected("Password", "v1");
    save(&db, &d.path);
    d.bridge.reconcile().unwrap();
    let id = DocId(*eid.uuid().as_bytes());
    let set = |v: &str| {
        d.pw.set_fields(&id, &BTreeMap::from([(passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text(v, true)))]), REMOTE)
            .unwrap()
    };
    set("v2");
    // Find the step right after the file is written.
    for n in 1.. {
        inject_fault_after(n);
        let r = d.bridge.reconcile();
        inject_fault_after(0);
        if r.is_err() && open(&d.path).entry(eid).unwrap().get_password() == Some("v2") {
            break;
        }
        assert!(r.is_err(), "no step after the write");
    }
    set("v3");
    d.bridge.reconcile().unwrap();
    assert_eq!(field(&d, &id, passwords::FIELD_PASSWORD).as_deref(), Some("v3"));
    assert_eq!(open(&d.path).entry(eid).unwrap().get_password(), Some("v3"));
}
