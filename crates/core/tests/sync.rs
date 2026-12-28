//! End-to-end tests: real iroh endpoints on localhost, pairing and sync.

use std::collections::BTreeMap;
use std::time::Duration;

use automerge::{ROOT, ReadDoc, transaction::Transactable};
use irohmerge_core::model::passwords::{self, ItemKind, PlainValue};
use irohmerge_core::store::Origin;
use irohmerge_core::{Collection, DocId, Node, NodeConfig};

async fn node(dir: &tempfile::TempDir, name: &str, lookup: &iroh::address_lookup::MemoryLookup) -> Node {
    let mut cfg = NodeConfig::new(dir.path().join(name), name);
    cfg.mdns = false;
    cfg.n0_discovery = false;
    cfg.test_lookup = Some(lookup.clone());
    let n = Node::start(cfg).await.unwrap();
    lookup.add_endpoint_info(n.endpoint().addr());
    n
}

async fn eventually<F: FnMut() -> bool>(what: &str, mut f: F) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn note_value(n: &Node, id: &DocId) -> Option<String> {
    n.store()
        .read(Collection::Notes, id, |d| {
            d.get(ROOT, "v").ok().flatten().and_then(|(v, _)| v.as_str().map(str::to_owned))
        })
        .ok()
        .flatten()
        .flatten()
}

fn connected(n: &Node) -> usize {
    n.status().unwrap().peers.iter().filter(|p| p.connected).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn pair_sync_and_remove() {
    let _ = tracing_subscriber_init();
    let dir = tempfile::tempdir().unwrap();
    let lookup = iroh::address_lookup::MemoryLookup::new();
    let a = node(&dir, "alpha", &lookup).await;
    let b = node(&dir, "beta", &lookup).await;

    // Data created before pairing must sync too.
    let early = DocId::random();
    b.store()
        .update(Collection::Notes, &early, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "from beta")?))
        .unwrap();

    let invite = a.invite();
    // Someone who knows the device but not the code's token can't pair, and doesn't use
    // up the code.
    let c = node(&dir, "gamma", &lookup).await;
    let guess = irohmerge_core::net::pairing::PairingCode::new(a.device_id()).to_text();
    assert!(c.join(&guess, false).await.is_err());
    assert_eq!(b.join(&invite.code, false).await.unwrap(), "alpha");
    // The code is single use.
    assert!(c.join(&invite.code, false).await.is_err());

    eventually("both connected", || connected(&a) == 1 && connected(&b) == 1).await;
    eventually("early note synced", || note_value(&a, &early).as_deref() == Some("from beta")).await;

    // Live changes.
    let id = DocId::random();
    a.store()
        .update(Collection::Notes, &id, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "hello")?))
        .unwrap();
    eventually("note synced", || note_value(&b, &id).as_deref() == Some("hello")).await;

    // Passwords only sync while both vaults are unlocked.
    a.init_vault(b"pass-a".to_vec().into()).await.unwrap();
    let pid = DocId::random();
    a.passwords().ensure(&pid, ItemKind::Entry, Origin::Local("test")).unwrap();
    let fields = BTreeMap::from([(passwords::FIELD_PASSWORD.to_owned(), Some(PlainValue::text("s3cret", true)))]);
    a.passwords().set_fields(&pid, &fields, Origin::Local("test")).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!b.store().exists(Collection::Passwords, &pid).unwrap() || b.store().list(Collection::Passwords).unwrap().is_empty());
    b.init_vault(b"pass-b".to_vec().into()).await.unwrap();
    eventually("password synced and readable", || {
        b.passwords()
            .read(&pid)
            .ok()
            .flatten()
            .and_then(|i| i.fields.get(passwords::FIELD_PASSWORD).and_then(|v| v.as_str().map(str::to_owned)))
            .as_deref()
            == Some("s3cret")
    })
    .await;

    // A device that opts out of a collection stops receiving it.
    b.set_collection_enabled(Collection::Notes, false).unwrap();
    let id2 = DocId::random();
    a.store()
        .update(Collection::Notes, &id2, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "x")?))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(note_value(&b, &id2), None);
    b.set_collection_enabled(Collection::Notes, true).unwrap();
    eventually("note synced after re-enabling", || note_value(&b, &id2).as_deref() == Some("x")).await;

    // Removing a device stops sync.
    a.remove_device(&b.device_id()).unwrap();
    eventually("disconnected", || connected(&a) == 0).await;
    let id3 = DocId::random();
    a.store()
        .update(Collection::Notes, &id3, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "secret")?))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(note_value(&b, &id3), None);

    // A removed device can't pair again; the code still works for another device.
    let invite = a.invite();
    let err = b.join(&invite.code, true).await.unwrap_err().to_string();
    assert!(err.contains("removed"), "{err}");
    assert_eq!(c.join(&invite.code, false).await.unwrap(), "alpha");

    // A device that learned it was removed still starts...
    irohmerge_core::model::group::remove_member(b.store(), &b.device_id(), Origin::Local("test")).unwrap();
    b.shutdown().await;
    drop(b);
    let b = node(&dir, "beta", &lookup).await;
    // ...and can join another group, without bringing the old group's members along.
    let d = node(&dir, "delta", &lookup).await;
    assert_eq!(b.join(&d.invite().code, true).await.unwrap(), "delta");
    eventually("connected to delta", || connected(&b) == 1 && connected(&d) == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for n in [&b, &d] {
        let mut names: Vec<_> = n.status().unwrap().peers.iter().map(|p| p.name.clone()).collect();
        names.sort();
        assert!(names == ["beta"] || names == ["delta"], "{names:?}");
    }

    a.shutdown().await;
    b.shutdown().await;
    c.shutdown().await;
    d.shutdown().await;
}

fn tracing_subscriber_init() -> Option<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init()
        .ok()
}

/// No relays, no discovery at all: pairing must work from the addresses in the QR/URI form
/// of the code, and the peers must find each other again later (also after a restart).
#[tokio::test(flavor = "multi_thread")]
async fn pair_and_reconnect_without_any_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let isolated = |name: &str| {
        let mut cfg = NodeConfig::new(dir.path().join(name), name);
        cfg.mdns = false;
        cfg.n0_discovery = false;
        cfg.relay = irohmerge_core::node::RelayConfig::Disabled;
        cfg
    };
    let a = Node::start(isolated("alpha")).await.unwrap();
    let b = Node::start(isolated("beta")).await.unwrap();
    // Wait until the endpoint knows its local addresses.
    eventually("local addresses", || a.endpoint().addr().ip_addrs().next().is_some()).await;

    let invite = a.invite();
    // The plain text code carries no addresses, so it can't work here...
    assert!(b.join(&invite.code, false).await.is_err());
    // ... but the URI (what the QR code holds) does.
    let invite = a.invite();
    b.join(&invite.uri, false).await.unwrap();
    eventually("connected", || connected(&a) == 1 && connected(&b) == 1).await;

    let id = DocId::random();
    a.store()
        .update(Collection::Notes, &id, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "offline")?))
        .unwrap();
    eventually("synced", || note_value(&b, &id).as_deref() == Some("offline")).await;

    // Restart b: it must reconnect from the addresses it remembered.
    let b_dir = dir.path().join("beta");
    b.shutdown().await;
    drop(b);
    let mut cfg = isolated("beta");
    cfg.data_dir = b_dir;
    let b = Node::start(cfg).await.unwrap();
    eventually("reconnected", || connected(&b) == 1).await;
    let st = b.status().unwrap();
    let conn = st.peers[0].connection.clone().expect("connection info");
    assert_eq!(conn.kind, irohmerge_core::node::PathKind::Direct);
    assert!(conn.remote.contains(':'), "{conn:?}");
    // Nothing changed while b was down: the devices are in sync once reconnected.
    eventually("in sync", || {
        b.status().unwrap().peers[0].sync.as_ref().is_some_and(|s| s.in_sync && s.pending_docs == 0)
    })
    .await;
    assert!(b.status().unwrap().peers[0].last_synced.is_some());

    // While disconnected, the last time seen is remembered.
    a.shutdown().await;
    eventually("disconnected", || connected(&b) == 0).await;
    let p = b.status().unwrap().peers[0].clone();
    assert!(p.connection.is_none() && p.sync.is_none());
    let seen = p.last_seen.expect("last seen");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    assert!(now - seen < 30_000, "{seen} vs {now}");
    b.shutdown().await;
}

/// A document that can't be loaded (damaged on disk) mustn't stop everything else from
/// syncing.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_document_doesnt_stop_sync() {
    let dir = tempfile::tempdir().unwrap();
    let lookup = iroh::address_lookup::MemoryLookup::new();
    let a = node(&dir, "alpha", &lookup).await;
    let b = node(&dir, "beta", &lookup).await;
    b.join(&a.invite().code, false).await.unwrap();
    eventually("connected", || connected(&a) == 1 && connected(&b) == 1).await;
    // Both have a note that is then damaged on beta's disk.
    let bad = DocId::random();
    a.store().update(Collection::Notes, &bad, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "x")?)).unwrap();
    eventually("note synced", || note_value(&b, &bad).as_deref() == Some("x")).await;
    b.shutdown().await;
    drop(b);
    {
        // The store is released once the old node's tasks have ended.
        let mut db = None;
        for _ in 0..100 {
            match redb::Database::open(dir.path().join("beta/store.redb")) {
                Ok(d) => {
                    db = Some(d);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let db = db.expect("store released");
        let tx = db.begin_write().unwrap();
        {
            let mut t = tx.open_table(redb::TableDefinition::<&str, &[u8]>::new("docs")).unwrap();
            t.insert(format!("notes/{}", bad.to_hex()).as_str(), &b"damaged"[..]).unwrap();
        }
        tx.commit().unwrap();
    }
    // A change to the damaged note, and other changes, while beta is away.
    a.store().update(Collection::Notes, &bad, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "y")?)).unwrap();
    let good = DocId::random();
    a.store().update(Collection::Notes, &good, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "fine")?)).unwrap();
    let b = node(&dir, "beta", &lookup).await;
    eventually("other notes still sync", || note_value(&b, &good).as_deref() == Some("fine")).await;
    let later = DocId::random();
    b.store().update(Collection::Notes, &later, Origin::Local("test"), |d| Ok(d.put(ROOT, "v", "back")?)).unwrap();
    eventually("and the other way", || note_value(&a, &later).as_deref() == Some("back")).await;
    a.shutdown().await;
    b.shutdown().await;
}
