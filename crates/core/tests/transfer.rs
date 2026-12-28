//! End-to-end tests of file transfer and port forwarding between paired nodes.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use irohmerge_core::net::files::{Direction, TransferState};
use irohmerge_core::net::forward::ForwardSpec;
use irohmerge_core::{Node, NodeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config(dir: &Path, name: &str, lookup: &iroh::address_lookup::MemoryLookup) -> NodeConfig {
    let mut cfg = NodeConfig::new(dir.join(name), name);
    cfg.mdns = false;
    cfg.n0_discovery = false;
    cfg.test_lookup = Some(lookup.clone());
    cfg.files_dir = Some(dir.join(format!("{name}-downloads")));
    cfg
}

async fn start(cfg: NodeConfig, lookup: &iroh::address_lookup::MemoryLookup) -> Node {
    let n = Node::start(cfg).await.unwrap();
    lookup.add_endpoint_info(n.endpoint().addr());
    n
}

async fn eventually<F: FnMut() -> bool>(what: &str, mut f: F) {
    for _ in 0..300 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn connected(n: &Node) -> bool {
    n.status().unwrap().peers.iter().any(|p| p.connected)
}

async fn pair(a: &Node, b: &Node) {
    b.join(&a.invite().code, false).await.unwrap();
    eventually("connected", || connected(a) && connected(b)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn send_files_and_folders() {
    let dir = tempfile::tempdir().unwrap();
    let lookup = iroh::address_lookup::MemoryLookup::new();
    let a = start(config(dir.path(), "alpha", &lookup), &lookup).await;
    let b = start(config(dir.path(), "beta", &lookup), &lookup).await;
    pair(&a, &b).await;

    // A file larger than one chunk, and a folder.
    let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let src = dir.path().join("src");
    std::fs::create_dir_all(src.join("album/sub")).unwrap();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    std::fs::write(src.join("album/one.txt"), "one").unwrap();
    std::fs::write(src.join("album/sub/two.txt"), "two").unwrap();

    let beta = a.resolve_device("Beta").unwrap();
    let mut events = b.subscribe_transfers();
    let n = a.send_files(&beta, &[src.join("big.bin"), src.join("album")], false).unwrap();
    assert_eq!(n, 3);

    let down = dir.path().join("beta-downloads");
    eventually("files received", || {
        b.transfers().iter().filter(|t| t.state == TransferState::Done).count() == 3
    })
    .await;
    assert_eq!(std::fs::read(down.join("big.bin")).unwrap(), big);
    assert_eq!(std::fs::read_to_string(down.join("album/one.txt")).unwrap(), "one");
    assert_eq!(std::fs::read_to_string(down.join("album/sub/two.txt")).unwrap(), "two");
    // The receiver was told.
    let ev = events.recv().await.unwrap();
    assert_eq!(ev.direction, Direction::Receive);
    eventually("sender done", || {
        let t = a.transfers();
        t.len() == 3 && t.iter().all(|t| t.state == TransferState::Done && t.direction == Direction::Send)
    })
    .await;

    // Sending the same name again doesn't overwrite.
    a.send_files(&beta, &[src.join("album/one.txt")], false).unwrap();
    eventually("renamed copy", || down.join("one.txt").exists()).await;
    a.send_files(&beta, &[src.join("album/one.txt")], false).unwrap();
    eventually("renamed copy", || down.join("one (1).txt").exists()).await;
    // No partial files are left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&down)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(leftovers.is_empty());

    // A file that can't be saved (a file is in the way of its folder) fails for good
    // instead of being sent again and again.
    std::fs::write(down.join("blocked"), "in the way").unwrap();
    std::fs::create_dir_all(src.join("blocked")).unwrap();
    std::fs::write(src.join("blocked/a.txt"), "a").unwrap();
    a.send_files(&beta, &[src.join("blocked")], false).unwrap();
    eventually("sender gives up", || {
        a.transfers().iter().any(|t| t.state == TransferState::Failed && t.error.as_deref().is_some_and(|e| e.contains("can't save")))
    })
    .await;

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_wait_for_offline_devices_and_can_be_refused() {
    let dir = tempfile::tempdir().unwrap();
    let lookup = iroh::address_lookup::MemoryLookup::new();
    let a = start(config(dir.path(), "alpha", &lookup), &lookup).await;
    let b = start(config(dir.path(), "beta", &lookup), &lookup).await;
    pair(&a, &b).await;
    let beta = a.resolve_device("beta").unwrap();
    b.shutdown().await;
    drop(b);
    eventually("disconnected", || !connected(&a)).await;

    // Queued while beta is offline, and kept across a restart of alpha.
    let file = dir.path().join("note.txt");
    std::fs::write(&file, "queued").unwrap();
    a.send_files(&beta, std::slice::from_ref(&file), false).unwrap();
    let cancelled = dir.path().join("cancel.txt");
    std::fs::write(&cancelled, "never").unwrap();
    a.send_files(&beta, std::slice::from_ref(&cancelled), false).unwrap();
    let id = a.transfers().iter().find(|t| t.name == "cancel.txt").unwrap().id.clone();
    a.cancel_transfer(&id).unwrap();
    a.shutdown().await;
    drop(a);
    let a = start(config(dir.path(), "alpha", &lookup), &lookup).await;
    let queued = a.transfers();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].state, TransferState::Queued);

    let b = start(config(dir.path(), "beta", &lookup), &lookup).await;
    let down = dir.path().join("beta-downloads");
    eventually("queued file arrives", || down.join("note.txt").exists()).await;
    assert_eq!(std::fs::read_to_string(down.join("note.txt")).unwrap(), "queued");
    assert!(!down.join("cancel.txt").exists());

    // A device that doesn't accept files refuses them; the sender gives up.
    b.set_files_dir(None);
    a.send_files(&beta, std::slice::from_ref(&file), false).unwrap();
    eventually("refused", || {
        a.transfers().iter().any(|t| t.state == TransferState::Failed && t.error.as_deref().is_some_and(|e| e.contains("doesn't accept")))
    })
    .await;

    // A folder that can't be written: refused with the reason, not retried forever.
    let blocker = dir.path().join("not-a-dir");
    std::fs::write(&blocker, "").unwrap();
    b.set_files_dir(Some(blocker.join("sub")));
    let n = a.transfers().len();
    a.send_files(&beta, std::slice::from_ref(&file), false).unwrap();
    eventually("refused for the folder", || {
        a.transfers().len() > n
            && a.transfers().iter().any(|t| t.state == TransferState::Failed && t.error.as_deref().is_some_and(|e| e.contains("can't save")))
    })
    .await;

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forward_ports_to_exposed_services() {
    let dir = tempfile::tempdir().unwrap();
    let lookup = iroh::address_lookup::MemoryLookup::new();

    // An echo server on beta's side.
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let a = start(config(dir.path(), "alpha", &lookup), &lookup).await;
    let mut cfg = config(dir.path(), "beta", &lookup);
    cfg.exposed = BTreeMap::from([("echo".to_owned(), echo_addr.to_string())]);
    let b = start(cfg, &lookup).await;
    pair(&a, &b).await;
    let beta = a.resolve_device("beta").unwrap();

    assert_eq!(a.remote_services(&beta).await.unwrap(), vec!["echo".to_owned()]);

    let fwd = a
        .add_forward(ForwardSpec { device: beta, service: "echo".into(), listen: "127.0.0.1:0".parse().unwrap() }, false)
        .await
        .unwrap();
    let mut s = tokio::net::TcpStream::connect(&fwd.listen).await.unwrap();
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    let (mut r, mut w) = s.split();
    let (_, got) = tokio::join!(
        async {
            w.write_all(&payload).await.unwrap();
            w.shutdown().await.unwrap();
        },
        async {
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            got
        }
    );
    assert_eq!(got, payload);
    assert_eq!(a.forwards()[0].total, 1);

    // Services that aren't exposed can't be reached.
    let bad = a
        .add_forward(ForwardSpec { device: beta, service: "ssh".into(), listen: "127.0.0.1:0".parse().unwrap() }, false)
        .await
        .unwrap();
    let mut s = tokio::net::TcpStream::connect(&bad.listen).await.unwrap();
    let mut buf = Vec::new();
    // The connection is closed without data.
    let _ = s.read_to_end(&mut buf).await;
    assert!(buf.is_empty());
    eventually("error reported", || {
        a.forwards().iter().any(|f| f.id == bad.id && f.error.as_deref().is_some_and(|e| e.contains("doesn't expose")))
    })
    .await;

    a.remove_forward(fwd.id).await.unwrap();
    assert!(tokio::net::TcpStream::connect(&fwd.listen).await.is_err());

    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_an_interrupted_download_refuses_the_retry() {
    let dir = tempfile::tempdir().unwrap();
    let lookup = iroh::address_lookup::MemoryLookup::new();
    let a = start(config(dir.path(), "alpha", &lookup), &lookup).await;
    let b = start(config(dir.path(), "beta", &lookup), &lookup).await;
    pair(&a, &b).await;
    let beta = a.resolve_device("beta").unwrap();

    let file = dir.path().join("large.bin");
    std::fs::write(&file, vec![7u8; 400_000_000]).unwrap();
    a.send_files(&beta, std::slice::from_ref(&file), false).unwrap();
    eventually("download started", || b.transfers().iter().any(|t| t.transferred > 0)).await;
    // The sender goes away mid-transfer: the download is interrupted, and cancelled here.
    a.shutdown().await;
    drop(a);
    eventually("interrupted", || b.transfers().iter().any(|t| t.state == TransferState::Failed)).await;
    let id = b.transfers()[0].id.clone();
    b.cancel_transfer(&id).unwrap();
    assert_eq!(b.transfers()[0].state, TransferState::Cancelled);

    // The sender retries after a restart and is refused; nothing is saved.
    let a = start(config(dir.path(), "alpha", &lookup), &lookup).await;
    eventually("sender gives up", || {
        a.transfers().iter().any(|t| t.state == TransferState::Failed && t.error.as_deref().is_some_and(|e| e.contains("cancelled")))
    })
    .await;
    let down = dir.path().join("beta-downloads");
    let left: Vec<_> = std::fs::read_dir(&down).map(|d| d.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
    assert!(left.is_empty(), "{left:?}");
    a.shutdown().await;
    b.shutdown().await;
}
