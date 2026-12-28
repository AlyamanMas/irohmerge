//! TCP port forwarding between paired devices.
//!
//! A device *exposes* named services (`ssh` = `127.0.0.1:22`). Another device *forwards* a
//! local port to one of them: every TCP connection to the local port becomes an encrypted
//! stream to the exposing device, which connects to the service's target. Only exposed
//! services can be reached; a device can't be used to reach anything else on its network.
//!
//! Streams start with a request (`List` or `Open`) and a reply; after `Opened`, both sides
//! copy bytes as raw frames. An empty frame closes that direction (TCP half-close).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result, bail};
use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use super::channel::{self, Receiver, Sender};
use crate::ids::{DeviceId, format_device_id};

pub const FORWARD_ALPN: &[u8] = b"irohmerge/forward/1";
const LABEL: &str = "irohmerge v1 forward";
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    List,
    Open { service: String },
}

#[derive(Debug, Serialize, Deserialize)]
enum Reply {
    Services(Vec<String>),
    Opened,
    Error(String),
}

/// A local port forwarded to a service on another device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardSpec {
    pub device: DeviceId,
    pub service: String,
    pub listen: SocketAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardInfo {
    pub id: u64,
    pub device: String,
    pub service: String,
    /// The address actually listened on.
    pub listen: String,
    /// Kept across restarts (from the configuration).
    pub persistent: bool,
    /// Open TCP connections.
    pub connections: usize,
    /// Total connections so far.
    pub total: u64,
    /// The last problem, e.g. the device being unreachable.
    pub error: Option<String>,
}

struct Running {
    spec: ForwardSpec,
    listen: SocketAddr,
    persistent: bool,
    stats: Arc<Stats>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Stats {
    open: AtomicUsize,
    total: AtomicU64,
    error: Mutex<Option<String>>,
}

/// Opens connections to peers (provided by the node, which knows addresses and the group
/// secret).
pub trait Dialer: Send + Sync + 'static {
    fn connect(&self, peer: DeviceId) -> futures::future::BoxFuture<'_, Result<Connection>>;
    /// The group secret, for the stream encryption.
    fn secret(&self) -> Vec<u8>;
}

/// Port forwarding state of a node.
pub struct Forwards {
    /// Exposed services: name -> target (`host:port`).
    exposed: RwLock<BTreeMap<String, String>>,
    running: Mutex<BTreeMap<u64, Running>>,
    next_id: AtomicU64,
    /// One connection per peer, shared by all forwarded TCP connections. Each peer has its
    /// own lock, so connecting to one that is unreachable doesn't hold up the others.
    conns: Mutex<HashMap<DeviceId, Arc<tokio::sync::Mutex<Option<Connection>>>>>,
}

impl Forwards {
    pub fn new(exposed: BTreeMap<String, String>) -> Arc<Forwards> {
        Arc::new(Forwards {
            exposed: RwLock::new(exposed),
            running: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            conns: Mutex::new(HashMap::new()),
        })
    }

    pub fn set_exposed(&self, exposed: BTreeMap<String, String>) {
        *self.exposed.write().unwrap() = exposed;
    }

    pub fn exposed(&self) -> BTreeMap<String, String> {
        self.exposed.read().unwrap().clone()
    }

    pub fn list(&self) -> Vec<ForwardInfo> {
        self.running
            .lock()
            .unwrap()
            .iter()
            .map(|(id, r)| ForwardInfo {
                id: *id,
                device: format_device_id(&r.spec.device),
                service: r.spec.service.clone(),
                listen: r.listen.to_string(),
                persistent: r.persistent,
                connections: r.stats.open.load(Ordering::Relaxed),
                total: r.stats.total.load(Ordering::Relaxed),
                error: r.stats.error.lock().unwrap().clone(),
            })
            .collect()
    }

    pub fn specs(&self) -> Vec<(ForwardSpec, bool)> {
        self.running.lock().unwrap().values().map(|r| (r.spec.clone(), r.persistent)).collect()
    }

    /// Start listening on `spec.listen` and forward connections. Returns the forward's id.
    pub async fn add(self: &Arc<Self>, dialer: Arc<dyn Dialer>, spec: ForwardSpec, persistent: bool) -> Result<ForwardInfo> {
        if spec.service.is_empty() {
            bail!("no service name given");
        }
        let listener = TcpListener::bind(spec.listen)
            .await
            .with_context(|| format!("can't listen on {}", spec.listen))?;
        let listen = listener.local_addr()?;
        if !listen.ip().is_loopback() {
            warn!("forward of {} listens on {listen}, which other machines on the network can reach", spec.service);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let stats = Arc::new(Stats::default());
        let task = tokio::spawn(accept_loop(self.clone(), dialer, listener, spec.clone(), stats.clone()));
        info!(service = %spec.service, device = %spec.device.fmt_short(), %listen, "forwarding");
        self.running
            .lock()
            .unwrap()
            .insert(id, Running { spec, listen, persistent, stats, task });
        Ok(self.list().into_iter().find(|f| f.id == id).expect("just added"))
    }

    /// Stop a forward. Its port is free again when this returns.
    pub async fn remove(&self, id: u64) -> Result<()> {
        let r = self.running.lock().unwrap().remove(&id).context("no such forward")?;
        r.task.abort();
        let _ = r.task.await;
        Ok(())
    }

    /// Stop all forwards (persistent ones only if `persistent`).
    pub async fn remove_all(&self, persistent: bool) {
        let stopped: Vec<Running> = {
            let mut running = self.running.lock().unwrap();
            let ids: Vec<u64> = running.iter().filter(|(_, r)| persistent || !r.persistent).map(|(id, _)| *id).collect();
            ids.iter().filter_map(|id| running.remove(id)).collect()
        };
        for r in stopped {
            r.task.abort();
            let _ = r.task.await;
        }
    }

    /// Close cached connections to a peer (e.g. when it was removed).
    pub async fn forget_peer(&self, peer: &DeviceId) {
        let slot = self.conns.lock().unwrap().remove(peer);
        if let Some(c) = slot.and_then(|s| s.try_lock().ok().and_then(|mut c| c.take())) {
            c.close(0u32.into(), b"removed");
        }
    }

    /// Open a stream to `peer`, on the shared connection if it still works, else on a new one
    /// (e.g. after the peer restarted, before the old connection timed out).
    async fn open(&self, dialer: &dyn Dialer, peer: DeviceId) -> Result<(Sender, Receiver)> {
        let slot = self.conns.lock().unwrap().entry(peer).or_default().clone();
        let mut conn = slot.lock().await;
        let secret = dialer.secret();
        if let Some(c) = conn.as_ref().filter(|c| c.close_reason().is_none()) {
            match channel::open_stream(c, &secret, LABEL).await {
                Ok(s) => return Ok(s),
                Err(e) => debug!(peer = %peer.fmt_short(), "shared connection failed, reconnecting: {e:#}"),
            }
        }
        let c = dialer.connect(peer).await?;
        *conn = Some(c.clone());
        drop(conn);
        channel::open_stream(&c, &secret, LABEL).await
    }

    /// Ask a peer which services it exposes.
    pub async fn remote_services(&self, dialer: &dyn Dialer, peer: DeviceId) -> Result<Vec<String>> {
        let (mut tx, mut rx) = self.open(dialer, peer).await?;
        tx.send(&Request::List).await?;
        let reply = rx.recv::<Reply>().await?.context("the device closed the stream")?;
        let _ = tx.finish();
        match reply {
            Reply::Services(s) => Ok(s),
            Reply::Error(e) => bail!(e),
            other => bail!("unexpected {other:?}"),
        }
    }

    /// Serve forwarding streams on a connection from a group member. `allowed` is checked
    /// for every stream (the device may have been removed meanwhile).
    pub async fn serve(self: Arc<Self>, conn: Connection, secret: Vec<u8>, allowed: impl Fn() -> bool) {
        let peer = conn.remote_id();
        loop {
            match channel::accept_stream(&conn, &secret, LABEL).await {
                Ok(Some(_)) if !allowed() => {
                    conn.close(1u32.into(), b"not a member");
                    return;
                }
                Ok(Some((tx, rx))) => {
                    let this = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = this.serve_stream(tx, rx).await {
                            debug!(peer = %peer.fmt_short(), "forwarded connection: {e:#}");
                        }
                    });
                }
                Ok(None) => return,
                Err(e) => {
                    debug!(peer = %peer.fmt_short(), "forward connection: {e:#}");
                    return;
                }
            }
        }
    }

    async fn serve_stream(&self, mut tx: Sender, mut rx: Receiver) -> Result<()> {
        match rx.recv::<Request>().await?.context("empty stream")? {
            Request::List => {
                let names = self.exposed.read().unwrap().keys().cloned().collect();
                tx.send(&Reply::Services(names)).await?;
                let _ = tx.finish();
                Ok(())
            }
            Request::Open { service } => {
                let target = self.exposed.read().unwrap().get(&service).cloned();
                let Some(target) = target else {
                    tx.send(&Reply::Error(format!("the device doesn't expose a service named {service:?}"))).await?;
                    return Ok(());
                };
                let tcp = match TcpStream::connect(&target).await {
                    Ok(t) => t,
                    Err(e) => {
                        tx.send(&Reply::Error(format!("can't connect to {service} ({target}): {e}"))).await?;
                        return Ok(());
                    }
                };
                tx.send(&Reply::Opened).await?;
                debug!(%service, %target, "forwarded connection opened");
                pipe(tcp, tx, rx).await
            }
        }
    }
}

async fn accept_loop(fwd: Arc<Forwards>, dialer: Arc<dyn Dialer>, listener: TcpListener, spec: ForwardSpec, stats: Arc<Stats>) {
    loop {
        let (tcp, from) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("forward {}: accept: {e}", spec.service);
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
        };
        let (fwd, dialer, spec, stats) = (fwd.clone(), dialer.clone(), spec.clone(), stats.clone());
        tokio::spawn(async move {
            stats.open.fetch_add(1, Ordering::Relaxed);
            stats.total.fetch_add(1, Ordering::Relaxed);
            let r = async {
                let (mut tx, mut rx) = fwd.open(dialer.as_ref(), spec.device).await?;
                tx.send(&Request::Open { service: spec.service.clone() }).await?;
                match rx.recv::<Reply>().await?.context("the device closed the stream")? {
                    Reply::Opened => {}
                    Reply::Error(e) => bail!(e),
                    other => bail!("unexpected {other:?}"),
                }
                *stats.error.lock().unwrap() = None;
                pipe(tcp, tx, rx).await
            }
            .await;
            if let Err(e) = r {
                debug!(%from, service = %spec.service, "forwarded connection: {e:#}");
                *stats.error.lock().unwrap() = Some(format!("{e:#}"));
            }
            stats.open.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// Copy bytes both ways between a TCP connection and a stream until both directions closed.
async fn pipe(tcp: TcpStream, mut tx: Sender, mut rx: Receiver) -> Result<()> {
    let (mut tr, mut tw) = tcp.into_split();
    let up = async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = tr.read(&mut buf).await?;
            if n == 0 {
                tx.send_raw(&[]).await?;
                tx.finish()?;
                return anyhow::Ok(());
            }
            tx.send_raw(&buf[..n]).await?;
        }
    };
    let down = async move {
        while let Some(data) = rx.recv_raw().await? {
            if data.is_empty() {
                break;
            }
            tw.write_all(&data).await?;
        }
        tw.shutdown().await?;
        anyhow::Ok(())
    };
    // If either direction fails, dropping the other resets the stream and the socket.
    tokio::try_join!(up, down)?;
    Ok(())
}
