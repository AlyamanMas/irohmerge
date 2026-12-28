//! A running irohmerge node: the iroh endpoint, sync sessions with paired devices, pairing,
//! and the local store and vault.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, RelayMode, RelayUrl};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tracing::{debug, info, warn};

use crate::crypto::SecretKey32;
use crate::ids::{Collection, DeviceId, format_device_id};
use crate::model::group;
use crate::model::passwords::Passwords;
use crate::net::files::{FILES_ALPN, Files, TransferInfo};
use crate::net::forward::{FORWARD_ALPN, ForwardInfo, ForwardSpec, Forwards};
use crate::net::pairing::{self, GroupGrant, Invite, PAIR_ALPN};
use crate::net::sync::{self, PeerInfo, SYNC_ALPN, SyncContext};
use crate::store::{Origin, Store};
use crate::vault::Vault;

const NODE_TABLE: &str = "node";
const GROUP_SECRET: &str = "group-secret";
const ORIGIN: Origin = Origin::Local("node");
const ADDRS_TABLE: &str = "peer-addrs";
/// When each peer was last connected / last fully in sync (Unix ms, big endian), keyed
/// like [`ADDRS_TABLE`].
const SEEN_TABLE: &str = "peer-seen";
const SYNCED_TABLE: &str = "peer-synced";

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn peer_key(id: &DeviceId) -> String {
    data_encoding::HEXLOWER.encode(id.as_bytes())
}

/// A device id in the hex form used as key of [`ADDRS_TABLE`].
struct DocIdHex(DeviceId);

impl std::str::FromStr for DocIdHex {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let b: [u8; 32] = data_encoding::HEXLOWER
            .decode(s.as_bytes())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad id"))?;
        Ok(DocIdHex(DeviceId::from_bytes(&b)?))
    }
}

fn addr_from_strings(id: DeviceId, addrs: &[String]) -> iroh::EndpointAddr {
    iroh::EndpointAddr::new(id).with_addrs(addrs.iter().filter_map(|a| match a.split_once(' ') {
        Some(("ip", v)) => v.parse().ok().map(iroh::TransportAddr::Ip),
        Some(("relay", v)) => v.parse().ok().map(iroh::TransportAddr::Relay),
        _ => None,
    }))
}

/// How to reach relays.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "mode", content = "urls")]
pub enum RelayConfig {
    /// iroh's public relays (operated by n0).
    #[default]
    Default,
    /// Self-hosted relays.
    Custom(Vec<String>),
    /// No relays: only direct connections (LAN, or public addresses).
    Disabled,
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub device_name: String,
    pub relay: RelayConfig,
    /// Discover peers on the local network with mDNS.
    pub mdns: bool,
    /// Fixed UDP port to listen on (random if `None`). Needed for direct connections
    /// without relays when a firewall drops unsolicited packets: open this port.
    pub port: Option<u16>,
    /// Use n0's DNS/pkarr service to publish and look up device addresses. Needed to find
    /// peers outside the LAN.
    pub n0_discovery: bool,
    /// User collections this device carries.
    pub collections: BTreeSet<Collection>,
    /// Where files received from other devices are saved (`None`: refuse files).
    pub files_dir: Option<PathBuf>,
    /// Services other devices may forward ports to: name -> `host:port`.
    pub exposed: BTreeMap<String, String>,
    /// For tests: an in-memory address book shared by nodes, replacing all other discovery.
    pub test_lookup: Option<iroh::address_lookup::MemoryLookup>,
}

impl NodeConfig {
    pub fn new(data_dir: impl Into<PathBuf>, device_name: impl Into<String>) -> Self {
        NodeConfig {
            data_dir: data_dir.into(),
            device_name: device_name.into(),
            relay: RelayConfig::Default,
            mdns: true,
            port: None,
            n0_discovery: true,
            collections: Collection::USER.into_iter().collect(),
            files_dir: None,
            exposed: BTreeMap::new(),
            test_lookup: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultStatus {
    NotSetUp,
    Locked,
    Unlocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub id: String,
    pub name: String,
    pub connected: bool,
    pub removed: bool,
    /// Collections the peer carries (known while connected).
    pub collections: Option<BTreeSet<Collection>>,
    /// The current connection, if connected.
    pub connection: Option<ConnectionInfo>,
    /// Sync progress, if connected.
    pub sync: Option<SyncProgress>,
    /// When the device was last connected (Unix ms; now if connected).
    pub last_seen: Option<u64>,
    /// When the two devices were last known to be fully in sync (Unix ms).
    pub last_synced: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathKind {
    /// Directly over UDP (LAN, or through the NAT after hole punching).
    Direct,
    /// Through a relay server, because no direct path works (yet).
    Relay,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    /// The path currently used.
    pub kind: PathKind,
    /// The peer's address on that path (IP:port, or the relay's URL).
    pub remote: String,
    pub rtt_ms: u32,
    /// Other open paths, e.g. a relay path kept as fallback for a direct one.
    pub other_paths: Vec<String>,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    /// When this connection was established (Unix ms).
    pub since: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncProgress {
    /// All shared documents are the same on both devices.
    pub in_sync: bool,
    /// Documents currently being reconciled.
    pub pending_docs: usize,
    /// When a change was last exchanged in this connection (Unix ms).
    pub last_change: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub device_id: String,
    pub device_name: String,
    pub vault: VaultStatus,
    pub collections: BTreeSet<Collection>,
    pub peers: Vec<PeerStatus>,
}

/// A pairing invitation as shown to the user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteInfo {
    pub code: String,
    pub uri: String,
    pub expires_in_secs: u64,
}

struct SessionEntry {
    id: u64,
    conn: Connection,
    /// Whether this connection was dialed by the device with the smaller id. When both
    /// devices dial each other at once, that connection wins.
    preferred: bool,
    info: watch::Receiver<Option<PeerInfo>>,
    since: SystemTime,
}

struct Inner {
    cfg: NodeConfig,
    endpoint: Endpoint,
    store: Arc<Store>,
    passwords: Arc<Passwords>,
    enabled: Mutex<BTreeSet<Collection>>,
    collections_tx: watch::Sender<BTreeSet<Collection>>,
    group_secret: RwLock<SecretKey32>,
    /// Bumped when joining another group (see `SyncContext::group_generation`).
    group_generation: Arc<AtomicU64>,
    sessions: Mutex<HashMap<DeviceId, SessionEntry>>,
    dialing: Mutex<HashSet<DeviceId>>,
    backoff: Mutex<HashMap<DeviceId, (Instant, u32)>>,
    invite: Mutex<Option<Invite>>,
    kick: Notify,
    next_session: AtomicU64,
    /// Addresses of paired devices learned from pairing and from connections, so they can
    /// be reached even without any discovery service.
    book: iroh::address_lookup::MemoryLookup,
    files: Arc<Files>,
    forwards: Arc<Forwards>,
}

pub struct Node {
    inner: Arc<Inner>,
    router: Router,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn load_or_create_device_key(dir: &Path) -> Result<iroh::SecretKey> {
    let path = dir.join("device.key");
    if let Ok(bytes) = std::fs::read(&path) {
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .with_context(|| format!("{} is corrupt", path.display()))?;
        return Ok(iroh::SecretKey::from_bytes(&arr));
    }
    let key = iroh::SecretKey::generate();
    write_private(&path, &key.to_bytes())?;
    Ok(key)
}

/// Write a file readable only by the current user.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl Node {
    pub async fn start(cfg: NodeConfig) -> Result<Node> {
        std::fs::create_dir_all(&cfg.data_dir)
            .with_context(|| format!("creating {}", cfg.data_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg.data_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let secret_key = load_or_create_device_key(&cfg.data_dir)?;
        let me = secret_key.public();
        let store = Store::open(&cfg.data_dir.join("store.redb"), Store::actor_for(&me))?;
        let vault = Arc::new(Vault::new(store.clone()));
        let passwords = Arc::new(Passwords::new(store.clone(), vault));

        let group_secret = match store.kv_get(NODE_TABLE, GROUP_SECRET)? {
            Some(b) => SecretKey32::from_slice(&b).context("corrupt group secret")?,
            None => {
                let s = SecretKey32::random();
                store.kv_put(NODE_TABLE, GROUP_SECRET, s.as_bytes())?;
                s
            }
        };
        if group::member(&store, &me)?.is_some_and(|m| m.removed) {
            // Still start, so local data stays usable; the device can join a group again.
            warn!("this device was removed from its group");
        } else {
            group::add_member(&store, &me, &cfg.device_name, ORIGIN)?;
        }

        let book = iroh::address_lookup::MemoryLookup::new();
        for (key, value) in store.kv_scan(ADDRS_TABLE, "")? {
            if let (Ok(id), Ok(addrs)) = (key.parse::<DocIdHex>(), postcard::from_bytes::<Vec<String>>(&value)) {
                book.add_endpoint_info(addr_from_strings(id.0, &addrs));
            }
        }
        let files = Files::new(store.clone(), cfg.files_dir.clone())?;
        let forwards = Forwards::new(cfg.exposed.clone());
        let endpoint = build_endpoint(&cfg, secret_key, &book).await?;
        info!(device = %format_device_id(&me), "node started");

        let enabled: BTreeSet<_> = cfg.collections.iter().copied().filter(|c| *c != Collection::Group).collect();
        let (collections_tx, _) = watch::channel(BTreeSet::new());
        let inner = Arc::new(Inner {
            endpoint: endpoint.clone(),
            store,
            passwords,
            enabled: Mutex::new(enabled),
            collections_tx,
            group_secret: RwLock::new(group_secret),
            group_generation: Arc::new(AtomicU64::new(0)),
            sessions: Mutex::new(HashMap::new()),
            dialing: Mutex::new(HashSet::new()),
            backoff: Mutex::new(HashMap::new()),
            invite: Mutex::new(None),
            kick: Notify::new(),
            next_session: AtomicU64::new(1),
            book,
            files,
            forwards,
            cfg,
        });
        inner.refresh_collections();

        let router = Router::builder(endpoint)
            .accept(SYNC_ALPN, SyncHandler(inner.clone()))
            .accept(PAIR_ALPN, PairHandler(inner.clone()))
            .accept(FILES_ALPN, FilesHandler(inner.clone()))
            .accept(FORWARD_ALPN, ForwardHandler(inner.clone()))
            .spawn();

        let tasks = vec![
            tokio::spawn(dial_loop(inner.clone())),
            tokio::spawn(maintenance_loop(inner.clone())),
            tokio::spawn(files_loop(inner.clone())),
        ];
        Ok(Node { inner, router, tasks })
    }

    pub fn device_id(&self) -> DeviceId {
        self.inner.endpoint.id()
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.inner.store
    }

    pub fn passwords(&self) -> &Arc<Passwords> {
        &self.inner.passwords
    }

    pub fn vault(&self) -> &Arc<Vault> {
        self.inner.passwords.vault()
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    /// Collections this device currently syncs (changes when the vault locks/unlocks or a
    /// collection is toggled).
    pub fn watch_collections(&self) -> watch::Receiver<BTreeSet<Collection>> {
        self.inner.collections_tx.subscribe()
    }

    pub fn enabled_collections(&self) -> BTreeSet<Collection> {
        self.inner.enabled.lock().unwrap().clone()
    }

    pub fn set_collection_enabled(&self, c: Collection, enabled: bool) -> Result<()> {
        if c == Collection::Group {
            bail!("the group collection can't be disabled");
        }
        {
            let mut e = self.inner.enabled.lock().unwrap();
            if enabled {
                e.insert(c);
            } else {
                e.remove(&c);
            }
        }
        self.inner.refresh_collections();
        Ok(())
    }

    // ---- vault ----

    pub fn vault_status(&self) -> Result<VaultStatus> {
        let v = self.vault();
        Ok(if !v.is_initialized()? {
            VaultStatus::NotSetUp
        } else if v.is_unlocked() {
            VaultStatus::Unlocked
        } else {
            VaultStatus::Locked
        })
    }

    /// Set up the password vault. Argon2id is deliberately slow, so this runs on a blocking
    /// thread.
    pub async fn init_vault(&self, passphrase: zeroize::Zeroizing<Vec<u8>>) -> Result<()> {
        let vault = self.vault().clone();
        tokio::task::spawn_blocking(move || vault.init(&passphrase)).await??;
        self.inner.refresh_collections();
        Ok(())
    }

    pub async fn unlock(&self, passphrase: zeroize::Zeroizing<Vec<u8>>) -> Result<()> {
        let vault = self.vault().clone();
        tokio::task::spawn_blocking(move || vault.unlock(&passphrase)).await??;
        self.inner.refresh_collections();
        Ok(())
    }

    pub async fn change_passphrase(&self, old: zeroize::Zeroizing<Vec<u8>>, new: zeroize::Zeroizing<Vec<u8>>) -> Result<()> {
        let vault = self.vault().clone();
        tokio::task::spawn_blocking(move || vault.change_passphrase(&old, &new)).await??;
        Ok(())
    }

    pub fn unlock_with_key(&self, key: SecretKey32) -> Result<()> {
        self.vault().unlock_with_key(key)?;
        self.inner.refresh_collections();
        Ok(())
    }

    pub fn lock(&self) {
        self.vault().lock();
        self.inner.refresh_collections();
    }

    // ---- pairing ----

    /// Create a new pairing invitation, replacing any previous one.
    pub fn invite(&self) -> InviteInfo {
        let invite = Invite::new(self.device_id());
        let info = InviteInfo {
            code: invite.code.to_text(),
            uri: {
                let addr = self.inner.endpoint.addr();
                // Prefer non-loopback addresses and keep the QR code small.
                let mut ips: Vec<std::net::SocketAddr> = addr.ip_addrs().copied().filter(|a| !a.ip().is_loopback()).collect();
                if ips.is_empty() {
                    // Only loopback (e.g. a sandbox): still useful for devices on this host.
                    ips = addr.ip_addrs().copied().collect();
                }
                ips.truncate(6);
                let relays: Vec<String> = addr.relay_urls().map(|r| r.to_string()).collect();
                invite.code.to_uri(&ips, &relays)
            },
            expires_in_secs: pairing::INVITE_TTL.as_secs(),
        };
        *self.inner.invite.lock().unwrap() = Some(invite);
        info
    }

    pub fn cancel_invite(&self) {
        *self.inner.invite.lock().unwrap() = None;
    }

    /// Join the group of the device that showed `code`. Fails if this device already has
    /// other paired devices, unless `force` is set (it then leaves its current group).
    pub async fn join(&self, code: &str, force: bool) -> Result<String> {
        let invitation = pairing::Invitation::parse(code)?;
        let code = invitation.code.clone();
        let me = self.device_id();
        if code.inviter == me {
            bail!("that is this device's own pairing code");
        }
        let others = group::members(&self.inner.store)?
            .into_iter()
            .filter(|m| m.id != me && !m.removed)
            .count();
        if others > 0 && !force {
            bail!(
                "this device is already paired with {others} other device(s); joining another group would disconnect it from them (use force to do it anyway)"
            );
        }
        let conn = self
            .inner
            .endpoint
            .connect(
                iroh::EndpointAddr::new(code.inviter)
                    .with_addrs(invitation.addrs.iter().map(|a| iroh::TransportAddr::Ip(*a)))
                    .with_addrs(invitation.relays.iter().filter_map(|r| r.parse().ok()).map(iroh::TransportAddr::Relay)),
                PAIR_ALPN,
            )
            .await
            .context("could not reach the other device")?;
        let grant = match pairing::join(&conn, &code, &self.inner.cfg.device_name).await {
            Ok(g) => g,
            Err(e) => {
                if let Some(iroh::endpoint::ConnectionError::ApplicationClosed(c)) = conn.close_reason()
                    && &c.reason[..] == REMOVED_REASON
                {
                    bail!("this device was removed from that group and can't join it again (reset irohmerge on this device to pair it as a new one)");
                }
                return Err(e);
            }
        };
        self.inner.remember_addrs(&conn);
        conn.close(0u32.into(), b"paired");

        let secret = SecretKey32(grant.group_secret);
        // Sessions with the old group stop changing anything from here on.
        self.inner.group_generation.fetch_add(1, Ordering::SeqCst);
        self.inner.store.kv_put(NODE_TABLE, GROUP_SECRET, secret.as_bytes())?;
        *self.inner.group_secret.write().unwrap() = secret;
        // Sessions with our old group can't continue with the new secret.
        for (_, s) in self.inner.sessions.lock().unwrap().drain() {
            s.conn.close(0u32.into(), b"left group");
        }
        // Forget the old group's members (and whether this device was removed from it), so
        // they aren't merged into the new group's list.
        // (A session of the old group may have been applying a change just as it was told
        // to stop: then do it again.)
        for attempt in 0.. {
            self.inner.store.purge_local(Collection::Group, &group::group_doc())?;
            match group::add_member(&self.inner.store, &me, &self.inner.cfg.device_name, ORIGIN) {
                Ok(()) => break,
                Err(e) if attempt < 5 => {
                    debug!("joining: {e:#}; again");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(e),
            }
        }
        group::add_member(&self.inner.store, &code.inviter, &grant.inviter_name, ORIGIN)?;
        for (id, name) in &grant.members {
            if *id != me {
                let _ = group::add_member(&self.inner.store, id, name, ORIGIN);
            }
        }
        self.inner.backoff.lock().unwrap().clear();
        self.inner.kick.notify_one();
        info!(inviter = %grant.inviter_name, "joined group");
        Ok(grant.inviter_name.clone())
    }

    /// Permanently remove a device from the group.
    pub fn remove_device(&self, id: &DeviceId) -> Result<()> {
        if *id == self.device_id() {
            bail!("can't remove this device itself");
        }
        group::remove_member(&self.inner.store, id, ORIGIN)?;
        if let Some(s) = self.inner.sessions.lock().unwrap().remove(id) {
            s.conn.close(0u32.into(), b"removed");
        }
        Ok(())
    }

    /// Find a paired device by id or by (unique, case-insensitive) name.
    pub fn resolve_device(&self, query: &str) -> Result<DeviceId> {
        let me = self.device_id();
        let members: Vec<_> = group::members(&self.inner.store)?
            .into_iter()
            .filter(|m| !m.removed && m.id != me)
            .collect();
        if let Ok(id) = crate::ids::parse_device_id(query) {
            if members.iter().any(|m| m.id == id) {
                return Ok(id);
            }
            bail!("{query} is not a paired device");
        }
        let q = query.trim().to_lowercase();
        let found: Vec<_> = members.iter().filter(|m| m.name.to_lowercase() == q).collect();
        match found.as_slice() {
            [m] => Ok(m.id),
            [] => bail!("no paired device named {query:?}"),
            _ => bail!("several devices are named {query:?}; use the device id"),
        }
    }

    // ---- files ----

    /// Queue files or folders to send to a paired device. They are sent when it is
    /// connected, also after restarts. `delete_after`: the paths are temporary copies to
    /// delete once sent.
    pub fn send_files(&self, peer: &DeviceId, paths: &[PathBuf], delete_after: bool) -> Result<usize> {
        if !group::is_active_member(&self.inner.store, peer)? || *peer == self.device_id() {
            bail!("not a paired device");
        }
        self.inner.files.enqueue(peer, paths, delete_after)
    }

    pub fn transfers(&self) -> Vec<TransferInfo> {
        self.inner.files.list()
    }

    pub fn cancel_transfer(&self, id: &str) -> Result<()> {
        self.inner.files.cancel(id)
    }

    pub fn clear_transfers(&self) {
        self.inner.files.clear_finished()
    }

    /// Transfers that started, finished or failed.
    pub fn subscribe_transfers(&self) -> tokio::sync::broadcast::Receiver<TransferInfo> {
        self.inner.files.subscribe()
    }

    pub fn files_dir(&self) -> Option<PathBuf> {
        self.inner.files.dir()
    }

    pub fn set_files_dir(&self, dir: Option<PathBuf>) {
        self.inner.files.set_dir(dir)
    }

    // ---- port forwarding ----

    pub fn exposed(&self) -> BTreeMap<String, String> {
        self.inner.forwards.exposed()
    }

    pub fn set_exposed(&self, exposed: BTreeMap<String, String>) {
        self.inner.forwards.set_exposed(exposed)
    }

    /// The services a paired device exposes (it must be reachable).
    pub async fn remote_services(&self, peer: &DeviceId) -> Result<Vec<String>> {
        self.inner.forwards.remote_services(&self.dialer(), *peer).await
    }

    /// Forward a local port to a service of a paired device.
    pub async fn add_forward(&self, spec: ForwardSpec, persistent: bool) -> Result<ForwardInfo> {
        if !group::is_active_member(&self.inner.store, &spec.device)? || spec.device == self.device_id() {
            bail!("not a paired device");
        }
        self.inner.forwards.add(Arc::new(self.dialer()), spec, persistent).await
    }

    pub async fn remove_forward(&self, id: u64) -> Result<()> {
        self.inner.forwards.remove(id).await
    }

    pub fn forwards(&self) -> Vec<ForwardInfo> {
        self.inner.forwards.list()
    }

    /// The running forwards and whether each is persistent.
    pub fn forward_specs(&self) -> Vec<(ForwardSpec, bool)> {
        self.inner.forwards.specs()
    }

    /// Stop forwards; with `persistent` false only those added at runtime.
    pub async fn remove_forwards(&self, persistent: bool) {
        self.inner.forwards.remove_all(persistent).await
    }

    fn dialer(&self) -> NodeDialer {
        NodeDialer(Arc::downgrade(&self.inner))
    }

    pub fn rename(&self, name: &str) -> Result<()> {
        group::add_member(&self.inner.store, &self.device_id(), name, ORIGIN)
    }

    /// Try to connect to all peers now instead of waiting for the next retry.
    pub fn sync_now(&self) {
        self.inner.backoff.lock().unwrap().clear();
        self.inner.kick.notify_one();
    }

    pub fn status(&self) -> Result<Status> {
        let me = self.device_id();
        let sessions = self.inner.sessions.lock().unwrap();
        let mut peers = Vec::new();
        for m in group::members(&self.inner.store)? {
            if m.id == me {
                continue;
            }
            let session = sessions.get(&m.id).filter(|s| s.conn.close_reason().is_none());
            let info = session.and_then(|s| s.info.borrow().clone());
            let connected = info.is_some();
            let stored = |table| {
                self.inner
                    .store
                    .kv_get(table, &peer_key(&m.id))
                    .ok()
                    .flatten()
                    .and_then(|b| Some(u64::from_be_bytes(b.try_into().ok()?)))
            };
            peers.push(PeerStatus {
                id: format_device_id(&m.id),
                name: info.as_ref().map(|i| i.name.clone()).unwrap_or(m.name),
                connection: session.filter(|_| connected).and_then(connection_info),
                sync: info.as_ref().map(|i| SyncProgress {
                    in_sync: i.in_sync(),
                    pending_docs: i.pending_docs,
                    last_change: i.last_change.map(unix_ms),
                }),
                last_seen: if connected { Some(unix_ms(SystemTime::now())) } else { stored(SEEN_TABLE) },
                last_synced: if info.as_ref().is_some_and(|i| i.in_sync()) {
                    Some(unix_ms(SystemTime::now()))
                } else {
                    stored(SYNCED_TABLE)
                },
                connected,
                removed: m.removed,
                collections: info.map(|i| i.collections),
            });
        }
        Ok(Status {
            device_id: format_device_id(&me),
            device_name: self.inner.cfg.device_name.clone(),
            vault: self.vault_status()?,
            collections: self.enabled_collections(),
            peers,
        })
    }

    pub async fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
        self.inner.forwards.remove_all(true).await;
        if let Err(e) = self.router.shutdown().await {
            warn!("router shutdown: {e}");
        }
    }
}

fn connection_info(s: &SessionEntry) -> Option<ConnectionInfo> {
    let paths = s.conn.paths();
    let selected = paths.iter().find(|p| p.is_selected())?;
    let describe = |a: &iroh::TransportAddr| match a {
        iroh::TransportAddr::Ip(ip) => ip.to_string(),
        iroh::TransportAddr::Relay(r) => r.to_string(),
        other => format!("{other:?}"),
    };
    let stats = s.conn.stats();
    Some(ConnectionInfo {
        kind: if selected.is_ip() { PathKind::Direct } else { PathKind::Relay },
        remote: describe(selected.remote_addr()),
        rtt_ms: selected.rtt().as_millis().min(u32::MAX as u128) as u32,
        other_paths: paths.iter().filter(|p| !p.is_selected()).map(|p| describe(p.remote_addr())).collect(),
        sent_bytes: stats.udp_tx.bytes,
        received_bytes: stats.udp_rx.bytes,
        since: unix_ms(s.since),
    })
}

async fn build_endpoint(cfg: &NodeConfig, secret_key: iroh::SecretKey, book: &iroh::address_lookup::MemoryLookup) -> Result<Endpoint> {
    let mut b = if cfg.test_lookup.is_some() {
        Endpoint::builder(presets::Minimal)
    } else if cfg.n0_discovery {
        Endpoint::builder(presets::N0)
    } else {
        Endpoint::builder(presets::Minimal)
    };
    b = b
        .secret_key(secret_key)
        .alpns(vec![SYNC_ALPN.to_vec(), PAIR_ALPN.to_vec(), FILES_ALPN.to_vec(), FORWARD_ALPN.to_vec()])
        .address_lookup(book.clone());
    if let Some(port) = cfg.port {
        b = b
            .clear_ip_transports()
            .bind_addr(std::net::SocketAddr::from(([0, 0, 0, 0], port)))?
            // IPv6 may be unavailable; don't fail without it.
            .bind_addr_with_opts(
                std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
                iroh::endpoint::BindOpts::default().set_is_required(false),
            )?;
    }
    if let Some(lookup) = &cfg.test_lookup {
        b = b.relay_mode(RelayMode::Disabled).address_lookup(lookup.clone());
    } else {
        b = match &cfg.relay {
            RelayConfig::Default => b.relay_mode(RelayMode::Default),
            RelayConfig::Disabled => b.relay_mode(RelayMode::Disabled),
            RelayConfig::Custom(urls) => {
                if urls.is_empty() {
                    bail!("custom relay mode needs at least one relay URL");
                }
                let map = urls
                    .iter()
                    .map(|u| u.parse::<RelayUrl>().with_context(|| format!("invalid relay URL {u}")))
                    .collect::<Result<iroh::RelayMap>>()?;
                b.relay_mode(RelayMode::Custom(map))
            }
        };
        if cfg.mdns {
            b = b.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder().service_name("irohmerge"));
        }
    }
    Ok(b.bind().await?)
}

impl Inner {
    fn me(&self) -> DeviceId {
        self.endpoint.id()
    }

    fn refresh_collections(&self) {
        let mut c = self.enabled.lock().unwrap().clone();
        if !self.passwords.vault().is_unlocked() {
            c.remove(&Collection::Passwords);
        }
        self.collections_tx.send_if_modified(|cur| {
            if *cur != c {
                *cur = c;
                true
            } else {
                false
            }
        });
    }

    fn sync_context(&self) -> SyncContext {
        SyncContext {
            store: self.store.clone(),
            passwords: self.passwords.clone(),
            device_name: self.cfg.device_name.clone(),
            collections: self.collections_tx.subscribe(),
            group_secret: self.group_secret.read().unwrap().clone(),
            group_generation: self.group_generation.clone(),
            generation: self.group_generation.load(Ordering::SeqCst),
        }
    }

    /// Register a new connection with `peer`. Returns `None` if an existing connection should
    /// be kept instead.
    fn register(&self, peer: DeviceId, conn: &Connection, dialer: bool) -> Option<(u64, watch::Sender<Option<PeerInfo>>)> {
        let me = self.me();
        let preferred = if dialer { me < peer } else { peer < me };
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(existing) = sessions.get(&peer) {
            let alive = existing.conn.close_reason().is_none();
            if alive && existing.preferred && !preferred {
                return None;
            }
            existing.conn.close(0u32.into(), b"replaced");
        }
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = watch::channel(None);
        sessions.insert(peer, SessionEntry { id, conn: conn.clone(), preferred, info: rx, since: SystemTime::now() });
        Some((id, tx))
    }

    /// Record the addresses a peer is reachable at, from an established connection.
    fn remember_addrs(&self, conn: &Connection) {
        let peer = conn.remote_id();
        let mut addrs: Vec<iroh::TransportAddr> = conn.paths().iter().map(|p| p.remote_addr().clone()).collect();
        if let Some(known) = self.book.get_endpoint_info(peer) {
            addrs.extend(known.into_endpoint_addr().addrs);
        }
        let mut strings: Vec<String> = addrs
            .iter()
            .filter_map(|a| match a {
                iroh::TransportAddr::Ip(ip) => Some(format!("ip {ip}")),
                iroh::TransportAddr::Relay(r) => Some(format!("relay {r}")),
                _ => None,
            })
            .collect();
        strings.sort();
        strings.dedup();
        strings.truncate(16);
        self.book.add_endpoint_info(addr_from_strings(peer, &strings));
        if let Ok(bytes) = postcard::to_stdvec(&strings) {
            let _ = self.store.kv_put(ADDRS_TABLE, &peer_key(&peer), &bytes);
        }
    }

    fn record_time(&self, table: &str, peer: &DeviceId) {
        let now = unix_ms(SystemTime::now());
        if let Err(e) = self.store.kv_put(table, &peer_key(peer), &now.to_be_bytes()) {
            debug!("recording {table}: {e:#}");
        }
    }

    fn unregister(&self, peer: &DeviceId, id: u64) {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.get(peer).is_some_and(|s| s.id == id) {
            sessions.remove(peer);
        }
    }

    async fn run_session(self: &Arc<Self>, conn: Connection, dialer: bool) -> Result<()> {
        let peer = conn.remote_id();
        let Some((id, info)) = self.register(peer, &conn, dialer) else {
            debug!(peer = %peer.fmt_short(), "keeping existing connection");
            conn.close(0u32.into(), b"duplicate");
            return Ok(());
        };
        self.remember_addrs(&conn);
        self.record_time(SEEN_TABLE, &peer);
        // Files may be waiting for this device.
        self.files.kick.notify_one();
        // Record progress as it happens, so it survives crashes and restarts.
        let mut watch = info.subscribe();
        let recorder = {
            let inner = self.clone();
            tokio::spawn(async move {
                let mut last_seen = Instant::now();
                let mut synced_written: Option<Instant> = None;
                loop {
                    let in_sync = watch.borrow_and_update().as_ref().is_some_and(|i| i.in_sync());
                    if !in_sync {
                        synced_written = None;
                    } else if synced_written.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                        inner.record_time(SYNCED_TABLE, &peer);
                        synced_written = Some(Instant::now());
                    }
                    if last_seen.elapsed() > Duration::from_secs(60) {
                        inner.record_time(SEEN_TABLE, &peer);
                        last_seen = Instant::now();
                    }
                    tokio::select! {
                        r = watch.changed() => if r.is_err() { return },
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                }
            })
        };
        let r = sync::run(self.sync_context(), conn.clone(), dialer, info).await;
        recorder.abort();
        self.record_time(SEEN_TABLE, &peer);
        self.unregister(&peer, id);
        conn.close(0u32.into(), b"done");
        r
    }
}

/// Connects to peers for port forwarding.
struct NodeDialer(Weak<Inner>);

impl crate::net::forward::Dialer for NodeDialer {
    fn connect(&self, peer: DeviceId) -> futures::future::BoxFuture<'_, Result<Connection>> {
        Box::pin(async move {
            let inner = self.0.upgrade().context("irohmerge is shutting down")?;
            if !group::is_active_member(&inner.store, &peer)? {
                bail!("not a paired device");
            }
            inner
                .endpoint
                .connect(peer, FORWARD_ALPN)
                .await
                .context("can't reach the device")
        })
    }

    fn secret(&self) -> Vec<u8> {
        self.0
            .upgrade()
            .map(|i| i.group_secret.read().unwrap().as_bytes().to_vec())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
struct FilesHandler(Arc<Inner>);
#[derive(Debug)]
struct ForwardHandler(Arc<Inner>);

impl Inner {
    /// Only group members may use the files and forwarding protocols.
    fn accept_member(&self, conn: &Connection) -> bool {
        let ok = group::is_active_member(&self.store, &conn.remote_id()).unwrap_or(false);
        if !ok {
            conn.close(1u32.into(), b"not a member");
        }
        ok
    }

    fn secret_vec(&self) -> Vec<u8> {
        self.group_secret.read().unwrap().as_bytes().to_vec()
    }
}

impl ProtocolHandler for FilesHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if self.0.accept_member(&conn) {
            let (inner, peer) = (self.0.clone(), conn.remote_id());
            let allowed = move || group::is_active_member(&inner.store, &peer).unwrap_or(false);
            self.0.files.clone().serve(conn, self.0.secret_vec(), allowed).await;
        }
        Ok(())
    }
}

impl ProtocolHandler for ForwardHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if self.0.accept_member(&conn) {
            let (inner, peer) = (self.0.clone(), conn.remote_id());
            let allowed = move || group::is_active_member(&inner.store, &peer).unwrap_or(false);
            self.0.forwards.clone().serve(conn, self.0.secret_vec(), allowed).await;
        }
        Ok(())
    }
}

/// Send queued files to devices that are connected.
async fn files_loop(inner: Arc<Inner>) {
    loop {
        let peers = inner.files.peers_with_outgoing().unwrap_or_default();
        for peer in peers {
            let connected = inner
                .sessions
                .lock()
                .unwrap()
                .get(&peer)
                .is_some_and(|s| s.conn.close_reason().is_none());
            if !connected || !group::is_active_member(&inner.store, &peer).unwrap_or(false) {
                continue;
            }
            if !inner.files.begin_sending(peer) {
                continue;
            }
            let inner = inner.clone();
            tokio::spawn(async move {
                match inner.endpoint.connect(peer, FILES_ALPN).await {
                    Ok(conn) => {
                        inner.files.send_queued(peer, &conn, &inner.secret_vec()).await;
                        conn.close(0u32.into(), b"done");
                    }
                    Err(e) => debug!(peer = %peer.fmt_short(), "connecting to send files: {e:#}"),
                }
                inner.files.end_sending(&peer);
            });
        }
        tokio::select! {
            _ = inner.files.kick.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

#[derive(Debug)]
struct SyncHandler(Arc<Inner>);
#[derive(Debug)]
struct PairHandler(Arc<Inner>);

/// Close reason when a removed device tries to pair again.
const REMOVED_REASON: &[u8] = b"removed from this group";

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeInner")
    }
}

impl ProtocolHandler for SyncHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = conn.remote_id();
        let member = group::is_active_member(&self.0.store, &peer).unwrap_or(false);
        if !member {
            debug!(peer = %peer.fmt_short(), "rejecting connection from non-member");
            conn.close(1u32.into(), b"not a member");
            return Ok(());
        }
        if let Err(e) = self.0.run_session(conn, false).await {
            debug!(peer = %peer.fmt_short(), "sync session ended: {e:#}");
        }
        Ok(())
    }
}

impl ProtocolHandler for PairHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let inner = &self.0;
        let peer = conn.remote_id();
        // The invitation is only used up by a joiner that knows its token (see below), so
        // connections without it can't make pairing fail.
        let invite = inner
            .invite
            .lock()
            .unwrap()
            .as_ref()
            .filter(|i| i.is_valid())
            .map(|i| pairing::Invite { code: i.code.clone(), expires: i.expires });
        let Some(invite) = invite else {
            conn.close(1u32.into(), b"no pairing invitation");
            return Ok(());
        };
        // A removed device never gets the group secret again.
        if group::member(&inner.store, &peer).ok().flatten().is_some_and(|m| m.removed) {
            info!(device = %format_device_id(&peer), "refusing to pair a removed device");
            conn.close(1u32.into(), REMOVED_REASON);
            return Ok(());
        }
        let me = inner.me();
        let result = pairing::serve(&conn, &invite, || {
            // Single use: the first joiner with the right token takes it.
            {
                let mut slot = inner.invite.lock().unwrap();
                if slot.as_ref().is_none_or(|i| i.code != invite.code) {
                    bail!("the pairing code was already used");
                }
                *slot = None;
            }
            let members = group::members(&inner.store)
                .unwrap_or_default()
                .into_iter()
                .filter(|m| !m.removed && m.id != me && m.id != peer)
                .map(|m| (m.id, m.name))
                .collect();
            Ok(GroupGrant {
                group_secret: *inner.group_secret.read().unwrap().as_bytes(),
                inviter_name: inner.cfg.device_name.clone(),
                members,
            })
        })
        .await;
        match result {
            Ok(name) => {
                info!(device = %format_device_id(&peer), %name, "paired new device");
                if let Err(e) = group::add_member(&inner.store, &peer, &name, ORIGIN) {
                    warn!("adding paired device: {e:#}");
                }
                inner.backoff.lock().unwrap().remove(&peer);
                inner.kick.notify_one();
            }
            Err(e) => {
                warn!(peer = %peer.fmt_short(), "pairing failed: {e:#}");
                // A wrong token doesn't use up the invitation.
            }
        }
        Ok(())
    }
}

/// Keep trying to connect to every paired device we don't have a session with.
async fn dial_loop(inner: Arc<Inner>) {
    loop {
        if let Err(e) = dial_all(&inner) {
            warn!("dial loop: {e:#}");
        }
        tokio::select! {
            _ = inner.kick.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
        }
    }
}

fn dial_all(inner: &Arc<Inner>) -> Result<()> {
    let me = inner.me();
    let now = Instant::now();
    for m in group::members(&inner.store)? {
        if m.id == me || m.removed {
            continue;
        }
        if inner
            .sessions
            .lock()
            .unwrap()
            .get(&m.id)
            .is_some_and(|s| s.conn.close_reason().is_none())
        {
            continue;
        }
        if inner.backoff.lock().unwrap().get(&m.id).is_some_and(|(next, _)| *next > now) {
            continue;
        }
        if !inner.dialing.lock().unwrap().insert(m.id) {
            continue;
        }
        let inner = inner.clone();
        tokio::spawn(async move {
            let peer = m.id;
            let result = async {
                let conn = inner.endpoint.connect(peer, SYNC_ALPN).await?;
                inner.backoff.lock().unwrap().remove(&peer);
                inner.dialing.lock().unwrap().remove(&peer);
                inner.run_session(conn, true).await
            }
            .await;
            inner.dialing.lock().unwrap().remove(&peer);
            if let Err(e) = result {
                debug!(peer = %peer.fmt_short(), "connection to {} failed: {e:#}", m.name);
                let mut b = inner.backoff.lock().unwrap();
                let failures = b.get(&peer).map(|(_, n)| n + 1).unwrap_or(0);
                let delay = Duration::from_secs(10 * 2u64.pow(failures.min(5))).min(Duration::from_secs(300));
                b.insert(peer, (Instant::now() + delay, failures));
            }
        });
    }
    Ok(())
}

/// React to document changes: preserve conflicting password values, bring back items edited
/// while deleted elsewhere, erase keys that are no longer referenced, and connect to newly
/// added members.
async fn maintenance_loop(inner: Arc<Inner>) {
    let mut events = inner.store.subscribe();
    let mut collections = inner.collections_tx.subscribe();
    let maintain = |doc: &crate::DocId| {
        let r = (|| -> Result<()> {
            if inner.passwords.has_conflicts(doc)? {
                inner.passwords.preserve_conflicts(doc, Origin::Local("maintenance"))?;
            }
            inner.passwords.revive_if_edited(doc, Origin::Local("maintenance"))?;
            inner.passwords.collect_garbage(doc)
        })();
        if let Err(e) = r {
            warn!(%doc, "password maintenance: {e:#}");
        }
    };
    // Events missed (too many at once, or while the vault was locked) are made up for by
    // going through all password items.
    let maintain_all = || {
        if inner.passwords.vault().is_unlocked() {
            for doc in inner.store.list(Collection::Passwords).unwrap_or_default() {
                maintain(&doc);
            }
        }
    };
    let mut unlocked = false;
    loop {
        let ev = tokio::select! {
            ev = events.recv() => match ev {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    maintain_all();
                    continue;
                }
                Err(_) => return,
            },
            changed = collections.changed() => {
                if changed.is_err() {
                    return;
                }
                let now = inner.passwords.vault().is_unlocked();
                if now && !unlocked {
                    maintain_all();
                }
                unlocked = now;
                continue;
            }
        };
        match ev.collection {
            Collection::Passwords if matches!(ev.origin, Origin::Remote(_)) => {
                if !inner.passwords.vault().is_unlocked() {
                    continue;
                }
                maintain(&ev.doc);
            }
            Collection::Group => {
                // Close sessions with removed members; dial new ones.
                if let Ok(members) = group::members(&inner.store) {
                    let mut sessions = inner.sessions.lock().unwrap();
                    for m in members.iter().filter(|m| m.removed) {
                        if let Some(s) = sessions.remove(&m.id) {
                            s.conn.close(0u32.into(), b"removed");
                        }
                        let (fwd, id) = (inner.forwards.clone(), m.id);
                        tokio::spawn(async move { fwd.forget_peer(&id).await });
                    }
                }
                inner.kick.notify_one();
            }
            _ => {}
        }
    }
}
