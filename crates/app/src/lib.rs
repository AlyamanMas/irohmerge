//! Runs an irohmerge node together with its adapters (notes folder, kdbx file,
//! CalDAV/CardDAV server), and offers the operations the user interfaces need.
//!
//! Shared by the Linux daemon and the Android/Windows apps.

pub mod host;
pub mod settings;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result, bail};
use irohmerge_core::model::dav::Dav;
use irohmerge_core::model::passwords::{self, Item, ItemKind};
use irohmerge_core::net::files::TransferInfo;
use irohmerge_core::net::forward::{ForwardInfo, ForwardSpec};
use irohmerge_core::node::{RelayConfig, Status};
use irohmerge_core::store::Origin;
use irohmerge_core::{Collection, DocId, Node, NodeConfig};
use irohmerge_kdbx::KdbxBridge;
use irohmerge_notes::NotesFolder;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

pub use irohmerge_core;

const ORIGIN: Origin = Origin::Local("ui");

/// Everything needed to run a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub device_name: String,
    pub relay: RelayConfig,
    pub mdns: bool,
    pub port: Option<u16>,
    pub n0_discovery: bool,
    pub collections: BTreeSet<Collection>,
    pub notes_folder: Option<PathBuf>,
    pub kdbx: Option<PathBuf>,
    pub kdbx_keyfile: Option<PathBuf>,
    /// Hex vault key file to unlock with at startup.
    pub unlock_key_file: Option<PathBuf>,
    pub dav: Option<DavConfig>,
    /// Where received files are saved (`None`: don't accept files).
    pub files_dir: Option<PathBuf>,
    /// Services other devices may forward ports to: name -> `host:port`.
    pub exposed: BTreeMap<String, String>,
    /// Local ports forwarded to other devices.
    pub forwards: Vec<ForwardConfig>,
}

/// A local port forwarded to a service of another device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardConfig {
    /// Device name or id.
    pub device: String,
    pub service: String,
    /// `host:port` to listen on, or just a port (on 127.0.0.1).
    pub listen: String,
}

impl ForwardConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr> {
        parse_listen(&self.listen)
    }
}

/// `host:port`, or a port on 127.0.0.1.
pub fn parse_listen(s: &str) -> Result<SocketAddr> {
    let s = s.trim();
    if let Ok(port) = s.parse::<u16>() {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    s.parse().with_context(|| format!("{s:?} is not a port or an address like 127.0.0.1:2222"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavConfig {
    pub listen: SocketAddr,
    pub username: String,
    /// Default: generated in the data directory.
    pub password_file: Option<PathBuf>,
}

impl AppConfig {
    pub fn new(data_dir: impl Into<PathBuf>, device_name: impl Into<String>) -> Self {
        AppConfig {
            data_dir: data_dir.into(),
            device_name: device_name.into(),
            relay: RelayConfig::Default,
            mdns: true,
            port: None,
            n0_discovery: true,
            collections: Collection::USER.into_iter().collect(),
            notes_folder: None,
            kdbx: None,
            kdbx_keyfile: None,
            unlock_key_file: None,
            dav: Some(DavConfig {
                listen: "127.0.0.1:5232".parse().expect("valid address"),
                username: "irohmerge".into(),
                password_file: None,
            }),
            files_dir: None,
            exposed: BTreeMap::new(),
            forwards: Vec::new(),
        }
    }

    /// The parts that can change without restarting.
    fn without_live_parts(&self) -> AppConfig {
        AppConfig { files_dir: None, exposed: BTreeMap::new(), forwards: Vec::new(), ..self.clone() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DavInfo {
    pub enabled: bool,
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub group: String,
    pub history: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    /// Unix time in milliseconds.
    pub time: i64,
    /// Fields that differ from the entry's current values.
    pub changed: Vec<String>,
    /// Field values, only filled when revealing.
    pub values: Vec<(String, String)>,
    pub unreadable: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryList {
    pub id: String,
    pub title: String,
    pub entries: Vec<HistoryEntry>,
}

/// Data that can be imported from and exported to files of other apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataKind {
    /// KeePass (`.kdbx`).
    Passwords,
    /// vCard (`.vcf`).
    Contacts,
    /// iCalendar (`.ics`).
    Calendars,
}

impl DataKind {
    /// The kind of a file, from its extension.
    pub fn of_file(path: &Path) -> Result<DataKind> {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        Ok(match ext.as_str() {
            "kdbx" => DataKind::Passwords,
            "vcf" | "vcard" => DataKind::Contacts,
            "ics" | "ical" | "ifb" => DataKind::Calendars,
            _ => bail!("{} is not a KeePass (.kdbx), vCard (.vcf) or iCalendar (.ics) file", path.display()),
        })
    }

    fn dav(self) -> Option<irohmerge_core::model::dav::DavKind> {
        use irohmerge_core::model::dav::DavKind;
        match self {
            DataKind::Passwords => None,
            DataKind::Contacts => Some(DavKind::Contacts),
            DataKind::Calendars => Some(DavKind::Calendars),
        }
    }
}

/// Write a file through a temporary one, so a failure doesn't leave half a file.
fn write_new_file(path: &Path, data: &[u8], overwrite: bool) -> Result<()> {
    if path.exists() && !overwrite {
        bail!("{} already exists", path.display());
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let name = path.file_name().context("no file name")?.to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.irohmerge-tmp"));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        // An export is often a backup: it must really be on disk once we say it's done.
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Everything a user interface shows on its overview, in one call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overview {
    pub status: Status,
    pub remembered: bool,
    pub has_kdbx_password: bool,
    pub dav: DavInfo,
    pub notes: usize,
    pub contacts: usize,
    pub calendar_items: usize,
    /// Problems with the notes folder, KeePass file, CalDAV server or port forwards.
    pub warnings: Vec<String>,
    /// Where received files are saved (`None`: files are refused).
    pub files_dir: Option<String>,
    pub transfers: Vec<TransferInfo>,
    pub forwards: Vec<ForwardInfo>,
    /// Services this device exposes: name -> target.
    pub exposed: BTreeMap<String, String>,
}

/// A running device.
pub struct App {
    config: RwLock<AppConfig>,
    pub node: Arc<Node>,
    pub dav: Arc<Dav>,
    kdbx: Option<Arc<KdbxBridge>>,
    dav_info: DavInfo,
    /// Problems starting adapters, to show to the user.
    warnings: Mutex<Vec<String>>,
    /// Problems with configured port forwards (replaced on reconfiguration).
    forward_warnings: Mutex<Vec<String>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

pub fn remembered_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("vault.key")
}

fn read_key_file(path: &Path) -> Result<irohmerge_core::crypto::SecretKey32> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?);
    let bytes = zeroize::Zeroizing::new(
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(text.trim().as_bytes())
            .with_context(|| format!("{} is not a hex key", path.display()))?,
    );
    irohmerge_core::crypto::SecretKey32::from_slice(&bytes)
        .with_context(|| format!("{} must hold a 32-byte key", path.display()))
}

fn dav_password(cfg: &DavConfig, data_dir: &Path) -> Result<String> {
    if let Some(p) = &cfg.password_file {
        return Ok(std::fs::read_to_string(p)?.trim().to_owned());
    }
    let p = data_dir.join("dav-password");
    if let Ok(s) = std::fs::read_to_string(&p) {
        return Ok(s.trim().to_owned());
    }
    let pw = data_encoding::BASE32_NOPAD.encode(&rand::random::<[u8; 20]>()).to_lowercase();
    std::fs::create_dir_all(data_dir)?;
    irohmerge_core::node::write_private(&p, pw.as_bytes())?;
    Ok(pw)
}

/// File (in the data directory) where the Android app records whether it has "All files
/// access": "granted" or "denied".
pub const STORAGE_ACCESS_FILE: &str = "storage-access";

/// On Android, a folder or file in shared storage is only fully visible with "All files
/// access": without it, files of other apps (e.g. notes saved by Obsidian) are silently
/// left out of listings and would look deleted. So the bridges only sync such paths while
/// the app has recorded that it has the permission.
fn storage_check(android: bool, data_dir: &Path, path: &Path) -> Option<irohmerge_notes::Precheck> {
    let shared = path.starts_with("/storage") || path.starts_with("/sdcard") || path.starts_with("/mnt");
    if !android || !shared {
        return None;
    }
    let flag = data_dir.join(STORAGE_ACCESS_FILE);
    let path = path.to_owned();
    Some(Arc::new(move || {
        let granted = std::fs::read_to_string(&flag).is_ok_and(|s| s.trim() == "granted");
        if !granted {
            bail!(
                "not syncing {}: irohmerge needs \"All files access\" to see every file there (without it, files of other apps would look deleted)",
                path.display()
            );
        }
        Ok(())
    }))
}

fn title_of(item: &Item) -> String {
    let key = if item.kind == ItemKind::Group { passwords::FIELD_NAME } else { passwords::FIELD_TITLE };
    item.fields.get(key).and_then(|v| v.as_str()).unwrap_or("").to_owned()
}

impl App {
    pub async fn start(config: AppConfig) -> Result<App> {
        let enabled = config.collections.clone();
        let mut node_cfg = NodeConfig::new(&config.data_dir, &config.device_name);
        node_cfg.relay = config.relay.clone();
        node_cfg.mdns = config.mdns;
        node_cfg.port = config.port;
        node_cfg.n0_discovery = config.n0_discovery;
        node_cfg.collections = enabled.clone();
        node_cfg.files_dir = config.files_dir.clone();
        node_cfg.exposed = config.exposed.clone();
        let dav_wanted = enabled.contains(&Collection::Contacts) || enabled.contains(&Collection::Calendars);
        // Everything that can fail happens before the node starts, so a failed start
        // leaves nothing running.
        let dav_password = match &config.dav {
            Some(dc) if dav_wanted => Some(dav_password(dc, &config.data_dir)?),
            _ => None,
        };
        let node = Arc::new(Node::start(node_cfg).await?);

        let key_file = config
            .unlock_key_file
            .clone()
            .or_else(|| Some(remembered_key_path(&config.data_dir)).filter(|p| p.exists()));
        if let Some(kf) = key_file {
            match read_key_file(&kf).and_then(|k| node.unlock_with_key(k)) {
                Ok(()) => info!("password vault unlocked with {}", kf.display()),
                Err(e) => warn!("could not unlock the vault with {}: {e:#}", kf.display()),
            }
        }

        // Problems with adapters are reported, not fatal: sync itself keeps working.
        let mut warnings = Vec::new();
        let mut tasks = Vec::new();
        if let Some(folder) = config.notes_folder.as_ref().filter(|_| enabled.contains(&Collection::Notes)) {
            match NotesFolder::new(node.store().clone(), folder) {
                Ok(mut notes) => {
                    if let Some(check) = storage_check(cfg!(target_os = "android"), &config.data_dir, folder) {
                        notes = notes.with_precheck(check);
                    }
                    let notes = Arc::new(notes);
                    info!("syncing notes with {}", folder.display());
                    tasks.push(tokio::spawn(async move {
                        if let Err(e) = notes.run().await {
                            error!("notes folder: {e:#}");
                        }
                    }));
                }
                Err(e) => {
                    error!("notes folder: {e:#}");
                    warnings.push(format!("Notes folder: {e:#}"));
                }
            }
        }

        let kdbx = match &config.kdbx {
            Some(path) if enabled.contains(&Collection::Passwords) => {
                let mut bridge = KdbxBridge::new(node.passwords().clone(), node.store().clone(), path, config.kdbx_keyfile.clone());
                if let Some(check) = storage_check(cfg!(target_os = "android"), &config.data_dir, path) {
                    bridge = bridge.with_precheck(check);
                }
                let bridge = Arc::new(bridge);
                info!("bridging passwords with {}", path.display());
                let mut collections = node.watch_collections();
                let (tx, rx) = tokio::sync::watch::channel(collections.borrow().contains(&Collection::Passwords));
                tasks.push(tokio::spawn(async move {
                    while collections.changed().await.is_ok() {
                        let unlocked = collections.borrow().contains(&Collection::Passwords);
                        tx.send_if_modified(|v| std::mem::replace(v, unlocked) != unlocked);
                    }
                }));
                let b = bridge.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = b.run(rx).await {
                        error!("kdbx bridge: {e:#}");
                    }
                }));
                Some(bridge)
            }
            _ => None,
        };

        let dav = Arc::new(Dav::new(node.store().clone()));
        let dav_info = match (&config.dav, dav_password) {
            (Some(dc), Some(password)) => 'dav: {
                let listener = match tokio::net::TcpListener::bind(dc.listen).await {
                    Ok(l) => l,
                    Err(e) => {
                        error!("CalDAV/CardDAV server: binding {}: {e}", dc.listen);
                        warnings.push(format!("CalDAV/CardDAV server: can't listen on {}: {e}", dc.listen));
                        break 'dav DavInfo { enabled: false, url: String::new(), username: String::new(), password: String::new() };
                    }
                };
                if !dc.listen.ip().is_loopback() {
                    warn!("the CalDAV/CardDAV server listens on {}, which is not a loopback address; it uses plain HTTP", dc.listen);
                }
                let addr = listener.local_addr().unwrap_or(dc.listen);
                let (d, user, pw) = (dav.clone(), dc.username.clone(), password.clone());
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = irohmerge_dav::serve(d, listener, &user, &pw).await {
                        error!("CalDAV/CardDAV server: {e:#}");
                    }
                }));
                DavInfo { enabled: true, url: format!("http://{addr}/dav/"), username: dc.username.clone(), password }
            }
            _ => DavInfo { enabled: false, url: String::new(), username: String::new(), password: String::new() },
        };

        let app = App {
            config: RwLock::new(config),
            node,
            dav,
            kdbx,
            dav_info,
            warnings: Mutex::new(warnings),
            forward_warnings: Mutex::new(Vec::new()),
            tasks,
        };
        app.start_forwards().await;
        Ok(app)
    }

    pub fn config(&self) -> AppConfig {
        self.config.read().unwrap().clone()
    }

    fn data_dir(&self) -> PathBuf {
        self.config.read().unwrap().data_dir.clone()
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut w = self.warnings.lock().unwrap().clone();
        w.extend(self.forward_warnings.lock().unwrap().iter().cloned());
        w
    }

    /// (Re)start the configured port forwards.
    async fn start_forwards(&self) {
        self.node.remove_forwards(true).await;
        let mut warnings = Vec::new();
        let forwards = self.config.read().unwrap().forwards.clone();
        for f in forwards {
            let r = async {
                let device = self.node.resolve_device(&f.device)?;
                let spec = ForwardSpec { device, service: f.service.clone(), listen: f.listen_addr()? };
                self.node.add_forward(spec, true).await
            }
            .await;
            if let Err(e) = r {
                warn!("port forward to {} on {}: {e:#}", f.service, f.device);
                warnings.push(format!("Port forward to {} on {}: {e:#}", f.service, f.device));
            }
        }
        *self.forward_warnings.lock().unwrap() = warnings;
    }

    /// Apply a new configuration without restarting, if only files or forwarding settings
    /// changed. Returns false if a restart is needed.
    pub async fn reconfigure(&self, new: &AppConfig) -> Result<bool> {
        let old = self.config();
        if old == *new {
            return Ok(true);
        }
        if old.without_live_parts() != new.without_live_parts() {
            return Ok(false);
        }
        *self.config.write().unwrap() = new.clone();
        if old.files_dir != new.files_dir {
            self.node.set_files_dir(new.files_dir.clone());
        }
        if old.exposed != new.exposed {
            self.node.set_exposed(new.exposed.clone());
        }
        if old.forwards != new.forwards {
            self.start_forwards().await;
        }
        Ok(true)
    }

    /// Forwards added at runtime (not from the configuration).
    pub fn runtime_forwards(&self) -> Vec<ForwardSpec> {
        self.node.forward_specs().into_iter().filter(|(_, p)| !p).map(|(s, _)| s).collect()
    }

    pub fn overview(&self) -> Result<Overview> {
        let count = |c: Collection| self.node.store().list(c).map(|l| l.len()).unwrap_or(0);
        Ok(Overview {
            status: self.node.status()?,
            remembered: self.is_remembered(),
            has_kdbx_password: self.has_kdbx_password(),
            dav: self.dav_info(),
            notes: count(Collection::Notes),
            contacts: self.dav.item_count(irohmerge_core::model::dav::DavKind::Contacts).unwrap_or(0),
            calendar_items: self.dav.item_count(irohmerge_core::model::dav::DavKind::Calendars).unwrap_or(0),
            warnings: self.warnings(),
            files_dir: self.node.files_dir().map(|d| d.display().to_string()),
            transfers: self.node.transfers(),
            forwards: self.node.forwards(),
            exposed: self.node.exposed(),
        })
    }

    /// Queue files for a device (by name or id).
    pub fn send_files(&self, device: &str, paths: &[PathBuf], delete_after: bool) -> Result<usize> {
        let peer = self.node.resolve_device(device)?;
        self.node.send_files(&peer, paths, delete_after)
    }

    /// The services a device (by name or id) exposes.
    pub async fn services(&self, device: &str) -> Result<Vec<String>> {
        let peer = self.node.resolve_device(device)?;
        self.node.remote_services(&peer).await
    }

    /// Forward a local port until the app stops (not saved in the configuration).
    pub async fn add_forward(&self, device: &str, service: &str, listen: &str) -> Result<ForwardInfo> {
        let device = self.node.resolve_device(device)?;
        let spec = ForwardSpec { device, service: service.trim().to_owned(), listen: parse_listen(listen)? };
        self.node.add_forward(spec, false).await
    }

    pub async fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
        self.node.shutdown().await;
    }

    pub fn dav_info(&self) -> DavInfo {
        self.dav_info.clone()
    }

    /// Unlock and optionally remember the vault key in the data directory.
    pub async fn unlock(&self, passphrase: zeroize::Zeroizing<Vec<u8>>, remember: bool) -> Result<()> {
        self.node.unlock(passphrase).await?;
        if remember {
            self.remember()?;
        }
        Ok(())
    }

    pub fn remember(&self) -> Result<()> {
        let key = self.node.vault().export_key()?;
        let hex = zeroize::Zeroizing::new(data_encoding::HEXLOWER.encode(key.as_bytes()));
        irohmerge_core::node::write_private(&remembered_key_path(&self.data_dir()), hex.as_bytes())
    }

    pub fn forget(&self) -> Result<()> {
        let p = remembered_key_path(&self.data_dir());
        if p.exists() {
            std::fs::remove_file(p)?;
        }
        Ok(())
    }

    pub fn is_remembered(&self) -> bool {
        remembered_key_path(&self.data_dir()).exists()
    }

    /// Store the kdbx master password and reconcile right away, so a wrong password is
    /// reported immediately.
    pub async fn set_kdbx_password(&self, password: &[u8]) -> Result<()> {
        self.node.vault().store_secret(irohmerge_kdbx::PASSWORD_SECRET, password)?;
        if let Some(bridge) = self.kdbx.clone() {
            tokio::task::spawn_blocking(move || bridge.reconcile()).await??;
        }
        Ok(())
    }

    pub fn has_kdbx_password(&self) -> bool {
        self.node
            .vault()
            .load_secret(irohmerge_kdbx::PASSWORD_SECRET)
            .ok()
            .flatten()
            .is_some()
    }

    pub fn list_passwords(&self) -> Result<Vec<PasswordSummary>> {
        let pw = self.node.passwords();
        let mut groups = HashMap::new();
        let mut all = Vec::new();
        for id in pw.list()? {
            if let Some(item) = pw.read(&id)? {
                if item.kind == ItemKind::Group {
                    groups.insert(item.id, title_of(&item));
                }
                all.push(item);
            }
        }
        let mut items: Vec<PasswordSummary> = all
            .into_iter()
            .filter(|i| i.kind == ItemKind::Entry && !i.deleted)
            .map(|item| PasswordSummary {
                id: item.id.to_hex(),
                title: title_of(&item),
                username: item
                    .fields
                    .get(passwords::FIELD_USERNAME)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                group: item.parent.and_then(|p| groups.get(&p).cloned()).unwrap_or_default(),
                history: item.history.len(),
            })
            .collect();
        items.sort_by(|a, b| {
            (a.group.to_lowercase(), a.title.to_lowercase()).cmp(&(b.group.to_lowercase(), b.title.to_lowercase()))
        });
        Ok(items)
    }

    /// Import a KeePass, vCard or iCalendar file (by its extension). `password` and
    /// `keyfile` open KeePass files. Returns a summary for the user.
    pub async fn import_file(&self, path: &Path, password: Option<&str>, keyfile: Option<PathBuf>) -> Result<String> {
        const IMPORT: Origin = Origin::Local("import");
        let kind = DataKind::of_file(path)?;
        if let Some(dav) = kind.dav() {
            let data = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            let r = self.dav.import(dav, irohmerge_core::model::dav::DEFAULT_BOOK, &data, IMPORT)?;
            let what = if kind == DataKind::Contacts { "contact" } else { "event or task" };
            let mut msg = format!("{} new, {} already here", r.added, r.kept + r.unchanged);
            if r.kept > 0 {
                msg.push_str(&format!(" ({} of them differ from the file and were kept as they are)", r.kept));
            }
            if r.added + r.kept + r.unchanged == 1 {
                msg = format!("1 {what}: {msg}");
            }
            if !r.failed.is_empty() {
                msg.push_str(&format!("; {} failed: {}", r.failed.len(), r.failed.join("; ")));
            }
            return Ok(msg);
        }
        let (pw, store, path) = (self.node.passwords().clone(), self.node.store().clone(), path.to_owned());
        let password = zeroize::Zeroizing::new(password.unwrap_or("").to_owned());
        let r = tokio::task::spawn_blocking(move || irohmerge_kdbx::import_file(pw, store, &path, &password, keyfile)).await??;
        let mut msg = format!("{} new, {} completed, {} unchanged", r.added, r.merged, r.unchanged);
        if r.skipped_deleted > 0 {
            msg.push_str(&format!(", {} skipped (deleted here)", r.skipped_deleted));
        }
        Ok(msg)
    }

    /// Export to a KeePass, vCard or iCalendar file. KeePass files are protected with
    /// `password` and/or `keyfile`. Returns the number of entries, contacts or events.
    pub async fn export_file(
        &self,
        kind: DataKind,
        path: &Path,
        password: Option<&str>,
        keyfile: Option<PathBuf>,
        overwrite: bool,
    ) -> Result<usize> {
        if let Some(dav) = kind.dav() {
            let (data, n) = self.dav.export(dav, None)?;
            write_new_file(path, data.as_bytes(), overwrite)?;
            return Ok(n);
        }
        if path.exists() && !overwrite {
            bail!("{} already exists", path.display());
        }
        let (pw, store, path) = (self.node.passwords().clone(), self.node.store().clone(), path.to_owned());
        let password = zeroize::Zeroizing::new(password.unwrap_or("").to_owned());
        tokio::task::spawn_blocking(move || irohmerge_kdbx::export_file(pw, store, &path, &password, keyfile)).await?
    }

    /// Find a password entry by id or by (unique, case-insensitive) title.
    pub fn resolve_entry(&self, query: &str) -> Result<Item> {
        let pw = self.node.passwords();
        if let Ok(id) = query.parse::<DocId>() {
            if let Some(item) = pw.read(&id)? {
                return Ok(item);
            }
        }
        let q = query.to_lowercase();
        let mut matches = Vec::new();
        for id in pw.list()? {
            if let Some(item) = pw.read(&id)? {
                if item.kind == ItemKind::Entry && !item.deleted && title_of(&item).to_lowercase() == q {
                    matches.push(item);
                }
            }
        }
        match matches.len() {
            0 => bail!("no password entry titled {query:?}"),
            1 => Ok(matches.pop().expect("one match")),
            n => bail!("{n} entries are titled {query:?}; use the id instead"),
        }
    }

    pub fn history(&self, entry: &str, reveal: bool) -> Result<HistoryList> {
        let item = self.resolve_entry(entry)?;
        let entries = item
            .history
            .iter()
            .rev()
            .map(|h| HistoryEntry {
                id: h.id.clone(),
                time: h.time,
                changed: h
                    .fields
                    .iter()
                    .filter(|(k, v)| item.fields.get(*k) != Some(v))
                    .map(|(k, _)| k.trim_start_matches("s:").to_owned())
                    .collect(),
                values: if reveal {
                    h.fields
                        .iter()
                        .filter(|(k, _)| k.starts_with("s:"))
                        .map(|(k, v)| (k[2..].to_owned(), String::from_utf8_lossy(&v.data).into_owned()))
                        .collect()
                } else {
                    vec![]
                },
                unreadable: h.unreadable.clone(),
            })
            .collect();
        Ok(HistoryList { id: item.id.to_hex(), title: title_of(&item), entries })
    }

    pub fn delete_history(&self, entry: &str, ids: Option<&[String]>) -> Result<usize> {
        let item = self.resolve_entry(entry)?;
        self.node.passwords().delete_history(&item.id, ids, ORIGIN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn starts_and_lists() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::new(dir.path().join("data"), "test");
        cfg.mdns = false;
        cfg.n0_discovery = false;
        cfg.relay = RelayConfig::Disabled;
        cfg.notes_folder = Some(dir.path().join("notes"));
        cfg.dav = Some(DavConfig { listen: "127.0.0.1:0".parse().unwrap(), username: "u".into(), password_file: None });
        let app = App::start(cfg).await.unwrap();
        assert!(app.dav_info().enabled && !app.dav_info().url.contains(":0/"));
        app.node.init_vault(b"pw-pw-pw".to_vec().into()).await.unwrap();
        assert!(app.list_passwords().unwrap().is_empty());
        app.remember().unwrap();
        assert!(app.is_remembered());
        app.forget().unwrap();
        assert!(!app.is_remembered());
        app.shutdown().await;
    }

    #[test]
    fn shared_storage_needs_all_files_access_on_android() {
        let dir = tempfile::tempdir().unwrap();
        let notes = Path::new("/storage/emulated/0/Documents/Notes");
        assert!(storage_check(false, dir.path(), notes).is_none());
        assert!(storage_check(true, dir.path(), &dir.path().join("private")).is_none());
        let check = storage_check(true, dir.path(), notes).unwrap();
        assert!(check().is_err(), "unknown counts as not granted");
        std::fs::write(dir.path().join(STORAGE_ACCESS_FILE), "denied").unwrap();
        assert!(check().is_err());
        std::fs::write(dir.path().join(STORAGE_ACCESS_FILE), "granted\n").unwrap();
        check().unwrap();
    }

    #[tokio::test]
    async fn import_and_export_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::new(dir.path().join("data"), "test");
        cfg.mdns = false;
        cfg.n0_discovery = false;
        cfg.relay = RelayConfig::Disabled;
        cfg.dav = None;
        let app = App::start(cfg).await.unwrap();
        let vcf = dir.path().join("contacts.vcf");
        std::fs::write(&vcf, "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann\r\nEND:VCARD\r\n").unwrap();
        let msg = app.import_file(&vcf, None, None).await.unwrap();
        assert!(msg.contains("1 new"), "{msg}");
        assert_eq!(app.overview().unwrap().contacts, 1);
        let out = dir.path().join("out.vcf");
        assert_eq!(app.export_file(DataKind::Contacts, &out, None, None, false).await.unwrap(), 1);
        assert!(std::fs::read_to_string(&out).unwrap().contains("FN:Ann"));
        // No silent overwrites.
        assert!(app.export_file(DataKind::Contacts, &out, None, None, false).await.is_err());
        assert!(app.import_file(&dir.path().join("x.txt"), None, None).await.is_err());
        // Passwords need the vault.
        let kdbx = dir.path().join("p.kdbx");
        assert!(app.export_file(DataKind::Passwords, &kdbx, Some("pw"), None, false).await.is_err());
        app.node.init_vault(b"pw-pw-pw".to_vec().into()).await.unwrap();
        assert_eq!(app.export_file(DataKind::Passwords, &kdbx, Some("pw"), None, false).await.unwrap(), 0);
        assert!(app.import_file(&kdbx, Some("pw"), None).await.is_ok());
        app.shutdown().await;
    }

    #[tokio::test]
    async fn adapter_problems_are_warnings() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the notes folder should be.
        std::fs::write(dir.path().join("notes"), "").unwrap();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = AppConfig::new(dir.path().join("data"), "test");
        cfg.mdns = false;
        cfg.n0_discovery = false;
        cfg.relay = RelayConfig::Disabled;
        cfg.notes_folder = Some(dir.path().join("notes"));
        cfg.dav = Some(DavConfig { listen: taken.local_addr().unwrap(), username: "u".into(), password_file: None });
        let app = App::start(cfg).await.unwrap();
        assert_eq!(app.warnings().len(), 2, "{:?}", app.warnings());
        assert!(!app.dav_info().enabled);
        app.shutdown().await;
    }
}
