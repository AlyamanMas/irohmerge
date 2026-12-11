//! Runs an irohmerge node together with its adapters (notes folder, kdbx file,
//! CalDAV/CardDAV server), and offers the operations the user interfaces need.
//!
//! Shared by the Linux daemon and the Android/Windows apps.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use irohmerge_core::model::dav::Dav;
use irohmerge_core::model::passwords::{self, Item, ItemKind};
use irohmerge_core::node::RelayConfig;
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
        }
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

/// A running device.
pub struct App {
    pub config: AppConfig,
    pub node: Arc<Node>,
    pub dav: Arc<Dav>,
    kdbx: Option<Arc<KdbxBridge>>,
    dav_info: DavInfo,
    /// Problems starting adapters, to show to the user.
    pub warnings: Vec<String>,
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
    irohmerge_core::node::write_private(&p, pw.as_bytes())?;
    Ok(pw)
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
                Ok(notes) => {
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
                let bridge = Arc::new(KdbxBridge::new(
                    node.passwords().clone(),
                    node.store().clone(),
                    path,
                    config.kdbx_keyfile.clone(),
                ));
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
        let dav_wanted = enabled.contains(&Collection::Contacts) || enabled.contains(&Collection::Calendars);
        let dav_info = match &config.dav {
            Some(dc) if dav_wanted => 'dav: {
                let password = dav_password(dc, &config.data_dir)?;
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
                let addr = listener.local_addr()?;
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

        Ok(App { config, node, dav, kdbx, dav_info, warnings, tasks })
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
        irohmerge_core::node::write_private(&remembered_key_path(&self.config.data_dir), hex.as_bytes())
    }

    pub fn forget(&self) -> Result<()> {
        let p = remembered_key_path(&self.config.data_dir);
        if p.exists() {
            std::fs::remove_file(p)?;
        }
        Ok(())
    }

    pub fn is_remembered(&self) -> bool {
        remembered_key_path(&self.config.data_dir).exists()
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
        assert_eq!(app.warnings.len(), 2, "{:?}", app.warnings);
        assert!(!app.dav_info().enabled);
        app.shutdown().await;
    }
}
