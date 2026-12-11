//! The process-wide runtime: one tokio runtime and at most one running [`App`].
//!
//! On Android the app is started by a foreground service (through JNI) and used by the
//! Flutter UI and the sync adapters; on Windows the Flutter app starts it itself. Both paths
//! end up here, so they share the same running node.

use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use anyhow::{Context, Result};
use irohmerge_app::{App, AppConfig, DavConfig};
use irohmerge_core::Collection;
use irohmerge_core::node::RelayConfig;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

pub static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("irohmerge")
        .enable_all()
        .build()
        .expect("tokio runtime")
});

static APP: Mutex<Option<Arc<App>>> = Mutex::new(None);
/// Serialises start/stop so concurrent callers don't start two nodes.
static LIFECYCLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// User-facing settings, stored as `settings.json` in the data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub device_name: String,
    /// "default", "disabled" or "custom".
    pub relay_mode: String,
    pub relay_urls: Vec<String>,
    pub mdns: bool,
    /// Fixed UDP port, 0 for random.
    pub port: u16,
    pub passwords: bool,
    pub notes: bool,
    pub contacts: bool,
    pub calendars: bool,
    pub notes_folder: Option<String>,
    pub kdbx_path: Option<String>,
    pub kdbx_keyfile: Option<String>,
    pub dav_enabled: bool,
    pub dav_port: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            device_name: "device".into(),
            relay_mode: "default".into(),
            relay_urls: vec![],
            mdns: true,
            port: 0,
            passwords: true,
            notes: true,
            contacts: true,
            calendars: true,
            notes_folder: None,
            kdbx_path: None,
            kdbx_keyfile: None,
            dav_enabled: true,
            dav_port: 5232,
        }
    }
}

impl Settings {
    pub fn to_config(&self, data_dir: &Path) -> Result<AppConfig> {
        let mut c = AppConfig::new(data_dir, self.device_name.clone());
        c.relay = match self.relay_mode.as_str() {
            "disabled" => RelayConfig::Disabled,
            "custom" => {
                let urls: Vec<String> = self.relay_urls.iter().map(|u| u.trim().to_owned()).filter(|u| !u.is_empty()).collect();
                anyhow::ensure!(!urls.is_empty(), "add at least one relay URL or use the default relays");
                RelayConfig::Custom(urls)
            }
            _ => RelayConfig::Default,
        };
        c.mdns = self.mdns;
        c.port = (self.port != 0).then_some(self.port);
        c.collections = [
            (Collection::Passwords, self.passwords),
            (Collection::Notes, self.notes),
            (Collection::Contacts, self.contacts),
            (Collection::Calendars, self.calendars),
        ]
        .into_iter()
        .filter(|(_, on)| *on)
        .map(|(c, _)| c)
        .collect();
        let path = |s: &Option<String>| s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from);
        c.notes_folder = path(&self.notes_folder);
        c.kdbx = path(&self.kdbx_path);
        c.kdbx_keyfile = path(&self.kdbx_keyfile);
        c.dav = self.dav_enabled.then(|| DavConfig {
            listen: ([127, 0, 0, 1], self.dav_port).into(),
            username: "irohmerge".into(),
            password_file: None,
        });
        Ok(c)
    }
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

pub fn load_settings(data_dir: &Path) -> Result<Option<Settings>> {
    match std::fs::read(settings_path(data_dir)) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).context("reading settings.json")?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn save_settings(data_dir: &Path, s: &Settings) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    irohmerge_core::node::write_private(&settings_path(data_dir), &serde_json::to_vec_pretty(s)?)
}

pub fn app() -> Result<Arc<App>> {
    APP.lock()
        .unwrap()
        .clone()
        .context("irohmerge is not running")
}

pub fn running() -> bool {
    APP.lock().unwrap().is_some()
}

/// Start with the saved settings (or defaults). Does nothing if already running with the
/// same configuration; restarts if the configuration changed.
pub async fn start(data_dir: PathBuf, default_name: &str) -> Result<()> {
    let _guard = LIFECYCLE.lock().await;
    let settings = match load_settings(&data_dir)? {
        Some(s) => s,
        None => {
            let s = Settings { device_name: default_name.to_owned(), ..Default::default() };
            save_settings(&data_dir, &s)?;
            s
        }
    };
    let config = settings.to_config(&data_dir)?;
    let current = APP.lock().unwrap().clone();
    let mut vault_key = None;
    if let Some(app) = current {
        if app.config == config {
            return Ok(());
        }
        // Applying settings shouldn't lock the password vault.
        vault_key = app.node.vault().export_key().ok();
        app.shutdown().await;
        *APP.lock().unwrap() = None;
    }
    let app = Arc::new(App::start(config).await?);
    if let Some(key) = vault_key {
        if let Err(e) = app.node.unlock_with_key(key) {
            tracing::warn!("keeping the vault unlocked across the restart: {e:#}");
        }
    }
    *APP.lock().unwrap() = Some(app);
    let _ = EVENTS.send(Event::Started);
    Ok(())
}

pub async fn stop() {
    let _guard = LIFECYCLE.lock().await;
    let app = APP.lock().unwrap().take();
    if let Some(app) = app {
        app.shutdown().await;
    }
}

/// Coarse change notifications for the UI and the Android sync adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Started,
    /// A collection changed. `by` names the local component that made the change, or is
    /// `None` for changes from other devices.
    Changed { collection: Collection, by: Option<&'static str> },
}

pub static EVENTS: LazyLock<broadcast::Sender<Event>> = LazyLock::new(|| {
    let (tx, _) = broadcast::channel(256);
    // Forward store events of whichever app is running.
    RT.spawn(async {
        let mut started = EVENTS.subscribe();
        loop {
            // Only keep the subscription, not the app, so a restart can release it.
            let Some(mut rx) = app().ok().map(|a| a.node.store().subscribe()) else {
                if started.recv().await.is_err() {
                    return;
                }
                continue;
            };
            loop {
                tokio::select! {
                    ev = rx.recv() => match ev {
                        Ok(ev) => {
                            let by = match ev.origin {
                                irohmerge_core::store::Origin::Local(c) => Some(c),
                                irohmerge_core::store::Origin::Remote(_) => None,
                            };
                            let _ = EVENTS.send(Event::Changed { collection: ev.collection, by });
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => break,
                    },
                    s = started.recv() => match s {
                        Ok(Event::Started) => break,
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => return,
                    },
                }
            }
        }
    });
    tx
});

pub fn init_logging() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let filter = tracing_subscriber::EnvFilter::new("info,iroh=warn,noq=warn");
        #[cfg(target_os = "android")]
        {
            use tracing_subscriber::layer::SubscriberExt;
            let subscriber = tracing_subscriber::registry()
                .with(filter)
                .with(tracing_android::layer("irohmerge").expect("android log layer"));
            let _ = tracing::subscriber::set_global_default(subscriber);
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_settings(dir.path()).unwrap().is_none());
        let mut s = Settings { device_name: "phone".into(), ..Default::default() };
        save_settings(dir.path(), &s).unwrap();
        assert_eq!(load_settings(dir.path()).unwrap(), Some(s.clone()));
        s.relay_mode = "custom".into();
        assert!(s.to_config(dir.path()).is_err());
        s.relay_urls = vec!["https://relay.example.org".into()];
        let c = s.to_config(dir.path()).unwrap();
        assert_eq!(c.relay, RelayConfig::Custom(vec!["https://relay.example.org".into()]));
        s.notes = false;
        s.notes_folder = Some("  ".into());
        let c = s.to_config(dir.path()).unwrap();
        assert!(!c.collections.contains(&Collection::Notes));
        assert!(c.notes_folder.is_none());
        // Unknown/missing fields fall back to defaults.
        let s: Settings = serde_json::from_str(r#"{"device_name":"x"}"#).unwrap();
        assert!(s.calendars && s.dav_enabled);
    }
}

/// Tests using the process-wide runtime must not run concurrently.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod restart_tests {
    use super::*;

    /// Applying new settings restarts the node in place (the database must be released
    /// by the old node before the new one opens it).
    #[test]
    fn restart_with_new_settings() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mut s = Settings { device_name: "a".into(), mdns: false, relay_mode: "disabled".into(), dav_enabled: false, ..Default::default() };
        save_settings(dir.path(), &s).unwrap();
        RT.block_on(start(dir.path().to_owned(), "x")).unwrap();
        // Something watching for changes, like the UI.
        let _rx = EVENTS.subscribe();
        app().unwrap().node.vault().init(b"passphrase").unwrap();
        s.notes_folder = Some(dir.path().join("Notes").to_string_lossy().into_owned());
        save_settings(dir.path(), &s).unwrap();
        let r = RT.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(20), start(dir.path().to_owned(), "x")).await
        });
        assert!(r.is_ok(), "restart hung");
        r.unwrap().unwrap();
        // The vault stays unlocked across a restart.
        assert!(app().unwrap().node.vault().is_unlocked());
        assert!(dir.path().join("Notes").is_dir());
        RT.block_on(stop());
    }
}
