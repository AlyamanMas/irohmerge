//! Keeps one [`App`] running, restarts it when the configuration changes and forwards its
//! events. Used by the daemon and by the apps.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use irohmerge_core::Collection;
use irohmerge_core::net::files::TransferInfo;
use irohmerge_core::store::Origin;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::warn;

use crate::App;
use crate::settings::{Settings, SettingsStore};

/// Coarse change notifications for user interfaces and the Android sync adapters.
#[derive(Debug, Clone)]
pub enum HostEvent {
    Started,
    /// A collection changed. `by` names the local component that made the change, or is
    /// `None` for changes from other devices.
    Changed { collection: Collection, by: Option<&'static str> },
    /// A file transfer started, finished or failed.
    Transfer(TransferInfo),
}

/// The settings as shown in the settings page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsView {
    pub settings: Settings,
    pub editable: bool,
    pub location: String,
}

struct Running {
    app: Arc<App>,
    forwarder: tokio::task::JoinHandle<()>,
}

pub struct Host {
    store: Box<dyn SettingsStore>,
    running: Mutex<Option<Running>>,
    /// Serialises start/stop so concurrent callers don't start two nodes.
    lifecycle: tokio::sync::Mutex<()>,
    events: broadcast::Sender<HostEvent>,
}

impl Host {
    pub fn new(store: Box<dyn SettingsStore>) -> Arc<Host> {
        Arc::new(Host {
            store,
            running: Mutex::new(None),
            lifecycle: tokio::sync::Mutex::new(()),
            events: broadcast::channel(256).0,
        })
    }

    pub fn app(&self) -> Result<Arc<App>> {
        self.running
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| r.app.clone())
            .context("irohmerge is not running")
    }

    pub fn is_running(&self) -> bool {
        self.running.lock().unwrap().is_some()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<HostEvent> {
        self.events.subscribe()
    }

    pub fn settings(&self) -> Result<SettingsView> {
        Ok(SettingsView { settings: self.store.load()?, editable: self.store.editable(), location: self.store.location() })
    }

    /// Save new settings and apply them (restarting only if needed).
    pub async fn apply_settings(&self, s: &Settings) -> Result<()> {
        if !self.store.editable() {
            anyhow::bail!("the settings in {} can't be changed from here", self.store.location());
        }
        let previous = self.store.load()?;
        self.store.save(s)?;
        if let Err(e) = self.start().await {
            // Don't leave settings saved that can't start: the next launch would fail too.
            if let Err(e2) = self.store.save(&previous) {
                warn!("restoring the previous settings: {e2:#}");
            }
            return Err(e);
        }
        if let Ok(app) = self.app() {
            // Keep the group's view of this device's name current.
            if app.config().device_name != s.device_name {
                let _ = app.node.rename(&s.device_name);
            }
        }
        Ok(())
    }

    /// Start with the saved settings. If already running, apply changed settings, without
    /// a restart where possible.
    pub async fn start(&self) -> Result<()> {
        let _guard = self.lifecycle.lock().await;
        let config = self.store.config()?;
        let current = self.app().ok();
        let mut carry = None;
        let mut previous = None;
        if let Some(app) = current {
            if app.reconfigure(&config).await? {
                return Ok(());
            }
            // Applying settings shouldn't lock the password vault or drop forwards added
            // at runtime.
            carry = Some((app.node.vault().export_key().ok(), app.runtime_forwards()));
            previous = Some(app.config());
            self.shutdown_app().await;
        }
        let (app, result) = match App::start(config).await {
            Ok(app) => (app, Ok(())),
            Err(e) => {
                // Keep running with the settings that worked.
                let Some(previous) = previous else { return Err(e) };
                warn!("starting with the new settings: {e:#}; going back to the previous ones");
                match App::start(previous).await {
                    Ok(app) => (app, Err(e.context("the new settings couldn't be applied"))),
                    Err(e2) => {
                        warn!("restarting with the previous settings: {e2:#}");
                        return Err(e);
                    }
                }
            }
        };
        let app = Arc::new(app);
        if let Some((key, forwards)) = carry {
            if let Some(key) = key {
                if let Err(e) = app.node.unlock_with_key(key) {
                    warn!("keeping the vault unlocked across the restart: {e:#}");
                }
            }
            for spec in forwards {
                if let Err(e) = app.node.add_forward(spec, false).await {
                    warn!("restoring a port forward: {e:#}");
                }
            }
        }
        let forwarder = tokio::spawn(forward_events(app.clone(), self.events.clone()));
        *self.running.lock().unwrap() = Some(Running { app, forwarder });
        let _ = self.events.send(HostEvent::Started);
        result
    }

    pub async fn stop(&self) {
        let _guard = self.lifecycle.lock().await;
        self.shutdown_app().await;
    }

    async fn shutdown_app(&self) {
        let running = self.running.lock().unwrap().take();
        if let Some(r) = running {
            r.forwarder.abort();
            r.app.shutdown().await;
        }
    }
}

/// Forward the events of one app. Only the subscriptions are kept, not the app, so a
/// stopped app is released.
fn forward_events(app: Arc<App>, events: broadcast::Sender<HostEvent>) -> impl Future<Output = ()> {
    let mut docs = app.node.store().subscribe();
    let mut transfers = app.node.subscribe_transfers();
    drop(app);
    async move {
        loop {
            tokio::select! {
                ev = docs.recv() => match ev {
                    Ok(ev) => {
                        let by = match ev.origin {
                            Origin::Local(c) => Some(c),
                            Origin::Remote(_) => None,
                        };
                        let _ = events.send(HostEvent::Changed { collection: ev.collection, by });
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return,
                },
                t = transfers.recv() => match t {
                    Ok(t) => {
                        let _ = events.send(HostEvent::Transfer(t));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{ExposedService, JsonSettings};

    #[tokio::test(flavor = "multi_thread")]
    async fn apply_settings_live_or_by_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = JsonSettings { data_dir: dir.path().join("data"), default_name: "x".into() };
        let mut s = Settings { device_name: "a".into(), mdns: false, relay_mode: "disabled".into(), dav_enabled: false, ..Default::default() };
        s.files_folder = Some(dir.path().join("in").to_string_lossy().into_owned());
        store.save(&s).unwrap();
        let host = Host::new(Box::new(store));
        host.start().await.unwrap();
        let mut events = host.subscribe();
        let first = host.app().unwrap();
        first.node.vault().init(b"passphrase").unwrap();

        // Files and forwarding settings apply without a restart.
        s.exposed = vec![ExposedService { name: "ssh".into(), target: "127.0.0.1:22".into() }];
        s.files_folder = Some(dir.path().join("in2").to_string_lossy().into_owned());
        host.apply_settings(&s).await.unwrap();
        let same = host.app().unwrap();
        assert!(Arc::ptr_eq(&first, &same));
        assert_eq!(same.node.exposed()["ssh"], "127.0.0.1:22");
        assert_eq!(same.node.files_dir(), Some(dir.path().join("in2")));
        drop(same);

        // Other settings restart the node, keeping the vault unlocked; the old app is
        // released.
        s.notes_folder = Some(dir.path().join("Notes").to_string_lossy().into_owned());
        let r = tokio::time::timeout(std::time::Duration::from_secs(20), host.apply_settings(&s)).await;
        r.expect("restart hung").unwrap();
        assert!(matches!(events.recv().await.unwrap(), HostEvent::Started));
        let second = host.app().unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second.node.vault().is_unlocked());
        assert!(dir.path().join("Notes").is_dir());
        assert_eq!(second.node.exposed()["ssh"], "127.0.0.1:22");
        drop(first);
        drop(second);

        // Settings that can't start (a port in use) are refused: the previous ones keep
        // running, unlocked, and stay saved.
        let taken = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let mut bad = s.clone();
        bad.port = taken.local_addr().unwrap().port();
        assert!(host.apply_settings(&bad).await.is_err());
        let third = host.app().unwrap();
        assert!(third.node.vault().is_unlocked());
        assert_eq!(host.settings().unwrap().settings.port, s.port);
        drop(third);
        host.stop().await;
        assert!(!host.is_running());
    }
}
