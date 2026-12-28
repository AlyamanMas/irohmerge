//! User-facing settings, as edited in the app's settings page.
//!
//! The Android and Windows apps keep them as `settings.json` in the data directory
//! ([`JsonSettings`]); the Linux daemon maps them onto its TOML configuration.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use irohmerge_core::Collection;
use irohmerge_core::node::RelayConfig;
use serde::{Deserialize, Serialize};

use crate::{AppConfig, DavConfig, ForwardConfig};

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
    /// Accept files sent by other devices.
    pub receive_files: bool,
    /// Where received files are saved (default: the platform's downloads folder).
    pub files_folder: Option<String>,
    /// Services other devices may forward ports to.
    pub exposed: Vec<ExposedService>,
    /// Local ports forwarded to services of other devices.
    pub forwards: Vec<ForwardConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposedService {
    pub name: String,
    /// `host:port`, usually on this device (`127.0.0.1:22`).
    pub target: String,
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
            receive_files: true,
            files_folder: None,
            exposed: vec![],
            forwards: vec![],
        }
    }
}

/// The downloads folder for received files, if the platform has one.
pub fn default_files_dir() -> Option<PathBuf> {
    if cfg!(target_os = "android") {
        return Some(PathBuf::from("/storage/emulated/0/Download/irohmerge"));
    }
    let dirs = directories::UserDirs::new()?;
    let downloads = dirs
        .download_dir()
        .map(Path::to_owned)
        .unwrap_or_else(|| dirs.home_dir().join("Downloads"));
    Some(downloads.join("irohmerge"))
}

/// A device name as shown to other devices: trimmed, not empty, not overly long.
pub fn device_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("the device name can't be empty");
    }
    if name.chars().count() > 64 {
        bail!("the device name is too long (at most 64 characters)");
    }
    Ok(name.to_owned())
}

fn nonempty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Validate exposed services and turn them into a map.
pub fn exposed_map(services: &[ExposedService]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for s in services {
        let name = s.name.trim();
        let target = s.target.trim();
        if name.is_empty() {
            bail!("an exposed service has no name");
        }
        if !name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.')) {
            bail!("service name {name:?} may only contain letters, digits, '-', '_' and '.'");
        }
        let port_ok = target.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0));
        if !port_ok {
            bail!("the target of {name} must be host:port, e.g. 127.0.0.1:22 (not {target:?})");
        }
        if map.insert(name.to_owned(), target.to_owned()).is_some() {
            bail!("two exposed services are named {name}");
        }
    }
    Ok(map)
}

impl Settings {
    pub fn relay(&self) -> Result<RelayConfig> {
        Ok(match self.relay_mode.as_str() {
            "disabled" => RelayConfig::Disabled,
            "custom" => {
                let urls: Vec<String> = self.relay_urls.iter().map(|u| u.trim().to_owned()).filter(|u| !u.is_empty()).collect();
                anyhow::ensure!(!urls.is_empty(), "add at least one relay URL or use the default relays");
                RelayConfig::Custom(urls)
            }
            _ => RelayConfig::Default,
        })
    }

    pub fn collections(&self) -> std::collections::BTreeSet<Collection> {
        [
            (Collection::Passwords, self.passwords),
            (Collection::Notes, self.notes),
            (Collection::Contacts, self.contacts),
            (Collection::Calendars, self.calendars),
        ]
        .into_iter()
        .filter(|(_, on)| *on)
        .map(|(c, _)| c)
        .collect()
    }

    pub fn files_dir(&self) -> Option<PathBuf> {
        if !self.receive_files {
            return None;
        }
        nonempty(&self.files_folder).map(PathBuf::from).or_else(default_files_dir)
    }

    pub fn validated_forwards(&self) -> Result<Vec<ForwardConfig>> {
        self.forwards
            .iter()
            .map(|f| {
                let f = ForwardConfig { device: f.device.trim().into(), service: f.service.trim().into(), listen: f.listen.trim().into() };
                if f.device.is_empty() || f.service.is_empty() {
                    bail!("a port forward needs a device and a service");
                }
                f.listen_addr()?;
                Ok(f)
            })
            .collect()
    }

    /// The app configuration (for the apps, which keep settings as JSON).
    pub fn to_config(&self, data_dir: &Path) -> Result<AppConfig> {
        let mut c = AppConfig::new(data_dir, device_name(&self.device_name)?);
        c.relay = self.relay()?;
        c.mdns = self.mdns;
        c.port = (self.port != 0).then_some(self.port);
        c.collections = self.collections();
        let path = |s: &Option<String>| nonempty(s).map(PathBuf::from);
        c.notes_folder = path(&self.notes_folder);
        c.kdbx = path(&self.kdbx_path);
        c.kdbx_keyfile = path(&self.kdbx_keyfile);
        c.dav = self.dav_enabled.then(|| DavConfig {
            listen: ([127, 0, 0, 1], self.dav_port).into(),
            username: "irohmerge".into(),
            password_file: None,
        });
        c.files_dir = self.files_dir();
        c.exposed = exposed_map(&self.exposed)?;
        c.forwards = self.validated_forwards()?;
        Ok(c)
    }
}

/// Where a host keeps its settings.
pub trait SettingsStore: Send + Sync {
    fn load(&self) -> Result<Settings>;
    /// Check and save new settings.
    fn save(&self, s: &Settings) -> Result<()>;
    /// The configuration to run with, from the saved settings.
    fn config(&self) -> Result<AppConfig>;
    /// Whether [`SettingsStore::save`] can work (a configuration managed by NixOS can't
    /// be changed from the app).
    fn editable(&self) -> bool {
        true
    }
    /// Where the settings are kept, to show to the user.
    fn location(&self) -> String;
}

/// Settings kept as `settings.json` in the data directory (Android and Windows apps).
pub struct JsonSettings {
    pub data_dir: PathBuf,
    /// Device name on first start.
    pub default_name: String,
}

impl JsonSettings {
    fn path(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    fn read(&self) -> Result<Option<Settings>> {
        match std::fs::read(self.path()) {
            Ok(b) => Ok(Some(serde_json::from_slice(&b).context("reading settings.json")?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

impl SettingsStore for JsonSettings {
    fn load(&self) -> Result<Settings> {
        match self.read()? {
            Some(s) => Ok(s),
            None => {
                let s = Settings { device_name: self.default_name.clone(), ..Default::default() };
                self.save(&s)?;
                Ok(s)
            }
        }
    }

    fn save(&self, s: &Settings) -> Result<()> {
        s.to_config(&self.data_dir)?;
        std::fs::create_dir_all(&self.data_dir)?;
        irohmerge_core::node::write_private(&self.path(), &serde_json::to_vec_pretty(s)?)
    }

    fn config(&self) -> Result<AppConfig> {
        self.load()?.to_config(&self.data_dir)
    }

    fn location(&self) -> String {
        self.path().display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let store = JsonSettings { data_dir: dir.path().to_owned(), default_name: "phone".into() };
        // Created with defaults on first load.
        let mut s = store.load().unwrap();
        assert_eq!(s.device_name, "phone");
        assert!(dir.path().join("settings.json").exists());
        s.relay_mode = "custom".into();
        assert!(store.save(&s).is_err());
        s.relay_urls = vec!["https://relay.example.org".into()];
        store.save(&s).unwrap();
        assert_eq!(store.load().unwrap(), s);
        let c = store.config().unwrap();
        assert_eq!(c.relay, RelayConfig::Custom(vec!["https://relay.example.org".into()]));

        s.device_name = "  ".into();
        assert!(store.save(&s).is_err());
        s.device_name = " phone ".into();
        assert_eq!(s.to_config(dir.path()).unwrap().device_name, "phone");

        s.notes = false;
        s.notes_folder = Some("  ".into());
        let c = s.to_config(dir.path()).unwrap();
        assert!(!c.collections.contains(&Collection::Notes));
        assert!(c.notes_folder.is_none());

        // Files and forwarding.
        s.receive_files = false;
        assert!(s.to_config(dir.path()).unwrap().files_dir.is_none());
        s.receive_files = true;
        s.files_folder = Some("/tmp/in".into());
        assert_eq!(s.to_config(dir.path()).unwrap().files_dir, Some(PathBuf::from("/tmp/in")));
        s.exposed = vec![ExposedService { name: "ssh".into(), target: "127.0.0.1:22".into() }];
        assert_eq!(s.to_config(dir.path()).unwrap().exposed["ssh"], "127.0.0.1:22");
        for bad in ["127.0.0.1", ":22", "host:0", "host:99999"] {
            s.exposed[0].target = bad.into();
            assert!(s.to_config(dir.path()).is_err(), "{bad}");
        }
        s.exposed = vec![ExposedService { name: "a b".into(), target: "h:1".into() }];
        assert!(s.to_config(dir.path()).is_err());
        s.exposed.clear();
        s.forwards = vec![ForwardConfig { device: "laptop".into(), service: "ssh".into(), listen: "2222".into() }];
        assert_eq!(s.to_config(dir.path()).unwrap().forwards[0].listen_addr().unwrap().to_string(), "127.0.0.1:2222");
        s.forwards[0].listen = "nope".into();
        assert!(s.to_config(dir.path()).is_err());

        // Unknown/missing fields fall back to defaults (settings from older versions).
        let s: Settings = serde_json::from_str(r#"{"device_name":"x"}"#).unwrap();
        assert!(s.calendars && s.dav_enabled && s.receive_files);
    }
}
