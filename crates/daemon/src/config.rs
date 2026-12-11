//! The daemon's TOML configuration.
//!
//! ```toml
//! device_name = "laptop"                 # default: the host name
//! data_dir = "~/.local/share/irohmerge"  # keys and the database
//! socket = "/run/user/1000/irohmerge/irohmerged.sock"
//!
//! [network]
//! relay = "default"                      # "default" (n0's public relays), "disabled",
//!                                        # or a list of self-hosted relay URLs
//! mdns = true                            # find devices on the local network
//! n0_discovery = true                    # publish/look up addresses via n0's DNS
//! port = 4919                            # fixed UDP port (default: random); open it in
//!                                        # the firewall for direct LAN connections
//!                                        # without relays
//!
//! [collections]                          # what this device syncs (all on by default)
//! passwords = true
//! notes = true
//! contacts = true
//! calendars = true
//!
//! [notes]
//! folder = "~/Notes"                     # optional Markdown folder
//!
//! [passwords]
//! kdbx = "~/Passwords.kdbx"              # optional KeePass file to bridge
//! keyfile = "~/Passwords.keyx"           # optional KeePass key file
//! unlock_key_file = "/run/credentials/irohmerged.service/vault-key"  # optional
//!
//! [dav]
//! enable = true
//! listen = "127.0.0.1:5232"
//! username = "irohmerge"
//! password_file = "..."                  # default: generated in data_dir
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use irohmerge_core::Collection;
use irohmerge_core::node::RelayConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub device_name: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub collections: Collections,
    #[serde(default)]
    pub notes: Notes,
    #[serde(default)]
    pub passwords: Passwords,
    #[serde(default)]
    pub dav: Dav,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default, deserialize_with = "relay")]
    pub relay: RelayConfig,
    #[serde(default = "yes")]
    pub mdns: bool,
    #[serde(default = "yes")]
    pub n0_discovery: bool,
    pub port: Option<u16>,
}

impl Default for Network {
    fn default() -> Self {
        Network { relay: RelayConfig::Default, mdns: true, n0_discovery: true, port: None }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collections {
    #[serde(default = "yes")]
    pub passwords: bool,
    #[serde(default = "yes")]
    pub notes: bool,
    #[serde(default = "yes")]
    pub contacts: bool,
    #[serde(default = "yes")]
    pub calendars: bool,
}

impl Default for Collections {
    fn default() -> Self {
        Collections { passwords: true, notes: true, contacts: true, calendars: true }
    }
}

impl Collections {
    pub fn enabled(&self) -> std::collections::BTreeSet<Collection> {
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
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Notes {
    pub folder: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Passwords {
    pub kdbx: Option<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub unlock_key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dav {
    #[serde(default = "yes")]
    pub enable: bool,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_user")]
    pub username: String,
    pub password_file: Option<PathBuf>,
}

impl Default for Dav {
    fn default() -> Self {
        Dav { enable: true, listen: default_listen(), username: default_user(), password_file: None }
    }
}

fn yes() -> bool {
    true
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:5232".parse().expect("valid address")
}

fn default_user() -> String {
    "irohmerge".into()
}

fn relay<'de, D: serde::Deserializer<'de>>(d: D) -> Result<RelayConfig, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Mode(String),
        Urls(Vec<String>),
    }
    match Raw::deserialize(d)? {
        Raw::Mode(m) if m == "default" => Ok(RelayConfig::Default),
        Raw::Mode(m) if m == "disabled" => Ok(RelayConfig::Disabled),
        Raw::Mode(m) => Err(serde::de::Error::custom(format!(
            "relay must be \"default\", \"disabled\" or a list of URLs, not {m:?}"
        ))),
        Raw::Urls(u) if u.is_empty() => Err(serde::de::Error::custom("relay URL list is empty")),
        Raw::Urls(u) => Ok(RelayConfig::Custom(u)),
    }
}

/// Expand a leading `~/`.
pub fn expand(p: &Path) -> PathBuf {
    match p.strip_prefix("~") {
        Ok(rest) => directories::BaseDirs::new()
            .map(|b| b.home_dir().join(rest))
            .unwrap_or_else(|| p.to_owned()),
        Err(_) => p.to_owned(),
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<(Config, Option<PathBuf>)> {
        let path = match path {
            Some(p) => Some(p.to_owned()),
            None => directories::ProjectDirs::from("", "", "irohmerge")
                .map(|d| d.config_dir().join("config.toml"))
                .filter(|p| p.exists()),
        };
        let cfg = match &path {
            Some(p) => {
                let text = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
                toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))?
            }
            None => Config::default(),
        };
        Ok((cfg, path))
    }

    pub fn data_dir(&self) -> Result<PathBuf> {
        match &self.data_dir {
            Some(d) => Ok(expand(d)),
            None => Ok(directories::ProjectDirs::from("", "", "irohmerge")
                .context("can't determine a data directory; set data_dir")?
                .data_dir()
                .to_owned()),
        }
    }

    pub fn socket(&self) -> PathBuf {
        self.socket.as_deref().map(expand).unwrap_or_else(irohmerge_ipc::default_socket)
    }

    pub fn to_app_config(&self) -> Result<irohmerge_app::AppConfig> {
        let mut c = irohmerge_app::AppConfig::new(self.data_dir()?, self.device_name());
        c.relay = self.network.relay.clone();
        c.mdns = self.network.mdns;
        c.port = self.network.port;
        c.n0_discovery = self.network.n0_discovery;
        c.collections = self.collections.enabled();
        c.notes_folder = self.notes.folder.as_deref().map(expand);
        c.kdbx = self.passwords.kdbx.as_deref().map(expand);
        c.kdbx_keyfile = self.passwords.keyfile.as_deref().map(expand);
        c.unlock_key_file = self.passwords.unlock_key_file.as_deref().map(expand);
        c.dav = self.dav.enable.then(|| irohmerge_app::DavConfig {
            listen: self.dav.listen,
            username: self.dav.username.clone(),
            password_file: self.dav.password_file.as_deref().map(expand),
        });
        Ok(c)
    }

    pub fn device_name(&self) -> String {
        self.device_name.clone().unwrap_or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "linux".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let c: Config = toml::from_str(
            r#"
            device_name = "pc"
            [network]
            relay = ["https://relay.example.org"]
            mdns = false
            [collections]
            passwords = false
            [notes]
            folder = "~/Notes"
            [passwords]
            kdbx = "/tmp/x.kdbx"
            [dav]
            listen = "127.0.0.1:9999"
            "#,
        )
        .unwrap();
        assert_eq!(c.network.relay, RelayConfig::Custom(vec!["https://relay.example.org".into()]));
        assert!(!c.network.mdns && c.network.n0_discovery);
        assert!(!c.collections.enabled().contains(&Collection::Passwords));
        assert_eq!(c.collections.enabled().len(), 3);
        assert_eq!(c.dav.listen.port(), 9999);
        assert!(c.dav.enable);
    }

    #[test]
    fn defaults_and_errors() {
        let c: Config = toml::from_str("").unwrap();
        assert_eq!(c.network.relay, RelayConfig::Default);
        assert_eq!(c.collections.enabled().len(), 4);
        let c: Config = toml::from_str("[network]\nrelay = \"disabled\"").unwrap();
        assert_eq!(c.network.relay, RelayConfig::Disabled);
        assert!(toml::from_str::<Config>("[network]\nrelay = \"bogus\"").is_err());
        assert!(toml::from_str::<Config>("typo = 1").is_err());
    }
}
