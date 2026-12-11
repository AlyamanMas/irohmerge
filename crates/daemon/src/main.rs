//! `irohmerged`: the irohmerge sync daemon for Linux.

mod config;
mod control;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use irohmerge_core::crypto::SecretKey32;
use irohmerge_core::model::dav::Dav;
use irohmerge_core::{Collection, Node, NodeConfig};
use irohmerge_ipc::DavInfo;
use irohmerge_kdbx::KdbxBridge;
use irohmerge_notes::NotesFolder;
use tracing::{error, info, warn};

use crate::config::{Config, expand};

#[derive(Parser)]
#[command(version, about = "irohmerge peer-to-peer sync daemon")]
struct Args {
    /// Configuration file (default: ~/.config/irohmerge/config.toml if it exists).
    #[arg(short, long, env = "IROHMERGE_CONFIG")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,iroh=warn,noq=warn")),
        )
        .init();
    if let Err(e) = run(Args::parse()).await {
        error!("{e:#}");
        std::process::exit(1);
    }
}

fn read_key_file(path: &std::path::Path) -> Result<SecretKey32> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?);
    let bytes = zeroize::Zeroizing::new(
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(text.trim().as_bytes())
            .with_context(|| format!("{} is not a hex key", path.display()))?,
    );
    SecretKey32::from_slice(&bytes).with_context(|| format!("{} must hold a 32-byte key", path.display()))
}

fn dav_password(cfg: &Config, data_dir: &std::path::Path) -> Result<String> {
    if let Some(p) = &cfg.dav.password_file {
        return Ok(std::fs::read_to_string(expand(p))?.trim().to_owned());
    }
    let p = data_dir.join("dav-password");
    if let Ok(s) = std::fs::read_to_string(&p) {
        return Ok(s.trim().to_owned());
    }
    let pw = data_encoding::BASE32_NOPAD.encode(&rand::random::<[u8; 20]>()).to_lowercase();
    irohmerge_core::node::write_private(&p, pw.as_bytes())?;
    Ok(pw)
}

async fn run(args: Args) -> Result<()> {
    let (cfg, cfg_path) = Config::load(args.config.as_deref())?;
    match &cfg_path {
        Some(p) => info!("using configuration {}", p.display()),
        None => info!("no configuration file, using defaults"),
    }
    let data_dir = cfg.data_dir()?;
    let enabled = cfg.collections.enabled();

    let mut node_cfg = NodeConfig::new(&data_dir, cfg.device_name());
    node_cfg.relay = cfg.network.relay.clone();
    node_cfg.mdns = cfg.network.mdns;
    node_cfg.n0_discovery = cfg.network.n0_discovery;
    node_cfg.collections = enabled.clone();
    let node = Arc::new(Node::start(node_cfg).await?);
    info!(
        "this device: {} ({})",
        irohmerge_core::ids::format_device_id(&node.device_id()),
        cfg.device_name()
    );

    // Unlock automatically from a remembered key or a configured key file.
    let key_file = cfg
        .passwords
        .unlock_key_file
        .as_deref()
        .map(expand)
        .or_else(|| Some(control::remembered_key_path(&data_dir)).filter(|p| p.exists()));
    if let Some(kf) = key_file {
        match read_key_file(&kf).and_then(|k| node.unlock_with_key(k)) {
            Ok(()) => info!("password vault unlocked with {}", kf.display()),
            Err(e) => warn!("could not unlock the vault with {}: {e:#}", kf.display()),
        }
    }

    let mut tasks = Vec::new();

    if let Some(folder) = cfg.notes.folder.as_deref().map(expand) {
        if enabled.contains(&Collection::Notes) {
            let notes = Arc::new(NotesFolder::new(node.store().clone(), &folder)?);
            info!("syncing notes with {}", folder.display());
            tasks.push(tokio::spawn(async move {
                if let Err(e) = notes.run().await {
                    error!("notes folder: {e:#}");
                }
            }));
        }
    }

    let kdbx = match cfg.passwords.kdbx.as_deref().map(expand) {
        Some(path) if enabled.contains(&Collection::Passwords) => {
            let bridge = Arc::new(KdbxBridge::new(
                node.passwords().clone(),
                node.store().clone(),
                &path,
                cfg.passwords.keyfile.as_deref().map(expand),
            ));
            info!("bridging passwords with {}", path.display());
            // The bridge only runs while the vault is unlocked.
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

    let dav_enabled = cfg.dav.enable && (enabled.contains(&Collection::Contacts) || enabled.contains(&Collection::Calendars));
    let dav_info = if dav_enabled {
        let password = dav_password(&cfg, &data_dir)?;
        let listener = tokio::net::TcpListener::bind(cfg.dav.listen)
            .await
            .with_context(|| format!("binding CalDAV/CardDAV server to {}", cfg.dav.listen))?;
        if !cfg.dav.listen.ip().is_loopback() {
            warn!("the CalDAV/CardDAV server listens on {} which is not a loopback address; it uses plain HTTP", cfg.dav.listen);
        }
        let dav = Arc::new(Dav::new(node.store().clone()));
        let (user, pw) = (cfg.dav.username.clone(), password.clone());
        tasks.push(tokio::spawn(async move {
            if let Err(e) = irohmerge_dav::serve(dav, listener, &user, &pw).await {
                error!("CalDAV/CardDAV server: {e:#}");
            }
        }));
        DavInfo {
            enabled: true,
            url: format!("http://{}/dav/", cfg.dav.listen),
            username: cfg.dav.username.clone(),
            password,
        }
    } else {
        DavInfo { enabled: false, url: String::new(), username: String::new(), password: String::new() }
    };

    let socket = cfg.socket();
    let listener = control::bind(&socket)?;
    info!("control socket at {}", socket.display());
    let ctl = Arc::new(control::Control { node: node.clone(), data_dir: data_dir.clone(), kdbx, dav: dav_info });
    tasks.push(tokio::spawn(control::serve(ctl, listener)));

    shutdown_signal().await;
    info!("shutting down");
    for t in &tasks {
        t.abort();
    }
    node.shutdown().await;
    let _ = std::fs::remove_file(&socket);
    Ok(())
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
