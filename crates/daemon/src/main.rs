//! `irohmerged`: the irohmerge sync daemon for Linux.

mod config;
mod control;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use irohmerge_app::host::{Host, HostEvent};
use irohmerge_core::net::files::{Direction, TransferState};
use tracing::{debug, error, info};

use crate::config::{Config, TomlSettings};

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

async fn run(args: Args) -> Result<()> {
    let (cfg, cfg_path) = Config::load(args.config.as_deref())?;
    match &cfg_path {
        Some(p) => info!("using configuration {}", p.display()),
        None => info!("no configuration file, using defaults"),
    }
    // The desktop app edits this file (created on first save if there is none).
    let settings_path = cfg_path
        .or_else(config::default_path)
        .unwrap_or_else(|| PathBuf::from("config.toml"));
    let host = Host::new(Box::new(TomlSettings { path: settings_path }));
    host.start().await?;
    let app = host.app()?;
    info!(
        "this device: {} ({})",
        irohmerge_core::ids::format_device_id(&app.node.device_id()),
        app.config().device_name
    );
    let dav = app.dav_info();
    if dav.enabled {
        info!("CalDAV/CardDAV: {} (see `irohmerge dav`)", dav.url);
    }
    drop(app);

    // The socket and data directory can't change while running.
    let socket = cfg.socket();
    let listener = control::bind(&socket)?;
    info!("control socket at {}", socket.display());
    let ctl = tokio::spawn(control::serve(host.clone(), listener));
    let notifier = cfg.files.notify.then(|| tokio::spawn(notify_received(host.clone())));

    shutdown_signal().await;
    info!("shutting down");
    ctl.abort();
    if let Some(n) = notifier {
        n.abort();
    }
    host.stop().await;
    let _ = std::fs::remove_file(&socket);
    Ok(())
}

/// Show a desktop notification for every received file (if `notify-send` is available
/// and there is a desktop session).
async fn notify_received(host: Arc<Host>) {
    let mut events = host.subscribe();
    loop {
        let t = match events.recv().await {
            Ok(HostEvent::Transfer(t)) => t,
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => return,
        };
        if t.direction != Direction::Receive || t.state != TransferState::Done {
            continue;
        }
        let from = host
            .app()
            .ok()
            .and_then(|a| a.node.status().ok())
            .and_then(|s| s.peers.into_iter().find(|p| p.id == t.device).map(|p| p.name))
            .unwrap_or_else(|| "another device".into());
        let body = t.path.clone().unwrap_or_else(|| t.name.clone());
        let r = tokio::process::Command::new("notify-send")
            .args(["--app-name=irohmerge", "--icon=document-save", &format!("Received {} from {from}", t.name), &body])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
        if let Err(e) = r {
            debug!("desktop notification: {e}");
        }
    }
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
