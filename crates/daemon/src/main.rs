//! `irohmerged`: the irohmerge sync daemon for Linux.

mod config;
mod control;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use irohmerge_app::App;
use tracing::{error, info};

use crate::config::Config;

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
    let app = Arc::new(App::start(cfg.to_app_config()?).await?);
    info!(
        "this device: {} ({})",
        irohmerge_core::ids::format_device_id(&app.node.device_id()),
        app.config.device_name
    );
    let dav = app.dav_info();
    if dav.enabled {
        info!("CalDAV/CardDAV: {} (see `irohmerge dav`)", dav.url);
    }

    let socket = cfg.socket();
    let listener = control::bind(&socket)?;
    info!("control socket at {}", socket.display());
    let ctl = tokio::spawn(control::serve(app.clone(), listener));

    shutdown_signal().await;
    info!("shutting down");
    ctl.abort();
    app.shutdown().await;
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
