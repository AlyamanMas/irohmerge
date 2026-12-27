//! `irohmerge`: control the irohmerge daemon.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use irohmerge_ipc::{Reply, Request, Secret, call};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

#[derive(Parser)]
#[command(version, about = "Control the irohmerge sync daemon")]
struct Cli {
    /// Control socket of the daemon.
    #[arg(long, env = "IROHMERGE_SOCKET", global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show this device, the vault state and paired devices.
    Status,
    /// Show this device's id (also as a QR code).
    Id {
        #[arg(long)]
        light_terminal: bool,
    },
    /// Invite another device: shows a one-time pairing code and QR code.
    Pair {
        /// Render the QR code for a terminal with a light background.
        #[arg(long)]
        light_terminal: bool,
        /// Wait until a device has paired.
        #[arg(long)]
        wait: bool,
    },
    /// Join the group of another device using the pairing code it shows.
    Join {
        code: String,
        /// Leave the devices this one is currently paired with.
        #[arg(long)]
        force: bool,
    },
    /// List paired devices.
    Devices,
    /// Permanently remove a device from the group.
    Remove { device_id: String },
    /// Try to connect to all devices now.
    Sync,
    /// Unlock the password vault.
    Unlock {
        /// Remember the vault key on this device so the daemon unlocks at startup.
        /// Anyone who can read the daemon's data directory can then read your passwords.
        #[arg(long)]
        remember: bool,
    },
    /// Lock the password vault.
    Lock,
    /// Password vault management.
    #[command(subcommand)]
    Passwords(PasswordsCmd),
    /// Show or delete the history of a password entry.
    History {
        /// Entry title or id.
        entry: String,
        /// Delete these history entries (ids from the listing).
        #[arg(long, num_args = 1.., conflicts_with = "delete_all")]
        delete: Vec<String>,
        /// Delete the entry's whole history.
        #[arg(long)]
        delete_all: bool,
        /// Show the values stored in history entries.
        #[arg(long)]
        reveal: bool,
    },
    /// Show how to connect calendar and contacts apps.
    Dav,
}

#[derive(Subcommand)]
enum PasswordsCmd {
    /// Set up the password vault on this device.
    Setup,
    /// Set the master password of the bridged kdbx file.
    KdbxPassword,
    /// Change the vault passphrase.
    ChangePassphrase,
    /// Forget a remembered vault key.
    Forget,
    /// List password entries (titles and user names only).
    List,
}

fn prompt(msg: &str) -> Result<Secret> {
    Ok(Secret::new(rpassword::prompt_password(msg)?))
}

fn prompt_new(msg: &str) -> Result<Secret> {
    let a = prompt(msg)?;
    let b = prompt("Repeat: ")?;
    if *a.0 != *b.0 {
        bail!("the entries don't match");
    }
    if a.0.chars().count() < 8 {
        bail!("use at least 8 characters");
    }
    Ok(a)
}

fn qr(data: &str, light_terminal: bool) -> Result<String> {
    let code = QrCode::new(data.as_bytes())?;
    let mut r = code.render::<Dense1x2>();
    if !light_terminal {
        // Blocks are drawn in the (light) foreground colour on dark terminals.
        r.dark_color(Dense1x2::Light).light_color(Dense1x2::Dark);
    }
    Ok(r.quiet_zone(true).build())
}

fn time(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "?".into())
}

/// "3 min ago", "2 h ago", or a date.
fn ago(ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let secs = now.saturating_sub(ms) / 1000;
    match secs {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", secs / 60),
        3600..86400 => format!("{} h ago", secs / 3600),
        _ => time(ms as i64),
    }
}

fn bytes(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KiB", n as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MiB", n as f64 / 1_048_576.0),
        _ => format!("{:.2} GiB", n as f64 / 1_073_741_824.0),
    }
}

fn print_peer(p: &irohmerge_core::node::PeerStatus) {
    use irohmerge_core::node::PathKind;
    let state = match (&p.connection, &p.sync) {
        (Some(c), _) if c.kind == PathKind::Direct => "connected directly",
        (Some(_), _) => "connected via relay",
        (None, _) if p.connected => "connected",
        _ => "offline",
    };
    println!("  {} [{state}]\n    {}", p.name, p.id);
    if let Some(c) = &p.connection {
        let via = match c.kind {
            PathKind::Direct => format!("address {}", c.remote),
            PathKind::Relay => format!("relay {} (no direct path found yet)", c.remote),
        };
        println!("    {via}, round trip {} ms, since {}", c.rtt_ms, ago(c.since));
        println!("    traffic: {} sent, {} received", bytes(c.sent_bytes), bytes(c.received_bytes));
    }
    match &p.sync {
        Some(s) if s.in_sync => println!("    sync: up to date"),
        Some(s) if s.pending_docs > 0 => println!("    sync: syncing ({} items)", s.pending_docs),
        Some(_) => println!("    sync: comparing"),
        None => {
            if let Some(t) = p.last_seen {
                println!("    last seen {}", ago(t));
            }
        }
    }
    if let (Some(t), false) = (p.last_synced, p.sync.as_ref().is_some_and(|s| s.in_sync)) {
        println!("    last fully synced {}", ago(t));
    }
    if let Some(c) = &p.collections {
        let c: Vec<String> = c.iter().map(|c| c.to_string()).collect();
        println!("    carries: {}", c.join(", "));
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = run(Cli::parse()).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let socket = cli.socket.unwrap_or_else(irohmerge_ipc::default_socket);
    let req = |r: Request| {
        let socket = socket.clone();
        async move { call(&socket, &r).await }
    };
    match cli.cmd {
        Cmd::Status | Cmd::Devices => {
            let Reply::Status(s) = req(Request::Status).await? else { bail!("unexpected reply") };
            println!("This device: {} ({})", s.device_name, s.device_id);
            println!(
                "Password vault: {}",
                match s.vault {
                    irohmerge_core::node::VaultStatus::NotSetUp => "not set up (irohmerge passwords setup)",
                    irohmerge_core::node::VaultStatus::Locked => "locked (irohmerge unlock)",
                    irohmerge_core::node::VaultStatus::Unlocked => "unlocked",
                }
            );
            let colls: Vec<String> = s.collections.iter().map(|c| c.to_string()).collect();
            println!("Syncing: {}", colls.join(", "));
            if s.peers.iter().all(|p| p.removed) {
                println!("\nNo paired devices yet. Run `irohmerge pair` here, or `irohmerge join <code>`.");
            } else {
                println!("\nDevices:");
                for p in s.peers.iter().filter(|p| !p.removed) {
                    print_peer(p);
                }
            }
        }
        Cmd::Id { light_terminal } => {
            let Reply::Status(s) = req(Request::Status).await? else { bail!("unexpected reply") };
            println!("{}", qr(&s.device_id, light_terminal)?);
            println!("{}", s.device_id);
        }
        Cmd::Pair { light_terminal, wait } => {
            let before: usize = match req(Request::Status).await? {
                Reply::Status(s) => s.peers.iter().filter(|p| !p.removed).count(),
                _ => 0,
            };
            let Reply::Invite(inv) = req(Request::Invite).await? else { bail!("unexpected reply") };
            println!("Scan this with the irohmerge app on the other device:\n");
            println!("{}", qr(&inv.uri, light_terminal)?);
            println!("Or enter this code on the other device (`irohmerge join <code>`):\n");
            println!("  {}\n", inv.code);
            println!("If the devices can't find each other (no internet, no LAN discovery), use the full link,");
            println!("which also contains this device's addresses:\n");
            println!("  {}\n", inv.uri);
            println!("The code works once and expires in {} minutes.", inv.expires_in_secs / 60);
            if wait {
                println!("Waiting for the other device...");
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(inv.expires_in_secs);
                while std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    if let Reply::Status(s) = req(Request::Status).await? {
                        let now: Vec<_> = s.peers.iter().filter(|p| !p.removed).collect();
                        if now.len() > before {
                            println!("Paired with {}.", now.last().map(|p| p.name.as_str()).unwrap_or("a new device"));
                            return Ok(());
                        }
                    }
                }
                bail!("the code expired before a device paired");
            }
        }
        Cmd::Join { code, force } => {
            let Reply::Joined { inviter } = req(Request::Join { code, force }).await? else { bail!("unexpected reply") };
            println!("Paired with {inviter}. Syncing starts now.");
        }
        Cmd::Remove { device_id } => {
            req(Request::RemoveDevice { id: device_id }).await?;
            println!("Device removed. It can no longer sync with any device in the group.");
        }
        Cmd::Sync => {
            req(Request::SyncNow).await?;
            println!("Connecting to devices.");
        }
        Cmd::Unlock { remember } => {
            let passphrase = prompt("Vault passphrase: ")?;
            req(Request::Unlock { passphrase, remember }).await?;
            println!("Unlocked.{}", if remember { " The key is remembered on this device." } else { "" });
        }
        Cmd::Lock => {
            req(Request::Lock).await?;
            println!("Locked.");
        }
        Cmd::Passwords(PasswordsCmd::Setup) => {
            println!("Choose a passphrase for the password vault on this device. Each device has its own;");
            println!("it protects the passwords stored here and is never sent anywhere.");
            let passphrase = prompt_new("New vault passphrase: ")?;
            req(Request::VaultInit { passphrase }).await?;
            println!("Vault set up and unlocked.");
            println!("If you bridge a KeePass file, set its master password with `irohmerge passwords kdbx-password`.");
        }
        Cmd::Passwords(PasswordsCmd::KdbxPassword) => {
            let password = prompt("Master password of the kdbx file (empty if it only uses a key file): ")?;
            req(Request::SetKdbxPassword { password }).await?;
            println!("Saved (encrypted in the vault).");
        }
        Cmd::Passwords(PasswordsCmd::ChangePassphrase) => {
            let old = prompt("Current vault passphrase: ")?;
            let new = prompt_new("New vault passphrase: ")?;
            req(Request::ChangePassphrase { old, new }).await?;
            println!("Passphrase changed.");
        }
        Cmd::Passwords(PasswordsCmd::Forget) => {
            req(Request::Forget).await?;
            println!("The remembered key was deleted; the vault must be unlocked manually after restarts.");
        }
        Cmd::Passwords(PasswordsCmd::List) => {
            let Reply::Passwords { items } = req(Request::ListPasswords).await? else { bail!("unexpected reply") };
            if items.is_empty() {
                println!("No password entries (or the vault is locked).");
            }
            for i in items {
                let group = if i.group.is_empty() { String::new() } else { format!("{}/", i.group) };
                let user = if i.username.is_empty() { String::new() } else { format!(" ({})", i.username) };
                let hist = if i.history > 0 { format!(", {} in history", i.history) } else { String::new() };
                println!("{}  {group}{}{user}{hist}", i.id, i.title);
            }
        }
        Cmd::History { entry, delete, delete_all, reveal } => {
            if delete_all || !delete.is_empty() {
                let ids = if delete_all { None } else { Some(delete) };
                let Reply::Deleted { count } = req(Request::DeleteHistory { entry, ids }).await? else {
                    bail!("unexpected reply")
                };
                println!("Deleted {count} history entr{} on all devices.", if count == 1 { "y" } else { "ies" });
                return Ok(());
            }
            let Reply::History(h) = req(Request::History { entry, reveal }).await? else { bail!("unexpected reply") };
            println!("History of {} ({}):", h.title, h.id);
            if h.entries.is_empty() {
                println!("  (empty)");
            }
            for e in h.entries {
                let changed = if e.changed.is_empty() { "no differences".to_owned() } else { format!("differs in {}", e.changed.join(", ")) };
                println!("  {}  {}  {changed}", e.id, time(e.time));
                for (k, v) in e.values {
                    println!("      {k}: {v}");
                }
                if !e.unreadable.is_empty() {
                    println!("      (not readable: {})", e.unreadable.join(", "));
                }
            }
            println!("\nDelete with `irohmerge history <entry> --delete <id>...` or `--delete-all`.");
        }
        Cmd::Dav => {
            let Reply::Dav(d) = req(Request::DavInfo).await? else { bail!("unexpected reply") };
            if !d.enabled {
                println!("The CalDAV/CardDAV server is disabled.");
            } else {
                println!("Add a CalDAV and/or CardDAV account in your calendar or contacts app:\n");
                println!("  Server:   {}", d.url);
                println!("  Username: {}", d.username);
                println!("  Password: {}", d.password);
            }
        }
    }
    Ok(())
}
