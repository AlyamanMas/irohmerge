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
    /// Send files or folders to a device. They are sent as soon as it is connected, also
    /// after restarts.
    Send {
        /// Device name or id.
        device: String,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Show file transfers.
    Transfers {
        /// Cancel a transfer (id from the listing).
        #[arg(long)]
        cancel: Option<String>,
        /// Remove finished transfers from the list.
        #[arg(long)]
        clear: bool,
        /// Keep showing progress until all transfers are finished.
        #[arg(long, short)]
        watch: bool,
    },
    /// List the services a device exposes for port forwarding.
    Services {
        /// Device name or id.
        device: String,
    },
    /// Forward a local port to a service exposed by another device (until the daemon
    /// stops; add `[[forward]]` to the configuration to keep it).
    Forward {
        /// Device name or id.
        device: String,
        /// Service name (see `irohmerge services <device>`).
        service: String,
        /// Port or address to listen on (default: a free port on 127.0.0.1).
        #[arg(long, short, default_value = "0")]
        listen: String,
    },
    /// Import a KeePass (.kdbx), vCard (.vcf) or iCalendar (.ics) file. Importing again
    /// doesn't duplicate anything.
    Import {
        file: PathBuf,
        /// Key file of a KeePass database.
        #[arg(long)]
        keyfile: Option<PathBuf>,
    },
    /// Export passwords (KeePass .kdbx), contacts (.vcf) or calendars (.ics) to a file.
    Export {
        #[arg(value_enum)]
        what: ExportKind,
        file: PathBuf,
        /// Key file to protect a KeePass export with (in addition to or instead of a password).
        #[arg(long)]
        keyfile: Option<PathBuf>,
        /// Replace the file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// List port forwards, or remove one.
    Forwards {
        /// Stop a forward (id from the listing).
        #[arg(long)]
        remove: Option<u64>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ExportKind {
    Passwords,
    Contacts,
    Calendars,
}

fn absolute(p: &std::path::Path) -> Result<PathBuf> {
    Ok(if p.is_absolute() { p.to_owned() } else { std::env::current_dir()?.join(p) })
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

fn device_names(reply: &Reply) -> std::collections::HashMap<String, String> {
    match reply {
        Reply::Status(s) => s.peers.iter().map(|p| (p.id.clone(), p.name.clone())).collect(),
        _ => Default::default(),
    }
}

fn print_transfer(t: &irohmerge_core::net::files::TransferInfo, names: &std::collections::HashMap<String, String>) {
    use irohmerge_core::net::files::{Direction, TransferState};
    let device = names.get(&t.device).cloned().unwrap_or_else(|| t.device.clone());
    let dir = match t.direction {
        Direction::Send => format!("to {device}"),
        Direction::Receive => format!("from {device}"),
    };
    let pct = if t.size == 0 { 100 } else { t.transferred * 100 / t.size };
    let state = match t.state {
        TransferState::Queued => "waiting".to_owned(),
        TransferState::Active => format!("{pct}% of {}", bytes(t.size)),
        TransferState::Done => format!("done, {}", bytes(t.size)),
        TransferState::Failed => "failed".into(),
        TransferState::Cancelled => "cancelled".into(),
    };
    println!("{}  {} {dir}: {state}", &t.id[..8.min(t.id.len())], t.name);
    if let Some(e) = &t.error {
        println!("          {e}");
    }
    if let (Direction::Receive, TransferState::Done, Some(p)) = (t.direction, t.state, &t.path) {
        println!("          saved as {p}");
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Exit quietly when the output is closed early (`irohmerge status | head`), like other
    // command line tools, instead of panicking on the failed write.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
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
            let Reply::Overview(o) = req(Request::Overview).await? else { bail!("unexpected reply") };
            let s = &o.status;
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
            println!();
            match &o.files_dir {
                Some(d) => println!("Received files go to {d}"),
                None => println!("Receiving files is turned off"),
            }
            if !o.exposed.is_empty() {
                let e: Vec<String> = o.exposed.iter().map(|(k, v)| format!("{k} ({v})")).collect();
                println!("Exposed services: {}", e.join(", "));
            }
            let active = o.transfers.iter().filter(|t| !t.state.finished()).count();
            if active > 0 {
                println!("{active} file transfer(s) in progress or waiting (irohmerge transfers)");
            }
            if !o.forwards.is_empty() {
                println!("{} port forward(s) (irohmerge forwards)", o.forwards.len());
            }
            for w in &o.warnings {
                println!("Warning: {w}");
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
        Cmd::Send { device, paths } => {
            let paths = paths
                .iter()
                .map(|p| {
                    // Keep the name given (a symlink arrives under its own name), except for
                    // `.` and `..`, which have none.
                    let abs = absolute(p)?;
                    if abs.file_name().is_some() && !p.ends_with("..") {
                        std::fs::metadata(&abs).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
                        Ok(abs)
                    } else {
                        std::fs::canonicalize(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            let Reply::Queued { count } = req(Request::SendFiles { device: device.clone(), paths, delete_after: false }).await? else {
                bail!("unexpected reply")
            };
            println!("Queued {count} file{} for {device}. See progress with `irohmerge transfers -w`.", if count == 1 { "" } else { "s" });
        }
        Cmd::Transfers { cancel, clear, watch } => {
            if let Some(id) = cancel {
                req(Request::CancelTransfer { id }).await?;
                println!("Cancelled.");
                return Ok(());
            }
            if clear {
                req(Request::ClearTransfers).await?;
            }
            let names = device_names(&req(Request::Status).await?);
            loop {
                let Reply::Transfers { items } = req(Request::Transfers).await? else { bail!("unexpected reply") };
                if items.is_empty() {
                    println!("No transfers.");
                }
                for t in &items {
                    print_transfer(t, &names);
                }
                let busy = items.iter().any(|t| !t.state.finished());
                if !watch || !busy {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                println!();
            }
        }
        Cmd::Services { device } => {
            let Reply::Services { names } = req(Request::Services { device: device.clone() }).await? else { bail!("unexpected reply") };
            if names.is_empty() {
                println!("{device} exposes no services (see [expose] in its configuration).");
            }
            for n in names {
                println!("{n}");
            }
        }
        Cmd::Forward { device, service, listen } => {
            let Reply::Forward(f) = req(Request::AddForward { device: device.clone(), service: service.clone(), listen }).await? else {
                bail!("unexpected reply")
            };
            println!("Forwarding {} to {service} on {device} (id {}).", f.listen, f.id);
        }
        Cmd::Forwards { remove } => {
            if let Some(id) = remove {
                req(Request::RemoveForward { id }).await?;
                println!("Stopped.");
                return Ok(());
            }
            let names = device_names(&req(Request::Status).await?);
            let Reply::Forwards { items } = req(Request::Forwards).await? else { bail!("unexpected reply") };
            if items.is_empty() {
                println!("No port forwards.");
            }
            for f in items {
                let device = names.get(&f.device).cloned().unwrap_or(f.device.clone());
                let kind = if f.persistent { "" } else { ", until the daemon stops" };
                println!("{:>3}  {} -> {} on {device}  ({} open, {} total{kind})", f.id, f.listen, f.service, f.connections, f.total);
                if let Some(e) = f.error {
                    println!("     last error: {e}");
                }
            }
        }
        Cmd::Import { file, keyfile } => {
            let path = std::fs::canonicalize(&file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            let is_kdbx = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("kdbx"));
            let password = if is_kdbx { Some(prompt("Master password of the file (empty if none): ")?) } else { None };
            let keyfile = keyfile.map(|k| absolute(&k)).transpose()?;
            let Reply::Imported { summary } = req(Request::Import { path, password, keyfile }).await? else {
                bail!("unexpected reply")
            };
            println!("Imported: {summary}.");
        }
        Cmd::Export { what, file, keyfile, force } => {
            let kind = match what {
                ExportKind::Passwords => irohmerge_ipc::DataKind::Passwords,
                ExportKind::Contacts => irohmerge_ipc::DataKind::Contacts,
                ExportKind::Calendars => irohmerge_ipc::DataKind::Calendars,
            };
            let password = if matches!(what, ExportKind::Passwords) {
                println!("Choose a master password for the exported KeePass file.");
                let a = prompt("Password: ")?;
                let b = prompt("Repeat: ")?;
                if *a.0 != *b.0 {
                    bail!("the entries don't match");
                }
                Some(a)
            } else {
                None
            };
            let path = absolute(&file)?;
            let keyfile = keyfile.map(|k| absolute(&k)).transpose()?;
            let Reply::Exported { count } =
                req(Request::Export { kind, path: path.clone(), password, keyfile, overwrite: force }).await?
            else {
                bail!("unexpected reply")
            };
            println!("Exported {count} item{} to {}.", if count == 1 { "" } else { "s" }, path.display());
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
