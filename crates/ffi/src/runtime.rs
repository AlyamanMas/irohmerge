//! The process-wide runtime and the backend the app talks to.
//!
//! - On Android and Windows the app runs irohmerge in-process ([`Backend::Local`]). On
//!   Android the node is started by a foreground service (through JNI) and used by the
//!   Flutter UI and the sync adapters; both paths share the same [`Host`].
//! - On Linux the app is a front end for the `irohmerged` daemon ([`Backend::Daemon`]),
//!   which keeps syncing when the window is closed.
//!
//! Either way, the UI's operations are [`irohmerge_ipc::Request`]s.

use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use irohmerge_app::App;
use irohmerge_app::host::Host;
use irohmerge_app::settings::JsonSettings;
use irohmerge_ipc::{Reply, Request};

pub static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("irohmerge")
        .enable_all()
        .build()
        .expect("tokio runtime")
});

#[derive(Clone)]
pub enum Backend {
    /// In-process, with this data directory.
    Local(Arc<Host>, PathBuf),
    #[cfg_attr(not(unix), allow(dead_code))]
    Daemon(PathBuf),
}

static BACKEND: Mutex<Option<Backend>> = Mutex::new(None);

pub fn backend() -> Result<Backend> {
    BACKEND.lock().unwrap().clone().context("irohmerge is not running")
}

/// Whether this platform's app is a front end for the daemon.
/// (Tests run in-process everywhere.)
pub const USES_DAEMON: bool = cfg!(all(target_os = "linux", not(test)));

/// The daemon's control socket.
pub fn daemon_socket() -> PathBuf {
    std::env::var_os("IROHMERGE_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(irohmerge_ipc::default_socket)
}

/// Start irohmerge in-process, or connect to the daemon. Starting again applies changed
/// settings.
pub async fn start(data_dir: PathBuf, default_name: &str) -> Result<()> {
    if USES_DAEMON {
        let backend = Backend::Daemon(daemon_socket());
        call_on(&backend, Request::Status).await?;
        *BACKEND.lock().unwrap() = Some(backend);
        return Ok(());
    }
    // Find or create the host in one step: the UI, the background service and the sync
    // adapters may all start at the same time, and must share one host (two would run two
    // nodes on the same data).
    let (host, replaced) = {
        let mut backend = BACKEND.lock().unwrap();
        match &*backend {
            Some(Backend::Local(h, dir)) if *dir == data_dir => (h.clone(), None),
            other => {
                let replaced = match other {
                    Some(Backend::Local(old, _)) => Some(old.clone()),
                    _ => None,
                };
                let h = Host::new(Box::new(JsonSettings { data_dir: data_dir.clone(), default_name: default_name.to_owned() }));
                *backend = Some(Backend::Local(h.clone(), data_dir));
                (h, replaced)
            }
        }
    };
    // A different data directory: stop the old device first.
    if let Some(old) = replaced {
        old.stop().await;
    }
    host.start().await
}

pub async fn stop() {
    let b = BACKEND.lock().unwrap().clone();
    if let Some(Backend::Local(h, _)) = b {
        h.stop().await;
    }
}

pub fn running() -> bool {
    match &*BACKEND.lock().unwrap() {
        Some(Backend::Local(h, _)) => h.is_running(),
        Some(Backend::Daemon(_)) => true,
        None => false,
    }
}

/// The in-process host (Android, Windows).
pub fn host() -> Result<Arc<Host>> {
    match backend()? {
        Backend::Local(h, _) => Ok(h),
        Backend::Daemon(_) => anyhow::bail!("not available when using the irohmerge daemon"),
    }
}

/// The in-process app (Android, Windows).
pub fn app() -> Result<Arc<App>> {
    host()?.app()
}

async fn call_on(backend: &Backend, req: Request) -> Result<Reply> {
    match backend {
        Backend::Local(h, _) => irohmerge_ipc::handle(h, req).await,
        #[cfg(unix)]
        Backend::Daemon(socket) => irohmerge_ipc::call(socket, &req).await,
        #[cfg(not(unix))]
        Backend::Daemon(_) => anyhow::bail!("the daemon is only supported on Linux"),
    }
}

/// Run a request on the irohmerge runtime.
pub async fn call(req: Request) -> Result<Reply> {
    let backend = backend()?;
    RT.spawn(async move { call_on(&backend, req).await })
        .await
        .context("irohmerge task failed")?
}

/// Run a quick request, blocking the caller (for the UI's synchronous calls). Requests to
/// the daemon time out instead of freezing the UI.
pub fn call_blocking(req: Request) -> Result<Reply> {
    let backend = backend()?;
    RT.block_on(async move {
        tokio::time::timeout(Duration::from_secs(10), call_on(&backend, req))
            .await
            .context("irohmerge didn't answer in time")?
    })
}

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

/// Tests using the process-wide runtime must not run concurrently.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
