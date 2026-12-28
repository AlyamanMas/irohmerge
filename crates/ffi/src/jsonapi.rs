//! The JSON API used by the Android app's Kotlin side (the foreground service and the
//! contacts/calendar sync adapters), through the JNI entry point in `android.rs`.
//!
//! Kept platform-independent so it can be tested on any host.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use irohmerge_core::Collection;
use irohmerge_core::model::dav::{DavError, DavKind};
use irohmerge_core::store::Origin;
use serde_json::{Value, json};

use irohmerge_app::host::HostEvent;
use irohmerge_core::net::files::{Direction, TransferState};

use crate::runtime::{self, RT};

/// Changes made by the sync adapters are tagged with this, so they don't trigger another
/// sync of the same data.
pub const ORIGIN: Origin = Origin::Local("android");
/// Name under which the versions the Android providers hold are tracked.
const CONSUMER: &str = "android";

/// A subscription to the host's events that lives across calls, so nothing that happens
/// between two waits (while the caller handles the last result) is missed.
struct Subscription {
    host: std::sync::Weak<irohmerge_app::host::Host>,
    rx: tokio::sync::broadcast::Receiver<HostEvent>,
}

static CHANGES: std::sync::Mutex<Option<Subscription>> = std::sync::Mutex::new(None);
static RECEIVED: std::sync::Mutex<Option<Subscription>> = std::sync::Mutex::new(None);

/// Take the subscription for `slot` (a fresh one if there is none, or the host changed).
fn take_subscription(slot: &std::sync::Mutex<Option<Subscription>>) -> Result<Subscription> {
    let host = runtime::host()?;
    let current = slot.lock().unwrap().take();
    Ok(match current {
        Some(s) if s.host.upgrade().is_some_and(|h| std::sync::Arc::ptr_eq(&h, &host)) => s,
        _ => Subscription { host: std::sync::Arc::downgrade(&host), rx: host.subscribe() },
    })
}

fn kind(args: &Value) -> Result<DavKind> {
    match args["kind"].as_str() {
        Some("contacts") => Ok(DavKind::Contacts),
        Some("calendars") => Ok(DavKind::Calendars),
        other => bail!("unknown kind {other:?}"),
    }
}

fn str_arg<'a>(args: &'a Value, name: &str) -> Result<&'a str> {
    args[name].as_str().with_context(|| format!("missing argument {name}"))
}

pub fn dispatch(method: &str, args: Value) -> Result<Value> {
    Ok(match method {
        "start" => {
            let dir = PathBuf::from(str_arg(&args, "dataDir")?);
            let name = str_arg(&args, "defaultName")?.to_owned();
            RT.block_on(runtime::start(dir, &name))?;
            Value::Null
        }
        "stop" => {
            RT.block_on(runtime::stop());
            Value::Null
        }
        "running" => json!(runtime::running()),
        "status" => {
            let app = runtime::app()?;
            let s = app.node.status()?;
            json!({
                "deviceName": s.device_name,
                "connected": s.peers.iter().filter(|p| p.connected).count(),
                "unlocked": app.node.vault().is_unlocked(),
            })
        }
        "unlockWithKey" => {
            let hex = str_arg(&args, "key")?;
            let bytes = zeroize::Zeroizing::new(
                (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(hex.get(i..i + 2).context("odd hex")?, 16).context("bad hex"))
                    .collect::<Result<Vec<u8>>>()?,
            );
            let key = irohmerge_core::crypto::SecretKey32::from_slice(&bytes).context("invalid key")?;
            // `wrongKey` only when the key is definitely not this vault's, so the caller
            // forgets it then and not after a passing error (e.g. while restarting).
            let app = runtime::app()?;
            if app.node.vault().is_unlocked() {
                json!({ "wrongKey": false })
            } else {
                match app.node.unlock_with_key(key) {
                    Ok(()) => json!({ "wrongKey": false }),
                    Err(e)
                        if e.chain().any(|c| {
                            matches!(c.downcast_ref(), Some(irohmerge_core::vault::VaultError::WrongPassphrase))
                        }) =>
                    {
                        json!({ "wrongKey": true })
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        "davBooks" => {
            let app = runtime::app()?;
            let books = app.dav.books(kind(&args)?)?;
            json!(books.iter().map(|b| json!({"id": b.id, "name": b.name, "color": b.color})).collect::<Vec<_>>())
        }
        "davItems" => {
            let app = runtime::app()?;
            let items = app.dav.items(kind(&args)?, str_arg(&args, "book")?)?;
            json!(items.iter().map(|i| json!({"href": i.href, "etag": i.etag, "uid": i.uid})).collect::<Vec<_>>())
        }
        "davGet" => {
            let app = runtime::app()?;
            match app.dav.get_tracked(CONSUMER, kind(&args)?, str_arg(&args, "book")?, str_arg(&args, "href")?)? {
                Some((data, etag)) => json!({"data": data, "etag": etag}),
                None => Value::Null,
            }
        }
        "davPut" => {
            let app = runtime::app()?;
            // Merged relative to the version the phone last downloaded (baseEtag), so
            // changes made on other devices since then are kept.
            let etag = app.dav.put_tracked(
                CONSUMER,
                kind(&args)?,
                str_arg(&args, "book")?,
                str_arg(&args, "href")?,
                str_arg(&args, "data")?,
                args["baseEtag"].as_str(),
                ORIGIN,
            )?;
            json!({"etag": etag})
        }
        "davDelete" => {
            let app = runtime::app()?;
            match app.dav.delete_item(
                kind(&args)?,
                str_arg(&args, "book")?,
                str_arg(&args, "href")?,
                args["ifMatch"].as_str(),
                ORIGIN,
            ) {
                // Already gone is fine.
                Err(e) if matches!(e.downcast_ref::<DavError>(), Some(DavError::NotFound)) => {}
                r => r?,
            }
            Value::Null
        }
        "waitForChange" => {
            // Blocks the calling (background) thread until contacts or calendars changed on
            // another device, or the timeout passes. Returns the changed collections.
            let timeout = Duration::from_millis(args["timeoutMs"].as_u64().unwrap_or(60_000));
            let mut sub = take_subscription(&CHANGES)?;
            let rx = &mut sub.rx;
            let changed = RT.block_on(async move {
                let mut changed = std::collections::BTreeSet::new();
                let deadline = tokio::time::Instant::now() + timeout;
                loop {
                    let wait = if changed.is_empty() {
                        deadline.saturating_duration_since(tokio::time::Instant::now())
                    } else {
                        // Collect a burst of changes before reporting.
                        Duration::from_millis(500)
                    };
                    match tokio::time::timeout(wait, rx.recv()).await {
                        Ok(Ok(HostEvent::Changed { collection, by }))
                            if by != Some("android")
                                && matches!(collection, Collection::Contacts | Collection::Calendars) =>
                        {
                            changed.insert(collection.to_string());
                        }
                        // Missed events may have been anything: sync both.
                        Ok(Ok(HostEvent::Started)) | Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                            changed.insert("contacts".into());
                            changed.insert("calendars".into());
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(_)) | Err(_) => return changed,
                    }
                }
            });
            *CHANGES.lock().unwrap() = Some(sub);
            json!(changed.into_iter().collect::<Vec<_>>())
        }
        "waitForReceived" => {
            // Blocks until files were received from another device (for notifications),
            // or the timeout passes. Returns the received files.
            let timeout = Duration::from_millis(args["timeoutMs"].as_u64().unwrap_or(60_000));
            let mut sub = take_subscription(&RECEIVED)?;
            let rx = &mut sub.rx;
            let received = RT.block_on(async move {
                let mut got = Vec::new();
                let deadline = tokio::time::Instant::now() + timeout;
                loop {
                    let wait = if got.is_empty() {
                        deadline.saturating_duration_since(tokio::time::Instant::now())
                    } else {
                        Duration::from_millis(1000)
                    };
                    match tokio::time::timeout(wait, rx.recv()).await {
                        Ok(Ok(HostEvent::Transfer(t)))
                            if t.direction == Direction::Receive && t.state == TransferState::Done =>
                        {
                            got.push(t);
                        }
                        Ok(Ok(_)) | Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                        Ok(Err(_)) | Err(_) => return got,
                    }
                }
            });
            *RECEIVED.lock().unwrap() = Some(sub);
            let app = runtime::app()?;
            let names: std::collections::HashMap<_, _> =
                app.node.status()?.peers.into_iter().map(|p| (p.id, p.name)).collect();
            json!(received
                .iter()
                .map(|t| json!({
                    "name": t.name,
                    "path": t.path,
                    "from": names.get(&t.device).cloned().unwrap_or_default(),
                }))
                .collect::<Vec<_>>())
        }
        other => bail!("unknown method {other}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use irohmerge_app::settings::{JsonSettings, Settings, SettingsStore};

    fn call(method: &str, args: Value) -> Value {
        dispatch(method, args).unwrap()
    }

    #[test]
    fn json_api_round_trip() {
        let _guard = runtime::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        // Keep the test away from the network and fixed ports.
        let mut s = Settings { device_name: "phone".into(), mdns: false, relay_mode: "disabled".into(), ..Default::default() };
        s.dav_enabled = false;
        JsonSettings { data_dir: dir.path().to_owned(), default_name: "x".into() }.save(&s).unwrap();
        call("start", json!({"dataDir": dir.path().to_str().unwrap(), "defaultName": "x"}));
        assert_eq!(call("running", json!({})), json!(true));
        assert_eq!(call("status", json!({}))["deviceName"], "phone");

        let books = call("davBooks", json!({"kind": "contacts"}));
        assert_eq!(books[0]["id"], "default");
        let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u1\r\nFN:Ann\r\nEND:VCARD\r\n";
        let put = call("davPut", json!({"kind": "contacts", "book": "default", "href": "u1.vcf", "data": card}));
        let items = call("davItems", json!({"kind": "contacts", "book": "default"}));
        assert_eq!(items[0]["href"], "u1.vcf");
        assert_eq!(items[0]["etag"], put["etag"]);
        let got = call("davGet", json!({"kind": "contacts", "book": "default", "href": "u1.vcf"}));
        assert!(got["data"].as_str().unwrap().contains("FN:Ann"));
        // Upload relative to the downloaded version.
        let edited = got["data"].as_str().unwrap().replace("Ann", "Anna");
        call("davPut", json!({"kind": "contacts", "book": "default", "href": "u1.vcf", "data": edited, "baseEtag": got["etag"]}));
        call("davDelete", json!({"kind": "contacts", "book": "default", "href": "u1.vcf"}));
        // Deleting twice is fine.
        call("davDelete", json!({"kind": "contacts", "book": "default", "href": "u1.vcf"}));
        assert_eq!(call("davItems", json!({"kind": "contacts", "book": "default"})), json!([]));

        // Changes made through this API don't wake the waiter (they came from Android).
        assert_eq!(call("waitForChange", json!({"timeoutMs": 200})), json!([]));
        assert_eq!(call("waitForReceived", json!({"timeoutMs": 100})), json!([]));
        // A change from elsewhere made between two waits is reported by the next one.
        let card2 = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u2\r\nFN:Bo\r\nEND:VCARD\r\n";
        runtime::app().unwrap().dav.put(DavKind::Contacts, "default", "u2.vcf", card2, None, false, Origin::Local("elsewhere")).unwrap();
        assert_eq!(call("waitForChange", json!({"timeoutMs": 2000})), json!(["contacts"]));
        assert!(dispatch("nope", json!({})).is_err());
        assert!(dispatch("davBooks", json!({"kind": "bogus"})).is_err());
        call("stop", json!({}));
        assert_eq!(call("running", json!({})), json!(false));
    }
}
