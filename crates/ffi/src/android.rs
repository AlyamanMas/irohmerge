//! JNI entry point for the Android app's Kotlin side (the foreground service and the
//! contacts/calendar sync adapters).
//!
//! There is a single native method, `org.irohmerge.app.Native.call(method, argsJson)`,
//! returning JSON: `{"ok": <result>}` or `{"err": "<message>"}`. Keeping the JNI surface
//! this small avoids a whole class of JNI mistakes.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use irohmerge_core::Collection;
use irohmerge_core::model::dav::{DavError, DavKind};
use irohmerge_core::store::Origin;
use jni::EnvUnowned;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JString};
use serde_json::{Value, json};

use crate::runtime::{self, Event, RT};

/// Changes made by the sync adapters are tagged with this, so they don't trigger another
/// sync of the same data.
pub const ORIGIN: Origin = Origin::Local("android");
/// Name under which the versions the Android providers hold are tracked.
const CONSUMER: &str = "android";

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

fn dispatch(method: &str, args: Value) -> Result<Value> {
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
            runtime::app()?.node.unlock_with_key(key)?;
            Value::Null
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
            let mut rx = runtime::EVENTS.subscribe();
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
                        Ok(Ok(Event::Changed { collection, by }))
                            if by != Some("android")
                                && matches!(collection, Collection::Contacts | Collection::Calendars) =>
                        {
                            changed.insert(collection.to_string());
                        }
                        Ok(Ok(Event::Started)) => {
                            changed.insert("contacts".into());
                            changed.insert("calendars".into());
                        }
                        Ok(Ok(_)) | Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                        Ok(Err(_)) | Err(_) => return changed,
                    }
                }
            });
            json!(changed.into_iter().collect::<Vec<_>>())
        }
        other => bail!("unknown method {other}"),
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_irohmerge_app_Native_call<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    method: JString<'caller>,
    args: JString<'caller>,
) -> JString<'caller> {
    runtime::init_logging();
    unowned_env
        .with_env(|env| -> jni::errors::Result<_> {
            let method = method.try_to_string(env)?;
            let args = args.try_to_string(env)?;
            let result = serde_json::from_str::<Value>(&args)
                .map_err(anyhow::Error::from)
                .and_then(|a| dispatch(&method, a));
            let out = match result {
                Ok(v) => json!({ "ok": v }),
                Err(e) => json!({ "err": format!("{e:#}") }),
            };
            env.new_string(out.to_string())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}
