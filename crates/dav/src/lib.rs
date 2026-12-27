//! A small CalDAV/CardDAV server exposing irohmerge calendars and address books to local
//! apps (Thunderbird, Evolution, GNOME Calendar, DAVx5, ...).
//!
//! It is meant to listen on localhost only and requires HTTP Basic authentication with a
//! generated password, so other local users can't read your data.
//!
//! URL layout:
//!
//! ```text
//! /.well-known/caldav, /.well-known/carddav  -> redirect to /dav/
//! /dav/                                      context root
//! /dav/principal/                            the (single) user principal
//! /dav/calendars/                            calendar home
//! /dav/calendars/<book>/                     a calendar
//! /dav/calendars/<book>/<item>.ics           an event / task
//! /dav/addressbooks/...                      the same for contacts
//! ```

pub mod xml;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::Response;
use irohmerge_core::model::dav::{Dav, DavError, DavKind};
use irohmerge_core::store::Origin;
use tracing::{debug, info, warn};
use xml::{CALDAV, CARDDAV, CS, DAV, ICAL, Multistatus, QName, q};

pub const ORIGIN: Origin = Origin::Local("dav");
const MAX_BODY: usize = 16 * 1024 * 1024;

#[derive(Clone)]
struct Ctx {
    dav: Arc<Dav>,
    user: Arc<str>,
    password: Arc<str>,
}

/// Run the server on `listener` until the future is dropped.
pub async fn serve(dav: Arc<Dav>, listener: tokio::net::TcpListener, user: &str, password: &str) -> Result<()> {
    let ctx = Ctx { dav, user: user.into(), password: password.into() };
    let addr = listener.local_addr()?;
    info!("CalDAV/CardDAV server listening on http://{addr}/dav/");
    let app = axum::Router::new().fallback(handle).with_state(ctx);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    WellKnown,
    Root,
    Principal,
    Home(DavKind),
    Book(DavKind, String),
    Item(DavKind, String, String),
}

fn kind_segment(k: DavKind) -> &'static str {
    match k {
        DavKind::Calendars => "calendars",
        DavKind::Contacts => "addressbooks",
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_target(path: &str) -> Option<Target> {
    // Clients may send absolute URLs in hrefs.
    let path = match path.find("://") {
        Some(i) => &path[path[i + 3..].find('/').map(|j| i + 3 + j)?..],
        None => path,
    };
    let path = path.split('?').next().unwrap_or(path);
    if path.starts_with("/.well-known/caldav") || path.starts_with("/.well-known/carddav") {
        return Some(Target::WellKnown);
    }
    let rest = path.strip_prefix("/dav")?;
    let segs: Vec<String> = rest
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect::<Option<_>>()?;
    let kind = |s: &str| match s {
        "calendars" => Some(DavKind::Calendars),
        "addressbooks" => Some(DavKind::Contacts),
        _ => None,
    };
    Some(match segs.as_slice() {
        [] => Target::Root,
        [p] if p == "principal" => Target::Principal,
        [k] => Target::Home(kind(k)?),
        [k, b] => Target::Book(kind(k)?, b.clone()),
        [k, b, i] => Target::Item(kind(k)?, b.clone(), i.clone()),
        _ => return None,
    })
}

fn href(t: &Target) -> String {
    match t {
        Target::WellKnown | Target::Root => "/dav/".into(),
        Target::Principal => "/dav/principal/".into(),
        Target::Home(k) => format!("/dav/{}/", kind_segment(*k)),
        Target::Book(k, b) => format!("/dav/{}/{b}/", kind_segment(*k)),
        Target::Item(k, b, i) => format!("/dav/{}/{b}/{i}", kind_segment(*k)),
    }
}

fn response(status: StatusCode, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r
}

fn multistatus(ms: Multistatus) -> Response {
    let mut r = response(StatusCode::MULTI_STATUS, ms.finish());
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml; charset=utf-8"));
    r
}

fn error_response(e: anyhow::Error) -> Response {
    match e.downcast_ref::<DavError>() {
        Some(DavError::NotFound) => response(StatusCode::NOT_FOUND, "not found"),
        Some(DavError::PreconditionFailed) => response(StatusCode::PRECONDITION_FAILED, "precondition failed"),
        Some(DavError::Invalid(m)) => response(StatusCode::BAD_REQUEST, m.clone()),
        Some(DavError::UidConflict(other)) => {
            let body = format!(
                "<?xml version=\"1.0\"?><d:error xmlns:d=\"DAV:\" xmlns:c=\"{CALDAV}\"><c:no-uid-conflict><d:href>{}</d:href></c:no-uid-conflict></d:error>",
                xml::escape(other)
            );
            response(StatusCode::CONFLICT, body)
        }
        None => {
            warn!("DAV request failed: {e:#}");
            response(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

fn authorized(ctx: &Ctx, headers: &HeaderMap) -> bool {
    let Some(v) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else { return false };
    let Some(b64) = v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")) else { return false };
    let Ok(decoded) = data_encoding::BASE64.decode(b64.trim().as_bytes()) else { return false };
    let Ok(s) = String::from_utf8(decoded) else { return false };
    let Some((u, p)) = s.split_once(':') else { return false };
    let user_ok = irohmerge_core::crypto::ct_eq(u.as_bytes(), ctx.user.as_bytes());
    let pass_ok = irohmerge_core::crypto::ct_eq(p.as_bytes(), ctx.password.as_bytes());
    user_ok & pass_ok
}

async fn handle(State(ctx): State<Ctx>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    if !authorized(&ctx, &parts.headers) {
        let mut r = response(StatusCode::UNAUTHORIZED, "authentication required");
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"irohmerge\""));
        return r;
    }
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return response(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };
    let path = parts.uri.path().to_owned();
    debug!(method = %parts.method, %path, "DAV request");
    let Some(target) = parse_target(&path) else {
        return response(StatusCode::NOT_FOUND, "not found");
    };
    let ctx2 = ctx.clone();
    let method = parts.method.clone();
    let headers = parts.headers.clone();
    // Store access is synchronous; keep it off the async workers.
    let result = tokio::task::spawn_blocking(move || dispatch(&ctx2, &method, &headers, target, body)).await;
    let mut r = match result {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => error_response(e),
        Err(e) => {
            warn!("DAV handler panicked: {e}");
            response(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    };
    r.headers_mut().insert(
        "DAV",
        HeaderValue::from_static("1, 3, calendar-access, addressbook, extended-mkcol"),
    );
    r
}

fn dispatch(ctx: &Ctx, method: &Method, headers: &HeaderMap, target: Target, body: Bytes) -> Result<Response> {
    let body = String::from_utf8_lossy(&body).into_owned();
    if target == Target::WellKnown {
        let mut r = response(StatusCode::MOVED_PERMANENTLY, "");
        r.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/dav/"));
        return Ok(r);
    }
    match method.as_str() {
        "OPTIONS" => {
            let mut r = response(StatusCode::OK, "");
            r.headers_mut().insert(
                header::ALLOW,
                HeaderValue::from_static("OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, REPORT, MKCOL, MKCALENDAR"),
            );
            Ok(r)
        }
        "PROPFIND" => propfind(ctx, headers, &target, &body),
        "REPORT" => report(ctx, &target, &body),
        "PROPPATCH" => proppatch(ctx, &target, &body),
        "MKCALENDAR" | "MKCOL" => mkcol(ctx, &target, &body),
        "GET" | "HEAD" => get(ctx, &target, method == Method::HEAD),
        "PUT" => put(ctx, headers, &target, &body),
        "DELETE" => delete(ctx, headers, &target),
        _ => Ok(response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")),
    }
}

/// Properties returned for `allprop` and `propname`.
fn default_props(t: &Target) -> Vec<QName> {
    let mut v = vec![q(DAV, "resourcetype"), q(DAV, "displayname")];
    match t {
        Target::Item(..) => v.extend([q(DAV, "getetag"), q(DAV, "getcontenttype")]),
        Target::Book(k, _) => {
            v.extend([q(DAV, "sync-token"), q(CS, "getctag"), q(DAV, "supported-report-set")]);
            if *k == DavKind::Calendars {
                v.extend([q(CALDAV, "supported-calendar-component-set"), q(ICAL, "calendar-color")]);
            }
        }
        _ => v.push(q(DAV, "current-user-principal")),
    }
    v
}

fn sync_token(ctag: &str) -> String {
    format!("https://irohmerge.invalid/sync/{ctag}")
}

/// The value of property `name` on `t`, or `None` if it doesn't apply.
fn prop_value(ctx: &Ctx, t: &Target, name: &QName, item_data: Option<&(String, String)>) -> Result<Option<String>> {
    let principal = || format!("<d:href>{}</d:href>", href(&Target::Principal));
    let (ns, local) = (name.0.as_str(), name.1.as_str());
    Ok(match (ns, local, t) {
        (DAV, "current-user-principal", _) | (DAV, "principal-URL", _) | (DAV, "owner", _) => Some(principal()),
        (DAV, "resourcetype", Target::Root | Target::Home(_)) => Some("<d:collection/>".into()),
        (DAV, "resourcetype", Target::Principal) => Some("<d:collection/><d:principal/>".into()),
        (DAV, "resourcetype", Target::Book(DavKind::Calendars, _)) => Some("<d:collection/><c:calendar/>".into()),
        (DAV, "resourcetype", Target::Book(DavKind::Contacts, _)) => Some("<d:collection/><card:addressbook/>".into()),
        (DAV, "resourcetype", Target::Item(..)) => Some(String::new()),
        (CALDAV, "calendar-home-set", Target::Principal | Target::Root) => {
            Some(format!("<d:href>{}</d:href>", href(&Target::Home(DavKind::Calendars))))
        }
        (CARDDAV, "addressbook-home-set", Target::Principal | Target::Root) => {
            Some(format!("<d:href>{}</d:href>", href(&Target::Home(DavKind::Contacts))))
        }
        (CALDAV, "calendar-user-address-set", Target::Principal) => Some(String::new()),
        (DAV, "current-user-privilege-set", _) => Some(
            "<d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege><d:privilege><d:write-properties/></d:privilege><d:privilege><d:write-content/></d:privilege><d:privilege><d:bind/></d:privilege><d:privilege><d:unbind/></d:privilege><d:privilege><d:all/></d:privilege>".into(),
        ),
        (DAV, "displayname", Target::Principal) => Some("irohmerge".into()),
        (DAV, "displayname", Target::Home(k)) => Some(kind_segment(*k).into()),
        (DAV, "displayname", Target::Book(k, b)) => ctx.dav.book(*k, b)?.map(|b| xml::escape(&b.name)),
        (ICAL, "calendar-color", Target::Book(k, b)) => ctx.dav.book(*k, b)?.and_then(|b| b.color).map(|c| xml::escape(&c)),
        (CALDAV, "calendar-description", Target::Book(DavKind::Calendars, b))
        | (CARDDAV, "addressbook-description", Target::Book(DavKind::Contacts, b)) => {
            ctx.dav.book(t_kind(t), b)?.and_then(|b| b.description).map(|d| xml::escape(&d))
        }
        (CS, "getctag", Target::Book(k, b)) => Some(ctx.dav.ctag(*k, b)?),
        (DAV, "sync-token", Target::Book(k, b)) => Some(sync_token(&ctx.dav.ctag(*k, b)?)),
        (CALDAV, "supported-calendar-component-set", Target::Book(DavKind::Calendars, _)) => Some(
            "<c:comp name=\"VEVENT\"/><c:comp name=\"VTODO\"/><c:comp name=\"VJOURNAL\"/>".into(),
        ),
        (CARDDAV, "supported-address-data", Target::Book(DavKind::Contacts, _)) => Some(
            "<card:address-data-type content-type=\"text/vcard\" version=\"3.0\"/><card:address-data-type content-type=\"text/vcard\" version=\"4.0\"/>".into(),
        ),
        (DAV, "supported-report-set", Target::Book(k, _)) => {
            let specific = match k {
                DavKind::Calendars => "<c:calendar-multiget/></d:report></d:supported-report><d:supported-report><d:report><c:calendar-query/>",
                DavKind::Contacts => "<card:addressbook-multiget/></d:report></d:supported-report><d:supported-report><d:report><card:addressbook-query/>",
            };
            Some(format!(
                "<d:supported-report><d:report>{specific}</d:report></d:supported-report><d:supported-report><d:report><d:sync-collection/></d:report></d:supported-report>"
            ))
        }
        (DAV, "getetag", Target::Item(..)) => item_data.map(|(_, e)| format!("\"{e}\"")),
        (DAV, "getcontenttype", Target::Item(k, ..)) => Some(content_type(*k).into()),
        (DAV, "getcontentlength", Target::Item(..)) => item_data.map(|(d, _)| d.len().to_string()),
        (CALDAV, "calendar-data", Target::Item(DavKind::Calendars, ..))
        | (CARDDAV, "address-data", Target::Item(DavKind::Contacts, ..)) => item_data.map(|(d, _)| xml::escape(d)),
        _ => None,
    })
}

fn t_kind(t: &Target) -> DavKind {
    match t {
        Target::Home(k) | Target::Book(k, _) | Target::Item(k, ..) => *k,
        _ => DavKind::Calendars,
    }
}

fn content_type(k: DavKind) -> &'static str {
    match k {
        DavKind::Calendars => "text/calendar; charset=utf-8",
        DavKind::Contacts => "text/vcard; charset=utf-8",
    }
}

fn add_response(ctx: &Ctx, ms: &mut Multistatus, t: &Target, props: &[QName], names_only: bool) -> Result<()> {
    let data = match t {
        Target::Item(k, b, i) => ctx.dav.get(*k, b, i)?,
        _ => None,
    };
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for p in props {
        match prop_value(ctx, t, p, data.as_ref())? {
            Some(v) => found.push((p.clone(), if names_only { String::new() } else { v })),
            None => missing.push(p.clone()),
        }
    }
    ms.response(&href(t), &found, &missing);
    Ok(())
}

fn exists(ctx: &Ctx, t: &Target) -> Result<bool> {
    Ok(match t {
        Target::Book(k, b) => ctx.dav.book(*k, b)?.is_some(),
        Target::Item(k, b, i) => ctx.dav.find(*k, b, i)?.is_some(),
        _ => true,
    })
}

fn children(ctx: &Ctx, t: &Target) -> Result<Vec<Target>> {
    Ok(match t {
        Target::Root => vec![Target::Principal, Target::Home(DavKind::Calendars), Target::Home(DavKind::Contacts)],
        Target::Home(k) => ctx.dav.books(*k)?.into_iter().map(|b| Target::Book(*k, b.id)).collect(),
        Target::Book(k, b) => ctx
            .dav
            .items(*k, b)?
            .into_iter()
            .map(|i| Target::Item(*k, b.clone(), i.href))
            .collect(),
        _ => vec![],
    })
}

fn propfind(ctx: &Ctx, headers: &HeaderMap, t: &Target, body: &str) -> Result<Response> {
    if !exists(ctx, t)? {
        return Ok(response(StatusCode::NOT_FOUND, "not found"));
    }
    let req = xml::parse(body)?;
    let depth = headers.get("Depth").and_then(|v| v.to_str().ok()).unwrap_or("1");
    let mut ms = Multistatus::default();
    let mut targets = vec![t.clone()];
    if depth != "0" {
        targets.extend(children(ctx, t)?);
    }
    for target in targets {
        let props = if req.props.is_empty() || req.allprop || req.propname {
            default_props(&target)
        } else {
            req.props.clone()
        };
        add_response(ctx, &mut ms, &target, &props, req.propname)?;
    }
    Ok(multistatus(ms))
}

fn report(ctx: &Ctx, t: &Target, body: &str) -> Result<Response> {
    let Target::Book(kind, book) = t else {
        return Ok(response(StatusCode::FORBIDDEN, "REPORT is only supported on collections"));
    };
    if ctx.dav.book(*kind, book)?.is_none() {
        return Ok(response(StatusCode::NOT_FOUND, "not found"));
    }
    let req = xml::parse(body)?;
    let props = if req.props.is_empty() { vec![q(DAV, "getetag")] } else { req.props.clone() };
    let mut ms = Multistatus::default();
    let root = req.root.clone().map(|r| r.1).unwrap_or_default();
    match root.as_str() {
        "calendar-multiget" | "addressbook-multiget" => {
            for h in &req.hrefs {
                match parse_target(h) {
                    Some(Target::Item(k, b, i)) if k == *kind && b == *book => {
                        let target = Target::Item(k, b.clone(), i.clone());
                        if ctx.dav.find(k, &b, &i)?.is_some() {
                            add_response(ctx, &mut ms, &target, &props, false)?;
                        } else {
                            ms.status(&href(&target), "404 Not Found");
                        }
                    }
                    _ => ms.status(h, "404 Not Found"),
                }
            }
        }
        "calendar-query" | "addressbook-query" => {
            for item in ctx.dav.items(*kind, book)? {
                if !req.comp_filters.is_empty() {
                    // Only filter by component type (VEVENT/VTODO); clients filter the rest.
                    let Some((data, _)) = ctx.dav.get_by_id(*kind, &item.id)? else { continue };
                    let comp = irohmerge_core::ical::parse(&data)?;
                    if !comp.component_types().iter().any(|c| req.comp_filters.iter().any(|f| f == c)) {
                        continue;
                    }
                }
                add_response(ctx, &mut ms, &Target::Item(*kind, book.clone(), item.href), &props, false)?;
            }
        }
        "sync-collection" => {
            let current = sync_token(&ctx.dav.ctag(*kind, book)?);
            match req.sync_token.as_deref().filter(|s| !s.is_empty()) {
                // Up to date: nothing changed.
                Some(tok) if tok == current => {}
                // We don't keep change logs, so an old token can't be served incrementally.
                // RFC 6578 lets us reject it; the client then does a full resync.
                Some(_) => {
                    let body = "<?xml version=\"1.0\"?><d:error xmlns:d=\"DAV:\"><d:valid-sync-token/></d:error>";
                    return Ok(response(StatusCode::FORBIDDEN, body));
                }
                None => {
                    for item in ctx.dav.items(*kind, book)? {
                        add_response(ctx, &mut ms, &Target::Item(*kind, book.clone(), item.href), &props, false)?;
                    }
                }
            }
            ms.sync_token(&current);
        }
        other => return Ok(response(StatusCode::FORBIDDEN, format!("unsupported report {other}"))),
    }
    Ok(multistatus(ms))
}

fn apply_book_props(ctx: &Ctx, kind: DavKind, book: &str, set: &[(QName, String)]) -> Result<Vec<QName>> {
    let mut applied = Vec::new();
    for (name, value) in set {
        let (ns, local) = (name.0.as_str(), name.1.as_str());
        let r = match (ns, local) {
            (DAV, "displayname") => Some(ctx.dav.update_book(kind, book, Some(value), None, None, ORIGIN)),
            (ICAL, "calendar-color") => Some(ctx.dav.update_book(kind, book, None, Some(value), None, ORIGIN)),
            (CALDAV, "calendar-description") | (CARDDAV, "addressbook-description") => {
                Some(ctx.dav.update_book(kind, book, None, None, Some(value), ORIGIN))
            }
            _ => None,
        };
        if let Some(r) = r {
            r?;
            applied.push(name.clone());
        }
    }
    Ok(applied)
}

fn proppatch(ctx: &Ctx, t: &Target, body: &str) -> Result<Response> {
    let Target::Book(kind, book) = t else {
        return Ok(response(StatusCode::FORBIDDEN, "properties can only be changed on collections"));
    };
    if ctx.dav.book(*kind, book)?.is_none() {
        return Ok(response(StatusCode::NOT_FOUND, "not found"));
    }
    let req = xml::parse(body)?;
    let applied = apply_book_props(ctx, *kind, book, &req.set)?;
    // Unknown properties are accepted but not stored; reporting them as forbidden makes
    // some clients give up, so report success for everything (RFC allows dead props).
    let mut all: Vec<(QName, String)> = applied.into_iter().map(|n| (n, String::new())).collect();
    for (n, _) in &req.set {
        if !all.iter().any(|(a, _)| a == n) {
            all.push((n.clone(), String::new()));
        }
    }
    for n in &req.remove {
        all.push((n.clone(), String::new()));
    }
    let mut ms = Multistatus::default();
    ms.response(&href(t), &all, &[]);
    Ok(multistatus(ms))
}

fn mkcol(ctx: &Ctx, t: &Target, body: &str) -> Result<Response> {
    let Target::Book(kind, book) = t else {
        return Ok(response(StatusCode::FORBIDDEN, "collections can only be created in a home"));
    };
    if ctx.dav.book(*kind, book)?.is_some() {
        return Ok(response(StatusCode::METHOD_NOT_ALLOWED, "already exists"));
    }
    let req = xml::parse(body)?;
    let name = req
        .set
        .iter()
        .find(|(n, _)| n.0 == DAV && n.1 == "displayname")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| book.clone());
    ctx.dav.create_book(*kind, book, &name, None, ORIGIN)?;
    apply_book_props(ctx, *kind, book, &req.set)?;
    Ok(response(StatusCode::CREATED, ""))
}

fn get(ctx: &Ctx, t: &Target, head: bool) -> Result<Response> {
    match t {
        Target::Item(k, b, i) => match ctx.dav.get(*k, b, i)? {
            Some((data, etag)) => {
                let mut r = response(StatusCode::OK, if head { String::new() } else { data });
                r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type(*k)));
                r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&format!("\"{etag}\""))?);
                Ok(r)
            }
            None => Ok(response(StatusCode::NOT_FOUND, "not found")),
        },
        _ => Ok(response(
            StatusCode::OK,
            "irohmerge CalDAV/CardDAV server. Point your calendar or contacts app at this URL.\n",
        )),
    }
}

fn put(ctx: &Ctx, headers: &HeaderMap, t: &Target, body: &str) -> Result<Response> {
    let Target::Item(kind, book, item) = t else {
        return Ok(response(StatusCode::METHOD_NOT_ALLOWED, "PUT is only allowed on items"));
    };
    let if_match = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok());
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "*");
    let existed = ctx.dav.find(*kind, book, item)?.is_some();
    if if_match.is_some_and(|m| m.trim() == "*") && !existed {
        return Ok(response(StatusCode::PRECONDITION_FAILED, "no such item"));
    }
    let etag = ctx.dav.put(*kind, book, item, body, if_match.filter(|m| m.trim() != "*"), if_none_match, ORIGIN)?;
    let mut r = response(if existed { StatusCode::NO_CONTENT } else { StatusCode::CREATED }, "");
    r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&format!("\"{etag}\""))?);
    Ok(r)
}

fn delete(ctx: &Ctx, headers: &HeaderMap, t: &Target) -> Result<Response> {
    // `If-Match: *` only asks that the item exists, which deleting checks anyway.
    let if_match = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()).filter(|m| m.trim() != "*");
    match t {
        Target::Item(k, b, i) => {
            ctx.dav.delete_item(*k, b, i, if_match, ORIGIN)?;
            Ok(response(StatusCode::NO_CONTENT, ""))
        }
        Target::Book(k, b) => {
            ctx.dav.delete_book(*k, b, ORIGIN)?;
            Ok(response(StatusCode::NO_CONTENT, ""))
        }
        _ => Ok(response(StatusCode::FORBIDDEN, "can't delete this")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(parse_target("/dav/"), Some(Target::Root));
        assert_eq!(parse_target("/dav/principal/"), Some(Target::Principal));
        assert_eq!(parse_target("/dav/calendars/"), Some(Target::Home(DavKind::Calendars)));
        assert_eq!(
            parse_target("/dav/addressbooks/default/a%40b.vcf"),
            Some(Target::Item(DavKind::Contacts, "default".into(), "a@b.vcf".into()))
        );
        assert_eq!(
            parse_target("http://localhost:5232/dav/calendars/work/"),
            Some(Target::Book(DavKind::Calendars, "work".into()))
        );
        assert_eq!(parse_target("/other"), None);
        assert_eq!(parse_target("/dav/x/y/z/w"), None);
        assert_eq!(parse_target("/dav/calendars/%zz/"), None);
    }
}
