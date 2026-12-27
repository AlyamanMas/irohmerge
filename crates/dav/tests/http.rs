//! Drive the server over HTTP the way CalDAV/CardDAV clients do.

use std::sync::Arc;

use irohmerge_core::model::dav::Dav;
use irohmerge_core::store::Store;
use reqwest::{Client, Method, StatusCode};

const EV: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTART:20261211T100000Z\r\nSUMMARY:Dentist & co\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

struct Server {
    base: String,
    client: Client,
    _dir: tempfile::TempDir,
}

impl Server {
    async fn start() -> Server {
        // reqwest needs some rustls provider even though these tests only speak plain HTTP to
        // localhost, so the lack of post-quantum groups in this provider doesn't matter.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db"), automerge::ActorId::random()).unwrap();
        let dav = Arc::new(Dav::new(store));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { irohmerge_dav::serve(dav, listener, "me", "pw").await.unwrap() });
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        Server { base, client, _dir: dir }
    }

    async fn req(&self, method: &str, path: &str, depth: Option<&str>, body: &str) -> (StatusCode, String, reqwest::header::HeaderMap) {
        let mut r = self
            .client
            .request(Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{path}", self.base))
            .basic_auth("me", Some("pw"))
            .body(body.to_owned());
        if let Some(d) = depth {
            r = r.header("Depth", d);
        }
        let resp = r.send().await.unwrap();
        let (s, h) = (resp.status(), resp.headers().clone());
        (s, resp.text().await.unwrap(), h)
    }
}

#[tokio::test]
async fn caldav_client_flow() {
    let s = Server::start().await;

    // Unauthenticated / wrong password.
    let r = s.client.get(format!("{}/dav/", s.base)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = s.client.get(format!("{}/dav/", s.base)).basic_auth("me", Some("nope")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Discovery.
    let (st, _, h) = s.req("PROPFIND", "/.well-known/caldav", Some("0"), "").await;
    assert_eq!(st, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(h["location"], "/dav/");
    let (st, body, _) = s
        .req("PROPFIND", "/dav/", Some("0"), r#"<propfind xmlns="DAV:"><prop><current-user-principal/></prop></propfind>"#)
        .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(body.contains("<d:href>/dav/principal/</d:href>"), "{body}");
    let (_, body, _) = s
        .req("PROPFIND", "/dav/principal/", Some("0"), r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-home-set/><x:unknown xmlns:x="urn:x"/></d:prop></d:propfind>"#)
        .await;
    assert!(body.contains("<d:href>/dav/calendars/</d:href>"), "{body}");
    assert!(body.contains("404 Not Found"));
    let (_, body, _) = s
        .req("PROPFIND", "/dav/calendars/", Some("1"), r#"<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/></d:prop></d:propfind>"#)
        .await;
    assert!(body.contains("/dav/calendars/default/") && body.contains("<c:calendar/>"), "{body}");

    // Create, read, conditional update.
    let (st, _, h) = s.req("PUT", "/dav/calendars/default/ev-1.ics", None, EV).await;
    assert_eq!(st, StatusCode::CREATED);
    let etag = h["etag"].to_str().unwrap().to_owned();
    let (st, body, _) = s.req("GET", "/dav/calendars/default/ev-1.ics", None, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("SUMMARY:Dentist & co"));

    let r = s
        .client
        .put(format!("{}/dav/calendars/default/ev-1.ics", s.base))
        .basic_auth("me", Some("pw"))
        .header("If-Match", "\"stale\"")
        .body(EV)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
    let r = s
        .client
        .put(format!("{}/dav/calendars/default/ev-1.ics", s.base))
        .basic_auth("me", Some("pw"))
        .header("If-Match", etag.as_str())
        .body(EV.replace("Dentist", "Doctor"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // Multiget and query.
    let (st, body, _) = s
        .req("REPORT", "/dav/calendars/default/", Some("1"), r#"<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><d:href>/dav/calendars/default/ev-1.ics</d:href><d:href>/dav/calendars/default/missing.ics</d:href></c:calendar-multiget>"#)
        .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(body.contains("SUMMARY:Doctor &amp; co"), "{body}");
    assert!(body.contains("missing.ics</d:href><d:status>HTTP/1.1 404"), "{body}");
    let (_, body, _) = s
        .req("REPORT", "/dav/calendars/default/", Some("1"), r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VTODO"/></c:comp-filter></c:filter></c:calendar-query>"#)
        .await;
    assert!(!body.contains("ev-1.ics"), "events must not match a VTODO filter: {body}");

    // sync-collection: initial, up to date, stale.
    let (_, body, _) = s
        .req("REPORT", "/dav/calendars/default/", Some("1"), r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token/><d:prop><d:getetag/></d:prop></d:sync-collection>"#)
        .await;
    assert!(body.contains("ev-1.ics"));
    let token = body.split("<d:sync-token>").nth(1).unwrap().split('<').next().unwrap().to_owned();
    let (st, body, _) = s
        .req("REPORT", "/dav/calendars/default/", Some("1"), &format!(r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token>{token}</d:sync-token><d:prop><d:getetag/></d:prop></d:sync-collection>"#))
        .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(!body.contains("ev-1.ics"));
    // `If-Match: *` means "if it exists".
    let r = s
        .client
        .put(format!("{}/dav/calendars/default/new.ics", s.base))
        .basic_auth("me", Some("pw"))
        .header("If-Match", "*")
        .body(EV.replace("ev-1", "new"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
    let r = s
        .client
        .delete(format!("{}/dav/calendars/default/ev-1.ics", s.base))
        .basic_auth("me", Some("pw"))
        .header("If-Match", "*")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let (st, _, _) = s
        .req("REPORT", "/dav/calendars/default/", Some("1"), &format!(r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token>{token}</d:sync-token><d:prop><d:getetag/></d:prop></d:sync-collection>"#))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // New calendar with properties.
    let (st, _, _) = s
        .req("MKCALENDAR", "/dav/calendars/work/", None, r#"<c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:set><d:prop><d:displayname>Work</d:displayname></d:prop></d:set></c:mkcalendar>"#)
        .await;
    assert_eq!(st, StatusCode::CREATED);
    s.req("PROPPATCH", "/dav/calendars/work/", None, r#"<d:propertyupdate xmlns:d="DAV:" xmlns:i="http://apple.com/ns/ical/"><d:set><d:prop><i:calendar-color>#00ff00</i:calendar-color></d:prop></d:set></d:propertyupdate>"#).await;
    let (_, body, _) = s
        .req("PROPFIND", "/dav/calendars/work/", Some("0"), r#"<d:propfind xmlns:d="DAV:" xmlns:i="http://apple.com/ns/ical/"><d:prop><d:displayname/><i:calendar-color/></d:prop></d:propfind>"#)
        .await;
    assert!(body.contains(">Work<") && body.contains("#00ff00"), "{body}");
}

#[tokio::test]
async fn carddav_basics() {
    let s = Server::start().await;
    let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jane\r\nEND:VCARD\r\n";
    let (st, _, _) = s.req("PUT", "/dav/addressbooks/default/jane.vcf", None, card).await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, body, _) = s
        .req("REPORT", "/dav/addressbooks/default/", Some("1"), r#"<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><card:address-data/></d:prop></card:addressbook-query>"#)
        .await;
    assert!(body.contains("FN:Jane"), "{body}");
    // A calendar object can't go into an address book.
    let (st, _, _) = s.req("PUT", "/dav/addressbooks/default/x.vcf", None, EV).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}
