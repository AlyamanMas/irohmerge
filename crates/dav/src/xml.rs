//! Parsing WebDAV request bodies and writing multistatus responses.

use anyhow::Result;
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;

pub const DAV: &str = "DAV:";
pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";
pub const CS: &str = "http://calendarserver.org/ns/";
pub const ICAL: &str = "http://apple.com/ns/ical/";

/// A namespaced element name.
pub type QName = (String, String);

pub fn q(ns: &str, local: &str) -> QName {
    (ns.to_owned(), local.to_owned())
}

/// The parts of a request body we care about.
#[derive(Debug, Default)]
pub struct Body {
    pub root: Option<QName>,
    /// Properties requested in `<prop>`.
    pub props: Vec<QName>,
    pub allprop: bool,
    pub propname: bool,
    pub hrefs: Vec<String>,
    /// Names of component filters below the top-level one (e.g. VEVENT, VTODO).
    pub comp_filters: Vec<String>,
    pub sync_token: Option<String>,
    /// Properties set in PROPPATCH / MKCALENDAR / extended MKCOL, with their text content.
    pub set: Vec<(QName, String)>,
    /// Properties removed in PROPPATCH.
    pub remove: Vec<QName>,
}

pub fn parse(input: &str) -> Result<Body> {
    let mut body = Body::default();
    if input.trim().is_empty() {
        return Ok(body);
    }
    let mut r = NsReader::from_str(input);
    // Stack of open elements.
    let mut stack: Vec<QName> = Vec::new();
    let mut text = String::new();
    let mut comp_depth = 0usize;
    loop {
        let (ns, ev) = r.read_resolved_event()?;
        let ns = match ns {
            ResolveResult::Bound(n) => n.as_ref().to_owned(),
            _ => String::new(),
        };
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let local = e.local_name().as_ref().to_owned();
                let name = (ns, local);
                let parent = stack.last().map(|p| (p.0.as_str(), p.1.as_str()));
                let grandparent = stack.len().checked_sub(2).map(|i| (stack[i].0.as_str(), stack[i].1.as_str()));
                if body.root.is_none() {
                    body.root = Some(name.clone());
                }
                if parent == Some((DAV, "prop")) {
                    match grandparent {
                        Some((DAV, "set")) | Some((DAV, "remove")) => {}
                        _ => body.props.push(name.clone()),
                    }
                    if grandparent == Some((DAV, "remove")) {
                        body.remove.push(name.clone());
                    }
                }
                match (name.0.as_str(), name.1.as_str()) {
                    (DAV, "allprop") => body.allprop = true,
                    (DAV, "propname") => body.propname = true,
                    (CALDAV, "comp-filter") | (CARDDAV, "comp-filter") => {
                        comp_depth += 1;
                        if comp_depth >= 2 {
                            for a in e.attributes().flatten() {
                                if a.key.local_name().as_ref() == "name" {
                                    body.comp_filters.push(a.value.to_ascii_uppercase());
                                }
                            }
                        }
                        if matches!(ev, Event::Empty(_)) {
                            comp_depth -= 1;
                        }
                    }
                    _ => {}
                }
                if matches!(ev, Event::Start(_)) {
                    stack.push(name);
                    text.clear();
                } else if parent == Some((DAV, "prop")) && grandparent == Some((DAV, "set")) {
                    body.set.push((name, String::new()));
                }
            }
            Event::Text(t) => {
                let raw = t.as_ref().to_owned();
                text.push_str(&quick_xml::escape::unescape(&raw).map(|c| c.into_owned()).unwrap_or(raw));
            }
            Event::CData(t) => text.push_str(t.as_ref()),
            Event::GeneralRef(r) => {
                if let Ok(Some(c)) = r.resolve_char_ref() {
                    text.push(c);
                } else if let Some(s) = quick_xml::escape::resolve_predefined_entity(r.as_ref()) {
                    text.push_str(s);
                }
            }
            Event::End(_) => {
                let Some(name) = stack.pop() else { break };
                let parent = stack.last().map(|p| (p.0.as_str(), p.1.as_str()));
                let grandparent = stack.len().checked_sub(2).map(|i| (stack[i].0.as_str(), stack[i].1.as_str()));
                match (name.0.as_str(), name.1.as_str()) {
                    (DAV, "href") => body.hrefs.push(text.trim().to_owned()),
                    (DAV, "sync-token") => body.sync_token = Some(text.trim().to_owned()),
                    (CALDAV, "comp-filter") | (CARDDAV, "comp-filter") => comp_depth = comp_depth.saturating_sub(1),
                    _ => {}
                }
                if parent == Some((DAV, "prop")) && grandparent == Some((DAV, "set")) {
                    body.set.push((name, text.trim().to_owned()));
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(body)
}

pub fn escape(s: &str) -> String {
    quick_xml::escape::escape(s).into_owned()
}

fn prefix(ns: &str) -> Option<&'static str> {
    Some(match ns {
        DAV => "d",
        CALDAV => "c",
        CARDDAV => "card",
        CS => "cs",
        ICAL => "ical",
        _ => return None,
    })
}

/// `<prefix:local>inner</prefix:local>` for known namespaces, or with an inline xmlns.
pub fn element(name: &QName, inner: &str) -> String {
    match prefix(&name.0) {
        Some(p) if inner.is_empty() => format!("<{p}:{}/>", name.1),
        Some(p) => format!("<{p}:{l}>{inner}</{p}:{l}>", l = name.1),
        None if inner.is_empty() => format!("<x:{} xmlns:x=\"{}\"/>", name.1, escape(&name.0)),
        None => format!("<x:{l} xmlns:x=\"{ns}\">{inner}</x:{l}>", l = name.1, ns = escape(&name.0)),
    }
}

/// Builder for `207 Multi-Status` bodies.
#[derive(Default)]
pub struct Multistatus {
    out: String,
    extra: String,
}

impl Multistatus {
    pub fn response(&mut self, href: &str, found: &[(QName, String)], missing: &[QName]) {
        self.out.push_str("<d:response><d:href>");
        self.out.push_str(&escape(href));
        self.out.push_str("</d:href>");
        if !found.is_empty() {
            self.out.push_str("<d:propstat><d:prop>");
            for (n, v) in found {
                self.out.push_str(&element(n, v));
            }
            self.out.push_str("</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>");
        }
        if !missing.is_empty() {
            self.out.push_str("<d:propstat><d:prop>");
            for n in missing {
                self.out.push_str(&element(n, ""));
            }
            self.out.push_str("</d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>");
        }
        self.out.push_str("</d:response>");
    }

    pub fn status(&mut self, href: &str, status: &str) {
        self.out.push_str(&format!(
            "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 {status}</d:status></d:response>",
            escape(href)
        ));
    }

    pub fn sync_token(&mut self, token: &str) {
        self.extra = format!("<d:sync-token>{}</d:sync-token>", escape(token));
    }

    pub fn finish(self) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"{CALDAV}\" xmlns:card=\"{CARDDAV}\" xmlns:cs=\"{CS}\" xmlns:ical=\"{ICAL}\">{}{}</d:multistatus>",
            self.out, self.extra
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_propfind_with_custom_prefixes() {
        let b = parse(r#"<?xml version="1.0"?><A:propfind xmlns:A="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="http://calendarserver.org/ns/"><A:prop><A:displayname/><C:calendar-home-set/><X:getctag/><Y:unknown xmlns:Y="urn:other"/></A:prop></A:propfind>"#).unwrap();
        assert_eq!(b.root, Some(q(DAV, "propfind")));
        assert_eq!(
            b.props,
            vec![q(DAV, "displayname"), q(CALDAV, "calendar-home-set"), q(CS, "getctag"), q("urn:other", "unknown")]
        );
    }

    #[test]
    fn parses_multiget_and_query() {
        let b = parse(r#"<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><d:href>/dav/calendars/default/a%40b.ics</d:href><d:href>/x &amp; y.ics</d:href></c:calendar-multiget>"#).unwrap();
        assert_eq!(b.hrefs, ["/dav/calendars/default/a%40b.ics", "/x & y.ics"]);
        let b = parse(r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VTODO"/></c:comp-filter></c:filter></c:calendar-query>"#).unwrap();
        assert_eq!(b.comp_filters, ["VTODO"]);
    }

    #[test]
    fn parses_proppatch() {
        let b = parse(r#"<d:propertyupdate xmlns:d="DAV:" xmlns:i="http://apple.com/ns/ical/"><d:set><d:prop><d:displayname>Work</d:displayname><i:calendar-color>#ff0000</i:calendar-color></d:prop></d:set></d:propertyupdate>"#).unwrap();
        assert_eq!(b.set, vec![(q(DAV, "displayname"), "Work".into()), (q(ICAL, "calendar-color"), "#ff0000".into())]);
        assert!(b.props.is_empty());
    }
}
