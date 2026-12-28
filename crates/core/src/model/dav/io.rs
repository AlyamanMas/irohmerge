//! Importing and exporting contacts (`.vcf`) and calendars (`.ics`) as files, e.g. to move
//! from Google Contacts or another calendar, or away from irohmerge.
//!
//! Imports are idempotent: an object's UID identifies it, and objects without a UID get one
//! derived from their content, so importing the same file twice doesn't duplicate anything.
//! Objects that already exist are kept as they are, so importing an older export can't undo
//! changes made since (as with KeePass imports: what is here wins).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::{Dav, DavKind, item_doc, validate_name};
use crate::ical::{self, Component};
use crate::store::Origin;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub added: usize,
    /// Already here, but different from the file: kept as they are.
    pub kept: usize,
    pub unchanged: usize,
    /// Objects that couldn't be imported, with the reason.
    pub failed: Vec<String>,
}

fn content_uid(c: &Component) -> String {
    let hash = blake3::hash(c.serialize().as_bytes());
    format!("import-{}", &hash.to_hex()[..32])
}

/// A resource name for a UID: the UID itself where it is a safe name, else a hash of it.
fn href_for(uid: &str, ext: &str) -> String {
    let href = format!("{uid}.{ext}");
    if validate_name(&href).is_ok() {
        href
    } else {
        format!("{}.{ext}", &blake3::hash(uid.as_bytes()).to_hex()[..32])
    }
}

fn set_uid(c: &mut Component, uid: &str) {
    c.props.retain(|(n, _)| n != "UID");
    // After VERSION in vCards (it must come first), else at the start.
    let at = c.props.iter().position(|(n, _)| n == "VERSION").map(|i| i + 1).unwrap_or(0);
    c.props.insert(at, ("UID".into(), format!("UID:{uid}")));
}

/// The TZIDs a component refers to (in `TZID=` parameters).
fn tzids(c: &Component, out: &mut BTreeSet<String>) {
    for (_, line) in &c.props {
        let head = &line[..line.len() - ical::prop_value(line).len()];
        for param in head.split(';').skip(1) {
            if let Some(v) = param.strip_prefix("TZID=").or_else(|| param.strip_prefix("tzid=")) {
                out.insert(v.trim_end_matches(':').trim_matches('"').to_owned());
            }
        }
    }
    for s in &c.subs {
        tzids(s, out);
    }
}

/// Split calendars into one resource per UID (an event with its recurrence overrides),
/// each with the time zones it uses.
fn split_calendars(cals: Vec<Component>) -> Vec<Component> {
    let mut out = Vec::new();
    for cal in cals.into_iter().filter(|c| c.name == "VCALENDAR") {
        let zones: BTreeMap<String, Component> = cal
            .subs
            .iter()
            .filter(|s| s.name == "VTIMEZONE")
            .filter_map(|s| Some((s.prop("TZID")?.trim().to_owned(), s.clone())))
            .collect();
        // Calendar-level properties, without those that don't belong in stored resources.
        let props: Vec<(String, String)> = cal
            .props
            .iter()
            .filter(|(n, _)| n != "METHOD" && !n.starts_with("X-WR-"))
            .cloned()
            .collect();
        let mut groups: Vec<(String, Vec<Component>)> = Vec::new();
        for mut s in cal.subs.into_iter().filter(|s| s.name != "VTIMEZONE") {
            let uid = match s.prop("UID") {
                Some(u) if !u.trim().is_empty() => u.trim().to_owned(),
                _ => {
                    let u = content_uid(&s);
                    set_uid(&mut s, &u);
                    u
                }
            };
            match groups.iter_mut().find(|(u, _)| *u == uid) {
                Some((_, g)) => g.push(s),
                None => groups.push((uid, vec![s])),
            }
        }
        for (_, comps) in groups {
            let mut used = BTreeSet::new();
            for c in &comps {
                tzids(c, &mut used);
            }
            let mut subs: Vec<Component> = used.iter().filter_map(|z| zones.get(z).cloned()).collect();
            subs.extend(comps);
            let mut props = props.clone();
            if !props.iter().any(|(n, _)| n == "VERSION") {
                props.insert(0, ("VERSION".into(), "VERSION:2.0".into()));
            }
            if !props.iter().any(|(n, _)| n == "PRODID") {
                props.push(("PRODID".into(), "PRODID:-//irohmerge//EN".into()));
            }
            out.push(Component { name: "VCALENDAR".into(), props, subs });
        }
    }
    out
}

impl Dav {
    /// Import a `.vcf` (contacts) or `.ics` (calendars) file's content into a book.
    pub fn import(&self, kind: DavKind, book: &str, data: &str, origin: Origin) -> Result<ImportReport> {
        if self.book(kind, book)?.is_none() {
            bail!("there is no {} book {book:?}", kind.collection());
        }
        let parsed = ical::parse_all(data)?;
        let objects: Vec<Component> = match kind {
            DavKind::Contacts => parsed
                .into_iter()
                .filter(|c| c.name == "VCARD")
                .map(|mut c| {
                    if c.prop("UID").is_none_or(|u| u.trim().is_empty()) {
                        let u = content_uid(&c);
                        set_uid(&mut c, &u);
                    }
                    c
                })
                .collect(),
            DavKind::Calendars => split_calendars(parsed),
        };
        if objects.is_empty() {
            bail!(
                "no {} found in the file",
                match kind {
                    DavKind::Contacts => "contacts (vCards)",
                    DavKind::Calendars => "events or tasks",
                }
            );
        }
        let mut report = ImportReport::default();
        for obj in objects {
            let uid = obj.uid().unwrap_or_default();
            let data = obj.serialize();
            // An existing object with this UID keeps its resource name.
            let existing = self.item_meta(kind, &item_doc(kind, book, &uid))?;
            let href = existing.as_ref().map(|e| e.href.clone()).unwrap_or_else(|| href_for(&uid, kind.extension()));
            if let Some(e) = &existing {
                if self.get_by_id(kind, &e.id)?.is_some_and(|(cur, _)| cur == data) {
                    report.unchanged += 1;
                } else {
                    report.kept += 1;
                }
                continue;
            }
            match self.put(kind, book, &href, &data, None, false, origin) {
                Ok(_) => report.added += 1,
                Err(e) => report.failed.push(format!("{uid}: {e:#}")),
            }
        }
        Ok(report)
    }

    /// Export a book (or all books) as one `.vcf` or `.ics` file. Returns the content and
    /// the number of objects.
    pub fn export(&self, kind: DavKind, book: Option<&str>) -> Result<(String, usize)> {
        let books: Vec<String> = match book {
            Some(b) => vec![b.to_owned()],
            None => self.books(kind)?.into_iter().map(|b| b.id).collect(),
        };
        let mut objects = Vec::new();
        for b in &books {
            for item in self.items(kind, b)? {
                if let Some((data, _)) = self.get_by_id(kind, &item.id)? {
                    objects.push(data);
                }
            }
        }
        let n = objects.len();
        let out = match kind {
            DavKind::Contacts => objects.concat(),
            DavKind::Calendars => {
                // One calendar with every time zone once.
                let mut zones = BTreeMap::new();
                let mut comps = Vec::new();
                for data in &objects {
                    let cal = ical::parse(data)?;
                    for s in cal.subs {
                        if s.name == "VTIMEZONE" {
                            let id = s.prop("TZID").unwrap_or_default().trim().to_owned();
                            zones.entry(id).or_insert(s);
                        } else {
                            comps.push(s);
                        }
                    }
                }
                let mut subs: Vec<Component> = zones.into_values().collect();
                subs.extend(comps);
                Component {
                    name: "VCALENDAR".into(),
                    props: vec![
                        ("VERSION".into(), "VERSION:2.0".into()),
                        ("PRODID".into(), "PRODID:-//irohmerge//EN".into()),
                    ],
                    subs,
                }
                .serialize()
            }
        };
        Ok((out, n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::dav::DEFAULT_BOOK;
    use crate::store::Store;

    fn new_dav() -> (tempfile::TempDir, Dav) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.redb"), automerge::ActorId::random()).unwrap();
        (dir, Dav::new(store))
    }

    const O: Origin = Origin::Local("test");

    #[test]
    fn contacts_import_is_idempotent_and_exports() {
        let (_d, dav) = new_dav();
        // Like a Google Contacts export: vCard 3, no UIDs, a BOM.
        let file = "\u{feff}BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nUID:bob-1\r\nEND:VCARD\r\n";
        let r = dav.import(DavKind::Contacts, DEFAULT_BOOK, file, O).unwrap();
        assert_eq!((r.added, r.kept, r.unchanged), (2, 0, 0), "{r:?}");
        let r = dav.import(DavKind::Contacts, DEFAULT_BOOK, file, O).unwrap();
        assert_eq!((r.added, r.kept, r.unchanged), (0, 0, 2), "{r:?}");
        // Bob was edited here since; importing the old file again doesn't undo that.
        let bob = dav.items(DavKind::Contacts, DEFAULT_BOOK).unwrap().into_iter().find(|i| i.uid == "bob-1").unwrap();
        let (cur, _) = dav.get(DavKind::Contacts, DEFAULT_BOOK, &bob.href).unwrap().unwrap();
        dav.put(DavKind::Contacts, DEFAULT_BOOK, &bob.href, &cur.replace("FN:Bob", "FN:Bobby"), None, false, O).unwrap();
        let r = dav.import(DavKind::Contacts, DEFAULT_BOOK, file, O).unwrap();
        assert_eq!((r.added, r.kept, r.unchanged), (0, 1, 1), "{r:?}");
        assert_eq!(dav.items(DavKind::Contacts, DEFAULT_BOOK).unwrap().len(), 2);

        let (out, n) = dav.export(DavKind::Contacts, None).unwrap();
        assert_eq!(n, 2);
        let cards = ical::parse_all(&out).unwrap();
        assert_eq!(cards.len(), 2);
        assert!(out.contains("FN:Bobby") && out.contains("FN:Ann"));
        // VERSION stays first.
        assert!(cards.iter().all(|c| c.props[0].0 == "VERSION"));
        // Exported data imports elsewhere unchanged.
        let (_d2, other) = new_dav();
        let r = other.import(DavKind::Contacts, DEFAULT_BOOK, &out, O).unwrap();
        assert_eq!(r.added, 2);
        assert_eq!(other.export(DavKind::Contacts, None).unwrap().0, out);
    }

    #[test]
    fn calendars_are_split_per_uid_with_their_time_zones() {
        let (_d, dav) = new_dav();
        let file = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Google//EN\r\nMETHOD:PUBLISH\r\nX-WR-CALNAME:Mine\r\n\
BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nEND:VTIMEZONE\r\n\
BEGIN:VTIMEZONE\r\nTZID:Unused/Zone\r\nEND:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:e1\r\nDTSTART;TZID=Europe/Berlin:20270101T100000\r\nSUMMARY:One\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:e1\r\nRECURRENCE-ID;TZID=Europe/Berlin:20270102T100000\r\nDTSTART;TZID=Europe/Berlin:20270102T120000\r\nSUMMARY:Moved\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nDTSTART:20270105T100000Z\r\nSUMMARY:No uid\r\nEND:VEVENT\r\n\
BEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Task\r\nEND:VTODO\r\n\
END:VCALENDAR\r\n";
        let r = dav.import(DavKind::Calendars, DEFAULT_BOOK, file, O).unwrap();
        assert_eq!(r.added, 3, "{r:?}");
        assert_eq!(dav.import(DavKind::Calendars, DEFAULT_BOOK, file, O).unwrap().unchanged, 3);
        let items = dav.items(DavKind::Calendars, DEFAULT_BOOK).unwrap();
        let (e1, _) = dav.get(DavKind::Calendars, DEFAULT_BOOK, "e1.ics").unwrap().unwrap();
        assert!(e1.contains("TZID:Europe/Berlin") && !e1.contains("Unused/Zone"), "{e1}");
        assert!(e1.contains("SUMMARY:Moved") && !e1.contains("METHOD") && !e1.contains("X-WR-CALNAME"));
        assert_eq!(items.len(), 3);

        let (out, n) = dav.export(DavKind::Calendars, Some(DEFAULT_BOOK)).unwrap();
        assert_eq!(n, 3);
        let cal = ical::parse(&out).unwrap();
        assert_eq!(cal.subs.iter().filter(|s| s.name == "VTIMEZONE").count(), 1);
        assert_eq!(cal.subs.iter().filter(|s| s.name == "VEVENT").count(), 3);
        assert_eq!(cal.subs.iter().filter(|s| s.name == "VTODO").count(), 1);
        assert!(dav.import(DavKind::Contacts, DEFAULT_BOOK, file, O).is_err());
    }
}
