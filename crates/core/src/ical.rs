//! A minimal, lossless parser for the content-line format shared by iCalendar (RFC 5545)
//! and vCard (RFC 6350).
//!
//! Properties are kept as raw (unfolded) lines, so unknown properties, parameters and
//! escaping survive a round trip unchanged. Only structure (BEGIN/END nesting) and property
//! names are interpreted.

use anyhow::{Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Upper-case component name, e.g. `VCALENDAR`, `VEVENT`, `VCARD`.
    pub name: String,
    /// Properties in their original order: (upper-case name, raw unfolded line).
    pub props: Vec<(String, String)>,
    pub subs: Vec<Component>,
}

/// The property name of a content line: everything before the first `;` or `:`, upper-cased.
/// Includes a vCard group prefix (`ITEM1.EMAIL`).
pub fn prop_name(line: &str) -> &str {
    let end = line.find([';', ':']).unwrap_or(line.len());
    &line[..end]
}

/// The value of a content line (after the first `:` that is not inside a quoted parameter).
pub fn prop_value(line: &str) -> &str {
    let mut in_quotes = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => return &line[i + 1..],
            _ => {}
        }
    }
    ""
}

fn unfold(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in input.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = raw.strip_prefix([' ', '\t'])
            && let Some(last) = lines.last_mut() {
                last.push_str(rest);
                continue;
            }
        if !raw.is_empty() {
            lines.push(raw.to_owned());
        }
    }
    lines
}

/// Parse a single top-level component (a whole `.ics` or `.vcf` resource).
pub fn parse(input: &str) -> Result<Component> {
    let mut all = parse_all(input)?;
    match all.len() {
        1 => Ok(all.pop().expect("one component")),
        _ => bail!("data after the end of the top-level component"),
    }
}

/// Parse any number of top-level components, e.g. an address book exported as one `.vcf`
/// file with many vCards.
pub fn parse_all(input: &str) -> Result<Vec<Component>> {
    let mut stack: Vec<Component> = Vec::new();
    let mut done: Vec<Component> = Vec::new();
    for line in unfold(input.trim_start_matches('\u{feff}')) {
        let name = prop_name(&line).to_ascii_uppercase();
        match name.as_str() {
            "BEGIN" => {
                stack.push(Component {
                    name: prop_value(&line).trim().to_ascii_uppercase(),
                    props: Vec::new(),
                    subs: Vec::new(),
                });
            }
            "END" => {
                let comp = stack.pop().ok_or_else(|| anyhow::anyhow!("END without BEGIN"))?;
                if comp.name != prop_value(&line).trim().to_ascii_uppercase() {
                    bail!("mismatched END:{} for BEGIN:{}", prop_value(&line), comp.name);
                }
                match stack.last_mut() {
                    Some(parent) => parent.subs.push(comp),
                    None => done.push(comp),
                }
            }
            _ => match stack.last_mut() {
                Some(c) => c.props.push((name, line)),
                None => bail!("property outside of a component"),
            },
        }
    }
    if !stack.is_empty() {
        bail!("unterminated component {}", stack.last().unwrap().name);
    }
    if done.is_empty() {
        bail!("no component found");
    }
    Ok(done)
}

/// Fold a line to at most 75 octets per physical line, never splitting a UTF-8 character.
fn fold(line: &str, out: &mut String) {
    let mut count = 0;
    for c in line.chars() {
        let len = c.len_utf8();
        if count + len > 75 {
            out.push_str("\r\n ");
            count = 1;
        }
        out.push(c);
        count += len;
    }
    out.push_str("\r\n");
}

impl Component {
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        fold(&format!("BEGIN:{}", self.name), out);
        for (_, line) in &self.props {
            fold(line, out);
        }
        for s in &self.subs {
            s.write(out);
        }
        fold(&format!("END:{}", self.name), out);
    }

    pub fn prop(&self, name: &str) -> Option<&str> {
        self.props.iter().find(|(n, _)| n == name).map(|(_, l)| prop_value(l))
    }

    /// The UID of the object: the component's own UID, or the first sub-component's (for
    /// a VCALENDAR wrapping VEVENTs).
    pub fn uid(&self) -> Option<String> {
        if let Some(u) = self.prop("UID") {
            return Some(u.trim().to_owned());
        }
        self.subs
            .iter()
            .find(|s| s.name != "VTIMEZONE")
            .and_then(|s| s.prop("UID"))
            .map(|u| u.trim().to_owned())
    }

    /// The kinds of calendar components inside (VEVENT, VTODO, ...), excluding timezones.
    pub fn component_types(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self
            .subs
            .iter()
            .map(|s| s.name.as_str())
            .filter(|n| *n != "VTIMEZONE")
            .collect();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:abc@example.com\r\nDTSTART;TZID=\"Europe/Berlin\":20261211T100000\r\nSUMMARY:A very long summary that definitely needs to be folded because it is longer than seventy-five octets\r\nDESCRIPTION:line\\nbreak\\, comma\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn roundtrip() {
        let c = parse(EVENT).unwrap();
        assert_eq!(c.name, "VCALENDAR");
        assert_eq!(c.uid().as_deref(), Some("abc@example.com"));
        assert_eq!(c.component_types(), ["VEVENT"]);
        let ser = c.serialize();
        assert!(ser.lines().all(|l| l.len() <= 76));
        assert_eq!(parse(&ser).unwrap(), c);
        assert_eq!(prop_value(&c.subs[0].props[1].1), "20261211T100000");
    }

    #[test]
    fn folded_input_and_lf_only() {
        let input = "BEGIN:VCARD\nVERSION:4.0\nFN:Jane\n  Doe\nitem1.EMAIL;TYPE=work:jane@example.com\nEND:VCARD\n";
        let c = parse(input).unwrap();
        assert_eq!(c.prop("FN"), Some("Jane Doe"));
        assert_eq!(c.props[2].0, "ITEM1.EMAIL");
    }

    #[test]
    fn errors() {
        assert!(parse("BEGIN:VCARD\nFN:x\n").is_err());
        assert!(parse("FN:x\n").is_err());
        assert!(parse("BEGIN:A\nEND:B\n").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn fold_respects_utf8() {
        let mut out = String::new();
        fold(&"é".repeat(100), &mut out);
        for l in out.split("\r\n") {
            assert!(l.len() <= 76);
        }
    }
}
