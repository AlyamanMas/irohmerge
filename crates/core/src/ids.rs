//! Identifiers used throughout irohmerge.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A device is identified by its iroh endpoint id (an Ed25519 public key).
pub type DeviceId = iroh::EndpointId;

/// The data collections irohmerge synchronises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Collection {
    /// Group membership (paired devices). Always synced, cannot be disabled.
    Group,
    Passwords,
    Notes,
    Contacts,
    Calendars,
}

impl Collection {
    /// Collections a user can enable or disable.
    pub const USER: [Collection; 4] = [
        Collection::Passwords,
        Collection::Notes,
        Collection::Contacts,
        Collection::Calendars,
    ];

    pub const ALL: [Collection; 5] = [
        Collection::Group,
        Collection::Passwords,
        Collection::Notes,
        Collection::Contacts,
        Collection::Calendars,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Collection::Group => "group",
            Collection::Passwords => "passwords",
            Collection::Notes => "notes",
            Collection::Contacts => "contacts",
            Collection::Calendars => "calendars",
        }
    }
}

impl fmt::Display for Collection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Collection {
    type Err = UnknownCollection;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Collection::ALL
            .into_iter()
            .find(|c| c.as_str() == s)
            .ok_or_else(|| UnknownCollection(s.to_owned()))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown collection {0:?}")]
pub struct UnknownCollection(pub String);

/// Identifier of a single CRDT document (one item: a password entry, a note, a contact, ...).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DocId(pub [u8; 16]);

impl DocId {
    pub fn random() -> Self {
        DocId(rand::random())
    }

    /// A deterministic id derived from a namespace and a name, so that two devices creating
    /// "the same" item independently (e.g. the same calendar event UID) end up with the same
    /// document instead of duplicates.
    pub fn derive(namespace: &str, name: &[u8]) -> Self {
        let mut h = blake3::Hasher::new_derive_key("irohmerge v1 document id");
        h.update(&(namespace.len() as u64).to_le_bytes());
        h.update(namespace.as_bytes());
        h.update(name);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h.finalize().as_bytes()[..16]);
        DocId(out)
    }

    pub fn from_uuid_bytes(b: [u8; 16]) -> Self {
        DocId(b)
    }

    pub fn to_hex(&self) -> String {
        data_encoding::HEXLOWER.encode(&self.0)
    }
}

impl fmt::Display for DocId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for DocId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DocId({})", self.to_hex())
    }
}

impl FromStr for DocId {
    type Err = InvalidDocId;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = data_encoding::HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(|_| InvalidDocId)?;
        let arr: [u8; 16] = bytes.try_into().map_err(|_| InvalidDocId)?;
        Ok(DocId(arr))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid document id")]
pub struct InvalidDocId;

/// Render a device id the way users see it: base32, upper case, in groups of 7 like
/// Syncthing device ids, e.g. `ABCDEFG-HIJKLMN-...`.
pub fn format_device_id(id: &DeviceId) -> String {
    let s = data_encoding::BASE32_NOPAD.encode(id.as_bytes());
    s.as_bytes()
        .chunks(7)
        .map(|c| std::str::from_utf8(c).expect("base32 is ascii"))
        .collect::<Vec<_>>()
        .join("-")
}

/// Parse a device id in the format produced by [`format_device_id`]. Dashes, spaces and
/// case are ignored.
pub fn parse_device_id(s: &str) -> anyhow::Result<DeviceId> {
    let cleaned: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let bytes = data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("device id must be 32 bytes"))?;
    Ok(DeviceId::from_bytes(&arr)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_roundtrip() {
        let key = iroh::SecretKey::generate();
        let id = key.public();
        let s = format_device_id(&id);
        assert!(s.contains('-'));
        assert_eq!(parse_device_id(&s).unwrap(), id);
        assert_eq!(parse_device_id(&s.to_lowercase().replace('-', " ")).unwrap(), id);
    }

    #[test]
    fn derived_doc_ids_are_stable() {
        assert_eq!(DocId::derive("a", b"b"), DocId::derive("a", b"b"));
        assert_ne!(DocId::derive("a", b"b"), DocId::derive("ab", b""));
        let d = DocId::random();
        assert_eq!(d.to_hex().parse::<DocId>().unwrap(), d);
    }
}
