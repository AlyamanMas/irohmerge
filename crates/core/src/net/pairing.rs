//! Pairing a new device into the group.
//!
//! The *inviter* shows a pairing code (as text or a QR code) containing its device id and a
//! random one-time token. The *joiner* enters or scans it and connects to the inviter:
//!
//! 1. The stream is encrypted with keys derived from the token and the TLS session, so only
//!    someone who saw the code can talk to the inviter, and the inviter is authenticated by
//!    its device id through TLS.
//! 2. The joiner sends a fresh ML-KEM-768 encapsulation key. The inviter encapsulates a
//!    shared secret to it and sends the group secret encrypted under
//!    `HKDF(ML-KEM secret || token, TLS exporter)`.
//!
//! The group secret is therefore protected by three independent layers: TLS (hybrid
//! X25519MLKEM768), the out-of-band token and ML-KEM-768. Tokens are single use and expire.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ml_kem::{Decapsulate, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768, TryKeyInit};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::channel;
use crate::crypto::{self, SecretKey32};
use crate::ids::DeviceId;

pub const PAIR_ALPN: &[u8] = b"irohmerge/pair/1";
const LABEL: &str = "irohmerge v1 pair";
const CODE_VERSION: u8 = 1;
const TOKEN_LEN: usize = 16;
pub const INVITE_TTL: Duration = Duration::from_secs(10 * 60);
pub const URI_PREFIX: &str = "irohmerge:pair?code=";

/// A decoded pairing code.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode {
    pub inviter: DeviceId,
    pub token: [u8; TOKEN_LEN],
}

impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairingCode({})", self.inviter.fmt_short())
    }
}

impl PairingCode {
    pub fn new(inviter: DeviceId) -> Self {
        PairingCode { inviter, token: rand::random() }
    }

    /// Text form: base32 in dash-separated groups, e.g. `AEXXX-XXXXX-...`.
    pub fn to_text(&self) -> String {
        let mut bytes = vec![CODE_VERSION];
        bytes.extend_from_slice(self.inviter.as_bytes());
        bytes.extend_from_slice(&self.token);
        let s = data_encoding::BASE32_NOPAD.encode(&bytes);
        s.as_bytes()
            .chunks(5)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// URI form for QR codes. It can also carry the inviter's current addresses, so the
    /// joiner can connect directly even without any discovery service (e.g. on a LAN
    /// without internet).
    pub fn to_uri(&self, addrs: &[SocketAddr], relays: &[String]) -> String {
        let mut uri = format!("{URI_PREFIX}{}", self.to_text().replace('-', ""));
        for a in addrs {
            uri.push_str("&a=");
            uri.push_str(&a.to_string());
        }
        for r in relays {
            uri.push_str("&r=");
            uri.push_str(&percent_encode(r));
        }
        uri
    }

    /// Parse the text or URI form. Whitespace, dashes and case are ignored.
    pub fn parse(s: &str) -> Result<Self> {
        Ok(Invitation::parse(s)?.code)
    }

    fn parse_code(s: &str) -> Result<Self> {
        let s = s.trim();
        let cleaned: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let bytes = data_encoding::BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .context("pairing code is not valid base32")?;
        if bytes.len() != 1 + 32 + TOKEN_LEN {
            bail!("pairing code has the wrong length");
        }
        if bytes[0] != CODE_VERSION {
            bail!("unsupported pairing code version {}", bytes[0]);
        }
        let inviter = DeviceId::from_bytes(bytes[1..33].try_into().expect("32 bytes"))?;
        let token = bytes[33..].try_into().expect("token length");
        Ok(PairingCode { inviter, token })
    }
}

/// A parsed pairing code with the optional addresses from its URI form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub code: PairingCode,
    pub addrs: Vec<SocketAddr>,
    pub relays: Vec<String>,
}

impl Invitation {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let Some(query) = s.strip_prefix(URI_PREFIX) else {
            return Ok(Invitation { code: PairingCode::parse_code(s)?, addrs: vec![], relays: vec![] });
        };
        let mut parts = query.split('&');
        let code = PairingCode::parse_code(parts.next().unwrap_or_default())?;
        let (mut addrs, mut relays) = (Vec::new(), Vec::new());
        for part in parts {
            // Unknown or malformed extras are ignored: the code alone is enough to pair.
            match part.split_once('=') {
                Some(("a", v)) => addrs.extend(v.parse::<SocketAddr>().ok()),
                Some(("r", v)) => relays.extend(percent_decode(v).filter(|r| r.starts_with("https://") || r.starts_with("http://"))),
                _ => {}
            }
        }
        Ok(Invitation { code, addrs, relays })
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// An outstanding invitation on the inviter side.
pub struct Invite {
    pub code: PairingCode,
    pub expires: Instant,
}

impl Invite {
    pub fn new(inviter: DeviceId) -> Self {
        Invite { code: PairingCode::new(inviter), expires: Instant::now() + INVITE_TTL }
    }

    pub fn is_valid(&self) -> bool {
        Instant::now() < self.expires
    }
}

/// What the inviter hands to the joiner.
#[derive(Serialize, Deserialize)]
pub struct GroupGrant {
    pub group_secret: [u8; 32],
    pub inviter_name: String,
    /// Other active members, so the joiner can reach them right away.
    pub members: Vec<(DeviceId, String)>,
}

impl Drop for GroupGrant {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.group_secret);
    }
}

#[derive(Serialize, Deserialize)]
enum PairMsg {
    Join { name: String, encapsulation_key: Vec<u8> },
    Welcome { ciphertext: Vec<u8>, sealed_grant: Vec<u8> },
    Done,
}

fn grant_key(shared: &[u8], token: &[u8], exporter: &[u8; 32]) -> SecretKey32 {
    let mut ikm = Zeroizing::new(shared.to_vec());
    ikm.extend_from_slice(token);
    crypto::hkdf(&ikm, exporter, b"irohmerge v1 pair group grant")
}

/// Inviter side. Returns the joiner's name once the joiner has received the grant.
pub async fn serve(
    conn: &iroh::endpoint::Connection,
    invite: &Invite,
    make_grant: impl FnOnce() -> Result<GroupGrant>,
) -> Result<String> {
    let keys = channel::derive_session_keys(conn, &invite.code.token, LABEL, false)?;
    let exporter = channel::exporter(conn, LABEL)?;
    let (send, recv) = conn.accept_bi().await?;
    let (mut tx, mut rx) = channel::secure(send, recv, &keys);
    let (name, ek) = match rx.recv::<PairMsg>().await.context("pairing token mismatch")? {
        Some(PairMsg::Join { name, encapsulation_key }) => (name, encapsulation_key),
        _ => bail!("unexpected pairing message"),
    };
    let ek = EncapsulationKey768::new_from_slice(&ek)
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM encapsulation key"))?;
    let (ct, shared) = ek.encapsulate();
    let key = grant_key(shared.as_slice(), &invite.code.token, &exporter);
    // Only now that the joiner proved it knows the token.
    let grant = make_grant()?;
    let plain = Zeroizing::new(postcard::to_stdvec(&grant)?);
    let sealed = crypto::seal(&key, b"irohmerge v1 grant", &plain);
    tx.send(&PairMsg::Welcome { ciphertext: ct.to_vec(), sealed_grant: sealed }).await?;
    match rx.recv::<PairMsg>().await? {
        Some(PairMsg::Done) => {}
        _ => bail!("joiner did not confirm pairing"),
    }
    tx.finish()?;
    Ok(name)
}

/// Joiner side.
pub async fn join(conn: &iroh::endpoint::Connection, code: &PairingCode, name: &str) -> Result<GroupGrant> {
    if conn.remote_id() != code.inviter {
        bail!("connected to the wrong device");
    }
    let keys = channel::derive_session_keys(conn, &code.token, LABEL, true)?;
    let exporter = channel::exporter(conn, LABEL)?;
    let (send, recv) = conn.open_bi().await?;
    let (mut tx, mut rx) = channel::secure(send, recv, &keys);
    let (dk, ek) = MlKem768::generate_keypair();
    tx.send(&PairMsg::Join { name: name.to_owned(), encapsulation_key: ek.to_bytes().to_vec() })
        .await?;
    let (ct, sealed) = match rx
        .recv::<PairMsg>()
        .await
        .context("the other device rejected the pairing code (expired or already used?)")?
    {
        Some(PairMsg::Welcome { ciphertext, sealed_grant }) => (ciphertext, sealed_grant),
        _ => bail!("the other device rejected the pairing code (expired or already used?)"),
    };
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct.as_slice())
        .map_err(|_| anyhow::anyhow!("bad ML-KEM ciphertext"))?;
    let shared = dk.decapsulate(&ct);
    let key = grant_key(shared.as_slice(), &code.token, &exporter);
    let plain = crypto::open(&key, b"irohmerge v1 grant", &sealed).context("could not decrypt group grant")?;
    let grant: GroupGrant = postcard::from_bytes(&plain)?;
    tx.send(&PairMsg::Done).await?;
    tx.finish()?;
    // Wait for the inviter to close its side so our Done is delivered.
    let _ = rx.recv::<PairMsg>().await;
    Ok(grant)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_roundtrip() {
        let id = iroh::SecretKey::generate().public();
        let code = PairingCode::new(id);
        let text = code.to_text();
        assert_eq!(PairingCode::parse(&text).unwrap(), code);
        assert_eq!(PairingCode::parse(&text.to_lowercase()).unwrap(), code);
        assert_eq!(PairingCode::parse(&code.to_uri(&[], &[])).unwrap(), code);
        assert!(PairingCode::parse("AAAA").is_err());

        let addrs: Vec<SocketAddr> = vec!["192.168.1.5:4433".parse().unwrap(), "[fe80::1]:4433".parse().unwrap()];
        let relays = vec!["https://relay.example.org/?a=b&c".to_owned()];
        let uri = code.to_uri(&addrs, &relays);
        let inv = Invitation::parse(&uri).unwrap();
        assert_eq!(inv, Invitation { code: code.clone(), addrs, relays });
        // Garbage extras are ignored.
        let inv = Invitation::parse(&format!("{}&a=nope&r=ftp://x&zz=1", code.to_uri(&[], &[]))).unwrap();
        assert!(inv.addrs.is_empty() && inv.relays.is_empty());
    }
}
