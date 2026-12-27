//! Encrypted, length-prefixed message framing on top of a QUIC stream.
//!
//! iroh connections are already TLS 1.3 encrypted, normally using the hybrid
//! X25519MLKEM768 key exchange. On top of that, every sync stream is encrypted again with
//! keys derived from:
//! - the group secret, a 256-bit key shared only between paired devices and handed over
//!   during pairing with ML-KEM-768; and
//! - TLS keying material exported from the connection, binding the keys to this session.
//!
//! So a recorded session stays confidential even if the TLS key exchange is broken later
//! (e.g. by a quantum computer), and a device that doesn't know the group secret can't take
//! part in sync at all.

use anyhow::{Context, Result, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Serialize, de::DeserializeOwned};

use crate::crypto::{self, SecretKey32};

/// Largest frame we accept. Documents are per item, so this is generous.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

/// Session keys for one direction pair.
pub struct SessionKeys {
    pub send: SecretKey32,
    pub recv: SecretKey32,
}

/// Derive the per-direction keys of a session. `label` separates protocols (sync,
/// pairing); `dialer` says whether we opened the connection.
pub fn derive_session_keys(conn: &Connection, secret: &[u8], label: &str, dialer: bool) -> Result<SessionKeys> {
    let mut exported = [0u8; 32];
    conn.export_keying_material(&mut exported, label.as_bytes(), b"irohmerge")
        .map_err(|e| anyhow::anyhow!("exporting TLS keying material: {e:?}"))?;
    let d2a = crypto::hkdf(secret, &exported, format!("{label} dialer->acceptor").as_bytes());
    let a2d = crypto::hkdf(secret, &exported, format!("{label} acceptor->dialer").as_bytes());
    Ok(if dialer {
        SessionKeys { send: d2a, recv: a2d }
    } else {
        SessionKeys { send: a2d, recv: d2a }
    })
}

/// Open an extra encrypted stream on a connection. Each stream gets its own keys: the
/// opener sends a random salt first, which is mixed into the key derivation (with the group
/// secret and the TLS exporter), so nonces never repeat across streams.
pub async fn open_stream(conn: &Connection, secret: &[u8], label: &str) -> Result<(Sender, Receiver)> {
    let (mut send, recv) = conn.open_bi().await?;
    let salt: [u8; 32] = rand::random();
    send.write_all(&salt).await?;
    let keys = derive_stream_keys(conn, secret, label, &salt, true)?;
    Ok(secure(send, recv, &keys))
}

/// Accept a stream opened with [`open_stream`]. Returns `None` when the connection closed.
pub async fn accept_stream(conn: &Connection, secret: &[u8], label: &str) -> Result<Option<(Sender, Receiver)>> {
    let (send, mut recv) = match conn.accept_bi().await {
        Ok(s) => s,
        Err(_) if conn.close_reason().is_some() => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut salt = [0u8; 32];
    recv.read_exact(&mut salt).await?;
    let keys = derive_stream_keys(conn, secret, label, &salt, false)?;
    Ok(Some(secure(send, recv, &keys)))
}

fn derive_stream_keys(conn: &Connection, secret: &[u8], label: &str, salt: &[u8; 32], opener: bool) -> Result<SessionKeys> {
    let exported = exporter(conn, label)?;
    let mut s = Vec::with_capacity(64);
    s.extend_from_slice(&exported);
    s.extend_from_slice(salt);
    let o2a = crypto::hkdf(secret, &s, format!("{label} opener->acceptor").as_bytes());
    let a2o = crypto::hkdf(secret, &s, format!("{label} acceptor->opener").as_bytes());
    Ok(if opener {
        SessionKeys { send: o2a, recv: a2o }
    } else {
        SessionKeys { send: a2o, recv: o2a }
    })
}

/// TLS keying material for binding proofs to a connection.
pub fn exporter(conn: &Connection, label: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label.as_bytes(), b"irohmerge")
        .map_err(|e| anyhow::anyhow!("exporting TLS keying material: {e:?}"))?;
    Ok(out)
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(n)
}

pub struct Sender {
    stream: SendStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
}

pub struct Receiver {
    stream: RecvStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
}

pub fn secure(send: SendStream, recv: RecvStream, keys: &SessionKeys) -> (Sender, Receiver) {
    (
        Sender {
            stream: send,
            cipher: ChaCha20Poly1305::new_from_slice(keys.send.as_bytes()).expect("32-byte key"),
            counter: 0,
        },
        Receiver {
            stream: recv,
            cipher: ChaCha20Poly1305::new_from_slice(keys.recv.as_bytes()).expect("32-byte key"),
            counter: 0,
        },
    )
}

impl Sender {
    pub async fn send<T: Serialize>(&mut self, msg: &T) -> Result<()> {
        let plain = zeroize::Zeroizing::new(postcard::to_stdvec(msg)?);
        self.send_raw(&plain).await
    }

    /// Send a frame of raw bytes (for bulk data).
    pub async fn send_raw(&mut self, plain: &[u8]) -> Result<()> {
        if plain.len() + 16 > MAX_FRAME {
            bail!("message too large ({} bytes)", plain.len());
        }
        let n = nonce(self.counter);
        self.counter = self.counter.checked_add(1).context("nonce counter exhausted")?;
        let ct = self
            .cipher
            .encrypt(&n, Payload { msg: plain, aad: b"" })
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        self.stream.write_all(&(ct.len() as u32).to_be_bytes()).await?;
        self.stream.write_all(&ct).await?;
        Ok(())
    }

    /// Abort the stream; the peer's reads fail with `code`.
    pub fn reset(&mut self, code: u32) {
        let _ = self.stream.reset(code.into());
    }

    pub fn finish(mut self) -> Result<()> {
        self.stream.finish()?;
        Ok(())
    }
}

impl Receiver {
    /// Receive the next message. Returns `None` when the peer finished the stream cleanly.
    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        match self.recv_raw().await? {
            Some(plain) => Ok(Some(postcard::from_bytes(&zeroize::Zeroizing::new(plain))?)),
            None => Ok(None),
        }
    }

    /// Ask the peer to stop sending; its writes fail with `code`.
    pub fn stop(&mut self, code: u32) {
        let _ = self.stream.stop(code.into());
    }

    /// Receive the next frame as raw bytes. Returns `None` when the peer finished the
    /// stream cleanly.
    pub async fn recv_raw(&mut self) -> Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        match self.stream.read_exact(&mut len).await {
            Ok(()) => {}
            Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len) as usize;
        if !(16..=MAX_FRAME).contains(&len) {
            bail!("invalid frame length {len}");
        }
        let mut ct = vec![0u8; len];
        self.stream.read_exact(&mut ct).await?;
        let n = nonce(self.counter);
        self.counter = self.counter.checked_add(1).context("nonce counter exhausted")?;
        let plain = self
            .cipher
            .decrypt(&n, Payload { msg: &ct, aad: b"" })
            .map_err(|_| anyhow::anyhow!("decryption failed: peer doesn't share our group secret or the stream was tampered with"))?;
        Ok(Some(plain))
    }
}
