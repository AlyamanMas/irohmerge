//! Cryptographic primitives.
//!
//! Choices, all of which hold up against quantum attackers:
//! - Symmetric encryption: XChaCha20-Poly1305 with 256-bit keys and random 192-bit nonces.
//!   Grover's algorithm leaves an effective 128-bit security level.
//! - Passphrase hashing: Argon2id.
//! - Key derivation: HKDF-SHA256 / BLAKE3 derive-key mode.
//! - Key encapsulation (pairing): ML-KEM-768 (FIPS 203), combined with the transport's
//!   X25519MLKEM768 TLS key exchange and an out-of-band pairing secret.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;

/// A 256-bit symmetric key that is wiped from memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SecretKey32(pub [u8; KEY_LEN]);

impl SecretKey32 {
    pub fn random() -> Self {
        SecretKey32(rand::random())
    }

    pub fn from_slice(b: &[u8]) -> Option<Self> {
        Some(SecretKey32(b.try_into().ok()?))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Derive a purpose-bound subkey.
    pub fn derive(&self, context: &str) -> SecretKey32 {
        SecretKey32(blake3::derive_key(context, &self.0))
    }
}

impl std::fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey32(..)")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("decryption failed (wrong key or corrupted data)")]
    Decrypt,
    #[error("malformed ciphertext")]
    Malformed,
    #[error("key derivation failed: {0}")]
    Kdf(String),
}


/// Encrypt `plaintext` with `key`, binding it to `aad` (associated data that must match on
/// decryption, used to tie a ciphertext to its context so it cannot be moved elsewhere).
pub fn seal(key: &SecretKey32, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("32-byte key");
    let nonce_bytes: [u8; NONCE_LEN] = rand::random();
    let nonce = XNonce::try_from(&nonce_bytes[..]).expect("24-byte nonce");
    let ct = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .expect("encryption cannot fail for in-memory buffers");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

/// Decrypt a value produced by [`seal`].
pub fn open(key: &SecretKey32, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(CryptoError::Malformed);
    }
    let (nonce_bytes, ct) = sealed.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("32-byte key");
    let nonce = XNonce::try_from(nonce_bytes).map_err(|_| CryptoError::Malformed)?;
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// Parameters for Argon2id passphrase hashing, stored next to the wrapped key so they can be
/// raised later without breaking existing vaults.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub salt: [u8; 32],
    /// Memory in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// OWASP-recommended-or-stronger defaults: 64 MiB, 3 iterations.
    pub fn new_default() -> Self {
        KdfParams {
            salt: rand::random(),
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Cheap parameters for tests only.
    #[cfg(test)]
    pub fn insecure_for_tests() -> Self {
        KdfParams {
            salt: rand::random(),
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Derive a key from a passphrase with Argon2id.
pub fn derive_from_passphrase(passphrase: &[u8], params: &KdfParams) -> Result<SecretKey32, CryptoError> {
    let p = argon2::Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase, &params.salt, &mut out)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let key = SecretKey32(out);
    out.zeroize();
    Ok(key)
}

/// HKDF-SHA256 expand to a 32-byte key.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> SecretKey32 {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; KEY_LEN];
    hk.expand(info, &mut out).expect("32 bytes is a valid HKDF output length");
    let key = SecretKey32(out);
    out.zeroize();
    key
}

/// Keyed MAC (BLAKE3 keyed mode), used for proofs of knowledge and change detection that
/// must not leak plaintext.
pub fn mac(key: &SecretKey32, data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key.as_bytes(), data).as_bytes()
}

/// Constant-time equality for MACs and tokens.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // black_box keeps the optimiser from short-circuiting the loop.
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let k = SecretKey32::random();
        let ct = seal(&k, b"ctx", b"hello");
        assert_eq!(&*open(&k, b"ctx", &ct).unwrap(), b"hello");
        assert!(open(&k, b"other", &ct).is_err());
        assert!(open(&SecretKey32::random(), b"ctx", &ct).is_err());
        let mut tampered = ct.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&k, b"ctx", &tampered).is_err());
    }

    #[test]
    fn passphrase_kdf_is_deterministic() {
        let p = KdfParams::insecure_for_tests();
        let a = derive_from_passphrase(b"pw", &p).unwrap();
        let b = derive_from_passphrase(b"pw", &p).unwrap();
        let c = derive_from_passphrase(b"pw2", &p).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
