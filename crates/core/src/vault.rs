//! The password vault: at-rest key management and the per-item keystore.
//!
//! # Deleting history without rewriting the CRDT
//!
//! Automerge keeps every change forever, so a value written into a document can never be
//! removed from it. Rewriting documents ("compaction") would need every device to agree on a
//! new history, which breaks for devices that are offline and still hold concurrent edits.
//!
//! Instead every secret value is encrypted with its **own random key** before it enters the
//! CRDT. The keys live in a per-item *keystore* next to the document. A keystore is a simple
//! state-based CRDT: a map from key id to either the key or a tombstone, merged by union
//! where a tombstone always wins. Deleting a history entry tombstones the keys of the values
//! it referenced and erases the key bytes. The ciphertext stays in the Automerge history but
//! can no longer be read by anyone (crypto-shredding). Merging is never affected because the
//! document itself is only ever changed with ordinary CRDT operations.
//!
//! A tombstoned key is erased only once nothing in this device's view of the document still
//! references it. That protects against a tombstone arriving before the document change that
//! made the key unused.
//!
//! # At rest
//!
//! Keystore entries are stored encrypted with the *vault key*, a random 256-bit key that is
//! itself wrapped with a key derived from the user's passphrase (Argon2id). While the vault is
//! locked, password items can't be read or synced.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, KdfParams, SecretKey32};
use crate::ids::DocId;
use crate::store::Store;

const META_TABLE: &str = "vault";
const META_KEY: &str = "params";
const KEYS_TABLE: &str = "vault-keys";
const SECRETS_TABLE: &str = "vault-secrets";
const WRAP_AAD: &[u8] = b"irohmerge v1 vault key";
/// A known value sealed with the vault key, to verify a raw key (see `unlock_with_key`).
const CHECK_KEY: &str = "check";
const CHECK_AAD: &[u8] = b"irohmerge v1 vault key check";

/// Identifier of a value key.
pub type KeyId = [u8; 16];

#[derive(Serialize, Deserialize)]
struct VaultParams {
    kdf: KdfParams,
    wrapped_key: Vec<u8>,
}

/// How a key is stored at rest.
#[derive(Serialize, Deserialize)]
enum KeyRecord {
    Live(Vec<u8>),
    /// Tombstoned. The sealed key is kept only while the document still references it.
    Tombstone(Option<Vec<u8>>),
}

/// A keystore entry as exchanged between peers: `Some(key)` if live, `None` if tombstoned.
#[derive(Clone, Serialize, Deserialize)]
pub struct WireKey {
    pub id: KeyId,
    pub key: Option<[u8; 32]>,
}

impl Drop for WireKey {
    fn drop(&mut self) {
        if let Some(k) = self.key.as_mut() {
            zeroize::Zeroize::zeroize(k);
        }
    }
}

impl std::fmt::Debug for WireKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WireKey({}, live={})", data_encoding::HEXLOWER.encode(&self.id), self.key.is_some())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("the password vault is locked")]
    Locked,
    #[error("the password vault has not been set up")]
    NotInitialized,
    #[error("wrong passphrase")]
    WrongPassphrase,
}

pub struct Vault {
    store: Arc<Store>,
    key: RwLock<Option<SecretKey32>>,
}

fn record_key(doc: &DocId, id: &KeyId) -> String {
    format!("{}/{}", doc.to_hex(), data_encoding::HEXLOWER.encode(id))
}

impl Vault {
    pub fn new(store: Arc<Store>) -> Self {
        Vault { store, key: RwLock::new(None) }
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.store.kv_get(META_TABLE, META_KEY)?.is_some())
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.read().unwrap().is_some()
    }

    /// Create the vault with a new passphrase. Leaves it unlocked.
    pub fn init(&self, passphrase: &[u8]) -> Result<()> {
        self.init_with_params(passphrase, KdfParams::new_default())
    }

    fn init_with_params(&self, passphrase: &[u8], kdf: KdfParams) -> Result<()> {
        if self.is_initialized()? {
            bail!("the password vault is already set up");
        }
        let vault_key = SecretKey32::random();
        self.write_params(passphrase, kdf, &vault_key)?;
        *self.key.write().unwrap() = Some(vault_key);
        Ok(())
    }

    fn write_params(&self, passphrase: &[u8], kdf: KdfParams, vault_key: &SecretKey32) -> Result<()> {
        let wrapping = crypto::derive_from_passphrase(passphrase, &kdf)?;
        let wrapped_key = crypto::seal(&wrapping, WRAP_AAD, vault_key.as_bytes());
        let params = VaultParams { kdf, wrapped_key };
        self.store
            .kv_put(META_TABLE, META_KEY, &postcard::to_stdvec(&params)?)?;
        self.write_check(vault_key)
    }

    fn write_check(&self, vault_key: &SecretKey32) -> Result<()> {
        self.store.kv_put(META_TABLE, CHECK_KEY, &crypto::seal(vault_key, CHECK_AAD, CHECK_AAD))
    }

    fn params(&self) -> Result<VaultParams> {
        let bytes = self
            .store
            .kv_get(META_TABLE, META_KEY)?
            .ok_or(VaultError::NotInitialized)?;
        Ok(postcard::from_bytes(&bytes)?)
    }

    fn unwrap_key(&self, passphrase: &[u8]) -> Result<SecretKey32> {
        let params = self.params()?;
        let wrapping = crypto::derive_from_passphrase(passphrase, &params.kdf)?;
        let raw = crypto::open(&wrapping, WRAP_AAD, &params.wrapped_key)
            .map_err(|_| VaultError::WrongPassphrase)?;
        SecretKey32::from_slice(&raw).context("corrupt vault key")
    }

    pub fn unlock(&self, passphrase: &[u8]) -> Result<()> {
        let key = self.unwrap_key(passphrase)?;
        if self.store.kv_get(META_TABLE, CHECK_KEY)?.is_none() {
            // Vaults made before the check existed.
            self.write_check(&key)?;
        }
        *self.key.write().unwrap() = Some(key);
        Ok(())
    }

    /// Unlock with the raw vault key, as remembered in an OS keystore. The key must be
    /// verifiably this vault's: a stale key would otherwise seal new secrets that the real
    /// key can't open.
    pub fn unlock_with_key(&self, key: SecretKey32) -> Result<()> {
        self.params()?;
        if let Some(check) = self.store.kv_get(META_TABLE, CHECK_KEY)? {
            crypto::open(&key, CHECK_AAD, &check).map_err(|_| VaultError::WrongPassphrase)?;
        } else {
            // Older vaults: verify against a stored key record instead.
            let sealed = self.store.kv_scan(KEYS_TABLE, "")?.into_iter().find_map(|(k, v)| {
                match postcard::from_bytes::<KeyRecord>(&v) {
                    Ok(KeyRecord::Live(sealed) | KeyRecord::Tombstone(Some(sealed))) => Some((k, sealed)),
                    _ => None,
                }
            });
            let Some((k, sealed)) = sealed else {
                bail!("can't verify the remembered vault key; unlock with the passphrase once");
            };
            crypto::open(&key, k.as_bytes(), &sealed).map_err(|_| VaultError::WrongPassphrase)?;
            self.write_check(&key)?;
        }
        *self.key.write().unwrap() = Some(key);
        Ok(())
    }

    /// The raw vault key, for remembering it in an OS keystore. Requires the vault unlocked.
    pub fn export_key(&self) -> Result<SecretKey32> {
        self.key.read().unwrap().clone().ok_or_else(|| VaultError::Locked.into())
    }

    pub fn lock(&self) {
        *self.key.write().unwrap() = None;
    }

    pub fn change_passphrase(&self, old: &[u8], new: &[u8]) -> Result<()> {
        let key = self.unwrap_key(old)?;
        self.write_params(new, KdfParams::new_default(), &key)
    }

    fn vault_key(&self) -> Result<SecretKey32> {
        self.export_key()
    }

    /// A key derived from the vault key for keyed hashing (adapters use it to detect
    /// changes without storing plaintext).
    pub fn mac_key(&self, purpose: &str) -> Result<SecretKey32> {
        Ok(self.vault_key()?.derive(&format!("irohmerge v1 vault mac {purpose}")))
    }

    // ---- device-local secrets (e.g. the kdbx master password) ----

    /// Store a secret on this device, encrypted with the vault key. Never synced.
    pub fn store_secret(&self, name: &str, secret: &[u8]) -> Result<()> {
        let vk = self.vault_key()?;
        let aad = format!("irohmerge v1 secret {name}");
        self.store
            .kv_put(SECRETS_TABLE, name, &crypto::seal(&vk, aad.as_bytes(), secret))
    }

    pub fn load_secret(&self, name: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        let vk = self.vault_key()?;
        let aad = format!("irohmerge v1 secret {name}");
        match self.store.kv_get(SECRETS_TABLE, name)? {
            Some(sealed) => Ok(Some(crypto::open(&vk, aad.as_bytes(), &sealed)?)),
            None => Ok(None),
        }
    }

    pub fn delete_secret(&self, name: &str) -> Result<()> {
        self.store.kv_delete(SECRETS_TABLE, name)
    }

    // ---- keystore ----

    fn put_record(&self, doc: &DocId, id: &KeyId, rec: &KeyRecord) -> Result<()> {
        self.store
            .kv_put(KEYS_TABLE, &record_key(doc, id), &postcard::to_stdvec(rec)?)
    }

    fn get_record(&self, doc: &DocId, id: &KeyId) -> Result<Option<KeyRecord>> {
        Ok(match self.store.kv_get(KEYS_TABLE, &record_key(doc, id))? {
            Some(b) => Some(postcard::from_bytes(&b)?),
            None => None,
        })
    }

    fn records(&self, doc: &DocId) -> Result<BTreeMap<KeyId, KeyRecord>> {
        let mut out = BTreeMap::new();
        for (k, v) in self.store.kv_scan(KEYS_TABLE, &format!("{}/", doc.to_hex()))? {
            let hex = k.rsplit('/').next().unwrap_or_default();
            let id: KeyId = data_encoding::HEXLOWER
                .decode(hex.as_bytes())?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad key id"))?;
            out.insert(id, postcard::from_bytes(&v)?);
        }
        Ok(out)
    }

    fn seal_key(&self, vault_key: &SecretKey32, doc: &DocId, id: &KeyId, key: &SecretKey32) -> Vec<u8> {
        crypto::seal(vault_key, record_key(doc, id).as_bytes(), key.as_bytes())
    }

    fn open_key(&self, vault_key: &SecretKey32, doc: &DocId, id: &KeyId, sealed: &[u8]) -> Result<SecretKey32> {
        let raw = crypto::open(vault_key, record_key(doc, id).as_bytes(), sealed)?;
        SecretKey32::from_slice(&raw).context("corrupt value key")
    }

    /// Create a fresh value key for `doc`.
    pub fn new_key(&self, doc: &DocId) -> Result<(KeyId, SecretKey32)> {
        let vk = self.vault_key()?;
        let id: KeyId = rand::random();
        let key = SecretKey32::random();
        self.put_record(doc, &id, &KeyRecord::Live(self.seal_key(&vk, doc, &id, &key)))?;
        Ok((id, key))
    }

    /// Look up a value key. Returns `None` if unknown or shredded.
    pub fn get_key(&self, doc: &DocId, id: &KeyId) -> Result<Option<SecretKey32>> {
        let vk = self.vault_key()?;
        match self.get_record(doc, id)? {
            Some(KeyRecord::Live(s)) | Some(KeyRecord::Tombstone(Some(s))) => {
                Ok(Some(self.open_key(&vk, doc, id, &s)?))
            }
            _ => Ok(None),
        }
    }

    /// Tombstone keys, then erase every tombstoned key that `referenced` doesn't contain.
    pub fn shred(&self, doc: &DocId, ids: &[KeyId], referenced: &HashSet<KeyId>) -> Result<()> {
        self.vault_key()?;
        for id in ids {
            let rec = match self.get_record(doc, id)? {
                Some(KeyRecord::Live(s)) => KeyRecord::Tombstone(Some(s)),
                Some(t @ KeyRecord::Tombstone(_)) => t,
                // A tombstone for a key we never saw still has to be recorded so it wins
                // when the key arrives later.
                None => KeyRecord::Tombstone(None),
            };
            self.put_record(doc, id, &rec)?;
        }
        self.collect_garbage(doc, referenced)
    }

    /// Erase the bytes of tombstoned keys that are no longer referenced.
    pub fn collect_garbage(&self, doc: &DocId, referenced: &HashSet<KeyId>) -> Result<()> {
        for (id, rec) in self.records(doc)? {
            if let KeyRecord::Tombstone(Some(_)) = rec
                && !referenced.contains(&id) {
                    self.put_record(doc, &id, &KeyRecord::Tombstone(None))?;
                }
        }
        Ok(())
    }

    /// Erase all keys of a document (used when an item is permanently deleted).
    pub fn shred_all(&self, doc: &DocId) -> Result<()> {
        let ids: Vec<KeyId> = self.records(doc)?.into_keys().collect();
        self.shred(doc, &ids, &HashSet::new())
    }

    /// The keystore of `doc` in wire form.
    pub fn export_keys(&self, doc: &DocId) -> Result<Vec<WireKey>> {
        let vk = self.vault_key()?;
        let mut out = Vec::new();
        for (id, rec) in self.records(doc)? {
            let key = match rec {
                KeyRecord::Live(s) => Some(*self.open_key(&vk, doc, &id, &s)?.as_bytes()),
                KeyRecord::Tombstone(_) => None,
            };
            out.push(WireKey { id, key });
        }
        Ok(out)
    }

    /// A digest of the keystore's state (ids and live/tombstone flags), for comparing with
    /// a peer without sending keys.
    pub fn keys_digest(&self, doc: &DocId) -> Result<[u8; 32]> {
        let mut h = blake3::Hasher::new();
        for (id, rec) in self.records(doc)? {
            h.update(&id);
            h.update(&[matches!(rec, KeyRecord::Live(_)) as u8]);
        }
        Ok(*h.finalize().as_bytes())
    }

    /// Merge a peer's keystore into ours. Returns true if ours changed.
    pub fn merge_keys(&self, doc: &DocId, theirs: &[WireKey], referenced: &HashSet<KeyId>) -> Result<bool> {
        let vk = self.vault_key()?;
        let mut changed = false;
        let mut tombstones = Vec::new();
        for wk in theirs {
            let ours = self.get_record(doc, &wk.id)?;
            match (&ours, &wk.key) {
                (None, Some(k)) => {
                    let key = SecretKey32(*k);
                    self.put_record(doc, &wk.id, &KeyRecord::Live(self.seal_key(&vk, doc, &wk.id, &key)))?;
                    changed = true;
                }
                (None | Some(KeyRecord::Live(_)), None) => {
                    tombstones.push(wk.id);
                    changed = true;
                }
                (Some(KeyRecord::Tombstone(None)), Some(k)) if referenced.contains(&wk.id) => {
                    // We erased the key when its value was replaced here, but meanwhile
                    // another device kept the value (in the history, say): take the key back
                    // while it's referenced, or this device could never read that value.
                    let key = SecretKey32(*k);
                    self.put_record(doc, &wk.id, &KeyRecord::Tombstone(Some(self.seal_key(&vk, doc, &wk.id, &key))))?;
                    changed = true;
                }
                _ => {}
            }
        }
        if !tombstones.is_empty() {
            self.shred(doc, &tombstones, referenced)?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
pub(crate) fn test_vault(store: Arc<Store>) -> Vault {
    let v = Vault::new(store);
    v.init_with_params(b"pw", KdfParams::insecure_for_tests()).unwrap();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use automerge::ActorId;

    fn mkstore(dir: &tempfile::TempDir, n: &str) -> Arc<Store> {
        Store::open(&dir.path().join(n), ActorId::random()).unwrap()
    }

    #[test]
    fn lock_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(mkstore(&dir, "a"));
        let doc = DocId::random();
        let (id, key) = v.new_key(&doc).unwrap();
        v.lock();
        assert!(v.get_key(&doc, &id).is_err());
        assert!(v.unlock(b"wrong").is_err());
        v.unlock(b"pw").unwrap();
        assert_eq!(v.get_key(&doc, &id).unwrap().unwrap(), key);
        let exported = v.export_key().unwrap();
        v.lock();
        assert!(v.unlock_with_key(SecretKey32::random()).is_err());
        v.unlock_with_key(exported).unwrap();
        v.change_passphrase(b"pw", b"new").unwrap();
        v.lock();
        assert!(v.unlock(b"pw").is_err());
        v.unlock(b"new").unwrap();
    }

    #[test]
    fn a_wrong_key_never_unlocks_an_empty_vault() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(mkstore(&dir, "a"));
        let real = v.export_key().unwrap();
        v.lock();
        // No key records yet: the check value still catches a stale key.
        assert!(v.unlock_with_key(SecretKey32::random()).is_err());
        assert!(!v.is_unlocked());
        v.unlock_with_key(real).unwrap();
        // An uninitialized vault can't be unlocked with any key.
        let w = Vault::new(mkstore(&dir, "b"));
        assert!(w.unlock_with_key(SecretKey32::random()).is_err());
    }

    #[test]
    fn secrets_need_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let v = test_vault(mkstore(&dir, "a"));
        v.store_secret("kdbx", b"hunter2").unwrap();
        assert_eq!(&**v.load_secret("kdbx").unwrap().unwrap(), b"hunter2");
        v.lock();
        assert!(v.load_secret("kdbx").is_err());
    }

    #[test]
    fn shred_respects_references_and_tombstones_win() {
        let dir = tempfile::tempdir().unwrap();
        let a = test_vault(mkstore(&dir, "a"));
        let b = test_vault(mkstore(&dir, "b"));
        let doc = DocId::random();
        let (k1, _) = a.new_key(&doc).unwrap();
        let (k2, _) = a.new_key(&doc).unwrap();
        // b learns both keys.
        assert!(b.merge_keys(&doc, &a.export_keys(&doc).unwrap(), &HashSet::new()).unwrap());
        assert_eq!(a.keys_digest(&doc).unwrap(), b.keys_digest(&doc).unwrap());

        // a shreds k1. On b, k1 is still referenced, so its bytes are retained for now.
        a.shred(&doc, &[k1], &HashSet::new()).unwrap();
        assert!(a.get_key(&doc, &k1).unwrap().is_none());
        let referenced: HashSet<_> = [k1, k2].into();
        b.merge_keys(&doc, &a.export_keys(&doc).unwrap(), &referenced).unwrap();
        assert!(b.get_key(&doc, &k1).unwrap().is_some());
        // ... and a live copy from b does not resurrect it on a.
        a.merge_keys(&doc, &b.export_keys(&doc).unwrap(), &HashSet::new()).unwrap();
        assert!(a.get_key(&doc, &k1).unwrap().is_none());
        // Once b no longer references k1 it's erased there too.
        b.collect_garbage(&doc, &[k2].into()).unwrap();
        assert!(b.get_key(&doc, &k1).unwrap().is_none());
        assert!(b.get_key(&doc, &k2).unwrap().is_some());
        assert_eq!(a.keys_digest(&doc).unwrap(), b.keys_digest(&doc).unwrap());
    }
}
