use std::{collections::HashMap, sync::RwLock};

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore},
};
use zeroize::Zeroizing;

use crate::dto::KeyWrapAlogithm;

use super::envelope_crypto::CryptoError;

/// Length of a data-encryption key (DEK).
pub const DEK_LEN: usize = 32;
/// Length of a key-encryption key (KEK).
pub const KEK_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Key id used when a request does not name one.
pub const DEFAULT_KEY_ID: &str = "in-memory-kms-key";

/// A DEK wrapped by a [`KeyService`], with everything needed to unwrap it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDek {
    pub key_id: String,
    pub key_version: u32,
    pub algorithm: KeyWrapAlogithm,
    pub ciphertext: Vec<u8>,
}

/// Wraps and unwraps data keys under named, versioned key-encryption keys.
///
/// This is the boundary a real KMS (e.g. GCP Cloud KMS) would sit behind:
/// the KEKs never leave the key service, only wrapped DEKs do.
pub trait KeyService: Send + Sync {
    /// Key id to use when the caller does not ask for one.
    fn default_key_id(&self) -> &str;

    /// Wraps `dek` under the current version of `key_id`.
    fn wrap_dek(&self, key_id: &str, dek: &[u8; DEK_LEN]) -> Result<WrappedDek, CryptoError>;

    /// Unwraps a DEK with the exact key id and version it was wrapped under.
    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<Zeroizing<[u8; DEK_LEN]>, CryptoError>;

    /// Unwraps `wrapped` with the key version it was wrapped under and wraps
    /// the same DEK under the current version of `target_key_id`.
    ///
    /// Use it to move DEKs off an old key version after rotation, or onto
    /// another key. The DEK itself does not change.
    fn rewrap_dek(&self, wrapped: &WrappedDek, target_key_id: &str) -> Result<WrappedDek, CryptoError> {
        let dek = self.unwrap_dek(wrapped)?;
        self.wrap_dek(target_key_id, &dek)
    }
}

/// All versions of one key. Version `n` is stored at index `n - 1`;
/// the last entry is the current (primary) version used for new wraps.
struct KeyRing {
    versions: Vec<Zeroizing<[u8; KEK_LEN]>>,
}

impl KeyRing {
    fn current_version(&self) -> u32 {
        self.versions.len() as u32
    }

    fn version(&self, version: u32) -> Option<&[u8; KEK_LEN]> {
        let index = usize::try_from(version.checked_sub(1)?).ok()?;
        self.versions.get(index).map(|kek| &**kek)
    }
}

/// Key service holding KEKs in process memory (POC stand-in for a KMS).
///
/// DEKs are wrapped with AES-256-GCM. The key id and version are bound as
/// associated data, so a wrapped DEK cannot be replayed under another key or
/// version. Keys are lost on restart unless supplied via [`Self::with_key`]
/// or [`Self::import_key_version`].
pub struct InMemoryKeyService {
    default_key_id: String,
    keys: RwLock<HashMap<String, KeyRing>>,
}

impl std::fmt::Debug for InMemoryKeyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryKeyService")
            .field("default_key_id", &self.default_key_id)
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryKeyService {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryKeyService {
    /// Creates a service whose default key has one random version.
    pub fn new() -> Self {
        let mut kek = Zeroizing::new([0u8; KEK_LEN]);
        OsRng.fill_bytes(kek.as_mut());
        Self::with_ring(DEFAULT_KEY_ID, kek)
    }

    /// Creates a service whose default key `key_id` has `kek` as version 1.
    pub fn with_key(key_id: impl Into<String>, kek: [u8; KEK_LEN]) -> Self {
        Self::with_ring(key_id, Zeroizing::new(kek))
    }

    fn with_ring(key_id: impl Into<String>, kek: Zeroizing<[u8; KEK_LEN]>) -> Self {
        let key_id = key_id.into();
        let mut keys = HashMap::new();
        keys.insert(key_id.clone(), KeyRing { versions: vec![kek] });
        Self {
            default_key_id: key_id,
            keys: RwLock::new(keys),
        }
    }

    /// Creates a new key with one random version. Fails if it already exists.
    pub fn create_key(&self, key_id: &str) -> Result<u32, CryptoError> {
        let kek = Self::random_kek()?;
        let mut keys = self.write()?;
        if keys.contains_key(key_id) {
            return Err(CryptoError::Kms(format!("key already exists: {key_id}")));
        }
        keys.insert(key_id.to_string(), KeyRing { versions: vec![kek] });
        Ok(1)
    }

    /// Adds a random new version to `key_id` and makes it current.
    /// Older versions stay available for unwrapping.
    pub fn rotate_key(&self, key_id: &str) -> Result<u32, CryptoError> {
        let kek = Self::random_kek()?;
        self.push_version(key_id, kek)
    }

    /// Adds `kek` as a new current version of `key_id`, creating the key if
    /// needed. Useful for tests or for sharing keys between instances.
    pub fn import_key_version(&self, key_id: &str, kek: [u8; KEK_LEN]) -> Result<u32, CryptoError> {
        let mut keys = self.write()?;
        let ring = keys
            .entry(key_id.to_string())
            .or_insert_with(|| KeyRing { versions: Vec::new() });
        ring.versions.push(Zeroizing::new(kek));
        Ok(ring.current_version())
    }

    /// The version new wraps of `key_id` will use, if the key exists.
    pub fn current_version(&self, key_id: &str) -> Option<u32> {
        let keys = self.keys.read().ok()?;
        keys.get(key_id).map(KeyRing::current_version)
    }

    fn push_version(&self, key_id: &str, kek: Zeroizing<[u8; KEK_LEN]>) -> Result<u32, CryptoError> {
        let mut keys = self.write()?;
        let ring = keys
            .get_mut(key_id)
            .ok_or_else(|| Self::unknown_key(key_id))?;
        ring.versions.push(kek);
        Ok(ring.current_version())
    }

    fn write(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, HashMap<String, KeyRing>>, CryptoError> {
        self.keys
            .write()
            .map_err(|_| CryptoError::Internal("key store lock poisoned".into()))
    }

    fn read(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, HashMap<String, KeyRing>>, CryptoError> {
        self.keys
            .read()
            .map_err(|_| CryptoError::Internal("key store lock poisoned".into()))
    }

    fn random_kek() -> Result<Zeroizing<[u8; KEK_LEN]>, CryptoError> {
        let mut kek = Zeroizing::new([0u8; KEK_LEN]);
        OsRng
            .try_fill_bytes(kek.as_mut())
            .map_err(|err| CryptoError::Internal(err.to_string()))?;
        Ok(kek)
    }

    fn unknown_key(key_id: &str) -> CryptoError {
        CryptoError::Kms(format!("unknown key: {key_id}"))
    }

    /// Associated data for the wrap: length-prefixed key id, then version.
    fn wrap_aad(key_id: &str, version: u32) -> Vec<u8> {
        let mut aad = Vec::with_capacity(8 + key_id.len());
        aad.extend_from_slice(&(key_id.len() as u32).to_be_bytes());
        aad.extend_from_slice(key_id.as_bytes());
        aad.extend_from_slice(&version.to_be_bytes());
        aad
    }
}

impl KeyService for InMemoryKeyService {
    fn default_key_id(&self) -> &str {
        &self.default_key_id
    }

    /// Wrapped DEK layout: 12-byte nonce || AES-256-GCM(KEK, DEK).
    fn wrap_dek(&self, key_id: &str, dek: &[u8; DEK_LEN]) -> Result<WrappedDek, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| CryptoError::Internal(err.to_string()))?;

        let keys = self.read()?;
        let ring = keys.get(key_id).ok_or_else(|| Self::unknown_key(key_id))?;
        let key_version = ring.current_version();
        let kek = ring
            .version(key_version)
            .ok_or_else(|| CryptoError::Internal(format!("key has no versions: {key_id}")))?;

        let aad = Self::wrap_aad(key_id, key_version);
        let sealed = Aes256Gcm::new(kek.into())
            .encrypt((&nonce).into(), Payload { msg: dek, aad: &aad })
            .map_err(|_| CryptoError::Internal("DEK wrap failed".into()))?;

        let mut ciphertext = Vec::with_capacity(NONCE_LEN + sealed.len());
        ciphertext.extend_from_slice(&nonce);
        ciphertext.extend_from_slice(&sealed);

        Ok(WrappedDek {
            key_id: key_id.to_string(),
            key_version,
            algorithm: KeyWrapAlogithm::LocalAes256Gcm,
            ciphertext,
        })
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<Zeroizing<[u8; DEK_LEN]>, CryptoError> {
        if wrapped.algorithm != KeyWrapAlogithm::LocalAes256Gcm {
            return Err(CryptoError::InvalidEnvelope(format!(
                "unsupported key wrap algorithm: {:?}",
                wrapped.algorithm
            )));
        }
        if wrapped.ciphertext.len() <= NONCE_LEN {
            return Err(CryptoError::InvalidEnvelope("wrapped DEK is too short".into()));
        }

        let keys = self.read()?;
        let ring = keys
            .get(&wrapped.key_id)
            .ok_or_else(|| Self::unknown_key(&wrapped.key_id))?;
        let kek = ring.version(wrapped.key_version).ok_or_else(|| {
            CryptoError::Kms(format!(
                "unknown key version: {} v{}",
                wrapped.key_id, wrapped.key_version
            ))
        })?;

        let (nonce, sealed) = wrapped.ciphertext.split_at(NONCE_LEN);
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        let aad = Self::wrap_aad(&wrapped.key_id, wrapped.key_version);
        let dek = Zeroizing::new(
            Aes256Gcm::new(kek.into())
                .decrypt(nonce.into(), Payload { msg: sealed, aad: &aad })
                .map_err(|_| CryptoError::Decryption("authentication failed".into()))?,
        );
        let dek: [u8; DEK_LEN] = dek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Decryption("unwrapped DEK has wrong length".into()))?;
        Ok(Zeroizing::new(dek))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEK: [u8; DEK_LEN] = [9u8; DEK_LEN];

    #[test]
    fn wrap_unwrap_round_trip() {
        let keys = InMemoryKeyService::new();
        let wrapped = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap");
        assert_eq!(wrapped.key_version, 1);
        assert_eq!(*keys.unwrap_dek(&wrapped).expect("unwrap"), DEK);
    }

    #[test]
    fn unknown_key_is_kms_error() {
        let keys = InMemoryKeyService::new();
        assert!(matches!(keys.wrap_dek("nope", &DEK), Err(CryptoError::Kms(_))));
    }

    #[test]
    fn create_key_twice_fails() {
        let keys = InMemoryKeyService::new();
        keys.create_key("tenant-a").expect("create");
        assert!(matches!(keys.create_key("tenant-a"), Err(CryptoError::Kms(_))));
    }

    #[test]
    fn rotation_uses_new_version_and_keeps_old_ones() {
        let keys = InMemoryKeyService::new();
        let old = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap v1");

        assert_eq!(keys.rotate_key(DEFAULT_KEY_ID).expect("rotate"), 2);
        assert_eq!(keys.current_version(DEFAULT_KEY_ID), Some(2));

        let new = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap v2");
        assert_eq!(new.key_version, 2);
        assert_eq!(*keys.unwrap_dek(&old).expect("unwrap v1"), DEK);
        assert_eq!(*keys.unwrap_dek(&new).expect("unwrap v2"), DEK);
    }

    #[test]
    fn version_swap_is_rejected() {
        let keys = InMemoryKeyService::new();
        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");
        let mut wrapped = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap");
        wrapped.key_version = 1;
        assert!(matches!(keys.unwrap_dek(&wrapped), Err(CryptoError::Decryption(_))));
    }

    #[test]
    fn missing_version_is_kms_error() {
        let keys = InMemoryKeyService::new();
        let mut wrapped = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap");
        wrapped.key_version = 7;
        assert!(matches!(keys.unwrap_dek(&wrapped), Err(CryptoError::Kms(_))));
        wrapped.key_version = 0;
        assert!(matches!(keys.unwrap_dek(&wrapped), Err(CryptoError::Kms(_))));
    }

    #[test]
    fn rewrap_moves_dek_to_current_version() {
        let keys = InMemoryKeyService::new();
        let old = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap v1");
        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");

        let new = keys.rewrap_dek(&old, DEFAULT_KEY_ID).expect("rewrap");
        assert_eq!(new.key_id, DEFAULT_KEY_ID);
        assert_eq!(new.key_version, 2);
        assert_ne!(new.ciphertext, old.ciphertext);
        assert_eq!(*keys.unwrap_dek(&new).expect("unwrap"), DEK);
    }

    #[test]
    fn rewrap_moves_dek_to_another_key() {
        let keys = InMemoryKeyService::new();
        keys.create_key("tenant-b").expect("create");
        let old = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap");

        let new = keys.rewrap_dek(&old, "tenant-b").expect("rewrap");
        assert_eq!(new.key_id, "tenant-b");
        assert_eq!(new.key_version, 1);
        assert_eq!(*keys.unwrap_dek(&new).expect("unwrap"), DEK);
    }

    #[test]
    fn rewrap_rejects_tampered_or_unknown_input() {
        let keys = InMemoryKeyService::new();
        let mut tampered = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap");
        let last = tampered.ciphertext.len() - 1;
        tampered.ciphertext[last] ^= 0x01;
        assert!(matches!(
            keys.rewrap_dek(&tampered, DEFAULT_KEY_ID),
            Err(CryptoError::Decryption(_))
        ));

        let wrapped = keys.wrap_dek(DEFAULT_KEY_ID, &DEK).expect("wrap");
        assert!(matches!(keys.rewrap_dek(&wrapped, "missing"), Err(CryptoError::Kms(_))));
    }

    #[test]
    fn imported_versions_are_shared_between_instances() {
        let a = InMemoryKeyService::with_key("k", [1u8; KEK_LEN]);
        let b = InMemoryKeyService::with_key("k", [1u8; KEK_LEN]);
        a.import_key_version("k", [2u8; KEK_LEN]).expect("import a");
        b.import_key_version("k", [2u8; KEK_LEN]).expect("import b");
        let wrapped = a.wrap_dek("k", &DEK).expect("wrap");
        assert_eq!(*b.unwrap_dek(&wrapped).expect("unwrap"), DEK);
    }
}
