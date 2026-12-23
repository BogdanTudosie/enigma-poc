use std::sync::Arc;

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::dto::{
    AadContext, AeadAlgorithm, DecryptResponse, ENVELOPE_VERSION, EncryptRequest, EncryptResponse,
    Envelope,
};

use super::envelope_crypto::{CryptoError, EnvelopeCrypto};
use super::key_service::{DEK_LEN, DEFAULT_KEY_ID, InMemoryKeyService, KEK_LEN, KeyService, WrappedDek};

const NONCE_LEN: usize = 12;

/// Envelope encryption on top of a [`KeyService`].
///
/// For every `encrypt` call a fresh 256-bit data-encryption key (DEK) and a
/// fresh 96-bit nonce are generated. The plaintext is sealed with the DEK using
/// the requested AEAD (AES-256-GCM by default, or ChaCha20-Poly1305), and the
/// envelope version, algorithm, KMS key id and version and AAD context are
/// bound into the AEAD's associated data, so changing any of them makes
/// decryption fail. The DEK is then wrapped by the key service.
///
/// With the default [`InMemoryKeyService`] the KEKs live only in this process,
/// so envelopes cannot be decrypted after a restart or by another instance
/// unless the same keys are supplied.
pub struct InMemoryCryptoService<K: KeyService = InMemoryKeyService> {
    keys: Arc<K>,
}

impl<K: KeyService> std::fmt::Debug for InMemoryCryptoService<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryCryptoService").finish_non_exhaustive()
    }
}

impl Default for InMemoryCryptoService {
    fn default() -> Self {
        Self::new()
    }
}

/// What gets authenticated (but not encrypted) alongside the ciphertext.
#[derive(Serialize)]
struct BoundContext<'a> {
    version: u32,
    aead_algorithm: &'a AeadAlgorithm,
    kms_key: &'a str,
    kms_key_version: u32,
    aad: &'a AadContext,
}

impl InMemoryCryptoService {
    /// Creates a service backed by an in-memory key service with a random
    /// default key.
    pub fn new() -> Self {
        Self::with_key_service(Arc::new(InMemoryKeyService::new()))
    }

    /// Creates a service whose default key has `kek` as version 1 (useful for
    /// tests, or for sharing a key between instances).
    pub fn with_key(kek: [u8; KEK_LEN]) -> Self {
        Self::with_key_service(Arc::new(InMemoryKeyService::with_key(DEFAULT_KEY_ID, kek)))
    }
}

impl<K: KeyService> InMemoryCryptoService<K> {
    /// Creates a service that wraps DEKs with `keys`. Keep a clone of the
    /// `Arc` to manage keys (e.g. rotate) while the service is running.
    pub fn with_key_service(keys: Arc<K>) -> Self {
        Self { keys }
    }

    fn resolve_aead_algorithm(requested: Option<AeadAlgorithm>) -> AeadAlgorithm {
        requested.unwrap_or(AeadAlgorithm::Aes256Gcm)
    }

    fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
        let mut buf = [0u8; N];
        OsRng
            .try_fill_bytes(&mut buf)
            .map_err(|err| CryptoError::Internal(err.to_string()))?;
        Ok(buf)
    }

    fn bound_context(
        version: u32,
        aead_algorithm: &AeadAlgorithm,
        kms_key: &str,
        kms_key_version: u32,
        aad: &AadContext,
    ) -> Result<Vec<u8>, CryptoError> {
        serde_json::to_vec(&BoundContext {
            version,
            aead_algorithm,
            kms_key,
            kms_key_version,
            aad,
        })
        .map_err(|err| CryptoError::Serialization(err.to_string()))
    }

    fn seal(
        algorithm: &AeadAlgorithm,
        key: &[u8; DEK_LEN],
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let payload = Payload { msg: plaintext, aad };
        let result = match algorithm {
            AeadAlgorithm::Aes256Gcm => Aes256Gcm::new(key.into()).encrypt(nonce.into(), payload),
            AeadAlgorithm::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(key.into()).encrypt(nonce.into(), payload)
            }
        };
        result.map_err(|_| CryptoError::Internal("AEAD encryption failed".into()))
    }

    fn open(
        algorithm: &AeadAlgorithm,
        key: &[u8; DEK_LEN],
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let result = match algorithm {
            AeadAlgorithm::Aes256Gcm => Aes256Gcm::new(key.into()).decrypt(nonce.into(), payload),
            AeadAlgorithm::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(key.into()).decrypt(nonce.into(), payload)
            }
        };
        result.map_err(|_| CryptoError::Decryption("authentication failed".into()))
    }

    /// Moves `envelope` onto the current version of `target_key` (or of the
    /// key it is already under, when `None`), e.g. after a rotation.
    ///
    /// The payload is opened with the DEK unwrapped from the old key version.
    /// Because the key id and version are bound into the payload's AAD, it is
    /// then resealed under the new context with a fresh nonce:
    ///
    /// - on the same key (rotation), the same DEK is wrapped under the current
    ///   version, as a KMS rewrap would do;
    /// - on another key, a fresh DEK is generated, so whoever holds the old key
    ///   and the old wrapped DEK cannot decrypt the new envelope.
    ///
    /// The plaintext is never deserialized, and an envelope that fails
    /// authentication is not rewrapped.
    pub fn rewrap(&self, envelope: Envelope, target_key: Option<&str>) -> Result<Envelope, CryptoError> {
        Self::check_version(&envelope)?;

        let old_nonce = Self::decode_nonce(&envelope)?;
        let ciphertext = Self::decode_b64("ciphertext_b64", &envelope.ciphertext_b64)?;
        let old_wrapped = Self::wrapped_dek(&envelope)?;

        let dek = self.keys.unwrap_dek(&old_wrapped)?;
        let old_bound = Self::bound_context(
            envelope.version,
            &envelope.aead_algorithm,
            &envelope.kms_keys,
            envelope.kms_key_version,
            &envelope.aad,
        )?;
        let plaintext_bytes = Zeroizing::new(Self::open(
            &envelope.aead_algorithm,
            &dek,
            &old_nonce,
            &ciphertext,
            &old_bound,
        )?);

        let target_key = target_key.unwrap_or(&envelope.kms_keys);
        let dek = if target_key == envelope.kms_keys {
            dek
        } else {
            Zeroizing::new(Self::random_bytes::<DEK_LEN>()?)
        };
        let wrapped = self.keys.wrap_dek(target_key, &dek)?;
        let nonce = Self::random_bytes::<NONCE_LEN>()?;
        let bound = Self::bound_context(
            ENVELOPE_VERSION,
            &envelope.aead_algorithm,
            &wrapped.key_id,
            wrapped.key_version,
            &envelope.aad,
        )?;
        let ciphertext = Self::seal(&envelope.aead_algorithm, &dek, &nonce, &plaintext_bytes, &bound)?;

        Ok(Envelope {
            version: ENVELOPE_VERSION,
            aead_algorithm: envelope.aead_algorithm,
            kms_keys: wrapped.key_id,
            kms_key_version: wrapped.key_version,
            key_wrap_algorithm: wrapped.algorithm,
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(ciphertext),
            wrapped_dek_b64: STANDARD.encode(wrapped.ciphertext),
            aad: envelope.aad,
        })
    }

    fn check_version(envelope: &Envelope) -> Result<(), CryptoError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(CryptoError::InvalidEnvelope(format!(
                "unsupported envelope version: {}",
                envelope.version
            )));
        }
        Ok(())
    }

    fn decode_nonce(envelope: &Envelope) -> Result<[u8; NONCE_LEN], CryptoError> {
        Self::decode_b64("nonce_b64", &envelope.nonce_b64)?
            .try_into()
            .map_err(|_| CryptoError::InvalidEnvelope(format!("nonce must be {NONCE_LEN} bytes")))
    }

    fn wrapped_dek(envelope: &Envelope) -> Result<WrappedDek, CryptoError> {
        Ok(WrappedDek {
            key_id: envelope.kms_keys.clone(),
            key_version: envelope.kms_key_version,
            algorithm: envelope.key_wrap_algorithm.clone(),
            ciphertext: Self::decode_b64("wrapped_dek_b64", &envelope.wrapped_dek_b64)?,
        })
    }

    fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, CryptoError> {
        STANDARD
            .decode(value.as_bytes())
            .map_err(|err| CryptoError::Encoding(format!("{field}: {err}")))
    }
}

impl<K: KeyService> EnvelopeCrypto for InMemoryCryptoService<K> {
    fn encrypt<T: Serialize>(
        &self,
        request: EncryptRequest<T>,
    ) -> Result<EncryptResponse, CryptoError> {
        let plaintext_bytes = Zeroizing::new(
            serde_json::to_vec(&request.plaintext)
                .map_err(|err| CryptoError::Serialization(err.to_string()))?,
        );
        let aead_algorithm = Self::resolve_aead_algorithm(request.aead_algorithm);
        let kms_key = request
            .kms_key
            .unwrap_or_else(|| self.keys.default_key_id().to_string());

        let dek = Zeroizing::new(Self::random_bytes::<DEK_LEN>()?);
        let nonce = Self::random_bytes::<NONCE_LEN>()?;
        let wrapped = self.keys.wrap_dek(&kms_key, &dek)?;
        let bound = Self::bound_context(
            ENVELOPE_VERSION,
            &aead_algorithm,
            &wrapped.key_id,
            wrapped.key_version,
            &request.aad,
        )?;
        let ciphertext = Self::seal(&aead_algorithm, &dek, &nonce, &plaintext_bytes, &bound)?;

        Ok(Envelope {
            version: ENVELOPE_VERSION,
            aead_algorithm,
            kms_keys: wrapped.key_id,
            kms_key_version: wrapped.key_version,
            key_wrap_algorithm: wrapped.algorithm,
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(ciphertext),
            wrapped_dek_b64: STANDARD.encode(wrapped.ciphertext),
            aad: request.aad,
        })
    }

    fn decrypt<T: DeserializeOwned>(
        &self,
        envelope: Envelope,
    ) -> Result<DecryptResponse<T>, CryptoError> {
        Self::check_version(&envelope)?;

        let nonce = Self::decode_nonce(&envelope)?;
        let ciphertext = Self::decode_b64("ciphertext_b64", &envelope.ciphertext_b64)?;
        let wrapped = Self::wrapped_dek(&envelope)?;

        let dek = self.keys.unwrap_dek(&wrapped)?;
        let bound = Self::bound_context(
            envelope.version,
            &envelope.aead_algorithm,
            &envelope.kms_keys,
            envelope.kms_key_version,
            &envelope.aad,
        )?;
        let plaintext_bytes = Zeroizing::new(Self::open(
            &envelope.aead_algorithm,
            &dek,
            &nonce,
            &ciphertext,
            &bound,
        )?);

        let plaintext = serde_json::from_slice(plaintext_bytes.as_slice())
            .map_err(|err| CryptoError::Deserialization(err.to_string()))?;

        Ok(DecryptResponse { plaintext })
    }

    fn decrypt_batch<T: DeserializeOwned>(
        &self,
        envelopes: Vec<Envelope>,
    ) -> Vec<Result<DecryptResponse<T>, CryptoError>> {
        envelopes.into_iter().map(|env| self.decrypt(env)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::KeyWrapAlogithm;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    struct DummyPayload {
        value: String,
    }

    fn sample_aad() -> AadContext {
        AadContext {
            tenant_id: "tenant".into(),
            purpose: "test".into(),
            resource_id: "resource".into(),
            schema: None,
        }
    }

    fn request_for(value: &str) -> EncryptRequest<DummyPayload> {
        EncryptRequest {
            plaintext: DummyPayload {
                value: value.into(),
            },
            aad: sample_aad(),
            kms_key: None,
            aead_algorithm: None,
        }
    }

    fn assert_decryption_fails(service: &InMemoryCryptoService, envelope: Envelope) {
        let result: Result<DecryptResponse<DummyPayload>, CryptoError> = service.decrypt(envelope);
        assert!(
            matches!(result, Err(CryptoError::Decryption(_))),
            "expected Decryption error, got {result:?}"
        );
    }

    fn flip_first_byte(b64: &str) -> String {
        let mut bytes = STANDARD.decode(b64).expect("valid base64");
        bytes[0] ^= 0x01;
        STANDARD.encode(bytes)
    }

    #[test]
    fn encrypt_and_decrypt_round_trip() {
        let keys = Arc::new(InMemoryKeyService::new());
        keys.create_key("custom").expect("create key");
        let service = InMemoryCryptoService::with_key_service(keys);
        let payload = DummyPayload {
            value: "secret".into(),
        };

        let request = EncryptRequest {
            plaintext: payload.clone(),
            aad: sample_aad(),
            kms_key: Some("custom".into()),
            aead_algorithm: None,
        };

        let envelope = service.encrypt(request).expect("envelope");
        let response: DecryptResponse<DummyPayload> = service.decrypt(envelope).expect("decrypt");

        assert_eq!(response.plaintext, payload);
    }

    #[test]
    fn decrypt_with_wrong_envelope() {
        let service = InMemoryCryptoService::new();
        let invalid_envelope = Envelope {
            version: 999,
            aead_algorithm: AeadAlgorithm::Aes256Gcm,
            kms_keys: "key".into(),
            kms_key_version: 1,
            key_wrap_algorithm: KeyWrapAlogithm::LocalAes256Gcm,
            nonce_b64: "".into(),
            ciphertext_b64: "".into(),
            wrapped_dek_b64: "".into(),
            aad: sample_aad(),
        };

        let result: Result<DecryptResponse<DummyPayload>, CryptoError> =
            service.decrypt(invalid_envelope);
        assert!(matches!(result, Err(CryptoError::InvalidEnvelope(_))));
    }

    #[test]
    fn decrypt_batch_mixed_results() {
        let service = InMemoryCryptoService::new();
        let valid_payload = DummyPayload { 
            value: "data".into()
        };

        let valid_request = EncryptRequest {
            plaintext: valid_payload.clone(),
            aad: sample_aad(),
            kms_key: None,
            aead_algorithm: None,
        };

        let valid = service.encrypt(valid_request).expect("valid envelope");
        let mut invalid = valid.clone();
        invalid.version = 999;

        let results: Vec<Result<DecryptResponse<DummyPayload>, CryptoError>> =
                    service.decrypt_batch(vec![valid, invalid]);
        assert!(results[0].is_ok());
        assert!(matches!(results[1], Err(CryptoError::InvalidEnvelope(_))));   
    }

    #[test]
    fn test_generate_nonce() {
        let service = InMemoryCryptoService::new();
        let first = service.encrypt(request_for("same")).expect("first");
        let second = service.encrypt(request_for("same")).expect("second");
        assert_ne!(first.nonce_b64, second.nonce_b64);
        assert_ne!(first.wrapped_dek_b64, second.wrapped_dek_b64);
        assert_ne!(first.ciphertext_b64, second.ciphertext_b64);
    }

    #[test]
    fn test_encrypt_default() {
        let service = InMemoryCryptoService::new();
        let payload = DummyPayload {
            value: "default".into(),
        };

        let request = EncryptRequest {
            plaintext: payload,
            aad: sample_aad(),
            kms_key: None,
            aead_algorithm: None,
        };

        let envelope = service.encrypt(request).expect("envelope");
        assert_eq!(envelope.aead_algorithm, AeadAlgorithm::Aes256Gcm);
        assert_eq!(envelope.kms_keys, "in-memory-kms-key");
        assert_eq!(envelope.key_wrap_algorithm, KeyWrapAlogithm::LocalAes256Gcm);
    }


    #[test]
    fn ciphertext_does_not_contain_plaintext() {
        let service = InMemoryCryptoService::new();
        let envelope = service.encrypt(request_for("top-secret-value")).expect("envelope");
        let ciphertext = STANDARD.decode(&envelope.ciphertext_b64).expect("base64");
        let needle = b"top-secret-value";
        assert!(!ciphertext.windows(needle.len()).any(|w| w == needle));
        assert!(serde_json::from_slice::<serde_json::Value>(&ciphertext).is_err());
    }

    #[test]
    fn chacha20_poly1305_round_trip() {
        let service = InMemoryCryptoService::new();
        let mut request = request_for("chacha");
        request.aead_algorithm = Some(AeadAlgorithm::ChaCha20Poly1305);
        let envelope = service.encrypt(request).expect("envelope");
        assert_eq!(envelope.aead_algorithm, AeadAlgorithm::ChaCha20Poly1305);
        let response: DecryptResponse<DummyPayload> = service.decrypt(envelope).expect("decrypt");
        assert_eq!(response.plaintext.value, "chacha");
    }

    #[test]
    fn aad_tenant_swap_is_rejected() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.aad.tenant_id = "other-tenant".into();
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn aad_purpose_resource_and_schema_changes_are_rejected() {
        let service = InMemoryCryptoService::new();
        let original = service.encrypt(request_for("x")).expect("envelope");

        let mut purpose = original.clone();
        purpose.aad.purpose = "other".into();
        assert_decryption_fails(&service, purpose);

        let mut resource = original.clone();
        resource.aad.resource_id = "other".into();
        assert_decryption_fails(&service, resource);

        let mut schema = original;
        schema.aad.schema = Some("v2".into());
        assert_decryption_fails(&service, schema);
    }

    #[test]
    fn tampered_nonce_is_rejected() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.nonce_b64 = flip_first_byte(&envelope.nonce_b64);
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn wrong_length_nonce_is_invalid_envelope() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.nonce_b64 = STANDARD.encode([0u8; 8]);
        let result: Result<DecryptResponse<DummyPayload>, CryptoError> = service.decrypt(envelope);
        assert!(matches!(result, Err(CryptoError::InvalidEnvelope(_))));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.ciphertext_b64 = flip_first_byte(&envelope.ciphertext_b64);
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn tampered_wrapped_dek_is_rejected() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        let mut wrapped = STANDARD.decode(&envelope.wrapped_dek_b64).expect("base64");
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0x01;
        envelope.wrapped_dek_b64 = STANDARD.encode(wrapped);
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let alice = InMemoryCryptoService::with_key([1u8; KEK_LEN]);
        let mallory = InMemoryCryptoService::with_key([2u8; KEK_LEN]);
        let envelope = alice.encrypt(request_for("x")).expect("envelope");
        assert_decryption_fails(&mallory, envelope);
    }

    #[test]
    fn same_key_in_another_instance_decrypts() {
        let first = InMemoryCryptoService::with_key([7u8; KEK_LEN]);
        let second = InMemoryCryptoService::with_key([7u8; KEK_LEN]);
        let envelope = first.encrypt(request_for("shared")).expect("envelope");
        let response: DecryptResponse<DummyPayload> = second.decrypt(envelope).expect("decrypt");
        assert_eq!(response.plaintext.value, "shared");
    }

    #[test]
    fn kms_key_id_swap_is_rejected() {
        let keys = Arc::new(InMemoryKeyService::new());
        keys.create_key("another-key").expect("create key");
        let service = InMemoryCryptoService::with_key_service(keys);
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.kms_keys = "another-key".into();
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn unknown_kms_key_is_kms_error() {
        let service = InMemoryCryptoService::new();
        let mut request = request_for("x");
        request.kms_key = Some("missing".into());
        assert!(matches!(service.encrypt(request), Err(CryptoError::Kms(_))));

        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.kms_keys = "missing".into();
        let result: Result<DecryptResponse<DummyPayload>, CryptoError> = service.decrypt(envelope);
        assert!(matches!(result, Err(CryptoError::Kms(_))));
    }

    #[test]
    fn envelopes_survive_key_rotation() {
        let keys = Arc::new(InMemoryKeyService::new());
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));

        let before = service.encrypt(request_for("before")).expect("envelope v1");
        assert_eq!(before.kms_key_version, 1);

        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");
        let after = service.encrypt(request_for("after")).expect("envelope v2");
        assert_eq!(after.kms_key_version, 2);

        let old: DecryptResponse<DummyPayload> = service.decrypt(before).expect("decrypt v1");
        let new: DecryptResponse<DummyPayload> = service.decrypt(after).expect("decrypt v2");
        assert_eq!(old.plaintext.value, "before");
        assert_eq!(new.plaintext.value, "after");
    }

    #[test]
    fn rewrap_moves_envelope_to_current_key_version() {
        let keys = Arc::new(InMemoryKeyService::new());
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));
        let old = service.encrypt(request_for("rotate-me")).expect("envelope v1");
        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");

        let new = service.rewrap(old.clone(), None).expect("rewrap");
        assert_eq!(new.kms_keys, DEFAULT_KEY_ID);
        assert_eq!(new.kms_key_version, 2);
        assert_ne!(new.nonce_b64, old.nonce_b64);
        assert_ne!(new.wrapped_dek_b64, old.wrapped_dek_b64);

        let response: DecryptResponse<DummyPayload> = service.decrypt(new).expect("decrypt");
        assert_eq!(response.plaintext.value, "rotate-me");
    }

    #[test]
    fn rewrap_moves_envelope_to_another_key() {
        let keys = Arc::new(InMemoryKeyService::new());
        keys.create_key("tenant-key").expect("create key");
        let service = InMemoryCryptoService::with_key_service(keys);
        let mut request = request_for("move-me");
        request.aead_algorithm = Some(AeadAlgorithm::ChaCha20Poly1305);
        let old = service.encrypt(request).expect("envelope");

        let new = service.rewrap(old, Some("tenant-key")).expect("rewrap");
        assert_eq!(new.kms_keys, "tenant-key");
        assert_eq!(new.kms_key_version, 1);
        assert_eq!(new.aead_algorithm, AeadAlgorithm::ChaCha20Poly1305);

        let response: DecryptResponse<DummyPayload> = service.decrypt(new).expect("decrypt");
        assert_eq!(response.plaintext.value, "move-me");
    }

    #[test]
    fn rewrap_rejects_tampered_envelope() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.aad.tenant_id = "other-tenant".into();
        assert!(matches!(service.rewrap(envelope, None), Err(CryptoError::Decryption(_))));
    }

    fn unwrap_envelope_dek(keys: &InMemoryKeyService, envelope: &Envelope) -> [u8; DEK_LEN] {
        let wrapped = InMemoryCryptoService::<InMemoryKeyService>::wrapped_dek(envelope).expect("wrapped dek");
        *keys.unwrap_dek(&wrapped).expect("unwrap")
    }

    #[test]
    fn rewrap_on_rotation_keeps_the_dek() {
        let keys = Arc::new(InMemoryKeyService::new());
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));
        let old = service.encrypt(request_for("x")).expect("envelope");
        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");

        let new = service.rewrap(old.clone(), None).expect("rewrap");
        assert_eq!(unwrap_envelope_dek(&keys, &old), unwrap_envelope_dek(&keys, &new));
    }

    #[test]
    fn rewrap_to_another_key_uses_a_fresh_dek() {
        let keys = Arc::new(InMemoryKeyService::new());
        keys.create_key("tenant-key").expect("create key");
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));
        let old = service.encrypt(request_for("x")).expect("envelope");

        let new = service.rewrap(old.clone(), Some("tenant-key")).expect("rewrap");
        let old_dek = unwrap_envelope_dek(&keys, &old);
        assert_ne!(old_dek, unwrap_envelope_dek(&keys, &new));

        // The old DEK must not open the new payload.
        let mut forged = new.clone();
        forged.wrapped_dek_b64 = STANDARD.encode(
            keys.wrap_dek("tenant-key", &old_dek).expect("wrap").ciphertext,
        );
        assert_decryption_fails(&service, forged);
    }

    #[test]
    fn rewrap_naming_the_current_key_counts_as_rotation() {
        let keys = Arc::new(InMemoryKeyService::new());
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));
        let old = service.encrypt(request_for("x")).expect("envelope");

        let new = service.rewrap(old.clone(), Some(DEFAULT_KEY_ID)).expect("rewrap");
        assert_eq!(unwrap_envelope_dek(&keys, &old), unwrap_envelope_dek(&keys, &new));
    }

    #[test]
    fn rewrap_on_current_version_reseals_with_a_new_nonce() {
        let service = InMemoryCryptoService::new();
        let old = service.encrypt(request_for("same-version")).expect("envelope");

        let new = service.rewrap(old.clone(), None).expect("rewrap");
        assert_eq!(new.kms_keys, old.kms_keys);
        assert_eq!(new.kms_key_version, 1);
        assert_ne!(new.nonce_b64, old.nonce_b64);
        assert_ne!(new.ciphertext_b64, old.ciphertext_b64);

        let response: DecryptResponse<DummyPayload> = service.decrypt(new).expect("decrypt");
        assert_eq!(response.plaintext.value, "same-version");
    }

    #[test]
    fn old_envelope_still_decrypts_after_rotation_and_rewrap() {
        let keys = Arc::new(InMemoryKeyService::new());
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));
        let old = service.encrypt(request_for("still-here")).expect("envelope");
        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");
        service.rewrap(old.clone(), None).expect("rewrap");

        let response: DecryptResponse<DummyPayload> = service.decrypt(old).expect("decrypt old");
        assert_eq!(response.plaintext.value, "still-here");
    }

    #[test]
    fn rewrap_rejects_tampered_wrapped_dek() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        let mut wrapped = STANDARD.decode(&envelope.wrapped_dek_b64).expect("base64");
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0x01;
        envelope.wrapped_dek_b64 = STANDARD.encode(wrapped);
        assert!(matches!(service.rewrap(envelope, None), Err(CryptoError::Decryption(_))));
    }

    #[test]
    fn rewrap_rejects_tampered_nonce_and_ciphertext() {
        let service = InMemoryCryptoService::new();
        let envelope = service.encrypt(request_for("x")).expect("envelope");

        let mut bad_nonce = envelope.clone();
        bad_nonce.nonce_b64 = flip_first_byte(&bad_nonce.nonce_b64);
        assert!(matches!(service.rewrap(bad_nonce, None), Err(CryptoError::Decryption(_))));

        let mut bad_ciphertext = envelope;
        bad_ciphertext.ciphertext_b64 = flip_first_byte(&bad_ciphertext.ciphertext_b64);
        assert!(matches!(
            service.rewrap(bad_ciphertext, Some(DEFAULT_KEY_ID)),
            Err(CryptoError::Decryption(_))
        ));
    }

    #[test]
    fn rewrap_to_unknown_key_is_kms_error() {
        let service = InMemoryCryptoService::new();
        let envelope = service.encrypt(request_for("x")).expect("envelope");
        assert!(matches!(service.rewrap(envelope, Some("missing")), Err(CryptoError::Kms(_))));
    }

    #[test]
    fn kms_key_version_swap_is_rejected() {
        let keys = Arc::new(InMemoryKeyService::new());
        let service = InMemoryCryptoService::with_key_service(Arc::clone(&keys));
        keys.rotate_key(DEFAULT_KEY_ID).expect("rotate");
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.kms_key_version = 1;
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn algorithm_swap_is_rejected() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.aead_algorithm = AeadAlgorithm::ChaCha20Poly1305;
        assert_decryption_fails(&service, envelope);
    }

    #[test]
    fn unsupported_key_wrap_algorithm_is_invalid_envelope() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.key_wrap_algorithm = KeyWrapAlogithm::GcpKmsAesKeyWrap;
        let result: Result<DecryptResponse<DummyPayload>, CryptoError> = service.decrypt(envelope);
        assert!(matches!(result, Err(CryptoError::InvalidEnvelope(_))));
    }
}
