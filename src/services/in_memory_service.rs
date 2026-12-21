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
    Envelope, KeyWrapAlogithm,
};

use super::envelope_crypto::{CryptoError, EnvelopeCrypto};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const DEFAULT_KMS_KEY: &str = "in-memory-kms-key";

/// Envelope encryption with a key-encryption key (KEK) held in process memory.
///
/// For every `encrypt` call a fresh 256-bit data-encryption key (DEK) and a
/// fresh 96-bit nonce are generated. The plaintext is sealed with the DEK using
/// the requested AEAD (AES-256-GCM by default, or ChaCha20-Poly1305), and the
/// envelope version, algorithm, KMS key id and AAD context are bound into the
/// AEAD's associated data, so changing any of them makes decryption fail.
/// The DEK is then wrapped with the KEK using AES-256-GCM.
///
/// This stands in for a real KMS: the KEK lives only in this process, so
/// envelopes cannot be decrypted after a restart or by another instance.
pub struct InMemoryCryptoService {
    kek: Zeroizing<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for InMemoryCryptoService {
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
    aad: &'a AadContext,
}

impl InMemoryCryptoService {
    /// Creates a service with a random KEK.
    pub fn new() -> Self {
        let mut kek = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(kek.as_mut());
        Self { kek }
    }

    /// Creates a service with a caller-supplied KEK (useful for tests, or for
    /// sharing a key between instances).
    pub fn with_key(kek: [u8; KEY_LEN]) -> Self {
        Self {
            kek: Zeroizing::new(kek),
        }
    }

    fn resolve_kms_key(requested: Option<String>) -> String {
        requested.unwrap_or_else(|| DEFAULT_KMS_KEY.to_string())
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
        aad: &AadContext,
    ) -> Result<Vec<u8>, CryptoError> {
        serde_json::to_vec(&BoundContext {
            version,
            aead_algorithm,
            kms_key,
            aad,
        })
        .map_err(|err| CryptoError::Serialization(err.to_string()))
    }

    fn seal(
        algorithm: &AeadAlgorithm,
        key: &[u8; KEY_LEN],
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
        key: &[u8; KEY_LEN],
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

    /// Wrapped DEK layout: 12-byte nonce || AES-256-GCM(KEK, DEK), with the
    /// KMS key id as associated data.
    fn wrap_dek(&self, dek: &[u8; KEY_LEN], kms_key: &str) -> Result<Vec<u8>, CryptoError> {
        let nonce = Self::random_bytes::<NONCE_LEN>()?;
        let sealed = Self::seal(
            &AeadAlgorithm::Aes256Gcm,
            &self.kek,
            &nonce,
            dek,
            kms_key.as_bytes(),
        )?;
        let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    fn unwrap_dek(
        &self,
        wrapped: &[u8],
        kms_key: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        if wrapped.len() <= NONCE_LEN {
            return Err(CryptoError::InvalidEnvelope("wrapped DEK is too short".into()));
        }
        let (nonce, sealed) = wrapped.split_at(NONCE_LEN);
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        let dek = Zeroizing::new(Self::open(
            &AeadAlgorithm::Aes256Gcm,
            &self.kek,
            nonce,
            sealed,
            kms_key.as_bytes(),
        )?);
        let dek: [u8; KEY_LEN] = dek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Decryption("unwrapped DEK has wrong length".into()))?;
        Ok(Zeroizing::new(dek))
    }

    fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>, CryptoError> {
        STANDARD
            .decode(value.as_bytes())
            .map_err(|err| CryptoError::Encoding(format!("{field}: {err}")))
    }
}

impl EnvelopeCrypto for InMemoryCryptoService {
    fn encrypt<T: Serialize>(
        &self,
        request: EncryptRequest<T>,
    ) -> Result<EncryptResponse, CryptoError> {
        let plaintext_bytes = Zeroizing::new(
            serde_json::to_vec(&request.plaintext)
                .map_err(|err| CryptoError::Serialization(err.to_string()))?,
        );
        let aead_algorithm = Self::resolve_aead_algorithm(request.aead_algorithm);
        let kms_key = Self::resolve_kms_key(request.kms_key);

        let dek = Zeroizing::new(Self::random_bytes::<KEY_LEN>()?);
        let nonce = Self::random_bytes::<NONCE_LEN>()?;
        let bound = Self::bound_context(ENVELOPE_VERSION, &aead_algorithm, &kms_key, &request.aad)?;
        let ciphertext = Self::seal(&aead_algorithm, &dek, &nonce, &plaintext_bytes, &bound)?;
        let wrapped_dek = self.wrap_dek(&dek, &kms_key)?;

        Ok(Envelope {
            version: ENVELOPE_VERSION,
            aead_algorithm,
            kms_keys: kms_key,
            kms_key_version: 1,
            key_wrap_algorithm: KeyWrapAlogithm::LocalAes256Gcm,
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(ciphertext),
            wrapped_dek_b64: STANDARD.encode(wrapped_dek),
            aad: request.aad,
        })
    }

    fn decrypt<T: DeserializeOwned>(
        &self,
        envelope: Envelope,
    ) -> Result<DecryptResponse<T>, CryptoError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(CryptoError::InvalidEnvelope(format!(
                "unsupported envelope version: {}",
                envelope.version
            )));
        }
        if envelope.key_wrap_algorithm != KeyWrapAlogithm::LocalAes256Gcm {
            return Err(CryptoError::InvalidEnvelope(format!(
                "unsupported key wrap algorithm: {:?}",
                envelope.key_wrap_algorithm
            )));
        }

        let nonce: [u8; NONCE_LEN] = Self::decode_b64("nonce_b64", &envelope.nonce_b64)?
            .try_into()
            .map_err(|_| CryptoError::InvalidEnvelope(format!("nonce must be {NONCE_LEN} bytes")))?;
        let ciphertext = Self::decode_b64("ciphertext_b64", &envelope.ciphertext_b64)?;
        let wrapped_dek = Self::decode_b64("wrapped_dek_b64", &envelope.wrapped_dek_b64)?;

        let dek = self.unwrap_dek(&wrapped_dek, &envelope.kms_keys)?;
        let bound = Self::bound_context(
            envelope.version,
            &envelope.aead_algorithm,
            &envelope.kms_keys,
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
        let service = InMemoryCryptoService::new();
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
        let alice = InMemoryCryptoService::with_key([1u8; KEY_LEN]);
        let mallory = InMemoryCryptoService::with_key([2u8; KEY_LEN]);
        let envelope = alice.encrypt(request_for("x")).expect("envelope");
        assert_decryption_fails(&mallory, envelope);
    }

    #[test]
    fn same_key_in_another_instance_decrypts() {
        let first = InMemoryCryptoService::with_key([7u8; KEY_LEN]);
        let second = InMemoryCryptoService::with_key([7u8; KEY_LEN]);
        let envelope = first.encrypt(request_for("shared")).expect("envelope");
        let response: DecryptResponse<DummyPayload> = second.decrypt(envelope).expect("decrypt");
        assert_eq!(response.plaintext.value, "shared");
    }

    #[test]
    fn kms_key_id_swap_is_rejected() {
        let service = InMemoryCryptoService::new();
        let mut envelope = service.encrypt(request_for("x")).expect("envelope");
        envelope.kms_keys = "another-key".into();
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
