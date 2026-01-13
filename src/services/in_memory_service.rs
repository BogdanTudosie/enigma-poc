use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand::RngCore;
use serde::{Serialize, de::DeserializeOwned};

use crate::dto::{
    AadContext, AeadAlgorithm, DecryptResponse, ENVELOPE_VERSION, EncryptRequest, EncryptResponse,
    Envelope, KeyWrapAlogithm,
};

use rand::rngs::OsRng;

use super::envelope_crypto::{CryptoError, EnvelopeCrypto};

/// Naive placeholder implementation: "encrypts" by JSON + base64 encoding and stores metadata alongside it.
#[derive(Debug, Default)]
pub struct InMemoryCryptoService;

impl InMemoryCryptoService {
    pub fn new() -> Self {
        Self
    }

    fn resolve_kms_key(requested: Option<String>) -> String {
        requested.unwrap_or_else(|| "in-memory-kms-key".to_string())
    }

    fn resolve_aead_algorithm(requested: Option<AeadAlgorithm>) -> AeadAlgorithm {
        requested.unwrap_or(AeadAlgorithm::Aes256Gcm)
    }

    fn generate_nonce() -> Result<String, CryptoError> {
        let mut nonce = [0u8; 12];
        OsRng.try_fill_bytes(&mut nonce).map_err(|err| CryptoError::Encoding(err.to_string()))?;
        Ok(STANDARD.encode(nonce))
    }

    fn wrap_dek_placeholder(aad: &AadContext) -> String {
        STANDARD.encode(format!("dek-for-{}", aad.tenant_id))
    }
}

impl EnvelopeCrypto for InMemoryCryptoService {
    fn encrypt<T: Serialize>(
        &self,
        request: EncryptRequest<T>,
    ) -> Result<EncryptResponse, CryptoError> {
        let plaintext_bytes = serde_json::to_vec(&request.plaintext)
            .map_err(|err| CryptoError::Serialization(err.to_string()))?;
        let ciphertext_b64 = STANDARD.encode(plaintext_bytes);
        let nonce_b64 = Self::generate_nonce()?;

        Ok(Envelope {
            version: ENVELOPE_VERSION,
            aead_algorithm: Self::resolve_aead_algorithm(request.aead_algorithm),
            kms_keys: Self::resolve_kms_key(request.kms_key),
            key_wrap_algorithm: KeyWrapAlogithm::GcpKmsAesKeyWrap,
            nonce_b64: nonce_b64,
            ciphertext_b64,
            wrapped_dek_b64: Self::wrap_dek_placeholder(&request.aad),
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

        let plaintext_bytes = STANDARD
            .decode(envelope.ciphertext_b64.as_bytes())
            .map_err(|err| CryptoError::Encoding(err.to_string()))?;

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
            key_wrap_algorithm: KeyWrapAlogithm::GcpKmsAesKeyWrap,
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
        let nonce1 = InMemoryCryptoService::generate_nonce().expect("nonce1");
        let nonce2 = InMemoryCryptoService::generate_nonce().expect("nonce2");
        assert_ne!(nonce1, nonce2);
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
        assert_eq!(envelope.key_wrap_algorithm, KeyWrapAlogithm::GcpKmsAesKeyWrap);
    }
}
