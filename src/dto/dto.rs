use serde::{Deserialize, Serialize};

pub const ENVELOPE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes256Gcm,
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum KeyWrapAlogithm {
    GcpKmsAesKeyWrap,
    /// DEK wrapped with AES-256-GCM under a key held in process memory (POC only).
    LocalAes256Gcm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AadContext {
    pub tenant_id: String,
    pub purpose: String,
    pub resource_id: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u32,
    pub aead_algorithm: AeadAlgorithm,
    pub kms_keys: String,
    pub kms_key_version: u32,
    pub key_wrap_algorithm: KeyWrapAlogithm,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub wrapped_dek_b64: String,
    pub aad: AadContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptRequest<T> {
    pub plaintext: T,
    pub aad: AadContext,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead_algorithm: Option<AeadAlgorithm>,
}

pub type EncryptResponse = Envelope;
pub type DecryptRequest = Envelope;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptResponse<T> {
    pub plaintext: T,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptBatchRequest {
    pub items: Vec<Envelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptBatchItem<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<DecryptResponse<T>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<DecryptErrorDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptBatchResponse<T> {
    pub items: Vec<DecryptBatchItem<T>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum DecryptErrorCode {
    AuthDenied,
    AadMismatch,
    InvalidEnvelope,
    CryptoFailure,
    KmsFailure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptErrorDto {
    pub code: DecryptErrorCode,
    pub message: String,
}
