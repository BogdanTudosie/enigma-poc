use serde::{Serialize, de::DeserializeOwned};

use crate::dto::{DecryptResponse, EncryptRequest, EncryptResponse, Envelope};

/// Errors that can happen while building or parsing envelopes.
#[derive(Debug)]
pub enum CryptoError {
    Serialization(String),
    Deserialization(String),
    Encoding(String),
    InvalidEnvelope(String),
    /// Authenticated decryption failed: wrong key, tampered ciphertext,
    /// nonce or wrapped key, or AAD that does not match what was encrypted.
    Decryption(String),
    /// The key service refused the request: unknown key id or key version.
    Kms(String),
    /// Encryption or key generation failed inside the service.
    Internal(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Serialization(msg) => write!(f, "serialization failed: {msg}"),
            CryptoError::Deserialization(msg) => write!(f, "deserialization failed: {msg}"),
            CryptoError::Encoding(msg) => write!(f, "encoding failed: {msg}"),
            CryptoError::InvalidEnvelope(msg) => write!(f, "invalid envelope: {msg}"),
            CryptoError::Decryption(msg) => write!(f, "decryption failed: {msg}"),
            CryptoError::Kms(msg) => write!(f, "key service error: {msg}"),
            CryptoError::Internal(msg) => write!(f, "internal crypto error: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}

pub trait EnvelopeCrypto {
    fn encrypt<T: Serialize>(
        &self,
        request: EncryptRequest<T>,
    ) -> Result<EncryptResponse, CryptoError>;
    fn decrypt<T: DeserializeOwned>(
        &self,
        envelope: Envelope,
    ) -> Result<DecryptResponse<T>, CryptoError>;
    fn decrypt_batch<T: DeserializeOwned>(
        &self,
        envelopes: Vec<Envelope>,
    ) -> Vec<Result<DecryptResponse<T>, CryptoError>>;
}
