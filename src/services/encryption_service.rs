use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Serialize;
use serde_json::Value;

use crate::dto::{
    DecryptBatchItem, DecryptBatchRequest, DecryptBatchResponse, DecryptErrorCode, DecryptErrorDto, DecryptResponse, ENVELOPE_VERSION, EncryptRequest, Envelope
};

use super::envelope_crypto::{CryptoError, EnvelopeCrypto};

pub struct EncryptionService<C>
where
    C: EnvelopeCrypto + Send + Sync + 'static,
{
    inner: Arc<C>,
}

impl<C> EncryptionService<C>
where
    C: EnvelopeCrypto + Send + Sync + 'static,
{
    pub fn new(inner: Arc<C>) -> Self {
        Self { inner }
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/encrypt", post(Self::encrypt))
            .route("/decrypt", post(Self::decrypt))
            .route("/decrypt/batch", post(Self::decrypt_batch))
            .with_state(self.inner)
    }

    async fn encrypt(
        State(service): State<Arc<C>>,
        Json(request): Json<EncryptRequest<Value>>,
    ) -> Result<Json<Envelope>, AppError> {
        Self::validate_encrypt_request(&request)?;
        let envelope = service.encrypt(request).map_err(AppError::from)?;
        Ok(Json(envelope))
    }

    async fn decrypt(
        State(service): State<Arc<C>>,
        Json(envelope): Json<Envelope>,
    ) -> Result<Json<DecryptResponse<Value>>, AppError> {
        Self::validate_envelope(&envelope)?;
        let response = service.decrypt(envelope).map_err(AppError::from)?;
        Ok(Json(response))
    }

    async fn decrypt_batch(
        State(service): State<Arc<C>>,
        Json(request): Json<DecryptBatchRequest>,
    ) -> Result<Json<DecryptBatchResponse<Value>>, AppError> {
        if request.items.is_empty() {
            return Err(AppError::new(
                StatusCode::BAD_REQUEST,
                "batch request must include at least one envelope",
            ));
        }

        for envelope in &request.items {
            Self::validate_envelope(envelope)?;
        }

        let items = service
            .decrypt_batch(request.items)
            .into_iter()
            .map(|result| match result {
                Ok(value) => DecryptBatchItem {
                    value: Some(value),
                    error: None,
                },
                Err(err) => DecryptBatchItem {
                    value: None,
                    error: Some(err.into()),
                },
            })
            .collect();

        Ok(Json(DecryptBatchResponse { items }))
    }

    fn validate_encrypt_request(request: &EncryptRequest<Value>) -> Result<(), AppError> {
        // Add any necessary validation logic here
        if request.plaintext.is_null() {
            return Err(AppError::new(
                StatusCode::BAD_REQUEST,
                "Plaintext cannot be null",
            ));
        }

        if request.aad.tenant_id.trim().is_empty() {
            return Err(AppError::new(
                StatusCode::BAD_REQUEST,
                "AAD tenant_id cannot be empty",
            ));
        }
        Ok(())
    }

    fn validate_envelope(envelope: &Envelope) -> Result<(), AppError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(AppError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "Unsupported envelope version: {}",
                    envelope.version
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct AppError {
    status: StatusCode,
    message: String,
}

impl AppError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<CryptoError> for AppError {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::InvalidEnvelope(msg) => AppError::new(StatusCode::BAD_REQUEST, msg),
            CryptoError::Serialization(msg)
            | CryptoError::Deserialization(msg)
            | CryptoError::Encoding(msg) => AppError::new(StatusCode::BAD_REQUEST, msg),
            // Deliberately vague: do not tell the caller which check failed.
            CryptoError::Decryption(_) => {
                AppError::new(StatusCode::BAD_REQUEST, "envelope could not be decrypted")
            }
            CryptoError::Kms(msg) => AppError::new(StatusCode::BAD_REQUEST, msg),
            CryptoError::Internal(_) => {
                AppError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal encryption error")
            }
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct ErrorBody {
            message: String,
        }

        let body = Json(ErrorBody {
            message: self.message,
        });

        (self.status, body).into_response()
    }
}

impl From<CryptoError> for DecryptErrorDto {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::InvalidEnvelope(msg)
            | CryptoError::Serialization(msg)
            | CryptoError::Deserialization(msg) => DecryptErrorDto {
                code: DecryptErrorCode::InvalidEnvelope,
                message: msg,
            },
            CryptoError::Encoding(msg) => DecryptErrorDto {
                code: DecryptErrorCode::InvalidEnvelope,
                message: msg,
            },
            CryptoError::Kms(msg) => DecryptErrorDto {
                code: DecryptErrorCode::KmsFailure,
                message: msg,
            },
            CryptoError::Decryption(_) | CryptoError::Internal(_) => DecryptErrorDto {
                code: DecryptErrorCode::CryptoFailure,
                message: "envelope could not be decrypted".into(),
            },
        }
    }
}
