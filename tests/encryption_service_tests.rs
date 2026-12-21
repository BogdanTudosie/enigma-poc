use std::sync::Arc;

use axum::{
    body::{Body, Bytes},
    http::{Request, StatusCode},
    Router,
};
use serde_json::json;
use tower::ServiceExt;

use palautus_guardian_poc::services::{encryption_service::EncryptionService, in_memory_service::InMemoryCryptoService};

fn app() -> Router {
    let crypto = Arc::new(InMemoryCryptoService::new());
    EncryptionService::new(crypto).router()
}

#[tokio::test]
async fn encrypt_returns_envelope() {
    let router = app();
    let request = Request::builder()
        .method("POST")
        .uri("/encrypt")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "plaintext": { "data": "Hello Rust"},
                "aad": {
                    "tenant_id": "tenant1",
                    "purpose": "test-encryption",
                    "resource_id": "resource1"
                }
            })
            .to_string(),
        ))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn decrypt_returns_plaintext() {
    let router = app();

    // First, encrypt some data
    let encrypt_request = Request::builder()
        .method("POST")
        .uri("/encrypt")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "plaintext": { "data": "Hello Rust"},
                "aad": {
                    "tenant_id": "tenant1",
                    "purpose": "test-encryption",
                    "resource_id": "resource1"
                }
            })
            .to_string(),
        ))
        .unwrap();

    let encrypt_response = router.clone().oneshot(encrypt_request).await.unwrap();
    assert_eq!(encrypt_response.status(), StatusCode::OK);

    let envelope_body: Bytes = axum::body::to_bytes(encrypt_response.into_body(), 1024 * 1024)
        .await
        .expect("encrypt body");

    let decrypt_request = Request::builder()
        .method("POST")
        .uri("/decrypt")
        .header("content-type", "application/json")
        .body(Body::from(envelope_body.clone()))
        .unwrap();

    let decrypt_response = router.oneshot(decrypt_request).await.unwrap();
    assert_eq!(decrypt_response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(decrypt_response.into_body(), 1024 * 1024)
        .await
        .expect("decrypt body");
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value, json!({ "plaintext": { "data": "Hello Rust" } }));
}

#[tokio::test]
async fn encrypt_rejects_null_plaintext() {
    let router = app();
    let request = Request::builder()
        .method("POST")
        .uri("/encrypt")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "plaintext": null,
                "aad": {
                    "tenant_id": "tenant1",
                    "purpose": "test-encryption",
                    "resource_id": "resource1"
                }
            })
            .to_string(),
        ))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn decrypt_batch_handles_empty_list() {
    let router = app();
    let request = Request::builder()
        .method("POST")
        .uri("/decrypt/batch")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "items": []
            })
            .to_string(),
        ))
        .unwrap();
    
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn decrypt_handles_tampered_envelope() {
    let router = app();
    
    let request = Request::builder()
        .method("POST")
        .uri("/encrypt")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "plaintext": "Hello Rust",
                "aad": {
                    "tenant_id": "tenant1",
                    "purpose": "test-encryption",
                    "resource_id": "resource1"
                }
            })
            .to_string(),
        ))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let envelope_body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("decrypt body");

    let valid: serde_json::Value = serde_json::from_slice(&envelope_body).unwrap();
    let mut tampered = valid.clone();
    tampered["ciphertext_b64"] = json!("tampered"); // corrupt ciphertext while keeping other fields valid

    let request_batch = json!({ "items": [valid, tampered] });
    let batch_request = Request::builder()
        .method("POST")
        .uri("/decrypt/batch")
        .header("content-type", "application/json")
        .body(Body::from(request_batch.to_string()))
        .unwrap();
    let batch_response = router.clone().oneshot(batch_request).await.unwrap();
    assert_eq!(batch_response.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(batch_response.into_body(), 1024 * 1024)
        .await
        .expect("batch body");
    let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body["items"][0]["value"]["plaintext"], json!("Hello Rust"));
    assert!(body["items"][0]["error"].is_null());
    assert!(body["items"][1]["value"].is_null());
    assert_eq!(body["items"][1]["error"]["code"], json!("CRYPTO_FAILURE"));
}

async fn encrypt_via_http(router: &Router) -> serde_json::Value {
    let request = Request::builder()
        .method("POST")
        .uri("/encrypt")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "plaintext": { "card": "4111-1111" },
                "aad": {
                    "tenant_id": "tenant1",
                    "purpose": "payments",
                    "resource_id": "resource1"
                }
            })
            .to_string(),
        ))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn encrypt_does_not_leak_plaintext() {
    let router = app();
    let envelope = encrypt_via_http(&router).await;
    assert!(!envelope.to_string().contains("4111-1111"));
}

#[tokio::test]
async fn decrypt_rejects_swapped_tenant() {
    let router = app();
    let mut envelope = encrypt_via_http(&router).await;
    envelope["aad"]["tenant_id"] = json!("tenant2");

    let request = Request::builder()
        .method("POST")
        .uri("/decrypt")
        .header("content-type", "application/json")
        .body(Body::from(envelope.to_string()))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&body).contains("4111-1111"));
}

#[tokio::test]
async fn envelope_from_another_instance_is_rejected() {
    let envelope = encrypt_via_http(&app()).await;

    let request = Request::builder()
        .method("POST")
        .uri("/decrypt")
        .header("content-type", "application/json")
        .body(Body::from(envelope.to_string()))
        .unwrap();
    // A fresh app has its own random key-encryption key.
    let response = app().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
