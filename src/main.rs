use std::{net::SocketAddr, sync::Arc};

use axum::Router;
use tokio::net::TcpListener;

use palautus_guardian_poc::services::{
    encryption_service::EncryptionService,
    in_memory_service::InMemoryCryptoService,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let crypto_service = Arc::new(InMemoryCryptoService::new());
    let encryption_service = EncryptionService::new(Arc::clone(&crypto_service));
    let app: Router = encryption_service.router();

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    println!("Starting server on {}", addr);

    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, app.into_make_service()).await?;

    Ok(())
}
