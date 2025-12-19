//! TimeStamp Server - HTTP server for RFC 3161 and Authenticode timestamp responses

pub mod config;
pub mod error;
pub mod handlers;
pub mod state;

use crate::{config::Config, state::AppState};
use axum::{
    routing::{get, post},
    Router,
};
use std::{net::SocketAddr, sync::Arc};
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    init_tracing();
    
    tracing::info!("Starting TimeStamp Server");
    
    // Load configuration
    let config = load_config()?;
    
    tracing::info!(
        host = %config.server.host,
        port = config.server.port,
        "Server configuration loaded"
    );
    
    // Initialize application state
    let state = Arc::new(AppState::new(config.clone())?);
    
    // Log supported algorithms
    let algorithms = state.supported_algorithms();
    let alg_names: Vec<String> = algorithms.iter().map(|a| format!("{:?}", a)).collect();
    tracing::info!(
        algorithms = alg_names.join(", "),
        "Supported hash algorithms"
    );
    
    // Build router
    let app = Router::new()
        // Health check endpoint
        .route("/health", get(handlers::health_check))
        // Timestamp endpoints
        .route("/TSA/", post(handlers::handle_timestamp))
        .route("/TSA/:datetime", post(handlers::handle_timestamp_with_time))
        // Add tracing middleware
        .layer(TraceLayer::new_for_http())
        // Add shared state
        .with_state(state);
    
    // Parse bind address
    let addr: SocketAddr = config
        .bind_address()
        .parse()
        .expect("Invalid bind address");
    
    tracing::info!("Server listening on http://{}", addr);
    tracing::info!("Endpoints:");
    tracing::info!("  GET  /health           - Health check");
    tracing::info!("  POST /TSA/             - Timestamp with current time");
    tracing::info!("  POST /TSA/:datetime    - Timestamp with custom time (yyyyMMddHHmmss)");
    
    // Start server
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .await?;
    
    Ok(())
}

/// Initialize tracing subscriber
fn init_tracing() {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ts_server=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();
}

/// Load configuration from file or use default
fn load_config() -> anyhow::Result<Config> {
    // Try to load from config.toml in current directory
    let config_path = "config.toml";
    
    if std::path::Path::new(config_path).exists() {
        tracing::info!("Loading configuration from {}", config_path);
        Config::load(config_path)
    } else {
        tracing::warn!(
            "Configuration file {} not found, using default configuration",
            config_path
        );
        tracing::warn!("Note: Default configuration may not work without proper certificate paths");
        
        let config = Config::default();
        
        // Validate default config
        if let Err(e) = config.validate() {
            tracing::error!("Default configuration is invalid: {}", e);
            tracing::error!("Please create a config.toml file with valid certificate paths");
            anyhow::bail!("Invalid configuration: {}", e);
        }
        
        Ok(config)
    }
}
