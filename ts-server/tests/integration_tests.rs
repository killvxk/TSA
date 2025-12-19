//! Integration tests for the timestamp server

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;
use ts_responder::{HashAlgorithm, rfc3161::{RFC3161Responder, TimeStampRequest, MessageImprint, AlgorithmIdentifier}};
use der::{Encode, asn1::{ObjectIdentifier, OctetString, Uint}};

/// Helper function to create a test app
fn create_test_app() -> axum::Router {
    use ts_server::{config::Config, state::AppState};
    use std::sync::Arc;
    
    // Create a minimal config for testing
    let config = Config::default();
    
    // Try to create app state - will skip tests if certificates not available
    match AppState::new(config.clone()) {
        Ok(state) => {
            let state = Arc::new(state);
            
            axum::Router::new()
                .route("/health", axum::routing::get(ts_server::handlers::health_check))
                .route("/TSA/", axum::routing::post(ts_server::handlers::handle_timestamp))
                .route("/TSA/:datetime", axum::routing::post(ts_server::handlers::handle_timestamp_with_time))
                .with_state(state)
        }
        Err(e) => {
            eprintln!("Skipping integration tests: {}", e);
            eprintln!("Make sure TSA certificates are available in ../TSACertificates/");
            panic!("Cannot create test app without certificates");
        }
    }
}

#[tokio::test]
async fn test_health_check() {
    // Skip if certificates not available
    if !std::path::Path::new("../TSACertificates/SHA256/TSA.crt").exists() {
        eprintln!("Skipping test: certificates not found");
        return;
    }
    
    let app = create_test_app();
    
    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    
    assert_eq!(response.status(), StatusCode::OK);
    
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_str = String::from_utf8(body.to_vec()).unwrap();
    
    assert!(body_str.contains("healthy"));
    assert!(body_str.contains("algorithms"));
    
    println!("✓ Health check endpoint works");
}

#[tokio::test]
async fn test_rfc3161_timestamp_sha256() {
    // Skip if certificates not available
    if !std::path::Path::new("../TSACertificates/SHA256/TSA.crt").exists() {
        eprintln!("Skipping test: SHA256 certificate not found");
        return;
    }
    
    let app = create_test_app();
    
    // Create a test RFC 3161 request
    let hash_oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1").unwrap(); // SHA-256
    let test_data = b"test data for integration test";
    
    use sha2::{Sha256, Digest};
    let hash_value = Sha256::digest(test_data).to_vec();
    
    let request = TimeStampRequest {
        version: Uint::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifier {
                algorithm: hash_oid,
                parameters: None,
            },
            hashed_message: OctetString::new(hash_value).unwrap(),
        },
        req_policy: None,
        nonce: Some(Uint::new(&[0x12, 0x34, 0x56, 0x78]).unwrap()),
        cert_req: true,
    };
    
    let request_der = request.to_der().unwrap();
    
    // Send request to server
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/TSA/")
                .header("content-type", "application/timestamp-query")
                .body(Body::from(request_der))
                .unwrap(),
        )
        .await
        .unwrap();
    
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/timestamp-reply"
    );
    
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    
    assert!(!body.is_empty());
    
    println!("✓ RFC 3161 SHA256 timestamp request handled successfully");
    println!("  Response size: {} bytes", body.len());
}

#[tokio::test]
async fn test_custom_datetime() {
    // Skip if certificates not available
    if !std::path::Path::new("../TSACertificates/SHA256/TSA.crt").exists() {
        eprintln!("Skipping test: SHA256 certificate not found");
        return;
    }
    
    let app = create_test_app();
    
    // Create a test RFC 3161 request
    let hash_oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1").unwrap();
    let test_data = b"test data with custom time";
    
    use sha2::{Sha256, Digest};
    let hash_value = Sha256::digest(test_data).to_vec();
    
    let request = TimeStampRequest {
        version: Uint::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifier {
                algorithm: hash_oid,
                parameters: None,
            },
            hashed_message: OctetString::new(hash_value).unwrap(),
        },
        req_policy: None,
        nonce: None,
        cert_req: true,
    };
    
    let request_der = request.to_der().unwrap();
    
    // Send request with custom datetime
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/TSA/20250101120000") // Jan 1, 2025, 12:00:00
                .body(Body::from(request_der))
                .unwrap(),
        )
        .await
        .unwrap();
    
    assert_eq!(response.status(), StatusCode::OK);
    
    println!("✓ Custom datetime timestamp request handled successfully");
}

#[tokio::test]
async fn test_invalid_datetime() {
    // Skip if certificates not available
    if !std::path::Path::new("../TSACertificates/SHA256/TSA.crt").exists() {
        eprintln!("Skipping test: SHA256 certificate not found");
        return;
    }
    
    let app = create_test_app();
    
    // Create a minimal request
    let request_der = vec![0x30, 0x00]; // Invalid but parseable
    
    // Send request with invalid datetime
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/TSA/invalid") // Invalid datetime format
                .body(Body::from(request_der))
                .unwrap(),
        )
        .await
        .unwrap();
    
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    
    println!("✓ Invalid datetime correctly rejected");
}

#[tokio::test]
async fn test_empty_request() {
    // Skip if certificates not available
    if !std::path::Path::new("../TSACertificates/SHA256/TSA.crt").exists() {
        eprintln!("Skipping test: SHA256 certificate not found");
        return;
    }
    
    let app = create_test_app();
    
    // Send empty request
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/TSA/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    
    println!("✓ Empty request correctly rejected");
}
