//! HTTP request handlers

use crate::{error::{Result, ServerError}, state::AppState};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, NaiveDateTime, Utc};
use std::sync::Arc;
use ts_responder::HashAlgorithm;

/// Handle timestamp request with current time
///
/// POST /TSA/
pub async fn handle_timestamp(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Response> {
    handle_timestamp_internal(state, body, None).await
}

/// Handle timestamp request with custom time
///
/// POST /TSA/:datetime
///
/// DateTime format: yyyyMMddHHmmss (e.g., 20250115010000)
pub async fn handle_timestamp_with_time(
    State(state): State<Arc<AppState>>,
    Path(datetime): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let sign_time = parse_datetime(&datetime)?;
    handle_timestamp_internal(state, body, Some(sign_time)).await
}

/// Internal handler for timestamp requests
async fn handle_timestamp_internal(
    state: Arc<AppState>,
    request: Bytes,
    sign_time: Option<DateTime<Utc>>,
) -> Result<Response> {
    let sign_time = sign_time.unwrap_or_else(Utc::now);

    // Save request for debugging (first request only) when enabled.
    let dump_enabled = std::env::var("TS_DEBUG_DUMP").ok().as_deref() == Some("1");
    if dump_enabled {
        static SAVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAVED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            if let Err(e) = std::fs::write("debug_request.bin", &request) {
                tracing::warn!("Failed to save debug request: {}", e);
            } else {
                tracing::info!("Saved debug request to debug_request.bin");
            }
        }
    }

    // Detect hash algorithm from request
    let hash_alg = detect_hash_algorithm(&request)?;
    
    tracing::debug!(
        algorithm = ?hash_alg,
        request_size = request.len(),
        "Detected hash algorithm"
    );
    
    // Get the appropriate responder
    let responder = state
        .get_responder(hash_alg)
        .ok_or(ServerError::UnsupportedAlgorithm(hash_alg))?;
    
    // Generate timestamp response
    let (response, request_type) = responder.generate_response(&request, sign_time, None)?;
    
    // Determine content type
    let content_type = match request_type {
        ts_responder::RequestType::RFC3161 => "application/timestamp-reply",
        ts_responder::RequestType::Authenticode => "application/octet-stream",
    };
    
    let protocol = match request_type {
        ts_responder::RequestType::RFC3161 => "RFC3161",
        ts_responder::RequestType::Authenticode => "Authenticode",
    };
    
    tracing::info!(
        algorithm = ?hash_alg,
        protocol = protocol,
        time = %sign_time,
        response_size = response.len(),
        "Generated timestamp response"
    );

    // Save response for debugging (Authenticode only) when enabled.
    if dump_enabled && matches!(request_type, ts_responder::RequestType::Authenticode) {
        static RESP_SAVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !RESP_SAVED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            if let Err(e) = std::fs::write("debug_response.bin", &response) {
                tracing::warn!("Failed to save debug response: {}", e);
            } else {
                tracing::info!("Saved debug response to debug_response.bin");
            }
        }
    }

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, content_type)],
        response,
    )
        .into_response())
}

/// Detect hash algorithm from request
fn detect_hash_algorithm(request: &[u8]) -> Result<HashAlgorithm> {
    if request.is_empty() {
        return Err(ServerError::InvalidRequest("Empty request".to_string()));
    }
    
    // RFC 3161 requests start with SEQUENCE tag (0x30)
    if request[0] == 0x30 {
        detect_rfc3161_algorithm(request)
    } else {
        // Authenticode request (Base64 encoded)
        detect_authenticode_algorithm(request)
    }
}

/// Detect hash algorithm from RFC 3161 request
fn detect_rfc3161_algorithm(request: &[u8]) -> Result<HashAlgorithm> {
    use ts_responder::rfc3161::RFC3161Responder;
    
    // Parse the request to extract hash algorithm
    let ts_req = RFC3161Responder::parse_request(request)
        .map_err(|e| ServerError::InvalidRequest(format!("Failed to parse RFC 3161 request: {}", e)))?;
    
    // Get the OID string
    let oid = ts_req.message_imprint.hash_algorithm.algorithm.to_string();
    
    match oid.as_str() {
        "1.3.14.3.2.26" => Ok(HashAlgorithm::SHA1),
        "2.16.840.1.101.3.4.2.1" => Ok(HashAlgorithm::SHA256),
        _ => Err(ServerError::InvalidRequest(format!(
            "Unsupported hash algorithm OID: {}",
            oid
        ))),
    }
}

/// Detect hash algorithm from Authenticode request
fn detect_authenticode_algorithm(request: &[u8]) -> Result<HashAlgorithm> {
    use ts_responder::authenticode::AuthenticodeResponder;

    let detected = AuthenticodeResponder::detect_hash_algorithm(request)
        .map_err(|e| ServerError::InvalidRequest(format!("Failed to parse Authenticode request: {}", e)))?;

    if let Some(alg) = detected {
        return Ok(alg);
    }

    // For Authenticode /t protocol, the request doesn't carry hash info.
    tracing::info!("Authenticode request has no hash algorithm, defaulting to SHA1");
    Ok(HashAlgorithm::SHA1)
}

/// Parse datetime string in format yyyyMMddHHmmss
fn parse_datetime(datetime: &str) -> Result<DateTime<Utc>> {
    if datetime.len() != 14 {
        return Err(ServerError::InvalidDatetime(format!(
            "Expected 14 characters (yyyyMMddHHmmss), got {}",
            datetime.len()
        )));
    }
    
    let year = datetime[0..4]
        .parse::<i32>()
        .map_err(|_| ServerError::InvalidDatetime("Invalid year".to_string()))?;
    let month = datetime[4..6]
        .parse::<u32>()
        .map_err(|_| ServerError::InvalidDatetime("Invalid month".to_string()))?;
    let day = datetime[6..8]
        .parse::<u32>()
        .map_err(|_| ServerError::InvalidDatetime("Invalid day".to_string()))?;
    let hour = datetime[8..10]
        .parse::<u32>()
        .map_err(|_| ServerError::InvalidDatetime("Invalid hour".to_string()))?;
    let minute = datetime[10..12]
        .parse::<u32>()
        .map_err(|_| ServerError::InvalidDatetime("Invalid minute".to_string()))?;
    let second = datetime[12..14]
        .parse::<u32>()
        .map_err(|_| ServerError::InvalidDatetime("Invalid second".to_string()))?;
    
    let naive = NaiveDateTime::parse_from_str(
        &format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", year, month, day, hour, minute, second),
        "%Y-%m-%d %H:%M:%S",
    )
    .map_err(|e| ServerError::InvalidDatetime(format!("Invalid datetime: {}", e)))?;
    
    Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
}

/// Health check endpoint
///
/// GET /health
pub async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let algorithms = state.supported_algorithms();
    let alg_names: Vec<String> = algorithms.iter().map(|a| format!("{:?}", a)).collect();
    
    let status = serde_json::json!({
        "status": "healthy",
        "algorithms": alg_names,
    });
    
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], status.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Datelike, Timelike};
    
    #[test]
    fn test_parse_datetime_valid() {
        let dt = parse_datetime("20250115010000").unwrap();
        assert_eq!(dt.year(), 2025);
        assert_eq!(dt.month(), 1);
        assert_eq!(dt.day(), 15);
        assert_eq!(dt.hour(), 1);
        assert_eq!(dt.minute(), 0);
        assert_eq!(dt.second(), 0);
    }
    
    #[test]
    fn test_parse_datetime_invalid_length() {
        assert!(parse_datetime("2025").is_err());
        assert!(parse_datetime("202501150100001").is_err());
    }
    
    #[test]
    fn test_parse_datetime_invalid_values() {
        assert!(parse_datetime("20251301010000").is_err()); // Invalid month
        assert!(parse_datetime("20250132010000").is_err()); // Invalid day
        assert!(parse_datetime("20250101250000").is_err()); // Invalid hour
    }
    
    #[test]
    fn test_detect_algorithm_empty() {
        let result = detect_hash_algorithm(&[]);
        assert!(result.is_err());
    }
}
