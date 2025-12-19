//! Error types for the timestamp server

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::fmt;

/// Server error type
#[derive(Debug)]
pub enum ServerError {
    /// Configuration error
    Config(String),
    /// TSA error (from ts-responder)
    Tsa(ts_responder::TSError),
    /// Hash algorithm not supported
    UnsupportedAlgorithm(ts_responder::HashAlgorithm),
    /// Invalid request format
    InvalidRequest(String),
    /// Invalid datetime format
    InvalidDatetime(String),
    /// Internal server error
    Internal(String),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "Configuration error: {}", msg),
            Self::Tsa(err) => write!(f, "TSA error: {}", err),
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "Hash algorithm {:?} is not supported by this server", alg)
            }
            Self::InvalidRequest(msg) => write!(f, "Invalid request: {}", msg),
            Self::InvalidDatetime(msg) => write!(f, "Invalid datetime: {}", msg),
            Self::Internal(msg) => write!(f, "Internal server error: {}", msg),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<ts_responder::TSError> for ServerError {
    fn from(err: ts_responder::TSError) -> Self {
        Self::Tsa(err)
    }
}

impl From<anyhow::Error> for ServerError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(err.to_string())
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::Config(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
            Self::Tsa(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            Self::UnsupportedAlgorithm(_) => (StatusCode::NOT_IMPLEMENTED, self.to_string()),
            Self::InvalidRequest(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            Self::InvalidDatetime(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error".to_string()),
        };
        
        tracing::error!(
            status = %status,
            error = %self,
            "Request failed"
        );
        
        (status, message).into_response()
    }
}

/// Result type for server operations
pub type Result<T> = std::result::Result<T, ServerError>;
