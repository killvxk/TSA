//! Error types for the timestamp responder library

use thiserror::Error;

/// Result type alias for timestamp operations
pub type Result<T> = std::result::Result<T, TSError>;

/// Errors that can occur during timestamp operations
#[derive(Error, Debug)]
pub enum TSError {
    /// Certificate-related errors
    #[error("Certificate error: {0}")]
    Certificate(String),

    /// Private key errors
    #[error("Invalid private key: {0}")]
    PrivateKey(String),

    /// ASN.1 parsing errors
    #[error("ASN.1 parsing error: {0}")]
    Asn1Parse(String),

    /// Invalid timestamp request
    #[error("Invalid timestamp request: {0}")]
    InvalidRequest(String),

    /// Signature generation failed
    #[error("Signature generation failed: {0}")]
    SignatureFailed(String),

    /// Invalid hash algorithm
    #[error("Invalid hash algorithm: {0}")]
    InvalidHashAlgorithm(String),

    /// Certificate validation failed
    #[error("Certificate validation failed: {0}")]
    ValidationFailed(String),

    /// Missing required extension
    #[error("Missing required extension: {0}")]
    MissingExtension(String),

    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Base64 decode error
    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    /// PEM parsing error
    #[error("PEM parsing error: {0}")]
    Pem(#[from] pem::PemError),

    /// X509 parsing error
    #[error("X509 parsing error: {0}")]
    X509(String),

    /// RSA error
    #[error("RSA error: {0}")]
    Rsa(String),

    /// DER encoding/decoding error
    #[error("DER error: {0}")]
    Der(String),

    /// Generic error
    #[error("{0}")]
    Other(String),
}

impl From<x509_parser::error::X509Error> for TSError {
    fn from(err: x509_parser::error::X509Error) -> Self {
        TSError::X509(err.to_string())
    }
}

impl From<rsa::Error> for TSError {
    fn from(err: rsa::Error) -> Self {
        TSError::Rsa(err.to_string())
    }
}

impl From<der::Error> for TSError {
    fn from(err: der::Error) -> Self {
        TSError::Der(err.to_string())
    }
}

impl From<pkcs1::Error> for TSError {
    fn from(err: pkcs1::Error) -> Self {
        TSError::PrivateKey(err.to_string())
    }
}

impl From<pkcs8::Error> for TSError {
    fn from(err: pkcs8::Error) -> Self {
        TSError::PrivateKey(err.to_string())
    }
}
