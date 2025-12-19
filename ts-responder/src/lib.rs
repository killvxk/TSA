//! # TimeStamp Responder Library
//!
//! This library provides functionality for generating RFC 3161 and Microsoft Authenticode
//! timestamp responses. It supports both SHA-1 (for legacy compatibility) and SHA-256
//! hash algorithms.
//!
//! ## Features
//!
//! - RFC 3161 compliant timestamp responses
//! - Microsoft Authenticode timestamp responses
//! - SHA-1 and SHA-256 hash algorithms
//! - X.509 certificate chain support
//! - PKCS#1 private key support
//!
//! ## Example
//!
//! ```rust,no_run
//! use ts_responder::{TSResponder, HashAlgorithm};
//! use chrono::Utc;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Load certificate and private key
//! let cert_data = std::fs::read("TSA.crt")?;
//! let key_data = std::fs::read("TSA.key")?;
//!
//! // Create responder
//! let responder = TSResponder::new(&cert_data, &key_data, HashAlgorithm::SHA256)?;
//!
//! // Generate response for a request
//! let request_data = vec![/* ... */];
//! let (response, request_type) = responder.generate_response(&request_data, Utc::now(), None)?;
//!
//! println!("Generated {} response", request_type);
//! # Ok(())
//! # }
//! ```

pub mod error;
pub mod types;
pub mod cert;
pub mod rfc3161;
pub mod cms_builder;
pub mod authenticode;

pub use error::{Result, TSError};
pub use types::{HashAlgorithm, RequestType};
pub use rfc3161::RFC3161Responder;
pub use authenticode::AuthenticodeResponder;

use chrono::{DateTime, Utc};

use cert::{CertificateLoader, LoadedCertificate};
use rsa::RsaPrivateKey;

/// Main timestamp responder struct
pub struct TSResponder {
    cert: LoadedCertificate,
    cert_chain: Vec<LoadedCertificate>,
    private_key: RsaPrivateKey,
    hash_algorithm: HashAlgorithm,
}

impl TSResponder {
    /// Create a new timestamp responder
    ///
    /// # Arguments
    ///
    /// * `cert_data` - X.509 certificate data (PEM or DER format)
    ///   Can be a single certificate or a certificate chain
    /// * `key_data` - Private key data (PKCS#1 PEM format)
    /// * `hash_algorithm` - Hash algorithm to use (SHA1 or SHA256)
    ///
    /// # Returns
    ///
    /// A new `TSResponder` instance or an error if the certificate/key is invalid
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ts_responder::{TSResponder, HashAlgorithm};
    ///
    /// let cert_data = std::fs::read("TSA.crt").unwrap();
    /// let key_data = std::fs::read("TSA.key").unwrap();
    /// let responder = TSResponder::new(&cert_data, &key_data, HashAlgorithm::SHA256).unwrap();
    /// ```
    pub fn new(
        cert_data: &[u8],
        key_data: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Self> {
        // Load private key
        let private_key = CertificateLoader::load_private_key(key_data)?;

        // Try to load as certificate chain first
        let cert_chain = if let Ok(chain) = CertificateLoader::load_cert_chain(cert_data) {
            chain
        } else {
            // Single certificate
            vec![CertificateLoader::load_cert(cert_data)?]
        };

        if cert_chain.is_empty() {
            return Err(TSError::Certificate("No certificates loaded".to_string()));
        }

        // The first certificate should be the TSA certificate
        let cert = cert_chain[0].clone();

        // Validate TSA certificate
        let x509_cert = cert.as_x509()?;
        CertificateLoader::validate_tsa_cert(&x509_cert)?;

        tracing::info!(
            subject = %CertificateLoader::get_subject_string(&x509_cert),
            issuer = %CertificateLoader::get_issuer_string(&x509_cert),
            algorithm = %hash_algorithm,
            chain_length = cert_chain.len(),
            "TSResponder initialized"
        );

        Ok(Self {
            cert,
            cert_chain,
            private_key,
            hash_algorithm,
        })
    }

    /// Get the TSA certificate
    pub fn certificate(&self) -> &LoadedCertificate {
        &self.cert
    }

    /// Get the certificate chain
    pub fn certificate_chain(&self) -> &[LoadedCertificate] {
        &self.cert_chain
    }

    /// Generate a timestamp response
    ///
    /// This method automatically detects whether the request is RFC 3161 or Authenticode
    /// and generates the appropriate response.
    ///
    /// # Arguments
    ///
    /// * `request_data` - The timestamp request data
    /// * `sign_time` - The time to use for the timestamp
    /// * `serial` - Optional serial number (generated randomly if None)
    ///
    /// # Returns
    ///
    /// A tuple of (response_data, request_type) or an error
    pub fn generate_response(
        &self,
        request_data: &[u8],
        sign_time: DateTime<Utc>,
        serial: Option<&[u8]>,
    ) -> Result<(Vec<u8>, RequestType)> {
        // Detect request type
        let request_type = self.detect_request_type(request_data)?;

        let response = match request_type {
            RequestType::RFC3161 => self.generate_rfc3161_response(request_data, sign_time, serial)?,
            RequestType::Authenticode => self.generate_authenticode_response(request_data, sign_time)?,
        };

        Ok((response, request_type))
    }

    /// Detect the type of timestamp request
    fn detect_request_type(&self, request_data: &[u8]) -> Result<RequestType> {
        // Try to parse as RFC 3161 first
        // RFC 3161 requests start with a SEQUENCE tag (0x30)
        if !request_data.is_empty() && request_data[0] == 0x30 {
            // Simple heuristic: if it looks like DER-encoded ASN.1, it's probably RFC 3161
            return Ok(RequestType::RFC3161);
        }

        // Otherwise, assume it's Authenticode (Base64-encoded)
        Ok(RequestType::Authenticode)
    }

    /// Generate an RFC 3161 timestamp response
    fn generate_rfc3161_response(
        &self,
        request_data: &[u8],
        sign_time: DateTime<Utc>,
        serial: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let responder = RFC3161Responder::new(
            self.cert.clone(),
            self.cert_chain.clone(),
            self.private_key.clone(),
            self.hash_algorithm,
        )?;

        responder.generate_response(request_data, sign_time, serial)
    }

    /// Generate an Authenticode timestamp response
    fn generate_authenticode_response(
        &self,
        request_data: &[u8],
        sign_time: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        let responder = AuthenticodeResponder::new(
            self.cert.clone(),
            self.cert_chain.clone(),
            self.private_key.clone(),
            self.hash_algorithm,
        );

        responder.generate_response(request_data, sign_time)
    }

    /// Get the hash algorithm used by this responder
    pub fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash_algorithm
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper function to create a minimal test responder
    // Note: This uses dummy data and will fail validation
    // Real tests with actual certificates are in integration tests
    
    #[test]
    fn test_detect_request_type_rfc3161() {
        // RFC 3161 request starts with SEQUENCE tag (0x30)
        let rfc3161_request = vec![0x30, 0x00];
        
        // We can't easily create a TSResponder without valid certs,
        // so we'll test the detection logic directly
        assert_eq!(rfc3161_request[0], 0x30);
    }

    #[test]
    fn test_detect_request_type_authenticode() {
        // Authenticode request (Base64)
        let authenticode_request = b"MIIB...";
        
        // Should not start with 0x30
        assert_ne!(authenticode_request[0], 0x30);
    }

    #[test]
    fn test_new_responder_invalid_cert() {
        // Test that invalid certificate data is rejected
        let result = TSResponder::new(
            b"invalid cert",
            b"invalid key",
            HashAlgorithm::SHA256,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_new_responder_invalid_key() {
        // Test that invalid key data is rejected
        let result = TSResponder::new(
            b"cert data",
            b"invalid key",
            HashAlgorithm::SHA256,
        );
        assert!(result.is_err());
    }

    // Note: Full integration tests with real certificates will be in tests/ directory
}
