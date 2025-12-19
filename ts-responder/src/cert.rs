//! Certificate and private key loading and validation

use crate::error::{Result, TSError};
use crate::types::EKU_TIME_STAMPING_OID;
use rsa::RsaPrivateKey;
use x509_parser::prelude::*;

/// Loaded certificate with owned DER data
#[derive(Clone)]
pub struct LoadedCertificate {
    der_data: Vec<u8>,
}

impl LoadedCertificate {
    /// Get the certificate as X509Certificate
    pub fn as_x509(&self) -> Result<X509Certificate<'_>> {
        let (_, cert) = X509Certificate::from_der(&self.der_data)
            .map_err(|e| TSError::Certificate(format!("Failed to parse certificate: {}", e)))?;
        Ok(cert)
    }

    /// Get the DER-encoded certificate data
    pub fn der_data(&self) -> &[u8] {
        &self.der_data
    }
}

/// Certificate loader and validator
pub struct CertificateLoader;

impl CertificateLoader {
    /// Load and validate a TSA certificate from PEM or DER format
    ///
    /// # Arguments
    ///
    /// * `cert_data` - Certificate data in PEM or DER format
    ///
    /// # Returns
    ///
    /// Loaded certificate with owned data
    pub fn load_cert(cert_data: &[u8]) -> Result<LoadedCertificate> {
        let der_data = if let Ok(pem_str) = std::str::from_utf8(cert_data) {
            if pem_str.contains("-----BEGIN CERTIFICATE-----") {
                // Parse PEM format
                let pem = ::pem::parse(cert_data)
                    .map_err(|e| TSError::Certificate(format!("Failed to parse PEM: {}", e)))?;
                
                if pem.tag() == "CERTIFICATE" {
                    pem.contents().to_vec()
                } else {
                    return Err(TSError::Certificate("Not a CERTIFICATE PEM".to_string()));
                }
            } else {
                // Assume DER
                cert_data.to_vec()
            }
        } else {
            // Binary data, assume DER
            cert_data.to_vec()
        };

        // Validate it's a valid certificate
        let (_, _cert) = X509Certificate::from_der(&der_data)
            .map_err(|e| TSError::Certificate(format!("Failed to parse certificate: {}", e)))?;

        Ok(LoadedCertificate { der_data })
    }

    /// Load a PKCS#1 private key from PEM format
    ///
    /// # Arguments
    ///
    /// * `key_data` - Private key data in PEM format
    ///
    /// # Returns
    ///
    /// RSA private key or error
    pub fn load_private_key(key_data: &[u8]) -> Result<RsaPrivateKey> {
        // Parse PEM
        let pem = ::pem::parse(key_data)
            .map_err(|e| TSError::PrivateKey(format!("Failed to parse PEM: {}", e)))?;

        // Check PEM tag
        match pem.tag() {
            "RSA PRIVATE KEY" => {
                // PKCS#1 format - this is what we want
                Self::parse_pkcs1_key(pem.contents())
            }
            "PRIVATE KEY" => {
                // PKCS#8 format - not supported
                Err(TSError::PrivateKey(
                    "PKCS#8 format not supported. Please use PKCS#1 format (BEGIN RSA PRIVATE KEY)".to_string()
                ))
            }
            tag => Err(TSError::PrivateKey(format!(
                "Unexpected PEM tag: {}. Expected 'RSA PRIVATE KEY'",
                tag
            ))),
        }
    }

    /// Parse PKCS#1 private key
    fn parse_pkcs1_key(der_data: &[u8]) -> Result<RsaPrivateKey> {
        use rsa::pkcs1::DecodeRsaPrivateKey;

        RsaPrivateKey::from_pkcs1_der(der_data)
            .map_err(|e| TSError::PrivateKey(format!("Failed to parse PKCS#1 key: {}", e)))
    }

    /// Validate that a certificate is suitable for TSA use
    ///
    /// Checks:
    /// - ExtendedKeyUsage contains timeStamping (1.3.6.1.5.5.7.3.8)
    /// - ExtendedKeyUsage is marked as critical
    /// - KeyUsage contains digitalSignature
    ///
    /// # Arguments
    ///
    /// * `cert` - X.509 certificate to validate
    ///
    /// # Returns
    ///
    /// Ok(()) if valid, error otherwise
    pub fn validate_tsa_cert(cert: &X509Certificate) -> Result<()> {
        // Check ExtendedKeyUsage extension
        let mut has_time_stamping = false;
        let mut eku_is_critical = false;

        if let Some(eku_ext) = cert.extended_key_usage()? {
            eku_is_critical = eku_ext.critical;

            // Check if timeStamping is present
            // The x509-parser library has a specific field for time_stamping
            if eku_ext.value.time_stamping {
                has_time_stamping = true;
            }
            
            // Also check in the 'other' field for the OID
            if !has_time_stamping {
                for oid in &eku_ext.value.other {
                    if oid.to_string() == EKU_TIME_STAMPING_OID {
                        has_time_stamping = true;
                        break;
                    }
                }
            }
        }

        if !has_time_stamping {
            return Err(TSError::MissingExtension(
                "Certificate does not have timeStamping in ExtendedKeyUsage".to_string(),
            ));
        }

        if !eku_is_critical {
            return Err(TSError::ValidationFailed(
                "ExtendedKeyUsage extension must be marked as critical".to_string(),
            ));
        }

        // Check KeyUsage extension
        if let Some(ku_ext) = cert.key_usage()? {
            if !ku_ext.value.digital_signature() {
                return Err(TSError::ValidationFailed(
                    "Certificate must have digitalSignature in KeyUsage".to_string(),
                ));
            }
        } else {
            return Err(TSError::MissingExtension(
                "Certificate does not have KeyUsage extension".to_string(),
            ));
        }

        Ok(())
    }

    /// Load multiple certificates from PEM data (certificate chain)
    ///
    /// # Arguments
    ///
    /// * `pem_data` - PEM data containing multiple certificates
    ///
    /// # Returns
    ///
    /// Vector of loaded certificates in the order they appear in the file
    pub fn load_cert_chain(pem_data: &[u8]) -> Result<Vec<LoadedCertificate>> {
        let pems = ::pem::parse_many(pem_data)
            .map_err(|e| TSError::Certificate(format!("Failed to parse PEM chain: {}", e)))?;

        let mut certs = Vec::new();
        for pem in pems {
            if pem.tag() == "CERTIFICATE" {
                let der_data = pem.contents().to_vec();
                
                // Validate it's a valid certificate
                let (_, _cert) = X509Certificate::from_der(&der_data)
                    .map_err(|e| TSError::Certificate(format!("Failed to parse certificate: {}", e)))?;
                
                certs.push(LoadedCertificate { der_data });
            }
        }

        if certs.is_empty() {
            return Err(TSError::Certificate(
                "No certificates found in PEM data".to_string(),
            ));
        }

        Ok(certs)
    }

    /// Get certificate subject as a string
    pub fn get_subject_string(cert: &X509Certificate) -> String {
        cert.subject().to_string()
    }

    /// Get certificate issuer as a string
    pub fn get_issuer_string(cert: &X509Certificate) -> String {
        cert.issuer().to_string()
    }

    /// Check if certificate is self-signed
    pub fn is_self_signed(cert: &X509Certificate) -> bool {
        cert.subject() == cert.issuer()
    }

    /// Get certificate serial number as bytes (big-endian, positive)
    pub fn get_serial_number(cert: &X509Certificate) -> Vec<u8> {
        let serial = cert.serial.to_bytes_be();
        // Ensure it's positive (if high bit is set, prepend 0x00)
        if !serial.is_empty() && (serial[0] & 0x80) != 0 {
            let mut padded = vec![0x00];
            padded.extend_from_slice(&serial);
            padded
        } else {
            serial
        }
    }

    /// Extract issuer and serial number from certificate for SignerIdentifier
    /// Returns (issuer_der, serial_number_bytes)
    pub fn extract_issuer_and_serial(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        // Parse the certificate to get issuer and serial
        let (_, cert) = X509Certificate::from_der(cert_der)
            .map_err(|e| TSError::Certificate(format!("Failed to parse certificate: {}", e)))?;
        
        // Get serial number
        let serial = Self::get_serial_number(&cert);
        
        // For issuer, we need to extract the raw DER from the certificate
        // The issuer is located in the TBSCertificate structure
        // We'll use x509-parser's tbs_certificate.raw field which contains the raw DER
        let issuer_der = cert.tbs_certificate.issuer.as_raw().to_vec();
        
        Ok((issuer_der, serial))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eku_oid_constant() {
        // Verify the timeStamping OID is correct
        assert_eq!(EKU_TIME_STAMPING_OID, "1.3.6.1.5.5.7.3.8");
    }

    #[test]
    fn test_load_cert_invalid_data() {
        // Test with invalid certificate data
        let result = CertificateLoader::load_cert(b"invalid certificate data");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_key_invalid_pem() {
        // Test with invalid PEM data
        let result = CertificateLoader::load_private_key(b"invalid key data");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_key_pkcs8_rejected() {
        // Test that PKCS#8 format is rejected by checking the PEM tag
        // We use a valid PEM structure with PKCS#8 tag but dummy content
        let pkcs8_key = b"-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAKRqGlmJRVHPFqJv
-----END PRIVATE KEY-----";
        
        let result = CertificateLoader::load_private_key(pkcs8_key);
        
        // Should fail because it's PKCS#8 format
        assert!(result.is_err(), "PKCS#8 key should be rejected");
        
        // The error should be about PKCS#8 format
        if let Err(TSError::PrivateKey(msg)) = result {
            assert!(
                msg.contains("PKCS#8") || msg.contains("PRIVATE KEY"),
                "Error should mention PKCS#8 or PRIVATE KEY tag, got: {}",
                msg
            );
        } else {
            panic!("Expected PrivateKey error");
        }
    }


    #[test]
    fn test_load_cert_chain_empty() {
        // Test with data containing no certificates
        let result = CertificateLoader::load_cert_chain(b"no certificates here");
        assert!(result.is_err());
    }

    // Note: Full integration tests with real certificates will be in integration tests
    // These unit tests focus on error handling and edge cases
}
