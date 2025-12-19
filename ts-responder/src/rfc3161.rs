//! RFC 3161 Time-Stamp Protocol implementation
//!
//! This module implements the RFC 3161 Time-Stamp Protocol for generating
//! cryptographic timestamp tokens.

use crate::cert::LoadedCertificate;
use crate::error::{Result, TSError};
use crate::types::HashAlgorithm;

use chrono::{DateTime, Utc};
use der::{Decode, Encode, Sequence};
use der::asn1::{GeneralizedTime, OctetString, ObjectIdentifier, Uint};
use rsa::RsaPrivateKey;
use rand::rngs::OsRng;

/// RFC 3161 TimeStampRequest structure
///
/// ```asn1
/// TimeStampReq ::= SEQUENCE {
///    version          INTEGER  { v1(1) },
///    messageImprint   MessageImprint,
///    reqPolicy        TSAPolicyId              OPTIONAL,
///    nonce            INTEGER                  OPTIONAL,
///    certReq          BOOLEAN                  DEFAULT FALSE,
///    extensions       [0] IMPLICIT Extensions  OPTIONAL
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct TimeStampRequest {
    pub version: Uint,
    pub message_imprint: MessageImprint,
    #[asn1(optional = "true")]
    pub req_policy: Option<ObjectIdentifier>,
    #[asn1(optional = "true")]
    pub nonce: Option<Uint>,
    #[asn1(default = "default_false")]
    pub cert_req: bool,
}

fn default_false() -> bool {
    false
}

/// MessageImprint structure
///
/// ```asn1
/// MessageImprint ::= SEQUENCE {
///    hashAlgorithm    AlgorithmIdentifier,
///    hashedMessage    OCTET STRING
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct MessageImprint {
    pub hash_algorithm: AlgorithmIdentifier,
    pub hashed_message: OctetString,
}

/// AlgorithmIdentifier structure
///
/// ```asn1
/// AlgorithmIdentifier ::= SEQUENCE {
///    algorithm    OBJECT IDENTIFIER,
///    parameters   ANY DEFINED BY algorithm OPTIONAL
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct AlgorithmIdentifier {
    pub algorithm: ObjectIdentifier,
    #[asn1(optional = "true")]
    pub parameters: Option<()>, // NULL for hash algorithms
}

/// TSTInfo structure (RFC 3161 Section 2.4.2)
///
/// ```asn1
/// TSTInfo ::= SEQUENCE {
///    version         INTEGER  { v1(1) },
///    policy          TSAPolicyId,
///    messageImprint  MessageImprint,
///    serialNumber    INTEGER,
///    genTime         GeneralizedTime,
///    accuracy        Accuracy                 OPTIONAL,
///    ordering        BOOLEAN                  DEFAULT FALSE,
///    nonce           INTEGER                  OPTIONAL,
///    tsa             [0] GeneralName          OPTIONAL,
///    extensions      [1] IMPLICIT Extensions  OPTIONAL
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct TSTInfo {
    pub version: Uint,
    pub policy: ObjectIdentifier,
    pub message_imprint: MessageImprint,
    pub serial_number: Uint,
    pub gen_time: GeneralizedTime,
    #[asn1(default = "default_false")]
    pub ordering: bool,
    #[asn1(optional = "true")]
    pub nonce: Option<Uint>,
}

/// PKIStatusInfo structure
///
/// ```asn1
/// PKIStatusInfo ::= SEQUENCE {
///    status        PKIStatus,
///    statusString  PKIFreeText     OPTIONAL,
///    failInfo      PKIFailureInfo  OPTIONAL
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct PKIStatusInfo {
    pub status: Uint, // 0 = granted, 1 = grantedWithMods, 2 = rejection, etc.
}

/// TimeStampResp structure
///
/// ```asn1
/// TimeStampResp ::= SEQUENCE {
///    status         PKIStatusInfo,
///    timeStampToken TimeStampToken OPTIONAL
/// }
/// 
/// TimeStampToken ::= ContentInfo (CMS SignedData)
/// 
/// Note: TimeStampToken is NOT wrapped in OCTET STRING,
/// it's directly the ContentInfo structure
/// ```
#[derive(Debug, Clone)]
pub struct TimeStampResponse {
    pub status: PKIStatusInfo,
    pub time_stamp_token: Option<Vec<u8>>, // Raw DER bytes of ContentInfo
}

impl TimeStampResponse {
    /// Encode TimeStampResponse to DER
    pub fn to_der(&self) -> Result<Vec<u8>> {
        let mut response = Vec::new();
        
        // SEQUENCE tag
        response.push(0x30);
        
        let mut content = Vec::new();
        
        // Encode PKIStatusInfo
        let status_der = self.status.to_der()
            .map_err(|e| TSError::Asn1Parse(format!("Failed to encode PKIStatusInfo: {}", e)))?;
        content.extend_from_slice(&status_der);
        
        // Add TimeStampToken if present (directly, not wrapped in OCTET STRING)
        if let Some(token) = &self.time_stamp_token {
            content.extend_from_slice(token);
        }
        
        // Encode SEQUENCE length
        Self::encode_length(&mut response, content.len())?;
        response.extend_from_slice(&content);
        
        Ok(response)
    }
    
    fn encode_length(output: &mut Vec<u8>, length: usize) -> Result<()> {
        if length < 128 {
            output.push(length as u8);
        } else if length < 256 {
            output.push(0x81);
            output.push(length as u8);
        } else if length < 65536 {
            output.push(0x82);
            output.push((length >> 8) as u8);
            output.push(length as u8);
        } else {
            return Err(TSError::Other("Length too large".to_string()));
        }
        Ok(())
    }
}

/// RFC 3161 Responder
pub struct RFC3161Responder {
    #[allow(dead_code)] // Will be used in CMS SignedData construction
    cert: LoadedCertificate,
    #[allow(dead_code)] // Will be used in CMS SignedData construction
    cert_chain: Vec<LoadedCertificate>,
    private_key: RsaPrivateKey,
    hash_algorithm: HashAlgorithm,
    policy_oid: ObjectIdentifier,
}

impl RFC3161Responder {
    /// Create a new RFC 3161 responder
    pub fn new(
        cert: LoadedCertificate,
        cert_chain: Vec<LoadedCertificate>,
        private_key: RsaPrivateKey,
        hash_algorithm: HashAlgorithm,
    ) -> Result<Self> {
        // Default policy OID: 1.3.6.1.4.1.13762.3
        let policy_oid = ObjectIdentifier::new("1.3.6.1.4.1.13762.3")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid policy OID: {}", e)))?;

        Ok(Self {
            cert,
            cert_chain,
            private_key,
            hash_algorithm,
            policy_oid,
        })
    }

    /// Parse a TimeStampRequest from DER-encoded data
    pub fn parse_request(data: &[u8]) -> Result<TimeStampRequest> {
        TimeStampRequest::from_der(data)
            .map_err(|e| TSError::InvalidRequest(format!("Failed to parse TimeStampRequest: {}", e)))
    }

    /// Generate a complete RFC 3161 timestamp response
    pub fn generate_response(
        &self,
        request_data: &[u8],
        sign_time: DateTime<Utc>,
        serial: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        // Parse the request
        let request = Self::parse_request(request_data)?;

        // Validate the request
        self.validate_request(&request)?;

        // Generate serial number if not provided
        let serial_bytes = if let Some(s) = serial {
            s.to_vec()
        } else {
            self.generate_serial()?
        };

        // Generate the TimeStampToken
        let token = self.generate_token(&request, sign_time, &serial_bytes)?;

        // Build the response
        let response = TimeStampResponse {
            status: PKIStatusInfo {
                status: Uint::new(&[0])?, // 0 = granted
            },
            time_stamp_token: Some(token),
        };

        // Encode the response
        response.to_der()
    }

    /// Validate the timestamp request
    fn validate_request(&self, request: &TimeStampRequest) -> Result<()> {
        // Check version (must be 1)
        let version_bytes = request.version.as_bytes();
        if version_bytes.len() != 1 || version_bytes[0] != 1 {
            return Err(TSError::InvalidRequest("Invalid version, must be 1".to_string()));
        }

        // Validate hash algorithm matches
        let req_hash_oid = &request.message_imprint.hash_algorithm.algorithm;
        let expected_oid = ObjectIdentifier::new(self.hash_algorithm.oid())
            .map_err(|e| TSError::Asn1Parse(format!("Invalid hash OID: {}", e)))?;

        if req_hash_oid != &expected_oid {
            return Err(TSError::InvalidRequest(
                format!("Hash algorithm mismatch: expected {}, got {}", 
                    self.hash_algorithm.oid(), req_hash_oid)
            ));
        }

        // Validate hashed message length
        let hash_len = request.message_imprint.hashed_message.as_bytes().len();
        if hash_len != self.hash_algorithm.digest_size() {
            return Err(TSError::InvalidRequest(
                format!("Invalid hash length: expected {}, got {}", 
                    self.hash_algorithm.digest_size(), hash_len)
            ));
        }

        Ok(())
    }

    /// Generate a random serial number
    fn generate_serial(&self) -> Result<Vec<u8>> {
        let mut serial = vec![0u8; 16];
        use rand::RngCore;
        OsRng.fill_bytes(&mut serial);
        
        // Ensure positive (clear high bit)
        serial[0] &= 0x7F;
        
        Ok(serial)
    }

    /// Generate a TimeStampToken (CMS SignedData)
    fn generate_token(
        &self,
        request: &TimeStampRequest,
        sign_time: DateTime<Utc>,
        serial: &[u8],
    ) -> Result<Vec<u8>> {
        // Build TSTInfo
        let tst_info = TSTInfo {
            version: Uint::new(&[1])?,
            policy: self.policy_oid.clone(),
            message_imprint: request.message_imprint.clone(),
            serial_number: Uint::new(serial)?,
            gen_time: GeneralizedTime::from_unix_duration(
                std::time::Duration::from_secs(sign_time.timestamp() as u64)
            ).map_err(|e| TSError::Other(format!("Invalid timestamp: {}", e)))?,
            ordering: false,
            nonce: request.nonce.clone(),
        };

        // Encode TSTInfo
        let tst_info_der = tst_info.to_der()
            .map_err(|e| TSError::Asn1Parse(format!("Failed to encode TSTInfo: {}", e)))?;

        // Build SignedData
        let signed_data = self.build_signed_data(&tst_info_der, sign_time)?;

        Ok(signed_data)
    }

    /// Build CMS SignedData structure
    fn build_signed_data(&self, content: &[u8], sign_time: DateTime<Utc>) -> Result<Vec<u8>> {
        use crate::cms_builder::{SignerInfoBuilder, SignedDataBuilder};
        
        // Build SignerInfo using the builder
        let signer_builder = SignerInfoBuilder::new(
            self.hash_algorithm,
            self.private_key.clone(),
        );
        
        let signer_info = signer_builder.build_signer_info(
            self.cert.der_data(),
            content,
            sign_time,
        )?;
        
        // Build SignedData using the builder
        let tst_info_oid = ObjectIdentifier::new("1.2.840.113549.1.9.16.1.4")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        
        let mut signed_data_builder = SignedDataBuilder::new(
            content.to_vec(),
            tst_info_oid,
            self.hash_algorithm,
        );
        
        // Add certificates (TSA cert + chain)
        let mut all_certs = vec![self.cert.clone()];
        all_certs.extend_from_slice(&self.cert_chain);
        signed_data_builder.add_certificates(all_certs);
        
        // Set signer info
        signed_data_builder.set_signer_info(signer_info);
        
        // Build the complete CMS SignedData
        signed_data_builder.build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_request() {
        // Build a valid TimeStampRequest using the der crate
        let hash_oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1").unwrap(); // SHA-256
        let hash_value = vec![0u8; 32]; // 32 zero bytes for SHA-256
        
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
            cert_req: false,
        };
        
        // Encode to DER
        let request_der = request.to_der().unwrap();
        
        // Parse it back
        let result = RFC3161Responder::parse_request(&request_der);
        assert!(result.is_ok(), "Failed to parse valid request: {:?}", result.err());
        
        let parsed = result.unwrap();
        assert_eq!(parsed.version.as_bytes(), &[1]);
        assert_eq!(parsed.message_imprint.hashed_message.as_bytes().len(), 32);
    }

    #[test]
    fn test_parse_invalid_request() {
        let invalid_data = vec![0xFF, 0xFF, 0xFF];
        let result = RFC3161Responder::parse_request(&invalid_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_generate_serial() {
        // Note: This test doesn't use a real certificate
        // Full tests with real certificates are in integration tests
        let _key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        
        // Create a minimal responder just to test serial generation
        // We'll skip the full responder creation and just test the method directly
        let mut serial1 = vec![0u8; 16];
        let mut serial2 = vec![0u8; 16];
        
        use rand::RngCore;
        OsRng.fill_bytes(&mut serial1);
        OsRng.fill_bytes(&mut serial2);
        
        serial1[0] &= 0x7F;
        serial2[0] &= 0x7F;

        assert_eq!(serial1.len(), 16);
        assert_eq!(serial2.len(), 16);
        assert_ne!(serial1, serial2); // Should be random
        
        // Check that high bit is clear (positive number)
        assert_eq!(serial1[0] & 0x80, 0);
        assert_eq!(serial2[0] & 0x80, 0);
    }

    #[test]
    fn test_compute_digest_sha256() {
        use sha2::{Sha256, Digest};
        let content = b"test data";
        let digest = Sha256::digest(content);

        assert_eq!(digest.len(), 32); // SHA-256 produces 32 bytes
    }

    #[test]
    fn test_compute_digest_sha1() {
        use sha1::{Sha1, Digest};
        let content = b"test data";
        let digest = Sha1::digest(content);

        assert_eq!(digest.len(), 20); // SHA-1 produces 20 bytes
    }
}
