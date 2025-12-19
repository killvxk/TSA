//! Microsoft Authenticode Timestamp Support
//!
//! This module provides functionality for generating Microsoft Authenticode
//! timestamp responses. Authenticode uses a simplified CMS SignedData structure
//! compared to RFC 3161.
//!
//! ## Key Differences from RFC 3161
//!
//! - Request format: Base64-encoded ASN.1 (not DER)
//! - Response format: Base64-encoded CMS SignedData (not TimeStampResponse)
//! - SignedAttributes: Only contentType and signingTime (no messageDigest or signingCertificateV2)
//! - contentType: id-data (1.2.840.113549.1.7.1) instead of id-smime-ct-TSTInfo

use crate::cert::LoadedCertificate;
use crate::cms_builder::SignedDataBuilder;
use crate::error::{Result, TSError};
use crate::types::HashAlgorithm;

use chrono::{DateTime, Utc};
use der::asn1::{AnyRef, ObjectIdentifier, OctetString, UtcTime};
use der::{Decode, Encode, Tagged};
use rsa::RsaPrivateKey;

/// Authenticode timestamp responder
pub struct AuthenticodeResponder {
    cert: LoadedCertificate,
    cert_chain: Vec<LoadedCertificate>,
    private_key: RsaPrivateKey,
    hash_algorithm: HashAlgorithm,
}

impl AuthenticodeResponder {
    /// Create a new Authenticode responder
    pub fn new(
        cert: LoadedCertificate,
        cert_chain: Vec<LoadedCertificate>,
        private_key: RsaPrivateKey,
        hash_algorithm: HashAlgorithm,
    ) -> Self {
        Self {
            cert,
            cert_chain,
            private_key,
            hash_algorithm,
        }
    }

    /// Parse Authenticode request (Base64 -> ASN.1)
    ///
    /// The request is Base64-encoded with possible non-printable characters
    /// that need to be filtered out first.
    pub fn parse_request(data: &[u8]) -> Result<Vec<u8>> {
        // Filter out non-printable characters (< 32)
        let filtered: Vec<u8> = data.iter()
            .filter(|&&b| b >= 32)
            .copied()
            .collect();

        // Decode Base64
        use base64::{Engine as _, engine::general_purpose};
        let decoded = general_purpose::STANDARD.decode(&filtered)
            .map_err(|e| TSError::Base64(e))?;

        tracing::debug!(
            original_len = data.len(),
            filtered_len = filtered.len(),
            decoded_len = decoded.len(),
            "Parsed Authenticode request"
        );

        Ok(decoded)
    }

    /// Try to detect hash algorithm from an Authenticode request.
    /// Returns None when the request doesn't carry algorithm info.
    pub fn detect_hash_algorithm(request_data: &[u8]) -> Result<Option<HashAlgorithm>> {
        let asn1_data = Self::parse_request(request_data)?;
        Self::detect_hash_algorithm_from_der(&asn1_data)
    }

    fn detect_hash_algorithm_from_der(asn1_data: &[u8]) -> Result<Option<HashAlgorithm>> {
        use der::SliceReader;

        let mut reader = SliceReader::new(asn1_data)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to create reader: {}", e)))?;

        let outer = AnyRef::decode(&mut reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse outer: {}", e)))?;

        if outer.tag().octet() != 0x30 {
            return Ok(None);
        }

        let mut inner_reader = SliceReader::new(outer.value())
            .map_err(|e| TSError::Asn1Parse(format!("Failed to read inner: {}", e)))?;

        let oid = match ObjectIdentifier::decode(&mut inner_reader) {
            Ok(oid) => oid,
            Err(_) => return Ok(None),
        };

        let oid_str = oid.to_string();

        // ContentInfo with signedData
        if oid_str == "1.2.840.113549.1.7.2" {
            let content_tagged = AnyRef::decode(&mut inner_reader)
                .map_err(|e| TSError::Asn1Parse(format!("Failed to parse content tag: {}", e)))?;

            let mut content_reader = SliceReader::new(content_tagged.value())
                .map_err(|e| TSError::Asn1Parse(format!("Failed to read content: {}", e)))?;

            let signed_data = AnyRef::decode(&mut content_reader)
                .map_err(|e| TSError::Asn1Parse(format!("Failed to parse SignedData: {}", e)))?;

            if signed_data.tag().octet() != 0x30 {
                return Ok(None);
            }

            let mut sd_reader = SliceReader::new(signed_data.value())
                .map_err(|e| TSError::Asn1Parse(format!("Failed to read SignedData: {}", e)))?;

            // Skip version
            let _ = AnyRef::decode(&mut sd_reader)
                .map_err(|e| TSError::Asn1Parse(format!("Failed to parse version: {}", e)))?;

            // DigestAlgorithms SET OF
            let digest_set = AnyRef::decode(&mut sd_reader)
                .map_err(|e| TSError::Asn1Parse(format!("Failed to parse digestAlgorithms: {}", e)))?;

            if digest_set.tag().octet() != 0x31 {
                return Ok(None);
            }

            let mut set_reader = SliceReader::new(digest_set.value())
                .map_err(|e| TSError::Asn1Parse(format!("Failed to read digestAlgorithms: {}", e)))?;

            let alg_seq = AnyRef::decode(&mut set_reader)
                .map_err(|e| TSError::Asn1Parse(format!("Failed to parse AlgorithmIdentifier: {}", e)))?;

            if alg_seq.tag().octet() != 0x30 {
                return Ok(None);
            }

            let mut alg_reader = SliceReader::new(alg_seq.value())
                .map_err(|e| TSError::Asn1Parse(format!("Failed to read AlgorithmIdentifier: {}", e)))?;

            let alg_oid = ObjectIdentifier::decode(&mut alg_reader)
                .map_err(|e| TSError::Asn1Parse(format!("Failed to parse algorithm OID: {}", e)))?;

            return Ok(match alg_oid.to_string().as_str() {
                "1.3.14.3.2.26" => Some(HashAlgorithm::SHA1),
                "2.16.840.1.101.3.4.2.1" => Some(HashAlgorithm::SHA256),
                _ => None,
            });
        }

        // Authenticode /t request: no hash info in request
        if oid_str == "1.3.6.1.4.1.311.3.2.1" {
            return Ok(None);
        }

        Ok(None)
    }

    /// Extract signature value (encryptedDigest) from Authenticode timestamp request
    ///
    /// The Authenticode timestamp request format is:
    /// ```asn1
    /// TimeStampRequest ::= SEQUENCE {
    ///    countersignatureType OBJECT IDENTIFIER,  -- OID 1.3.6.1.4.1.311.3.2.1
    ///    attributes Attributes OPTIONAL,
    ///    content  ContentInfo  -- ContentType=Data(1.2.840.113549.1.7.1), content=encryptedDigest
    /// }
    /// ```
    pub fn extract_signature_value(asn1_data: &[u8]) -> Result<Vec<u8>> {
        use der::SliceReader;

        // Hex dump first 64 bytes for debug
        let hex_dump: String = asn1_data[..std::cmp::min(64, asn1_data.len())]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");

        tracing::info!(
            data_len = asn1_data.len(),
            hex_dump = %hex_dump,
            "Parsing Authenticode TimeStampRequest"
        );

        // Parse the outer SEQUENCE (TimeStampRequest)
        let mut reader = SliceReader::new(asn1_data)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to create reader: {}", e)))?;

        let outer = der::asn1::AnyRef::decode(&mut reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse outer SEQUENCE: {}", e)))?;

        if outer.tag().octet() != 0x30 {
            return Err(TSError::Asn1Parse("Expected SEQUENCE for TimeStampRequest".to_string()));
        }

        let mut inner_reader = SliceReader::new(outer.value())
            .map_err(|e| TSError::Asn1Parse(format!("Failed to read inner: {}", e)))?;

        // 1. Parse countersignatureType OID (should be 1.3.6.1.4.1.311.3.2.1)
        let oid = ObjectIdentifier::decode(&mut inner_reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse OID: {}", e)))?;

        tracing::info!(oid = %oid, "Parsed OID from request");

        let expected_oid = "1.3.6.1.4.1.311.3.2.1";
        if oid.to_string() != expected_oid {
            tracing::warn!(
                expected = expected_oid,
                actual = oid.to_string(),
                "Unexpected countersignature OID"
            );
        }

        // 2. Skip optional attributes (if present)
        // 3. Parse ContentInfo
        let content_info = der::asn1::AnyRef::decode(&mut inner_reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse ContentInfo: {}", e)))?;

        tracing::info!(
            tag = format!("0x{:02x}", content_info.tag().octet()),
            value_len = content_info.value().len(),
            "Parsed ContentInfo"
        );

        // ContentInfo is a SEQUENCE { contentType OID, content [0] EXPLICIT ANY }
        let mut ci_reader = SliceReader::new(content_info.value())
            .map_err(|e| TSError::Asn1Parse(format!("Failed to read ContentInfo: {}", e)))?;

        // Parse contentType OID (should be id-data: 1.2.840.113549.1.7.1)
        let _content_type = ObjectIdentifier::decode(&mut ci_reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse contentType: {}", e)))?;

        // Parse content [0] EXPLICIT
        let content_tagged = der::asn1::AnyRef::decode(&mut ci_reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse content tag: {}", e)))?;

        // The content is [0] EXPLICIT OCTET STRING containing the signature
        let mut content_reader = SliceReader::new(content_tagged.value())
            .map_err(|e| TSError::Asn1Parse(format!("Failed to read content: {}", e)))?;

        let signature_octet = OctetString::decode(&mut content_reader)
            .map_err(|e| TSError::Asn1Parse(format!("Failed to parse signature OCTET STRING: {}", e)))?;

        let signature = signature_octet.as_bytes().to_vec();

        tracing::debug!(
            signature_len = signature.len(),
            "Extracted signature from TimeStampRequest"
        );

        Ok(signature)
    }

    /// Extract message digest from Authenticode request (legacy format)
    ///
    /// This is kept for compatibility but the main extraction is now done
    /// via extract_signature_value for the `/t` protocol.
    pub fn extract_message_digest(asn1_data: &[u8]) -> Result<Vec<u8>> {
        // For `/t` protocol, the "digest" is actually the signature value
        Self::extract_signature_value(asn1_data)
    }

    /// Build SignedAttributes for Authenticode timestamp
    ///
    /// Authenticode timestamp SignedAttributes include (in OID order):
    /// - contentType (1.2.840.113549.1.9.3) = id-data (1.2.840.113549.1.7.1)
    /// - messageDigest (1.2.840.113549.1.9.4) = hash of the signature value
    /// - signingTime (1.2.840.113549.1.9.5)
    fn build_authenticode_signed_attributes(
        &self,
        signature_value: &[u8],
        sign_time: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        use sha1::Sha1;
        use sha2::Sha256;

        // OIDs for CMS attributes (must be in ascending OID order)
        let content_type_oid = ObjectIdentifier::new("1.2.840.113549.1.9.3")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        let message_digest_oid = ObjectIdentifier::new("1.2.840.113549.1.9.4")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        let signing_time_oid = ObjectIdentifier::new("1.2.840.113549.1.9.5")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;

        // For Authenticode, contentType is id-data
        let data_oid = ObjectIdentifier::new("1.2.840.113549.1.7.1")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;

        let mut attributes = Vec::new();

        // Attribute 1: contentType (OID: 1.2.840.113549.1.9.3)
        attributes.push(self.build_single_attribute(&content_type_oid, &data_oid.to_der()?)?);

        // Attribute 2: messageDigest (OID: 1.2.840.113549.1.9.4)
        // Hash the signature value from the client
        let digest = match self.hash_algorithm {
            HashAlgorithm::SHA1 => {
                use sha1::Digest;
                Sha1::digest(signature_value).to_vec()
            }
            HashAlgorithm::SHA256 => {
                use sha2::Digest;
                Sha256::digest(signature_value).to_vec()
            }
        };
        let digest_octet = OctetString::new(digest)?;
        attributes.push(self.build_single_attribute(&message_digest_oid, &digest_octet.to_der()?)?);

        // Attribute 3: signingTime (OID: 1.2.840.113549.1.9.5)
        let time_der = UtcTime::from_unix_duration(
            std::time::Duration::from_secs(sign_time.timestamp() as u64)
        ).map_err(|e| TSError::Other(format!("Invalid time: {}", e)))?
        .to_der()?;
        attributes.push(self.build_single_attribute(&signing_time_oid, &time_der)?);

        // Build SET OF Attribute (DER sorted)
        let mut attrs_der = Vec::new();
        attrs_der.push(0x31); // SET tag

        // Calculate total length
        attributes.sort();
        let total_len: usize = attributes.iter().map(|a| a.len()).sum();
        self.encode_length(&mut attrs_der, total_len)?;

        // Add all attributes
        for attr in attributes {
            attrs_der.extend_from_slice(&attr);
        }

        Ok(attrs_der)
    }

    /// Build a single attribute
    fn build_single_attribute(&self, attr_type: &ObjectIdentifier, attr_value: &[u8]) -> Result<Vec<u8>> {
        let mut attr = Vec::new();

        // SEQUENCE
        attr.push(0x30);

        let mut content = Vec::new();

        // Attribute type (OID)
        content.extend_from_slice(&attr_type.to_der()?);

        // Attribute values (SET OF)
        content.push(0x31); // SET
        self.encode_length(&mut content, attr_value.len())?;
        content.extend_from_slice(attr_value);

        // Encode SEQUENCE length
        self.encode_length(&mut attr, content.len())?;
        attr.extend_from_slice(&content);

        Ok(attr)
    }

    /// Encode DER length
    fn encode_length(&self, output: &mut Vec<u8>, length: usize) -> Result<()> {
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

    /// Build SignerInfo for Authenticode timestamp
    ///
    /// The signature_value is the client's encryptedDigest that we're timestamping.
    fn build_authenticode_signer_info(
        &self,
        signature_value: &[u8],
        sign_time: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        use crate::cert::CertificateLoader;
        use rsa::Pkcs1v15Sign;

        let cert_der = self.cert.der_data();
        let (issuer_der, serial) = CertificateLoader::extract_issuer_and_serial(cert_der)?;

        let mut signer_info = Vec::new();

        // SEQUENCE tag
        signer_info.push(0x30);

        let mut content_bytes = Vec::new();

        // 1. Version (v1 = 1)
        content_bytes.extend_from_slice(&[0x02, 0x01, 0x01]); // INTEGER 1

        // 2. SignerIdentifier (IssuerAndSerialNumber)
        self.encode_issuer_and_serial(&mut content_bytes, &issuer_der, &serial)?;

        // 3. DigestAlgorithm
        self.encode_algorithm_identifier(&mut content_bytes, self.hash_algorithm)?;

        // 4. SignedAttributes [0] IMPLICIT
        let signed_attrs_for_signing = self.build_authenticode_signed_attributes(signature_value, sign_time)?;

        // Build attributes content without SET tag for encoding in SignerInfo
        let signed_attrs_content = self.build_signed_attributes_content(&signed_attrs_for_signing)?;

        content_bytes.push(0xA0); // Context-specific [0] IMPLICIT
        self.encode_length(&mut content_bytes, signed_attrs_content.len())?;
        content_bytes.extend_from_slice(&signed_attrs_content);

        // 5. SignatureAlgorithm
        let sig_alg = self.encode_signature_algorithm()?;
        content_bytes.extend_from_slice(&sig_alg);

        // 6. Signature (sign the attributes with SET tag)
        // Same approach as RFC 3161: hash the attributes, build DigestInfo, use new_unprefixed()
        let digest = match self.hash_algorithm {
            HashAlgorithm::SHA1 => {
                use sha1::Digest;
                use sha1::Sha1;
                Sha1::digest(&signed_attrs_for_signing).to_vec()
            }
            HashAlgorithm::SHA256 => {
                use sha2::Digest;
                use sha2::Sha256;
                Sha256::digest(&signed_attrs_for_signing).to_vec()
            }
        };

        // Create DigestInfo structure (same as cms_builder.rs)
        let mut digest_info = Vec::new();
        digest_info.push(0x30); // SEQUENCE

        let mut di_content = Vec::new();

        // Algorithm identifier SEQUENCE
        let oid = ObjectIdentifier::new(self.hash_algorithm.oid())
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        di_content.extend_from_slice(&oid.to_der()?);
        di_content.extend_from_slice(&[0x05, 0x00]); // NULL parameters

        let mut alg_id = Vec::new();
        alg_id.push(0x30); // SEQUENCE
        self.encode_length(&mut alg_id, di_content.len())?;
        alg_id.extend_from_slice(&di_content);

        // Digest value
        let digest_octets = OctetString::new(digest)?;

        // Combine into DigestInfo
        let mut di_full = Vec::new();
        di_full.extend_from_slice(&alg_id);
        di_full.extend_from_slice(&digest_octets.to_der()?);

        self.encode_length(&mut digest_info, di_full.len())?;
        digest_info.extend_from_slice(&di_full);

        // Sign the DigestInfo using RSA PKCS#1 v1.5
        let signature = self.private_key
            .sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
            .map_err(|e| TSError::SignatureFailed(format!("RSA signing failed: {}", e)))?;

        content_bytes.push(0x04); // OCTET STRING
        self.encode_length(&mut content_bytes, signature.len())?;
        content_bytes.extend_from_slice(&signature);

        // Encode SEQUENCE length
        self.encode_length(&mut signer_info, content_bytes.len())?;
        signer_info.extend_from_slice(&content_bytes);

        Ok(signer_info)
    }

    /// Build signed attributes content without the SET tag
    fn build_signed_attributes_content(&self, attrs_with_set: &[u8]) -> Result<Vec<u8>> {
        if attrs_with_set.is_empty() {
            return Err(TSError::Other("Empty attributes".to_string()));
        }

        let tag = attrs_with_set[0];
        if tag != 0x31 {
            return Err(TSError::Other(format!("Expected SET tag (0x31), got 0x{:02X}", tag)));
        }

        // Parse the length to find where content starts
        let len_byte = attrs_with_set[1];
        let content_start = if len_byte < 0x80 {
            2 // tag + 1-byte length
        } else if len_byte == 0x81 {
            3 // tag + 0x81 + 1-byte length
        } else if len_byte == 0x82 {
            4 // tag + 0x82 + 2-byte length
        } else {
            return Err(TSError::Other("Unsupported length encoding".to_string()));
        };

        Ok(attrs_with_set[content_start..].to_vec())
    }

    /// Encode IssuerAndSerialNumber
    fn encode_issuer_and_serial(
        &self,
        output: &mut Vec<u8>,
        issuer_der: &[u8],
        serial: &[u8],
    ) -> Result<()> {
        output.push(0x30); // SEQUENCE

        let mut content = Vec::new();

        // Issuer (already in DER format)
        content.extend_from_slice(issuer_der);

        // Serial number (INTEGER)
        content.push(0x02); // INTEGER tag
        self.encode_length(&mut content, serial.len())?;
        content.extend_from_slice(serial);

        self.encode_length(output, content.len())?;
        output.extend_from_slice(&content);

        Ok(())
    }

    /// Encode AlgorithmIdentifier for digest algorithm
    fn encode_algorithm_identifier(
        &self,
        output: &mut Vec<u8>,
        hash_alg: HashAlgorithm,
    ) -> Result<()> {
        output.push(0x30); // SEQUENCE

        let mut content = Vec::new();

        // Algorithm OID
        let oid = ObjectIdentifier::new(hash_alg.oid())
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        content.extend_from_slice(&oid.to_der()?);

        // Parameters (NULL for hash algorithms)
        content.extend_from_slice(&[0x05, 0x00]); // NULL

        self.encode_length(output, content.len())?;
        output.extend_from_slice(&content);

        Ok(())
    }

    /// Encode signature algorithm (RSA with hash)
    fn encode_signature_algorithm(&self) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        output.push(0x30); // SEQUENCE

        let mut content = Vec::new();

        // Signature algorithm OID
        let sig_oid = match self.hash_algorithm {
            HashAlgorithm::SHA1 => "1.2.840.113549.1.1.5",   // sha1WithRSAEncryption
            HashAlgorithm::SHA256 => "1.2.840.113549.1.1.11", // sha256WithRSAEncryption
        };

        let oid = ObjectIdentifier::new(sig_oid)
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        content.extend_from_slice(&oid.to_der()?);

        // Parameters (NULL)
        content.extend_from_slice(&[0x05, 0x00]); // NULL

        self.encode_length(&mut output, content.len())?;
        output.extend_from_slice(&content);

        Ok(output)
    }

    /// Generate CMS SignedData for Authenticode timestamp
    ///
    /// The signature_value is the client's encryptedDigest that we're timestamping.
    pub fn generate_signed_data(
        &self,
        signature_value: &[u8],
        sign_time: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        // Build SignerInfo (countersignature over the client's signature)
        let signer_info = self.build_authenticode_signer_info(signature_value, sign_time)?;

        // Build SignedData
        // For Authenticode timestamp, the encapsulated content is the signature value
        let content_type = ObjectIdentifier::new("1.2.840.113549.1.7.1") // id-data
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;

        let mut builder = SignedDataBuilder::new(
            signature_value.to_vec(),
            content_type,
            self.hash_algorithm,
        );

        // Authenticode countersignatures use version 1
        // (RFC 5652: when encapContentInfo eContentType is id-data and SignerInfos are v1)
        builder.set_version(1);
        builder.add_certificates(self.cert_chain.clone());
        builder.set_signer_info(signer_info);

        builder.build()
    }

    /// Generate complete Authenticode response (Base64 encoded)
    ///
    /// For Authenticode `/t` protocol:
    /// 1. Client sends the encryptedDigest (signature value) from SignerInfo
    /// 2. TSA creates a countersignature over this value
    /// 3. Response is Base64-encoded CMS SignedData
    pub fn generate_response(
        &self,
        request_data: &[u8],
        sign_time: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        // Parse request (Base64 decode)
        let asn1_data = Self::parse_request(request_data)?;

        // Extract signature value (encryptedDigest from client's SignerInfo)
        let signature_value = Self::extract_signature_value(&asn1_data)?;

        // Log first 32 bytes of signature for debugging
        let sig_hex: String = signature_value[..std::cmp::min(32, signature_value.len())]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join("");

        tracing::info!(
            signature_len = signature_value.len(),
            signature_prefix = %sig_hex,
            algorithm = %self.hash_algorithm,
            time = %sign_time,
            "Generating Authenticode timestamp response"
        );

        // Generate CMS SignedData countersignature
        let signed_data = self.generate_signed_data(&signature_value, sign_time)?;

        tracing::debug!(
            signed_data_len = signed_data.len(),
            "Generated SignedData"
        );

        // Base64 encode the response
        use base64::{engine::general_purpose, Engine as _};
        let base64_response = general_purpose::STANDARD.encode(&signed_data);

        Ok(base64_response.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_request_with_non_printable() {
        // Simulate request with non-printable characters
        let mut request = Vec::new();
        request.push(10); // Non-printable
        request.extend_from_slice(b"SGVsbG8="); // "Hello" in Base64
        request.push(13); // Non-printable

        let result = AuthenticodeResponder::parse_request(&request);
        assert!(result.is_ok());
        let decoded = result.unwrap();
        assert_eq!(decoded, b"Hello");
    }

    #[test]
    fn test_parse_request_invalid_base64() {
        let request = b"Invalid!!!Base64";
        let result = AuthenticodeResponder::parse_request(request);
        assert!(result.is_err());
    }

    // Note: More comprehensive tests with real certificates are in integration tests
}
