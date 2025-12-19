//! CMS (Cryptographic Message Syntax) SignedData builder
//!
//! This module provides utilities for building CMS SignedData structures
//! as required by RFC 3161 for TimeStampToken.

use crate::cert::{LoadedCertificate, CertificateLoader};
use crate::error::{Result, TSError};
use crate::types::HashAlgorithm;

use chrono::{DateTime, Utc};
use der::{Encode, Sequence};
use der::asn1::{OctetString, ObjectIdentifier, SetOfVec, UtcTime};
use rsa::RsaPrivateKey;
use sha1::Sha1;
use sha2::Sha256;

/// CMS Attribute structure
///
/// ```asn1
/// Attribute ::= SEQUENCE {
///    attrType   OBJECT IDENTIFIER,
///    attrValues SET OF AttributeValue
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct Attribute {
    pub attr_type: ObjectIdentifier,
    pub attr_values: SetOfVec<OctetString>,
}

/// CMS SignerInfo structure (simplified)
///
/// ```asn1
/// SignerInfo ::= SEQUENCE {
///    version                   CMSVersion,
///    sid                       SignerIdentifier,
///    digestAlgorithm           DigestAlgorithmIdentifier,
///    signedAttrs         [0]   IMPLICIT SignedAttributes OPTIONAL,
///    signatureAlgorithm        SignatureAlgorithmIdentifier,
///    signature                 SignatureValue,
///    unsignedAttrs       [1]   IMPLICIT UnsignedAttributes OPTIONAL
/// }
/// ```
pub struct SignerInfoBuilder {
    hash_algorithm: HashAlgorithm,
    private_key: RsaPrivateKey,
}

impl SignerInfoBuilder {
    pub fn new(hash_algorithm: HashAlgorithm, private_key: RsaPrivateKey) -> Self {
        Self {
            hash_algorithm,
            private_key,
        }
    }

    /// Build signed attributes (contentType + messageDigest + signingTime + signingCertificateV2)
    /// 
    /// Note: Attributes must be DER-encoded in ascending order by OID
    /// OID order: 1.2.840.113549.1.9.3 < 1.2.840.113549.1.9.4 < 1.2.840.113549.1.9.5 < 1.2.840.113549.1.9.16.2.47
    /// 
    /// Returns the attributes with SET tag (0x31) for signing
    pub fn build_signed_attributes(
        &self,
        content: &[u8],
        sign_time: DateTime<Utc>,
        cert_der: &[u8],
    ) -> Result<Vec<u8>> {
        // OIDs for CMS attributes (in ascending order)
        let content_type_oid = ObjectIdentifier::new("1.2.840.113549.1.9.3")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        let message_digest_oid = ObjectIdentifier::new("1.2.840.113549.1.9.4")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        let signing_time_oid = ObjectIdentifier::new("1.2.840.113549.1.9.5")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        let signing_cert_v2_oid = ObjectIdentifier::new("1.2.840.113549.1.9.16.2.47")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;

        // For RFC 3161, the contentType in SignedAttributes should be id-tst-info
        let tst_info_oid = ObjectIdentifier::new("1.2.840.113549.1.9.16.1.4")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;

        // Compute message digest
        let digest = self.compute_digest(content)?;

        // Build individual attributes
        let mut attributes = Vec::new();

        // Attribute 1: contentType (OID: 1.2.840.113549.1.9.3)
        attributes.push(self.build_single_attribute(&content_type_oid, &tst_info_oid.to_der()?)?);

        // Attribute 2: messageDigest (OID: 1.2.840.113549.1.9.4)
        attributes.push(self.build_single_attribute(&message_digest_oid, &OctetString::new(digest)?.to_der()?)?);

        // Attribute 3: signingTime (OID: 1.2.840.113549.1.9.5)
        let time_der = UtcTime::from_unix_duration(
            std::time::Duration::from_secs(sign_time.timestamp() as u64)
        ).map_err(|e| TSError::Other(format!("Invalid time: {}", e)))?
        .to_der()?;
        attributes.push(self.build_single_attribute(&signing_time_oid, &time_der)?);

        // Attribute 4: signingCertificateV2 (OID: 1.2.840.113549.1.9.16.2.47)
        let signing_cert_v2 = self.build_signing_certificate_v2(cert_der)?;
        attributes.push(self.build_single_attribute(&signing_cert_v2_oid, &signing_cert_v2)?);

        // Build SET OF Attribute
        let mut attrs_der = Vec::new();
        attrs_der.push(0x31); // SET tag
        
        // Calculate total length
        let total_len: usize = attributes.iter().map(|a| a.len()).sum();
        self.encode_length(&mut attrs_der, total_len)?;
        
        // Add all attributes
        for attr in attributes {
            attrs_der.extend_from_slice(&attr);
        }

        Ok(attrs_der)
    }

    /// Build SigningCertificateV2 attribute value (RFC 5035)
    ///
    /// ```asn1
    /// SigningCertificateV2 ::= SEQUENCE {
    ///     certs        SEQUENCE OF ESSCertIDv2,
    ///     policies     SEQUENCE OF PolicyInformation OPTIONAL
    /// }
    ///
    /// ESSCertIDv2 ::= SEQUENCE {
    ///     hashAlgorithm    AlgorithmIdentifier DEFAULT {algorithm id-sha256},
    ///     certHash         Hash,
    ///     issuerSerial     IssuerSerial OPTIONAL
    /// }
    /// ```
    fn build_signing_certificate_v2(&self, cert_der: &[u8]) -> Result<Vec<u8>> {
        // Compute certificate hash
        let cert_hash = self.compute_digest(cert_der)?;
        
        // Build ESSCertIDv2
        let mut ess_cert_id = Vec::new();
        ess_cert_id.push(0x30); // SEQUENCE
        
        let mut ess_content = Vec::new();
        
        // hashAlgorithm (only include if not SHA-256, as it's the default)
        if self.hash_algorithm != HashAlgorithm::SHA256 {
            let mut alg_id = Vec::new();
            alg_id.push(0x30); // SEQUENCE
            let mut alg_content = Vec::new();
            let oid = ObjectIdentifier::new(self.hash_algorithm.oid())
                .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
            alg_content.extend_from_slice(&oid.to_der()?);
            alg_content.extend_from_slice(&[0x05, 0x00]); // NULL
            self.encode_length(&mut alg_id, alg_content.len())?;
            alg_id.extend_from_slice(&alg_content);
            ess_content.extend_from_slice(&alg_id);
        }
        
        // certHash
        let cert_hash_octets = OctetString::new(cert_hash)?;
        ess_content.extend_from_slice(&cert_hash_octets.to_der()?);
        
        // issuerSerial is OPTIONAL - we'll omit it for now
        
        self.encode_length(&mut ess_cert_id, ess_content.len())?;
        ess_cert_id.extend_from_slice(&ess_content);
        
        // Build SigningCertificateV2
        let mut signing_cert_v2 = Vec::new();
        signing_cert_v2.push(0x30); // SEQUENCE
        
        let mut sc_content = Vec::new();
        
        // certs SEQUENCE OF ESSCertIDv2
        sc_content.push(0x30); // SEQUENCE OF
        self.encode_length(&mut sc_content, ess_cert_id.len())?;
        sc_content.extend_from_slice(&ess_cert_id);
        
        // policies is OPTIONAL - we'll omit it
        
        self.encode_length(&mut signing_cert_v2, sc_content.len())?;
        signing_cert_v2.extend_from_slice(&sc_content);
        
        Ok(signing_cert_v2)
    }

    /// Build signed attributes content without the SET tag
    /// This is used for encoding in SignerInfo with [0] IMPLICIT tag
    fn build_signed_attributes_content(
        &self,
        content: &[u8],
        sign_time: DateTime<Utc>,
        cert_der: &[u8],
    ) -> Result<Vec<u8>> {
        // Build the full attributes with SET tag
        let attrs_with_set = self.build_signed_attributes(content, sign_time, cert_der)?;
        
        // Skip the SET tag and length bytes to get just the content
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

    /// Compute digest of content
    fn compute_digest(&self, content: &[u8]) -> Result<Vec<u8>> {
        match self.hash_algorithm {
            HashAlgorithm::SHA1 => {
                use sha1::Digest;
                Ok(Sha1::digest(content).to_vec())
            }
            HashAlgorithm::SHA256 => {
                use sha2::Digest;
                Ok(Sha256::digest(content).to_vec())
            }
        }
    }

    /// Sign the attributes
    /// 
    /// For CMS, we need to:
    /// 1. Hash the SignedAttributes (with SET tag)
    /// 2. Create DigestInfo structure
    /// 3. Sign the DigestInfo using RSA PKCS#1 v1.5
    pub fn sign_attributes(&self, attrs: &[u8]) -> Result<Vec<u8>> {
        use rsa::Pkcs1v15Sign;
        
        // Step 1: Hash the attributes
        let digest = self.compute_digest(attrs)?;
        
        // Step 2: Create DigestInfo
        // DigestInfo ::= SEQUENCE {
        //     digestAlgorithm AlgorithmIdentifier,
        //     digest OCTET STRING
        // }
        let mut digest_info = Vec::new();
        digest_info.push(0x30); // SEQUENCE
        
        let mut di_content = Vec::new();
        
        // Algorithm identifier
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
        
        // Step 3: Sign the DigestInfo using RSA
        let signature = self.private_key
            .sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
            .map_err(|e| TSError::SignatureFailed(format!("RSA signing failed: {}", e)))?;
        
        Ok(signature)
    }

    /// Build complete SignerInfo structure
    ///
    /// ```asn1
    /// SignerInfo ::= SEQUENCE {
    ///    version                   CMSVersion,
    ///    sid                       SignerIdentifier,
    ///    digestAlgorithm           DigestAlgorithmIdentifier,
    ///    signedAttrs         [0]   IMPLICIT SignedAttributes OPTIONAL,
    ///    signatureAlgorithm        SignatureAlgorithmIdentifier,
    ///    signature                 SignatureValue,
    ///    unsignedAttrs       [1]   IMPLICIT UnsignedAttributes OPTIONAL
    /// }
    /// ```
    pub fn build_signer_info(
        &self,
        cert_der: &[u8],
        content: &[u8],
        sign_time: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        let mut signer_info = Vec::new();
        
        // SEQUENCE tag
        signer_info.push(0x30);
        
        let mut content_bytes = Vec::new();
        
        // 1. Version (v1 = 1)
        content_bytes.extend_from_slice(&[0x02, 0x01, 0x01]); // INTEGER 1
        
        // 2. SignerIdentifier (IssuerAndSerialNumber)
        let (issuer_der, serial) = CertificateLoader::extract_issuer_and_serial(cert_der)?;
        self.encode_issuer_and_serial(&mut content_bytes, &issuer_der, &serial)?;
        
        // 3. DigestAlgorithm
        self.encode_algorithm_identifier(&mut content_bytes, self.hash_algorithm)?;
        
        // 4. SignedAttributes [0] IMPLICIT
        // Build attributes with SET tag for signing (includes cert_der for signingCertificateV2)
        let signed_attrs_for_signing = self.build_signed_attributes(content, sign_time, cert_der)?;
        
        // Build attributes content without SET tag for encoding in SignerInfo
        let signed_attrs_content = self.build_signed_attributes_content(content, sign_time, cert_der)?;
        
        content_bytes.push(0xA0); // Context-specific [0] IMPLICIT
        self.encode_length(&mut content_bytes, signed_attrs_content.len())?;
        content_bytes.extend_from_slice(&signed_attrs_content);
        
        // 5. SignatureAlgorithm
        let sig_alg = self.encode_signature_algorithm()?;
        content_bytes.extend_from_slice(&sig_alg);
        
        // 6. Signature (sign the attributes with SET tag)
        let signature = self.sign_attributes(&signed_attrs_for_signing)?;
        content_bytes.push(0x04); // OCTET STRING
        self.encode_length(&mut content_bytes, signature.len())?;
        content_bytes.extend_from_slice(&signature);
        
        // Encode SEQUENCE length
        self.encode_length(&mut signer_info, content_bytes.len())?;
        signer_info.extend_from_slice(&content_bytes);
        
        Ok(signer_info)
    }

    /// Encode IssuerAndSerialNumber
    ///
    /// ```asn1
    /// IssuerAndSerialNumber ::= SEQUENCE {
    ///    issuer Name,
    ///    serialNumber CertificateSerialNumber
    /// }
    /// ```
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
}

/// CMS SignedData builder
pub struct SignedDataBuilder {
    content: Vec<u8>,
    content_type: ObjectIdentifier,
    certificates: Vec<LoadedCertificate>,
    signer_info: Vec<u8>,
    hash_algorithm: HashAlgorithm,
    version: u8,
}

impl SignedDataBuilder {
    pub fn new(content: Vec<u8>, content_type: ObjectIdentifier, hash_algorithm: HashAlgorithm) -> Self {
        Self {
            content,
            content_type,
            certificates: Vec::new(),
            signer_info: Vec::new(),
            hash_algorithm,
            version: 3, // Default to v3 for RFC 3161
        }
    }

    /// Set the SignedData version (1 for Authenticode, 3 for RFC 3161)
    pub fn set_version(&mut self, version: u8) {
        self.version = version;
    }

    pub fn add_certificates(&mut self, certs: Vec<LoadedCertificate>) {
        self.certificates = certs;
    }

    pub fn set_signer_info(&mut self, signer_info: Vec<u8>) {
        self.signer_info = signer_info;
    }

    /// Build the complete CMS SignedData structure
    ///
    /// ```asn1
    /// SignedData ::= SEQUENCE {
    ///    version          CMSVersion,
    ///    digestAlgorithms DigestAlgorithmIdentifiers,
    ///    encapContentInfo EncapsulatedContentInfo,
    ///    certificates     [0] IMPLICIT CertificateSet OPTIONAL,
    ///    crls             [1] IMPLICIT RevocationInfoChoices OPTIONAL,
    ///    signerInfos      SignerInfos
    /// }
    /// ```
    pub fn build(&self) -> Result<Vec<u8>> {
        let mut signed_data = Vec::new();

        // SEQUENCE tag
        signed_data.push(0x30);
        
        let mut content = Vec::new();

        // Version
        content.extend_from_slice(&[0x02, 0x01, self.version]);

        // DigestAlgorithms (SET OF AlgorithmIdentifier)
        self.encode_digest_algorithms(&mut content)?;

        // EncapContentInfo
        self.encode_encap_content_info(&mut content)?;

        // Certificates [0] IMPLICIT
        if !self.certificates.is_empty() {
            self.encode_certificates(&mut content)?;
        }

        // SignerInfos (SET OF SignerInfo)
        content.push(0x31); // SET
        self.encode_length(&mut content, self.signer_info.len())?;
        content.extend_from_slice(&self.signer_info);

        // Encode SEQUENCE length
        self.encode_length(&mut signed_data, content.len())?;
        signed_data.extend_from_slice(&content);

        // Wrap in ContentInfo
        self.wrap_in_content_info(signed_data)
    }

    /// Encode DigestAlgorithms SET
    fn encode_digest_algorithms(&self, output: &mut Vec<u8>) -> Result<()> {
        // SET OF AlgorithmIdentifier
        output.push(0x31); // SET
        
        let mut content = Vec::new();
        
        // Add the hash algorithm
        content.push(0x30); // SEQUENCE (AlgorithmIdentifier)
        let mut alg_content = Vec::new();
        
        // Algorithm OID
        let oid = ObjectIdentifier::new(self.hash_algorithm.oid())
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        alg_content.extend_from_slice(&oid.to_der()?);
        
        // Parameters (NULL for hash algorithms)
        alg_content.extend_from_slice(&[0x05, 0x00]); // NULL
        
        self.encode_length(&mut content, alg_content.len())?;
        content.extend_from_slice(&alg_content);
        
        self.encode_length(output, content.len())?;
        output.extend_from_slice(&content);
        
        Ok(())
    }

    fn encode_encap_content_info(&self, output: &mut Vec<u8>) -> Result<()> {
        // EncapsulatedContentInfo ::= SEQUENCE {
        //    eContentType   OBJECT IDENTIFIER,
        //    eContent  [0]  EXPLICIT OCTET STRING OPTIONAL
        // }
        
        output.push(0x30); // SEQUENCE
        
        let mut content = Vec::new();
        content.extend_from_slice(&self.content_type.to_der()?);
        
        // eContent [0] EXPLICIT
        content.push(0xA0); // Context-specific [0]
        let octet_string = OctetString::new(self.content.clone())?;
        let octet_der = octet_string.to_der()?;
        self.encode_length(&mut content, octet_der.len())?;
        content.extend_from_slice(&octet_der);
        
        self.encode_length(output, content.len())?;
        output.extend_from_slice(&content);
        
        Ok(())
    }

    fn encode_certificates(&self, output: &mut Vec<u8>) -> Result<()> {
        // [0] IMPLICIT CertificateSet
        output.push(0xA0); // Context-specific [0]
        
        let mut certs_der = Vec::new();
        for cert in &self.certificates {
            certs_der.extend_from_slice(cert.der_data());
        }
        
        self.encode_length(output, certs_der.len())?;
        output.extend_from_slice(&certs_der);
        
        Ok(())
    }

    fn wrap_in_content_info(&self, signed_data: Vec<u8>) -> Result<Vec<u8>> {
        // ContentInfo ::= SEQUENCE {
        //    contentType   OBJECT IDENTIFIER,
        //    content  [0]  EXPLICIT ANY DEFINED BY contentType
        // }
        
        let mut content_info = Vec::new();
        content_info.push(0x30); // SEQUENCE
        
        let mut content = Vec::new();
        
        // contentType: id-signedData (1.2.840.113549.1.7.2)
        let signed_data_oid = ObjectIdentifier::new("1.2.840.113549.1.7.2")
            .map_err(|e| TSError::Asn1Parse(format!("Invalid OID: {}", e)))?;
        content.extend_from_slice(&signed_data_oid.to_der()?);
        
        // content [0] EXPLICIT
        content.push(0xA0);
        self.encode_length(&mut content, signed_data.len())?;
        content.extend_from_slice(&signed_data);
        
        self.encode_length(&mut content_info, content.len())?;
        content_info.extend_from_slice(&content);
        
        Ok(content_info)
    }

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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_length_short() {
        let builder = SignedDataBuilder::new(
            vec![], 
            ObjectIdentifier::new("1.2.3").unwrap(),
            HashAlgorithm::SHA256
        );
        let mut output = Vec::new();
        builder.encode_length(&mut output, 50).unwrap();
        assert_eq!(output, vec![50]);
    }

    #[test]
    fn test_encode_length_medium() {
        let builder = SignedDataBuilder::new(
            vec![], 
            ObjectIdentifier::new("1.2.3").unwrap(),
            HashAlgorithm::SHA256
        );
        let mut output = Vec::new();
        builder.encode_length(&mut output, 200).unwrap();
        assert_eq!(output, vec![0x81, 200]);
    }

    #[test]
    fn test_encode_length_long() {
        let builder = SignedDataBuilder::new(
            vec![], 
            ObjectIdentifier::new("1.2.3").unwrap(),
            HashAlgorithm::SHA256
        );
        let mut output = Vec::new();
        builder.encode_length(&mut output, 1000).unwrap();
        assert_eq!(output, vec![0x82, 0x03, 0xE8]); // 1000 = 0x03E8
    }
}
