//! Common types used throughout the library

use std::fmt;

/// Hash algorithms supported for timestamp operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-1 (legacy, for compatibility)
    SHA1,
    /// SHA-256 (recommended)
    SHA256,
}

impl HashAlgorithm {
    /// Get the OID (Object Identifier) for this hash algorithm
    pub fn oid(&self) -> &'static str {
        match self {
            Self::SHA1 => "1.3.14.3.2.26",
            Self::SHA256 => "2.16.840.1.101.3.4.2.1",
        }
    }

    /// Get the digest size in bytes
    pub fn digest_size(&self) -> usize {
        match self {
            Self::SHA1 => 20,
            Self::SHA256 => 32,
        }
    }

    /// Get the algorithm name
    pub fn name(&self) -> &'static str {
        match self {
            Self::SHA1 => "SHA1",
            Self::SHA256 => "SHA256",
        }
    }

    /// Get the signature algorithm OID (with RSA)
    pub fn signature_oid(&self) -> &'static str {
        match self {
            Self::SHA1 => "1.2.840.113549.1.1.5",   // sha1WithRSAEncryption
            Self::SHA256 => "1.2.840.113549.1.1.11", // sha256WithRSAEncryption
        }
    }

    /// Parse from OID string
    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "1.3.14.3.2.26" => Some(Self::SHA1),
            "2.16.840.1.101.3.4.2.1" => Some(Self::SHA256),
            _ => None,
        }
    }

    /// Parse from algorithm name
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Self::SHA1),
            "SHA256" | "SHA-256" => Some(Self::SHA256),
            _ => None,
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl Default for HashAlgorithm {
    fn default() -> Self {
        Self::SHA256
    }
}

/// Type of timestamp request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestType {
    /// RFC 3161 standard timestamp request
    RFC3161,
    /// Microsoft Authenticode timestamp request
    Authenticode,
}

impl fmt::Display for RequestType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RFC3161 => write!(f, "RFC3161"),
            Self::Authenticode => write!(f, "Authenticode"),
        }
    }
}

/// Timestamp policy OID
pub const TSA_POLICY_OID: &str = "1.3.6.1.4.1.13762.3";

/// Content type OID for PKCS#7 data
pub const PKCS7_DATA_OID: &str = "1.2.840.113549.1.7.1";

/// Extended key usage OID for time stamping
pub const EKU_TIME_STAMPING_OID: &str = "1.3.6.1.5.5.7.3.8";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_algorithm_oid() {
        assert_eq!(HashAlgorithm::SHA1.oid(), "1.3.14.3.2.26");
        assert_eq!(HashAlgorithm::SHA256.oid(), "2.16.840.1.101.3.4.2.1");
    }

    #[test]
    fn test_hash_algorithm_digest_size() {
        assert_eq!(HashAlgorithm::SHA1.digest_size(), 20);
        assert_eq!(HashAlgorithm::SHA256.digest_size(), 32);
    }

    #[test]
    fn test_hash_algorithm_from_oid() {
        assert_eq!(
            HashAlgorithm::from_oid("1.3.14.3.2.26"),
            Some(HashAlgorithm::SHA1)
        );
        assert_eq!(
            HashAlgorithm::from_oid("2.16.840.1.101.3.4.2.1"),
            Some(HashAlgorithm::SHA256)
        );
        assert_eq!(HashAlgorithm::from_oid("invalid"), None);
    }

    #[test]
    fn test_hash_algorithm_from_name() {
        assert_eq!(
            HashAlgorithm::from_name("SHA1"),
            Some(HashAlgorithm::SHA1)
        );
        assert_eq!(
            HashAlgorithm::from_name("sha-1"),
            Some(HashAlgorithm::SHA1)
        );
        assert_eq!(
            HashAlgorithm::from_name("SHA256"),
            Some(HashAlgorithm::SHA256)
        );
        assert_eq!(
            HashAlgorithm::from_name("sha-256"),
            Some(HashAlgorithm::SHA256)
        );
        assert_eq!(HashAlgorithm::from_name("MD5"), None);
    }

    #[test]
    fn test_hash_algorithm_default() {
        assert_eq!(HashAlgorithm::default(), HashAlgorithm::SHA256);
    }

    #[test]
    fn test_request_type_display() {
        assert_eq!(RequestType::RFC3161.to_string(), "RFC3161");
        assert_eq!(RequestType::Authenticode.to_string(), "Authenticode");
    }
}
