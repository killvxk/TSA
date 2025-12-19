//! Debug signature verification

use ts_responder::{cert::CertificateLoader, HashAlgorithm};
use ts_responder::rfc3161::{RFC3161Responder, TimeStampRequest, MessageImprint, AlgorithmIdentifier};
use der::{Encode, asn1::{ObjectIdentifier, OctetString, Uint}};
use chrono::Utc;
use sha2::{Sha256, Digest};

#[test]
fn test_signature_verification() {
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    let cert_chain = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    let responder = RFC3161Responder::new(
        cert_chain[0].clone(),
        cert_chain[1..].to_vec(),
        private_key,
        HashAlgorithm::SHA256,
    ).expect("Failed to create RFC3161Responder");
    
    // Create test request
    let hash_oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1").unwrap();
    let test_data = b"test data for signature verification";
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
    
    let request_der = request.to_der().expect("Failed to encode request");
    let sign_time = Utc::now();
    
    // Generate response
    let response = responder.generate_response(&request_der, sign_time, None)
        .expect("Failed to generate response");
    
    // Save for manual inspection
    std::fs::write("debug_signature_response.tsr", &response)
        .expect("Failed to write response");
    
    println!("✓ Response generated: {} bytes", response.len());
    println!("  Saved to: debug_signature_response.tsr");
    
    // Try to verify with OpenSSL
    println!("\nTo verify:");
    println!("  openssl ts -reply -in debug_signature_response.tsr -text");
    println!("  openssl asn1parse -in debug_signature_response.tsr -inform DER");
}
