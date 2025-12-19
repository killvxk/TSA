//! Debug test for SignedAttributes encoding

use ts_responder::cms_builder::SignerInfoBuilder;
use ts_responder::HashAlgorithm;
use rsa::RsaPrivateKey;
use rand::rngs::OsRng;
use chrono::Utc;

#[test]
fn test_signed_attributes_encoding() {
    // Create a test private key
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    
    // Create builder
    let builder = SignerInfoBuilder::new(HashAlgorithm::SHA256, private_key);
    
    // Test content
    let content = b"test content";
    let sign_time = Utc::now();
    
    // Build signed attributes
    // Need a dummy certificate for the signing-certificate-v2 attribute
    let cert_der = vec![0u8; 100]; // Dummy cert for testing
    let attrs = builder.build_signed_attributes(content, sign_time, &cert_der).unwrap();
    
    // Print hex dump
    println!("SignedAttributes hex dump:");
    for (i, byte) in attrs.iter().enumerate() {
        if i % 16 == 0 {
            print!("\n{:04X}: ", i);
        }
        print!("{:02X} ", byte);
    }
    println!("\n");
    
    // Save to file for inspection
    std::fs::write("debug_attrs.der", &attrs).unwrap();
    println!("Saved to debug_attrs.der");
    println!("Inspect with: openssl asn1parse -in debug_attrs.der -inform DER");
}
