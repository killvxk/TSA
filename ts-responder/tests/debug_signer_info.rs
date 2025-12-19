//! Debug test for SignerInfo encoding

use ts_responder::cert::CertificateLoader;
use ts_responder::cms_builder::SignerInfoBuilder;
use ts_responder::HashAlgorithm;
use chrono::Utc;

#[test]
fn test_signer_info_encoding() {
    let cert_path = "../TSACertificates/SHA256/TSA.crt";
    let key_path = "../TSACertificates/SHA256/TSA.key";
    
    // Skip test if files don't exist
    if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
        eprintln!("Skipping test: certificate or key not found");
        return;
    }

    let cert_data = std::fs::read(cert_path).expect("Failed to read certificate");
    let key_data = std::fs::read(key_path).expect("Failed to read private key");
    
    // Load certificate and private key
    let cert_chain = CertificateLoader::load_cert_chain(&cert_data)
        .expect("Failed to load certificate chain");
    let private_key = CertificateLoader::load_private_key(&key_data)
        .expect("Failed to load private key");
    
    // Create builder
    let builder = SignerInfoBuilder::new(HashAlgorithm::SHA256, private_key);
    
    // Test content (TSTInfo)
    let content = b"test TSTInfo content";
    let sign_time = Utc::now();
    
    // Build SignerInfo
    let signer_info = builder.build_signer_info(
        cert_chain[0].der_data(),
        content,
        sign_time,
    ).unwrap();
    
    // Save to file for inspection
    std::fs::write("debug_signer_info.der", &signer_info).unwrap();
    println!("SignerInfo saved to debug_signer_info.der");
    println!("Size: {} bytes", signer_info.len());
    println!("\nInspect with:");
    println!("  openssl asn1parse -in debug_signer_info.der -inform DER");
}
